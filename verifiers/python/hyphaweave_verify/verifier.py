# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Per-record verification pipeline and the verification context.

The per-record check order is fixed (decision #34): parse/canonical form →
envelope structure → signature presence/format → key availability → Ed25519
verification → kind body schema → kind semantics → actor/authorisation → labels
→ references. The first failing check decides the record's single primary error.

Unknown-algorithm signature entries are validated structurally and then ignored
(Q13); if a record requires per-record signing but no verifiable required
signature of a known algorithm exists, the record is ``unverifiable`` with
``E_SIG_UNVERIFIABLE`` instead of invalid.

Cross-record dependencies (key declarations, grants, references) are resolved
against a :class:`Context` iterated to a deterministic fixed point.
"""

from __future__ import annotations

import contextvars
import functools
import os
import stat
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Callable, Iterable, NamedTuple

from . import ed25519, encoding, envelope as envelope_module, erase, grammar, kinds, labels, refs
from . import keys as keys_module
from . import operator_input
from . import rules
from .errors import UsageError, WeaveError
from .grants import (
    GrantRecord,
    GrantRevocationRecord,
    GrantState,
    check_agent_authorization,
    check_grant_semantics,
    grant_record_from_envelope,
    validate_grant_chain,
)
from .keys import (
    KeyDeclaration,
    KeyRevocation,
    KeyRotation,
    KeyState,
    RevocationContext,
    VerifiedTimestamp,
    check_declared_semantics,
    check_revoked_semantics,
    check_rotated_material,
    check_rotated_semantics,
    decode_public_key_material,
)
from .report import record_verdict
from .times import timestamp_sort_key  # U3/T9 deterministic revocation order

MAX_RECORD_BYTES = 1_048_576

#: Kinds whose signer requirements are kind-specific: a missing required signer is
#: their own registry code, not the generic ``E_SIG_REQUIRED``.
SPECIFIC_SIGNER_KINDS = frozenset(kinds.MUST_SIGN_KINDS)


@dataclass
class LoadedRecord:
    """A parsed record file ready for verification."""

    raw: bytes
    value: dict[str, Any] | None
    digest: str | None
    source: str  # "keyset" or "container"
    #: U4: cached §14.1 structural parse for governing-class determination. It is
    #: computed from the loaded value only, so class governance is stable from the
    #: first verification pass and never depends on transient verdicts.
    structural_checked: bool = False
    structural_envelope: Any = None
    structural_key_type: str | None = None
    container_path: str | None = None
    #: S2/F60: the record file failed parsing with a size violation (nesting
    #: above MAX_JSON_DEPTH), reported by the records-listing phase.
    size_violation: bool = False


def load_record_bytes(raw: bytes, *, source: str, size_code: str = "E_JSON_SIZE") -> LoadedRecord:
    """Parse a canonical record file and compute its record digest."""
    from .canonical import parse_file_bytes

    value = parse_file_bytes(
        raw, max_bytes=MAX_RECORD_BYTES, require_object=True, size_code=size_code
    )
    digest = encoding.record_digest(value)
    return LoadedRecord(raw=raw, value=value, digest=digest, source=source)


@dataclass(frozen=True)
class ConsentRevocation:
    """A valid ``weave.consent.revoked`` record, as used by consent checks."""

    digest: str
    target_digest: str
    effective_at: str


#: S5-FIX3/N (§5.3 step 5): how a negative read finds a record: valid in the
#: certain set, or (strict computations only) in the possible set.
CERTAIN = "certain"
POSSIBLE = "possible"


@dataclass(frozen=True)
class NegativeReads:
    """S5-FIX3/N: the record validity a computation's negative reads see (§5.3 step 5).

    Some checks fail a record because another record of the context is valid:
    a consent or grant revocation, which takes effect only when valid, and a
    check a reference makes only when its target is valid. Within one
    computation these reads are held fixed: ``certain`` and ``possible`` are
    the record digests of the certain set Lv and the possible set Uv. A strict
    computation reads every record in Uv as valid (one only in Uv makes the
    read undecided); a lenient computation reads only the records in Lv.
    ``consent_revocations`` and ``grant_revocations`` are the revocations
    these reads apply: those of the records in Uv (strict) or Lv (lenient).

    S5-FIX4 (§5.3 step 5, decision 2026-11-23 #3 ①): the other way round, a
    check passes only when another record is valid (the ``revokes`` target of
    a consent or grant revocation, a rotation that makes a revoker an
    authorised successor). It reads that record in the computation itself;
    when a strict computation does not find it valid it reads the negation
    here: the failure is certain only when the record is outside Uv
    (:meth:`possibly_valid`). ``rotations`` are the ``(old_key, new_key)``
    pairs of the rotations that supply their facts in the possible outcome
    (strict computations).
    """

    strict: bool
    certain: frozenset[str]
    possible: frozenset[str]
    consent_revocations: tuple[ConsentRevocation, ...] = ()
    grant_revocations: tuple[GrantRevocationRecord, ...] = ()
    rotations: tuple[tuple[str, str], ...] = ()

    def status(self, digest: str) -> str | None:
        if digest in self.certain:
            return CERTAIN
        if self.strict and digest in self.possible:
            return POSSIBLE
        return None

    def possibly_valid(self, digest: str) -> bool:
        """S5-FIX4: a strict computation's record it does not find valid is in Uv (undecided)."""
        return self.strict and digest in self.possible


@dataclass
class RecordView:
    """Mutable per-record verification state used by the pipeline and reports."""

    loaded: LoadedRecord
    digest: str | None = None
    envelope: envelope_module.Envelope | None = None
    placeholder: erase.Placeholder | None = None
    verdict: str | None = None
    errors: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)
    refs: list[dict[str, Any]] = field(default_factory=list)
    sigs: list[dict[str, Any]] = field(default_factory=list)
    attestation: dict[str, Any] | None = None
    verified_keys: frozenset[str] = frozenset()
    signature_algs_by_key: dict[str, frozenset[str]] = field(default_factory=dict)
    key_declaration: KeyDeclaration | None = None
    key_rotation: KeyRotation | None = None
    key_revocation: KeyRevocation | None = None
    grant_record: GrantRecord | None = None
    grant_revocation: GrantRevocationRecord | None = None
    consent_revocation: ConsentRevocation | None = None
    #: S2/F38/F61-1: the key-lifecycle facts of a ``weave.key.declared`` or
    #: ``weave.key.rotated`` record whose checks pass when the §9.4 effects on
    #: the signature of the record's *subject key* (``body.key`` of a
    #: declaration, ``body.new_key`` of a rotation) are left out. §9.4 judges
    #: every signature of the record for its reported verdict, but whether the
    #: record supplies key material, governs a window or enters the trusted set
    #: (§5.3) is decided without that one effect, so a declaration of a
    #: compromised key keeps the key's lifecycle attached to every signature it
    #: makes. A cosignature or a rotation's old-key signature must pass §9.4
    #: for the record to be admitted at all (S2-FIX1 T1, Q2).
    admitted_declaration: KeyDeclaration | None = None
    admitted_rotation: KeyRotation | None = None
    #: S2-FIX1 Q3 (§4.4 step 5, §14.5): the step-5 outcome of the first signer
    #: rule of a signer-constrained kind, held back until every other rule of
    #: the kind's step (7) has passed.
    deferred_signer_error: WeaveError | None = None
    #: S2-FIX3 F72 (§5.3, Q2): an ``ed25519`` signature other than the subject
    #: key's did not pass: its key could not be resolved, its §3.4 equation
    #: failed, or it failed §9.4. Such a declaration supplies no key material
    #: at all, so its key can neither verify another record's signature nor be
    #: resolved as an owner, and trust is not handed on through it.
    nonsubject_signature_failed: bool = False
    #: S5-FIX3/W (§5.3 "Material for a signature check"): the record's
    #: signatures were checked and every ``ed25519`` signature other than the
    #: subject key's passed. A declaration supplies the material a cosignature
    #: or an owner is resolved against only then; a record not yet judged in
    #: the computation has not, so material is grown from none (the least
    #: fixed point).
    nonsubject_signatures_passed: bool = False

    @property
    def subject_key(self) -> tuple[str, str, str] | None:
        if self.placeholder is not None:
            origin = self.placeholder.origin
            return (origin.project, origin.instance, self.placeholder.record_id)
        if self.envelope is not None:
            origin = self.envelope.origin
            return (origin.project, origin.instance, self.envelope.record_id)
        identity = self.raw_identity
        if identity is not None:
            return (identity[0].project, identity[0].instance, identity[1])
        return None

    @property
    def raw_identity(self) -> tuple[refs.Origin, str] | None:
        """S2/F44 (§6.3): the identity of a record that failed its structure.

        A record that parsed but failed a later structure check is still
        *present* for reference resolution when its own ``origin`` and ``id``
        are well formed (§4.1 grammar): a reference to it is ``unverifiable``
        ("present but … itself not valid"), not ``missing``. A record whose
        ``origin`` or ``id`` is itself malformed has no identity and is never a
        resolution candidate.
        """
        value = self.loaded.value
        if self.envelope is not None or self.placeholder is not None:
            return None
        if not isinstance(value, dict) or "origin" not in value or "id" not in value:
            return None
        try:
            origin = refs.validate_origin(value["origin"])
        except WeaveError:
            return None
        record_id = value["id"]
        if not grammar.is_valid_id(record_id):
            return None
        return origin, record_id

    @property
    def kind(self) -> str | None:
        if self.placeholder is not None:
            return kinds.KIND_ERASED
        if self.envelope is not None:
            return self.envelope.kind
        return None

    def state_signature(self) -> tuple[Any, ...]:
        """Deterministic snapshot used to detect fixed-point convergence."""
        return (
            self.verdict,
            tuple(self.errors),
            tuple(sorted(set(self.notices))),
            tuple(
                (entry.get("index"), entry.get("rel"), entry.get("state")) for entry in self.refs
            ),
            tuple((entry.get("key"), entry.get("state")) for entry in self.sigs),
            None if self.attestation is None else tuple(sorted(self.attestation.items())),
            self.admitted_declaration is not None,
            self.admitted_rotation is not None,
            self.nonsubject_signature_failed,
            self.nonsubject_signatures_passed,
        )


# ---------------------------------------------------------------------------
# Verification context
# ---------------------------------------------------------------------------


class Context:
    """The record set against which a target is verified."""

    def __init__(
        self,
        *,
        verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
        timestamp_evidence_present: bool = False,
        revocations: tuple[KeyRevocation, ...] | None = None,
        window_sets: dict[str, keys_module.WindowSet] | None = None,
        negative: NegativeReads | None = None,
        possible_revocations: tuple[KeyRevocation, ...] = (),
    ) -> None:
        self.views: list[RecordView] = []
        #: S5-FIX3/W (§5.3): the windows each key id taking part may take, with
        #: the check mode of the computation (strict or lenient). A key id the
        #: keyset declares takes its keyset declaration's window instead.
        self.window_sets = dict(window_sets or {})
        #: S5-FIX3/N (§5.3 step 5): the record validity that the negative reads
        #: of this computation read (consent and grant revocations, and the
        #: checks a reference makes only when its target is valid), held fixed
        #: for the whole computation; ``None`` outside a ladder world, where
        #: they read the outcome the context is built from.
        self.negative = negative
        #: S5/X2 (§9.5): the valid key revocations of this context, decided one
        #: at a time in ascending ``(recorded_at, record digest)`` order by
        #: :func:`verify_record_set`. When set, the key state takes its
        #: revocations from here and never from the verdicts of the revocation
        #: records registered in the context, so a revocation record is judged
        #: against the key state of the revocations ordered before it only,
        #: key material and declaration admission included.
        self.revocations = revocations
        #: S6/X2 (§5.3, §9.5, the three-valued ladder): the key revocations the
        #: ladder leaves possibly valid (lenient, but not strict, valid in their
        #: world). They take no certain effect: a signature that passes the
        #: certain revocations but not these as well is undecided
        #: (``E_KEY_UNKNOWN``, :meth:`keys.KeyState.check_signature_effects`).
        #: Strict computations, the reporting context and a record target's
        #: context hold them; a lenient computation applies the certain ones only.
        self.possible_revocations = tuple(possible_revocations)
        self.key_state = KeyState()
        self.grant_state = GrantState()
        self.consent_revocations: dict[str, list[ConsentRevocation]] = {}
        self.verified_timestamps = tuple(verified_timestamps)
        self.timestamp_evidence_present = timestamp_evidence_present
        self._trusted_human_org: frozenset[str] = frozenset()
        self.pending_touched = False
        self._index: dict[tuple[str, str, str], list[RecordView]] = {}
        self._declared_material: dict[str, tuple[bytes, str]] = {}
        #: S2-FIX4 F84: ``"keyset"`` or ``"context"`` for each entry of
        #: ``_declared_material`` (the §14.9 TOFU predicate needs where the
        #: material that verified a signature came from).
        self._declared_material_source: dict[str, str] = {}
        #: S2-FIX3 F72: which declarations (by digest) put a key in ``trusted``.
        self._trust_sources: dict[str, set[tuple[str, str]]] = {}
        #: Where a key's governing declaration material came from: ``"keyset"``
        #: or ``"context"`` (S8.10: N_KEY_TOFU covers context declarations only).
        self._material_source: dict[str, str] = {}
        #: U4: class governance is computed from the §14.1 structural group only
        #: (canonical form + envelope structure + sigs presence/format +
        #: registered-kind body schema), independently of semantic validity and
        #: of the trust closure. ``governing_class`` reads the derived map below.
        self._structural_declarations: dict[
            str, list[tuple[tuple[tuple[int, ...], str], str, str, str]]
        ] = {}
        self._governing_classes: dict[str, str] = {}

    # -- registration -----------------------------------------------------

    def register(self, view: RecordView) -> None:
        self.views.append(view)
        key = view.subject_key
        if key is not None:
            self._index.setdefault(key, []).append(view)

    def rebuild(self) -> None:
        """Recompute lifecycle state from records whose current verdict is valid."""
        self.key_state = KeyState()
        for revocation in self.revocations or ():
            self.key_state.add_revocation(revocation)
        for revocation in self.possible_revocations:
            self.key_state.add_possible_revocation(revocation)
        self.grant_state = GrantState()
        self.consent_revocations = {}
        self._declared_material = {}
        self._declared_material_source = {}
        self._trust_sources = {}
        trusted: set[str] = set()
        self._material_source = {}
        self._rebuild_governing_classes()
        self.key_state.windows = self._governing_windows()
        self.grant_state.negative = self.negative
        for view in self.views:
            self._register_declared_material(view)
            source = "keyset" if view.loaded.source == "keyset" else "context"
            if view.verdict != "valid":
                # S2/F38: a declaration or rotation that fails only through the
                # §9.4 effects on its own signatures still supplies its facts.
                if view.admitted_declaration is not None:
                    self.key_state.add_declaration(view.admitted_declaration)
                    declaration = view.admitted_declaration
                    _record_source(self._material_source, declaration.key_id, source)
                    if declaration.key_type in ("human", "organization"):
                        trusted.add(declaration.key_id)
                        self._trust_sources.setdefault(declaration.key_id, set()).add(
                            (source, view.digest or "")
                        )
                if view.admitted_rotation is not None:
                    self.key_state.add_rotation(view.admitted_rotation)
                    rotation = view.admitted_rotation
                    _record_source(self._material_source, rotation.new_key, source)
                    if rotation.old_public_key is not None:
                        _record_source(self._material_source, rotation.old_key, source)
                continue
            self._apply_state(view)
            declaration = view.key_declaration
            if declaration is not None:
                _record_source(self._material_source, declaration.key_id, source)
                if declaration.key_type in ("human", "organization"):
                    trusted.add(declaration.key_id)
                    self._trust_sources.setdefault(declaration.key_id, set()).add(
                        (source, view.digest or "")
                    )
            rotation = view.key_rotation
            if rotation is not None:
                _record_source(self._material_source, rotation.new_key, source)
                if rotation.old_public_key is not None:
                    _record_source(self._material_source, rotation.old_key, source)
        self._trusted_human_org = frozenset(trusted)
        if self.negative is not None:
            # S5-FIX3/N: the consent and grant revocations of the fixed reads,
            # never the ones that the outcome this context is built from finds
            # valid.
            for consent_revocation in self.negative.consent_revocations:
                self.consent_revocations.setdefault(
                    consent_revocation.target_digest, []
                ).append(consent_revocation)
            for grant_revocation in self.negative.grant_revocations:
                self.grant_state.add_revocation(grant_revocation)

    def _register_declared_material(self, view: RecordView) -> None:
        """Declared material: a structurally valid declaration, trusted or not.

        S2-FIX5 (decision 2026-11-16 #9; §5.3): a declaration supplies the
        material a signature is verified against only when it passes the §14.1
        structural group (``sigs`` presence and the body schema included) and
        every signature other than its subject key's passes; trust is not
        required (T17/A-L8). The same declarations resolve an owner (F73).
        S2-FIX3 F72 (§5.3, Q2): a declaration in which a signature other than
        its subject key's fails §9.4 supplies no material at all, neither for
        verifying signatures by its key nor for resolving it as an owner.
        S2-FIX3 F73 (§5.3, §9.1 rule 3): an owner resolves only through a
        declaration that passes the §14.1 structural group (``sigs`` presence
        included), the declarations a governing class is taken from.
        """
        envelope = view.envelope
        if envelope is None or envelope.kind != kinds.KIND_DECLARED:
            return
        if view.nonsubject_signature_failed or not view.nonsubject_signatures_passed:
            return
        body = envelope.body
        key_id = body.get("key")
        key_type = body.get("key_type")
        if not isinstance(key_id, str):
            return
        if key_id in self._declared_material:
            return
        if _structural_declaration_class(view) is None:
            return
        try:
            public_key = decode_public_key_material(body.get("public_key"))
        except WeaveError:
            return
        if encoding.key_id_from_public_key(public_key) != key_id:
            return
        self._declared_material[key_id] = (public_key, key_type)
        self._declared_material_source[key_id] = (
            "keyset" if view.loaded.source == "keyset" else "context"
        )

    def declaration_material(self, key_id: str) -> tuple[bytes, str] | None:
        return self._declared_material.get(key_id)

    def declaration_material_source(self, key_id: str) -> str | None:
        """``"keyset"``/``"context"`` for :meth:`declaration_material` (S2-FIX4 F84)."""
        return self._declared_material_source.get(key_id)

    def owner_declaration(self, key_id: str) -> tuple[bytes, str] | None:
        """S2-FIX3 F73: an owner's material and class from a structurally valid declaration.

        Since S2-FIX5 every declared material comes from such a declaration, so
        the owner lookup and the signature lookup read the same map.
        """
        return self._declared_material.get(key_id)

    def is_declared_key(self, key_id: str) -> bool:
        return self.key_state.is_declared(key_id)

    def target_possibly_valid(self, resolution: refs.Resolution) -> bool:
        """S5-FIX4 (§5.3 step 5): a reference's target this computation does not find valid is in Uv.

        A check that passes only when the target is valid then fails only
        possibly: it is undecided, not failed. Outside a ladder world, or in a
        lenient computation, never.
        """
        if self.negative is None or resolution.state != refs.UNVERIFIABLE:
            return False
        target = resolution.target
        if target is None or target.is_placeholder:
            return False
        return self.negative.possibly_valid(target.computed_digest or "")

    def possible_rotation_successors(self, key_id: str) -> frozenset[str]:
        """S5-FIX4: rotation successors of *key_id* through the rotations of the possible outcome too.

        Empty outside a strict computation of a ladder world.
        """
        if self.negative is None or not self.negative.strict:
            return frozenset()
        pairs = [(rotation.old_key, rotation.new_key) for rotation in self.key_state.rotations]
        return keys_module.successors(pairs + list(self.negative.rotations), key_id)

    def trusted_human_org(self) -> frozenset[str]:
        """Human/organization keys trusted via the keyset and its closure."""
        return self._trusted_human_org

    def trusted_by_another_record(self, key_id: str, record_digest: str, source: str) -> bool:
        """S2-FIX3 F72 (§5.3): whether a record other than the one judged trusts *key_id*.

        "Already trusted" never comes from the declaration being judged: the
        fixed point must not keep a declaration valid on the strength of its
        own verdict in an earlier pass. A record is identified by its source
        (``keyset`` or ``context``) and digest, so a container copy of a keyset
        declaration is trusted through the keyset.
        """
        own = ("keyset" if source == "keyset" else "context", record_digest)
        return bool(self._trust_sources.get(key_id, set()) - {own})

    def _governing_windows(
        self,
    ) -> dict[str, tuple[str | None, str | None] | keys_module.WindowSet]:
        """The governing validity windows of §5.3 in this computation.

        A key id that the keyset declares takes the window of its keyset
        declaration, whether or not that declaration passes its own checks or
        keeps its material (§5.3: "the keyset declaration is authoritative for
        the key's class and window; context declarations never override it",
        S1; S5-FIX1/K). A key id taking part in §5.3 is checked against the
        windows it may take (S5-FIX3/W, :class:`keys.WindowSet`), whatever
        supplies the material its signature is verified against.
        """
        windows: dict[str, tuple[str | None, str | None] | keys_module.WindowSet] = {}
        for view in self.views:
            if view.loaded.source != "keyset":
                continue
            facts = _structural_declaration_window(view)
            if facts is not None:
                windows[facts[0]] = facts[2]
        for key_id, window_set in self.window_sets.items():
            windows.setdefault(key_id, window_set)
        return windows

    def material_source(self, key_id: str) -> str | None:
        """``"keyset"``/``"context"`` for a key's governing material (S8.10)."""
        return self._material_source.get(key_id)

    def governing_class(self, key_id: str, exclude_digest: str) -> str | None:
        """The governing class of a key id (U4/§5.3), verdict-independent.

        The governing class is derived from the §14.1 structural group only:
        a keyset declaration wins when the local keyset has one; otherwise the
        declaration with the smallest ``(recorded_at, record digest)`` among all
        structurally valid declarations in the verification context governs.
        Trust closure and semantic validity are computed afterwards and cannot
        change it. ``exclude_digest`` is kept for interface stability; the set is
        already independent of the record being judged, and a declaration cannot
        conflict with itself.
        """
        del exclude_digest  # U4: the structural set includes the record itself.
        return self._governing_classes.get(key_id)

    def _rebuild_governing_classes(self) -> None:
        """Compute the U4 governing classes from the §14.1 structural group."""
        structural: dict[str, list[tuple[tuple[tuple[int, ...], str], str, str, str]]] = {}
        for view in self.views:
            declaration = _structural_declaration_class(view)
            if declaration is None:
                continue
            key_id, key_type, order, digest = declaration
            source = "keyset" if view.loaded.source == "keyset" else "context"
            structural.setdefault(key_id, []).append((order, key_type, digest, source))
        self._structural_declarations = structural
        governing: dict[str, str] = {}
        for key_id, declarations in structural.items():
            keyset_declarations = [
                declaration for declaration in declarations if declaration[3] == "keyset"
            ]
            candidates = keyset_declarations or declarations
            # Keyset conflicts are a usage error (T4), so every keyset entry for
            # one key id carries the same class; the earliest order breaks ties
            # deterministically.
            candidates.sort(key=lambda declaration: (declaration[0], declaration[2]))
            governing[key_id] = candidates[0][1]
        self._governing_classes = governing

    def _apply_state(self, view: RecordView) -> None:
        if view.key_declaration is not None:
            self.key_state.add_declaration(view.key_declaration)
        if view.key_rotation is not None:
            self.key_state.add_rotation(view.key_rotation)
        if view.key_revocation is not None and self.revocations is None:
            self.key_state.add_revocation(view.key_revocation)
        if view.grant_record is not None:
            self.grant_state.add(view.grant_record)
        if self.negative is not None:
            # S5-FIX3/N: the revocations are the fixed reads (rebuild).
            return
        if view.grant_revocation is not None:
            self.grant_state.add_revocation(view.grant_revocation)
        if view.consent_revocation is not None:
            self.consent_revocations.setdefault(
                view.consent_revocation.target_digest, []
            ).append(view.consent_revocation)

    # -- consent ----------------------------------------------------------

    def consent_revoked_as_of(self, consent_digest: str, recorded_at: str) -> ConsentRevocation | None:
        """A consent revocation of *consent_digest* effective at *recorded_at* (§8.6).

        S5-FIX3/N: a revocation that the fixed reads find only possibly valid
        makes the read undecided (``E_DEPENDENCY_UNDECIDED``), unless one
        they find certainly valid applies.
        """
        from .times import timestamp_sort_key

        hits = [
            revocation
            for revocation in self.consent_revocations.get(consent_digest, ())
            if timestamp_sort_key(revocation.effective_at) <= timestamp_sort_key(recorded_at)
        ]
        if self.negative is None:
            return hits[0] if hits else None
        for revocation in hits:
            if self.negative.status(revocation.digest) == CERTAIN:
                return revocation
        if hits:
            raise WeaveError(
                "E_DEPENDENCY_UNDECIDED",
                "a consent revocation whose validity is undecided would withdraw the consent",
            )
        return None

    # -- negative reads (S5-FIX3/N) ----------------------------------------

    def negative_target(self, resolution: refs.Resolution) -> str | None:
        """Whether a reference's target is valid, as a check made only then reads it.

        Outside a ladder world: ``certain`` when the reference is ``found``.
        In a world (S5-FIX3/N, §5.3 step 5): the fixed reads decide, by the
        target's record digest: ``certain`` in the certain set, ``possible``
        in the possible set of a strict computation, else ``None``. A
        placeholder is never read this way.
        """
        if self.negative is None:
            return CERTAIN if resolution.state == refs.FOUND else None
        target = resolution.target
        if target is None or target.is_placeholder:
            return None
        if resolution.state not in (refs.FOUND, refs.UNVERIFIABLE):
            return None
        return self.negative.status(target.computed_digest or "")

    def kind_claim_contradicts(self, reference: refs.Reference, resolution: refs.Resolution) -> str | None:
        """The §6.4 kind-claim check of a reference: ``certain``, ``possible`` or ``None``.

        A claim on a reference resolved to ``erased`` is not checked (§6.3,
        exception for ``erased``). On any other target the check is made only
        when the target is valid, so it reads :meth:`negative_target`
        (S5-FIX3/N).

        Since v1.0.1 the ``erased`` branch always answers ``None`` (through
        :func:`refs.kind_claim_mismatch`). It is kept on purpose: without it an
        ``erased`` reference would fall through to :meth:`negative_target`,
        which also answers ``None`` for a placeholder, so the result would not
        change, but the ablation entry ``v101-erased-kind-claim-checked`` of
        ``tools/anti_verification.py`` restores the 1.0.0 reading by editing
        :func:`refs.kind_claim_mismatch`, which only this branch reaches for an
        ``erased`` reference, and that mutation would then survive.
        """
        if reference.kind is None:
            return None
        if resolution.state == refs.ERASED:
            return CERTAIN if refs.kind_claim_mismatch(reference, resolution) else None
        status = self.negative_target(resolution)
        if status is None:
            return None
        target = resolution.target
        assert target is not None
        if target.kind is None or target.kind == reference.kind:
            return None
        return status

    # -- resolution -------------------------------------------------------

    def find_records(self, origin: refs.Origin, record_id: str) -> tuple[refs.TargetView, ...]:
        candidates = self._index.get((origin.project, origin.instance, record_id), ())
        targets: list[refs.TargetView] = []
        for view in candidates:
            if view.verdict is None:
                self.pending_touched = True
            targets.append(_target_view(view))
        return tuple(targets)

    def resolve(self, reference: refs.Reference) -> refs.Resolution:
        return refs.resolve_reference(reference, self)


def _structural_declaration_class(
    view: RecordView,
) -> tuple[str, str, tuple[tuple[int, ...], str], str] | None:
    """Return ``(key_id, key_type, order, digest)`` for the §14.1 structural group.

    U4: a declaration participates in governing-class determination iff it passes
    the §14.1 structural group — canonical form (implicit: it has a parsed
    value), envelope structure, signature presence/format and the registered-kind
    body schema. Signature *validity*, trust and kind semantics are deliberately
    not part of this check, and neither is the current verdict: the parse is
    cached on the loaded record so class governance is identical in every pass.
    """
    loaded = view.loaded
    if not loaded.structural_checked:
        loaded.structural_checked = True
        value = loaded.value
        if isinstance(value, dict) and not erase.looks_like_placeholder(value):
            try:
                envelope = envelope_module.validate_envelope(value)
            except WeaveError:
                envelope = None
            if envelope is not None and envelope.kind == kinds.KIND_DECLARED:
                structurally_ok = not (
                    envelope_module.signing_required(envelope.kind, envelope.stage)
                    and not envelope.sigs
                )
                if structurally_ok:
                    try:
                        kinds.validate_body_schema(envelope.kind, envelope.body)
                    except WeaveError:
                        structurally_ok = False
                if structurally_ok:
                    # V5/M2: public_key encoding is a *structural* property
                    # (§14.1 structural group): a missing/invalid base64url or
                    # non-32-byte public key keeps the declaration out of class
                    # governance. Key-id correspondence and point validity stay
                    # semantic checks with their own codes (E_SIG_INVALID etc.).
                    body = envelope.body
                    try:
                        keys_module.decode_public_key_material(body.get("public_key"))
                    except WeaveError:
                        structurally_ok = False
                if structurally_ok:
                    body = envelope.body
                    key_id = body.get("key")
                    key_type = body.get("key_type")
                    if isinstance(key_id, str) and isinstance(key_type, str):
                        loaded.structural_envelope = envelope
                        loaded.structural_key_type = key_type
    envelope = loaded.structural_envelope
    key_type = loaded.structural_key_type
    if envelope is None or key_type is None:
        return None
    body = envelope.body
    key_id = body.get("key")
    if not isinstance(key_id, str):
        return None
    # The order uses the loaded record's digest, as in
    # :func:`_structural_declaration_window`: a view that is not attempted yet
    # in this pass has none of its own, and class governance must not depend
    # on which records a pass has reached (S5-FIX3, perturbation GS).
    digest = view.loaded.digest or ""
    order = (timestamp_sort_key(envelope.recorded_at), digest)
    return key_id, key_type, order, digest


def _structural_declaration_window(
    view: RecordView,
) -> tuple[str, tuple[tuple[int, ...], str], tuple[str | None, str | None]] | None:
    """``(key_id, order, (valid_from, valid_until))`` of a §14.1-structural declaration."""
    facts = _structural_declaration_class(view)
    if facts is None:
        return None
    envelope = view.loaded.structural_envelope
    body = envelope.body if envelope is not None else {}
    valid_from = body.get("valid_from")
    valid_until = body.get("valid_until")
    # The order uses the loaded record's digest: a view that is not attempted
    # yet in this pass has none of its own.
    order = (facts[2][0], view.loaded.digest or "")
    return facts[0], order, (
        valid_from if isinstance(valid_from, str) else None,
        valid_until if isinstance(valid_until, str) else None,
    )


def _declaration_identity(view: RecordView) -> tuple[str, str]:
    """A record's identity for the window hypothesis: its side and its digest."""
    side = "keyset" if view.loaded.source == "keyset" else "context"
    return side, view.loaded.digest or ""


def _record_source(sources: dict[str, str], key_id: str, source: str) -> None:
    """Record a key's material source; keyset declarations are authoritative."""
    current = sources.get(key_id)
    if current is None or (current == "context" and source == "keyset"):
        sources[key_id] = source


def _target_view(view: RecordView) -> refs.TargetView:
    if view.placeholder is not None:
        return refs.TargetView(
            origin=view.placeholder.origin,
            id=view.placeholder.record_id,
            kind=kinds.KIND_ERASED,
            verdict=view.verdict or "unverifiable",
            computed_digest=view.digest or view.loaded.digest,
            payload_digest=view.placeholder.digest,
            is_placeholder=True,
            record=view,
        )
    if view.envelope is None:
        identity = view.raw_identity
        assert identity is not None
        raw_kind = view.loaded.value.get("kind") if isinstance(view.loaded.value, dict) else None
        return refs.TargetView(
            origin=identity[0],
            id=identity[1],
            kind=raw_kind if kinds.is_kind_syntax(raw_kind) else None,
            verdict=view.verdict or "unverifiable",
            computed_digest=view.digest or view.loaded.digest,
            payload_digest=None,
            is_placeholder=False,
            record=view,
        )
    return refs.TargetView(
        origin=view.envelope.origin,
        id=view.envelope.record_id,
        kind=view.envelope.kind,
        verdict=view.verdict or "unverifiable",
        computed_digest=view.digest or view.loaded.digest,
        payload_digest=None,
        is_placeholder=False,
        record=view,
    )


# ---------------------------------------------------------------------------
# Signature presence (step 3) and verification (steps 4-5)
# ---------------------------------------------------------------------------


def _signature_entries_by_key(
    envelope: envelope_module.Envelope,
) -> dict[str, frozenset[str]]:
    entries: dict[str, set[str]] = {}
    for signature in envelope.sigs:
        entries.setdefault(signature.key, set()).add(signature.alg)
    return {key: frozenset(algs) for key, algs in entries.items()}


def _check_signature_presence(
    view: RecordView, envelope: envelope_module.Envelope
) -> None:
    """Step 3: missing/empty sigs on a record that requires per-record signing."""
    if not envelope_module.signing_required(envelope.kind, envelope.stage):
        return
    if not envelope.sigs:
        raise WeaveError("E_SIG_REQUIRED", "record requires a per-record signature")


def _declared_anywhere(
    key: str, envelope: envelope_module.Envelope, context: "Context"
) -> bool:
    """§4.4 step 5: whether a ``sigs`` key is declared in the verification context.

    A key is declared by a ``weave.key.declared`` record anywhere in the context
    (including the record under verification) or by the explicit key material
    of a ``weave.key.rotated`` record (§9.2 rule 5: those members are explicit
    declarations of the two keys).
    """
    if context.is_declared_key(key) or context.declaration_material(key) is not None:
        return True
    body = envelope.body if isinstance(envelope.body, dict) else {}
    if envelope.kind == kinds.KIND_DECLARED and body.get("key") == key:
        return True
    if envelope.kind == kinds.KIND_ROTATED:
        if body.get("new_key") == key and "new_public_key" in body:
            return True
        if body.get("old_key") == key and body.get("old_public_key") is not None:
            return True
    return False


def signer_obligation_error(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: "Context",
    code: str,
    required: Iterable[str] | None = None,
) -> WeaveError:
    """§4.4 steps 4-5 when the required signer has no verified signature (S2/F46).

    Step 4: some known-algorithm signature by a declared key verified (every
    ``ed25519`` entry has been verified by step (5)), so the record carries
    the dedicated signer *code*. Step 5: no such signature exists at all; the
    record is ``unverifiable``: ``E_KEY_UNKNOWN`` when no required signer key
    (``required``, default ``actor.key``) is declared anywhere in the context,
    otherwise ``E_SIG_UNVERIFIABLE``. The undeclared key of an unknown-algorithm
    entry that is not a required signer does not decide the code (pinned by
    ``sig/unknown-alg``).
    """
    if view.verified_keys:
        return WeaveError(code, "no valid signature by the required signer")
    required_keys = [envelope.actor_key] if required is None else list(required)
    if not any(_declared_anywhere(key, envelope, context) for key in required_keys):
        return WeaveError("E_KEY_UNKNOWN", "the required signing key is not declared")
    return WeaveError(
        "E_SIG_UNVERIFIABLE",
        "no known-algorithm signature by a declared key exists",
    )


def _unknown_algorithm_error(
    view: RecordView, context: "Context", key: str, fallback_code: str
) -> WeaveError:
    """Q13 / §4.4 steps 4-5 for the required signer ``key``."""
    assert view.envelope is not None
    return signer_obligation_error(view, view.envelope, context, fallback_code, (key,))


def _check_required_signers(
    view: RecordView, envelope: envelope_module.Envelope, context: "Context"
) -> None:
    """Required-signer existence after signature verification (decision #34 A)."""
    if not envelope_module.signing_required(envelope.kind, envelope.stage):
        return
    if envelope.kind in SPECIFIC_SIGNER_KINDS:
        return  # kind semantics decide their dedicated signer code
    actor_key = envelope.actor_key
    if actor_key in view.verified_keys:
        return
    raise signer_obligation_error(view, envelope, context, "E_SIG_REQUIRED")


def _verify_signatures(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: Context,
    *,
    own_effects: bool = True,
) -> None:
    """Steps 4-5: key availability, lifecycle effects and Ed25519 verification."""
    digest = view.digest or ""
    message = encoding.record_sig_message(digest)
    states: list[dict[str, Any]] = view.sigs
    verified: set[str] = set()
    entries_by_key = _signature_entries_by_key(envelope)
    view.signature_algs_by_key = entries_by_key
    # T9/U3 (§9.5): a weave.key.revoked record is judged in the world of the
    # ladder whose key state holds only revocations ordered before it, the
    # certainly valid ones (C) and the possibly valid ones (P) of the
    # three-valued ladder (S6/X2, :func:`_verify_on_ladder`), so its own effect
    # and later ones never reach its signatures; no per-signature filter is
    # needed (S5/X2).
    # S2 (§14.5 steps (4)-(5), §4.4 step 2, §14.6): step (4) resolves the key
    # of every ed25519 entry before any cryptography, and every resolved entry
    # is then judged in array order, first by the §3.4 equation and then by the
    # §9.4 effects, and reports its own state. S2-FIX1 T2 ("invalid beats
    # unverifiable", §4.4 step 2): the first entry with an invalid outcome
    # decides the record's code even when another entry's key cannot be
    # resolved; only without one is the record unverifiable, E_KEY_UNKNOWN for
    # an unresolved key before any unverifiable §9.4 outcome.
    subject_key = _lifecycle_subject_key(envelope)
    resolved: list[tuple[Any, bytes | None, bool]] = []
    for signature in envelope.sigs:
        if not signature.is_ed25519:
            resolved.append((signature, None, False))
            continue
        material, from_context = _resolve_signing_key(signature.key, envelope, context)
        resolved.append((signature, material, from_context))
    unknown_key = any(
        signature.is_ed25519 and material is None for signature, material, _ in resolved
    )
    first_invalid: WeaveError | None = None
    first_unverifiable: WeaveError | None = None
    for signature, material, from_context in resolved:
        if not signature.is_ed25519:
            # Q13: unknown algorithms are ignored, never invalidating.
            states.append({"key": signature.key, "state": "ignored"})
            continue
        if material is None:
            states.append({"key": signature.key, "state": "unverified"})
            if "N_KEY_UNDECLARED" not in view.notices:
                view.notices.append("N_KEY_UNDECLARED")
            continue
        # S8.10/F12.2: TOFU covers material admitted through context
        # declarations, not material supplied by the local keyset. §14.6:
        # the check counts once the context material is used, "even if that
        # signature or the record then fails" (S2/F42), so the notice is
        # decided before the equation.
        if (
            _signature_context_trusted(signature.key, envelope, context, from_context)
            and "N_KEY_TOFU" not in view.notices
        ):
            view.notices.append("N_KEY_TOFU")
        # S8.11/§14.5: the Ed25519 cryptographic steps (§3.4) run before the
        # §9.4 lifecycle/semantic effects, so a flipped signature on a
        # compromised/expired/revoked key reports E_SIG_INVALID.
        try:
            ed25519.verify_signature(material, message, signature.raw or b"")
        except WeaveError as error:
            states.append({"key": signature.key, "state": "invalid"})
            first_invalid = first_invalid or error
            continue
        if from_context or own_effects or signature.key != subject_key:
            # §9.4 judges every signature by its key's lifecycle, including
            # the signatures of a declaration or rotation whose material
            # the record itself supplies (S2/F38/F61-1): a declaration of a
            # compromised key is rescued only by a verified trusted
            # receipt, exactly like any other record the key signed.
            # The admission pass (own_effects=False, §5.3) leaves out only
            # the §9.4 effects on the signature of the key the record
            # states (its subject key); a cosignature or a rotation's
            # old-key signature that fails §9.4 gives the record's subject
            # key neither material nor trust (S2-FIX1 T1, Q2).
            try:
                context.key_state.check_signature_effects(
                    signature.key,
                    envelope.recorded_at,
                    verified_timestamps=context.verified_timestamps,
                    timestamp_evidence_present=context.timestamp_evidence_present,
                )
            except WeaveError as error:
                # §14.6 (S8.10/F12, F52): the equation passed but the key
                # state fails a §9.4 rule, so the signature is unverified.
                states.append({"key": signature.key, "state": "unverified"})
                if record_verdict([error.code]) == "invalid":
                    first_invalid = first_invalid or error
                else:
                    first_unverifiable = first_unverifiable or error
                continue
        states.append({"key": signature.key, "state": "valid"})
        verified.add(signature.key)
    view.verified_keys = frozenset(verified)
    # S2-FIX3 F72 (§5.3, Q2): every signature other than the subject key's
    # counts only when it passes (resolved key, §3.4 equation, §9.4).
    view.nonsubject_signature_failed = any(
        signature.is_ed25519
        and signature.key != subject_key
        and state["state"] != "valid"
        for signature, state in zip(envelope.sigs, states)
    )
    view.nonsubject_signatures_passed = not view.nonsubject_signature_failed
    if first_invalid is not None:
        raise first_invalid
    if unknown_key:
        raise WeaveError("E_KEY_UNKNOWN", "signing key is not declared in the context")
    if first_unverifiable is not None:
        raise first_unverifiable


def _signature_context_trusted(
    key: str,
    envelope: envelope_module.Envelope,
    context: Context,
    from_context: bool,
) -> bool:
    """The §14.9 TOFU predicate for one record signature check (S2-FIX4 F84).

    On a key-lifecycle record only the signature by ``actor.key`` takes part
    (§14.6): a cosignature never does, whatever material verified it. A
    signature takes part when the material used for it came from a context
    record other than the record itself: material a declaration or rotation
    states for its own keys is not context material, and a declaration's
    signature by a key it does not state is verified against another
    declaration's material, which counts when that declaration is in the
    context rather than the keyset. A key with no material (§5.3) has no
    check to count; the caller only asks once material was found.
    """
    if envelope.kind in kinds.KEY_LIFECYCLE_KINDS and key != envelope.actor_key:
        return False
    if envelope.kind == kinds.KIND_DECLARED:
        if envelope.body.get("key") == key:
            return False
        source = context.declaration_material_source(key)
        if source is not None:
            return source == "context"
    if not from_context:
        return False
    return context.material_source(key) == "context"


def _lifecycle_subject_key(envelope: envelope_module.Envelope) -> object:
    """The key a declaration or rotation states for itself (§5.3, S2-FIX1 Q2).

    ``body.key`` of a ``weave.key.declared`` record and ``body.new_key`` of a
    ``weave.key.rotated`` record; ``None`` for every other kind. Only that
    key's own signature is left out of §9.4 when the record's admission is
    decided (:func:`attempt_record`).
    """
    body = envelope.body if isinstance(envelope.body, dict) else {}
    if envelope.kind == kinds.KIND_DECLARED:
        return body.get("key")
    if envelope.kind == kinds.KIND_ROTATED:
        return body.get("new_key")
    return None


def _resolve_signing_key(
    key: str,
    envelope: envelope_module.Envelope,
    context: Context,
) -> tuple[bytes | None, bool]:
    """Resolve signer key material: ``(material, from_context)``.

    Key-lifecycle records supply their own key material in the body so the first
    declaration in a fresh context is verifiable without prior trust. No
    ``old_key -> new_key`` inference is performed (M-12): only explicitly listed
    public keys (declaration body, rotation body fields) are used.

    For a ``weave.key.declared`` record, signatures by keys that are declared
    anywhere in the context are verified against that declaration's structural
    public key: the declaration's own trust/validity is decided by the kind
    semantics, not by the fact that a cosignature could be located.
    ``from_context`` is only true for keys whose declaration is itself valid
    (those signatures are subject to TOFU/lifecycle effects); structurally
    resolved keys are reported as ``False`` because the declaration semantics
    owns the trust decision.
    """
    body = envelope.body
    if (
        not rules.version_1_0()
        and context.governing_class(key, "") is None
        and not (envelope.kind == kinds.KIND_DECLARED and body.get("key") == key)
        and not (envelope.kind == kinds.KIND_ROTATED and body.get("new_key") == key)
    ):
        # Version 1.1 (§5.3, S-20): a key with no governing class has material
        # for one signature only, its own on the rotation that introduces it.
        # No declaration states its class, so nothing it signs elsewhere can
        # be compared with a class; it is an undeclared key there.
        return (None, False)
    if envelope.kind == kinds.KIND_DECLARED:
        if body.get("key") == key:
            return (decode_public_key_material(body.get("public_key")), False)
        declared_material = context.declaration_material(key)
        if declared_material is not None:
            return (declared_material[0], False)
    if envelope.kind == kinds.KIND_ROTATED:
        if body.get("new_key") == key and "new_public_key" in body:
            return (decode_public_key_material(body["new_public_key"]), False)
        if body.get("old_key") == key and body.get("old_public_key") is not None:
            return (decode_public_key_material(body["old_public_key"]), False)
    material = context.key_state.public_key(key)
    if material is not None:
        return (material, True)
    return (None, False)


def _signer_rule_error(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: Context,
    code: str,
    required: Iterable[str] | None = None,
) -> WeaveError | None:
    """The outcome of a failed signer rule of a signer-constrained kind.

    §4.4 step 4 (some known-algorithm declared-key signature verified): the
    dedicated *code*, reported where the signer rule sits. §4.4 step 5 (none
    at all): S2-FIX1 Q3 holds the unverifiable outcome back until every other
    rule of the kind's step (7) has passed, so ``None`` is returned (the rule
    is not evaluated further) and the first such outcome is remembered on the
    view; :func:`_check_kind_semantics` reports it last.
    """
    error = signer_obligation_error(view, envelope, context, code, required)
    if view.verified_keys:
        return error
    if view.deferred_signer_error is None:
        view.deferred_signer_error = error
    return None


def _require_valid_signer(
    view: RecordView, context: Context, key: str, code: str
) -> None:
    """Require a valid signature by ``key`` for a kind-specific rule (Q13 aware).

    A missing signature uses the kind's dedicated code; a present but
    unverifiable one (unknown algorithm only) is unverifiable: E_KEY_UNKNOWN
    when the key is undeclared, E_SIG_UNVERIFIABLE otherwise, reported after the
    kind's other step-(7) rules (S2-FIX1 Q3).
    """
    if key in view.verified_keys:
        return
    assert view.envelope is not None
    error = _signer_rule_error(view, view.envelope, context, code, (key,))
    if error is not None:
        raise error


# ---------------------------------------------------------------------------
# Kind semantics (step 7)
# ---------------------------------------------------------------------------


def _check_kind_semantics(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: Context,
) -> None:
    try:
        _check_kind_rules(view, envelope, context)
    except WeaveError as error:
        if (
            error.code == "E_KEY_REVOKE_SIGNER"
            and envelope.kind == kinds.KIND_REVOKED
            and _revocation_signer_possible(view, context)
        ):
            # S6/X2 (§9.3, §5.3 step 5): the signer rule fails in the strict
            # computation, but a verified signer is human or organization by a
            # declaration that is possibly valid: the rule passes only when
            # that declaration is valid, so the failure is not certain.
            raise WeaveError(
                "E_DEPENDENCY_UNDECIDED",
                "a revocation signer is human or organization only by a possibly valid declaration",
            ) from error
        raise
    if view.deferred_signer_error is not None:
        # S2-FIX1 Q3 (§4.4 step 5): every other rule of step (7) passed.
        raise view.deferred_signer_error


def _revocation_signer_possible(view: RecordView, context: Context) -> bool:
    """S6/X2 (§9.3 three-valued): a verified signer has a human/organization declaration in Uv.

    Only a strict computation of a ladder world reads it (its negative reads
    hold the possible set Uv); the declarations are the structurally valid
    ones of the context (§14.1), each read by its record digest.
    """
    negative = context.negative
    if negative is None or not negative.strict:
        return False
    for key in sorted(view.verified_keys):
        for _order, key_type, digest, _source in context._structural_declarations.get(key, ()):
            if key_type in ("human", "organization") and negative.possibly_valid(digest):
                return True
    return False


def _check_kind_rules(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: Context,
) -> None:
    """Step (7) rules of the eight registered kinds (see :func:`_check_kind_semantics`).

    Inside a signer-constrained kind the order is (S2-FIX1 Q3, §14.5): the
    kind's rules that read only the record itself, then the signer rule (the
    dedicated code of §4.4 step 4), then the rules that consult other records;
    a signer rule whose signer set is defined by another record follows the
    lookup of that record.
    """
    digest = view.digest or ""
    kind = envelope.kind
    if kind == kinds.KIND_DECLARED:
        declaration = check_declared_semantics(
            body=envelope.body,
            actor_key=envelope.actor_key,
            actor_type=envelope.actor_type,
            verified_signature_keys=view.verified_keys,
            signature_entries_by_key=view.signature_algs_by_key,
            recorded_at=envelope.recorded_at,
            record_digest=digest,
            context=context,
            source=view.loaded.source,
            signer_error=lambda code: _signer_rule_error(
                view, envelope, context, code, (envelope.body.get("key"),)
            ),
        )
        view.key_declaration = declaration
    elif kind == kinds.KIND_ROTATED:
        view.key_rotation = check_rotated_semantics(
            body=envelope.body,
            actor_key=envelope.actor_key,
            verified_signature_keys=view.verified_keys,
            signature_entries_by_key=view.signature_algs_by_key,
            recorded_at=envelope.recorded_at,
            record_digest=digest,
        )
        _require_valid_signer(view, context, view.key_rotation.old_key, "E_KEY_ROTATION_SIGS")
        _require_valid_signer(view, context, view.key_rotation.new_key, "E_KEY_ROTATION_SIGS")
        # S6/F1a (§9.2 rule 4): a cross-class rotation is invalid. The class of
        # each key is its governing class (§5.3, from the structurally valid
        # declarations, whatever their validity); a key without one is not
        # compared. Not made while a step-5 outcome is held back (S2-FIX1 Q3).
        if view.deferred_signer_error is None:
            for key in (view.key_rotation.old_key, view.key_rotation.new_key):
                key_class = context.governing_class(key, digest)
                if key_class is not None and key_class != envelope.actor_type:
                    raise WeaveError(
                        "E_ACTOR_KEY_TYPE_MISMATCH",
                        "a rotation to or from a key of another class than actor.type",
                    )
    elif kind == kinds.KIND_REVOKED:
        revocation_context = RevocationContext(
            frozenset(signature.key for signature in envelope.sigs),
            view.verified_keys,
            context.key_state,
            view.signature_algs_by_key,
        )
        view.key_revocation = check_revoked_semantics(
            body=envelope.body,
            recorded_at=envelope.recorded_at,
            record_digest=digest,
            verification_context=revocation_context,
            signer_error=lambda code: _signer_rule_error(view, envelope, context, code),
        )
    elif kind == kinds.KIND_GRANT:
        # S2-FIX1 Q3 (F55-1): the granter signer rule follows the grant's own
        # body rule (E_KEY_VALIDITY) and precedes the delegated-chain checks,
        # whose outcomes can be unverifiable (invalid first).
        state = check_grant_semantics(
            envelope, digest, context, view.verified_keys,
            signer_error=lambda code: _signer_rule_error(view, envelope, context, code),
            granter_check=lambda: _require_valid_signer(
                view, context, envelope.actor_key, "E_GRANT_GRANTER"
            ),
        )
        if isinstance(state, GrantRecord):
            view.grant_record = state
        else:
            view.grant_revocation = state
    elif kind == kinds.KIND_CONSENT_GRANTED:
        if envelope.actor_type not in ("human", "organization"):
            raise WeaveError(
                "E_ACTOR_KEY_TYPE_MISMATCH",
                "consent.granted actor.type must be human or organization",
            )
        from .times import timestamp_sort_key

        # S2-FIX1 Q3 (F69-2): the consent window is a rule of the record itself
        # and precedes the signer rule.
        valid_until = envelope.body["valid_until"]
        if valid_until is not None and timestamp_sort_key(
            envelope.body["valid_from"]
        ) > timestamp_sort_key(valid_until):
            raise WeaveError("E_CONSENT_VALIDITY", "consent valid_from is after valid_until")
        _require_valid_signer(view, context, envelope.actor_key, "E_ACTOR_KEY_TYPE_MISMATCH")
    elif kind == kinds.KIND_CONSENT_REVOKED:
        if envelope.actor_type not in ("human", "organization"):
            raise WeaveError(
                "E_ACTOR_KEY_TYPE_MISMATCH",
                "consent.revoked actor.type must be human or organization",
            )
        _require_valid_signer(view, context, envelope.actor_key, "E_ACTOR_KEY_TYPE_MISMATCH")
        reference = refs.validate_reference(envelope.body["revokes"])
        resolution = context.resolve(reference)
        if resolution.state != refs.FOUND or resolution.target is None:
            # S5-FIX4 (§5.3 step 5): a consent grant that is only possibly
            # valid leaves the revocation undecided; a target of another kind,
            # or one the kind claim contradicts, fails it either way.
            target = resolution.target
            if (
                target is not None
                and target.kind == kinds.KIND_CONSENT_GRANTED
                and reference.kind in (None, target.kind)
                and context.target_possibly_valid(resolution)
            ):
                raise WeaveError(
                    "E_DEPENDENCY_UNDECIDED",
                    "the consent grant revokes names is only possibly valid",
                )
            raise WeaveError(
                "E_CONSENT_REVOKE_REF", "revokes does not resolve to a consent grant"
            )
        if refs.kind_claim_mismatch(reference, resolution):
            raise WeaveError(
                "E_REF_KIND_MISMATCH", "revokes kind claim contradicts the target kind"
            )
        target = resolution.target
        if target.kind != kinds.KIND_CONSENT_GRANTED:
            raise WeaveError(
                "E_CONSENT_REVOKE_REF", "revokes does not resolve to a consent grant"
            )
        view.consent_revocation = ConsentRevocation(
            digest=digest,
            target_digest=target.computed_digest or "",
            effective_at=envelope.body["effective_at"],
        )
    elif kind == kinds.KIND_ERASURE:
        _check_erasure_actor(
            envelope,
            context,
            signer_check=lambda: _require_valid_signer(
                view, context, envelope.actor_key, "E_ERASE_ACTOR"
            ),
        )


_GRANT_ESTABLISHMENT_CODES = ("E_GRANT_UNRESOLVED", "E_GRANT_EXPIRED", "E_GRANT_REVOKED")


def _erasure_grant_envelope(
    reference: refs.Reference, context: Context
) -> tuple[envelope_module.Envelope, str]:
    """Resolve an erasure's authorising grant record (S2-FIX1 Q1, F47).

    A grant record that is present but itself ``invalid`` is a disallowed
    signer basis: ``E_ERASE_ACTOR`` (invalid). A grant that cannot be
    established (absent, or present but not valid for any other reason) is
    ``E_GRANT_UNRESOLVED`` (unverifiable).
    """
    resolution = context.resolve(reference)
    if resolution.state != refs.FOUND or resolution.target is None:
        target = resolution.target
        if target is not None and target.verdict == "invalid":
            raise WeaveError(
                "E_ERASE_ACTOR", "the authorising grant is present but itself invalid"
            )
        raise WeaveError("E_GRANT_UNRESOLVED", "the authorising grant cannot be established")
    target = resolution.target
    target_envelope = getattr(target.record, "envelope", None)
    if (
        target.kind != kinds.KIND_GRANT
        or target_envelope is None
        or target_envelope.body.get("action") != "grant"
    ):
        raise WeaveError("E_ERASE_ACTOR", "the erasure basis is not an authorising grant")
    return target_envelope, target.computed_digest or ""


def _check_erasure_actor(
    envelope: envelope_module.Envelope,
    context: Context,
    *,
    signer_check: Callable[[], None],
) -> None:
    """Erasure signer rules (M-10): human/organization, or granted agent/program.

    Order (S2-FIX1 Q1/Q3, §14.5 step (7)): the rules that read only the record
    (an agent without ``actor.grant``, a program/device without ``basis``:
    ``E_ERASE_ACTOR``), then the signer rule (``signer_check``), then the
    authorising grant: present but itself invalid, or not covering the
    erasure, is ``E_ERASE_ACTOR`` (invalid); a grant that cannot be
    established (absent, outside its window, revoked, chain too deep) gives the
    grant codes (unverifiable), the chain being judged last for every
    authorising grant, an agent's ``actor.grant`` and a program's or device's
    ``body.basis`` alike (S2-FIX2 U1).
    """
    actor_type = envelope.actor_type
    if actor_type in ("human", "organization"):
        signer_check()
        return
    if actor_type == "agent":
        if envelope.actor_grant is None:
            raise WeaveError("E_ERASE_ACTOR", "agent erasure requires a grant")
        signer_check()
        grant_envelope, grant_digest = _erasure_grant_envelope(envelope.actor_grant, context)
        grant = grant_record_from_envelope(grant_envelope, grant_digest)
        if grant.grantee_key != envelope.actor_key:
            raise WeaveError("E_ERASE_ACTOR", "the grant is not for this actor")
        if (
            kinds.KIND_ERASURE not in grant.kind_names
            or "accept" not in grant.actions
            or "erase" not in grant.actions
        ):
            raise WeaveError("E_ERASE_ACTOR", "agent erasure is not covered by an erase grant")
        try:
            validate_grant_chain(grant, context, envelope.recorded_at, depth=0, seen=frozenset())
        except WeaveError as error:
            if error.code in _GRANT_ESTABLISHMENT_CODES:
                raise
            raise WeaveError(
                "E_ERASE_ACTOR", "agent erasure is not covered by an erase grant"
            ) from error
        return
    # program/device: body.basis must reference a valid grant covering the actor
    # key with the erase action.
    basis = envelope.body.get("basis")
    if basis is None:
        raise WeaveError("E_ERASE_ACTOR", "program/device erasure requires a basis grant")
    signer_check()
    reference = refs.validate_reference(basis)
    target_envelope, basis_digest = _erasure_grant_envelope(reference, context)
    basis_grant = grant_record_from_envelope(target_envelope, basis_digest)
    if basis_grant.grantee_key != envelope.actor_key:
        raise WeaveError("E_ERASE_ACTOR", "basis grant is not for this actor")
    if "erase" not in basis_grant.actions or kinds.KIND_ERASURE not in basis_grant.kind_names:
        raise WeaveError("E_ERASE_ACTOR", "basis grant does not allow erase")
    # S2-FIX2 U1 (decision 2026-11-15 #22): the basis grant's chain is judged at
    # the erasure's recorded_at last, exactly like an agent's actor.grant: a basis
    # outside its window or revoked cannot be established (unverifiable).
    try:
        validate_grant_chain(
            basis_grant, context, envelope.recorded_at, depth=0, seen=frozenset()
        )
    except WeaveError as error:
        if error.code in _GRANT_ESTABLISHMENT_CODES:
            raise
        raise WeaveError(
            "E_ERASE_ACTOR", "program/device erasure is not covered by an erase grant"
        ) from error


# ---------------------------------------------------------------------------
# Actor compatibility and authorisation (step 8)
# ---------------------------------------------------------------------------


def _check_actor_and_authorization(
    view: RecordView,
    envelope: envelope_module.Envelope,
    context: Context,
) -> None:
    if envelope.kind in kinds.KEY_LIFECYCLE_KINDS:
        # The kind pages carry their own signer-class rules (including
        # human/organization co-signatures), so the generic rules do not apply.
        return
    for signature in envelope.sigs:
        if not signature.is_ed25519:
            continue
        # S5-FIX3/W (§5.1, §5.2): the key's governing class, decided from the
        # structurally valid declarations alone, so that no declaration
        # becoming valid can make this record fail (a rotation names no class).
        key_class = context.governing_class(signature.key, view.digest or "")
        if key_class is None:
            continue  # undeclared or rotation-supplied key: no class check
        if signature.key == envelope.actor_key:
            if key_class != envelope.actor_type:
                raise WeaveError(
                    "E_ACTOR_KEY_TYPE_MISMATCH",
                    "actor.key class is incompatible with actor.type",
                )
        else:
            if key_class in ("human", "organization") and envelope.actor_type not in (
                "human",
                "organization",
            ):
                raise WeaveError(
                    "E_ACTOR_HUMAN_KEY",
                    "human/organization key co-signed a non-human record",
                )
            # S6/F1b (§5.1 paragraph 2, Q30): the comparison of every signing
            # key with actor.type is for the kinds without signer rules of
            # their own; a signer-constrained kind's additional signatures are
            # governed by its kind page.
            if (
                key_class != envelope.actor_type
                and envelope.kind not in kinds.SIGNER_CONSTRAINED_KINDS
            ):
                raise WeaveError(
                    "E_ACTOR_KEY_TYPE_MISMATCH",
                    "a signing key's class is incompatible with actor.type",
                )
    # S2-FIX3 F77 (§5.1): actor.type is compared with the class of actor.key
    # itself, which needs no verified signature by that key; the comparison
    # is invalid and so precedes the grant coverage of an agent record, whose
    # outcome may be unverifiable (invalid first). An ed25519 entry by
    # actor.key was compared in the loop above, in array order.
    actor_class = context.governing_class(envelope.actor_key, view.digest or "")
    if (
        actor_class is not None
        and actor_class != envelope.actor_type
        and not any(
            signature.is_ed25519 and signature.key == envelope.actor_key
            for signature in envelope.sigs
        )
    ):
        raise WeaveError(
            "E_ACTOR_KEY_TYPE_MISMATCH",
            "the declared class of actor.key is incompatible with actor.type",
        )
    if envelope.actor_type == "agent" and envelope.kind != kinds.KIND_GRANT:
        # Delegated weave.grant records are governed by the delegation rules;
        # every other agent record (any stage) needs grant coverage (M-3).
        check_agent_authorization(envelope, context)


# ---------------------------------------------------------------------------
# Labels (step 9) and references (step 10)
# ---------------------------------------------------------------------------


def _check_labels(
    view: RecordView, envelope: envelope_module.Envelope, context: Context
) -> None:
    # S2-FIX1 Q3 (F55-3, §14.5): a record that fails in step (9) reports only
    # its outcome, so the propagation notice is kept only when step (9) passes.
    # S5-FIX3/N: a check of this step that only a possibly valid record
    # fails is reported, as E_DEPENDENCY_UNDECIDED, after every other check
    # of the step passed.
    propagation_notices, propagation_undecided = labels.check_label_propagation(
        envelope, context
    )
    consent_notices, consent_undecided = labels.check_consent_reference(envelope, context)
    if propagation_undecided or consent_undecided:
        raise WeaveError(
            "E_DEPENDENCY_UNDECIDED",
            "a label check depends on a record whose validity is undecided",
        )
    view.notices.extend(propagation_notices)
    view.notices.extend(consent_notices)


def _claimed_member_references(envelope: envelope_module.Envelope) -> list[refs.Reference]:
    """The record's reference objects outside ``refs[]`` that step (10) kind-checks.

    v1.0.1 (§6.3: "A present ``kind`` that contradicts the resolved target's
    kind is ``E_REF_KIND_MISMATCH``", said of every reference): ``actor.grant``,
    the ``basis`` of a ``weave.erasure``, the ``evidence`` of a ``weave.grant``
    and the ``data_subject`` of a ``weave.consent.granted``. Their other
    rules are unchanged (the grant rules of §5.4 and §10.2 read the target's
    kind, not the claim; ``evidence`` and ``data_subject`` are otherwise not
    interpreted). Not here: ``labels.consent`` (§8.6, step (9)), the
    ``revokes`` of a consent or grant revocation (their own step (7) rule),
    ``weave.erasure.body.erased`` (it resolves to ``erased``, §6.3) and a
    placeholder's ``attestation`` (a container check, §10.3). The bodies
    passed the kind body schema of step (6), so the members are well formed.
    """
    members: list[refs.Reference] = []
    if envelope.actor_grant is not None:
        members.append(envelope.actor_grant)
    body = envelope.body
    value: Any = None
    if envelope.kind == kinds.KIND_ERASURE:
        value = body.get("basis")
    elif envelope.kind == kinds.KIND_GRANT and body.get("action") == "grant":
        value = body.get("grant", {}).get("evidence")
    elif envelope.kind == kinds.KIND_CONSENT_GRANTED:
        value = body.get("data_subject")
    if value is not None:
        members.append(refs.validate_reference(value))
    return members


def _check_references(
    view: RecordView, envelope: envelope_module.Envelope, context: Context
) -> None:
    states: list[dict[str, Any]] = []
    notice_set: set[str] = set()
    mismatched = False
    undecided = False
    for index, entry in enumerate(envelope.refs):
        resolution = context.resolve(entry.ref)
        states.append({"index": index, "rel": entry.rel, "state": resolution.state})
        if resolution.notice is not None:
            notice_set.add(resolution.notice)
        contradiction = context.kind_claim_contradicts(entry.ref, resolution)
        if contradiction == CERTAIN:
            mismatched = True
        elif contradiction == POSSIBLE:
            undecided = True
    # v1.0.1: the kind claims of the other reference members, read the same
    # way (a target only possibly valid makes the claim undecided). They are
    # not reported in ``refs`` and add no resolution notice.
    for reference in _claimed_member_references(envelope):
        if reference.kind is None:
            continue
        member_claim = context.kind_claim_contradicts(reference, context.resolve(reference))
        mismatched = mismatched or member_claim == CERTAIN
        undecided = undecided or member_claim == POSSIBLE
    view.refs = states
    view.notices.extend(sorted(notice_set))
    if mismatched:
        raise WeaveError("E_REF_KIND_MISMATCH", "a reference kind claim contradicts its target")
    if undecided:
        # S5-FIX3/N: the claim contradicts a target whose validity is undecided.
        raise WeaveError(
            "E_DEPENDENCY_UNDECIDED",
            "a reference kind claim contradicts a target whose validity is undecided",
        )


# ---------------------------------------------------------------------------
# One record
# ---------------------------------------------------------------------------


def attempt_record(view: RecordView, context: Context) -> None:
    """Re-run the full record pipeline, replacing the view's current result.

    For ``weave.key.declared`` and ``weave.key.rotated`` the pipeline runs a
    second time with the §9.4 effects on the subject key's own signature left
    out (:func:`_lifecycle_subject_key`); when that pass is valid its facts are
    *admitted* to the key state even if the reported verdict fails a §9.4 rule
    (S2/F38). Every other signature, cosignatures and a rotation's old-key
    signature included, keeps its §9.4 effects in that pass (S2-FIX1 Q2).
    """
    _attempt_record_pass(view, context, own_effects=True)
    view.admitted_declaration = None
    view.admitted_rotation = None
    if view.verdict == "valid" or view.envelope is None:
        return
    if view.envelope.kind not in (kinds.KIND_DECLARED, kinds.KIND_ROTATED):
        return
    probe = RecordView(loaded=view.loaded)
    _attempt_record_pass(probe, context, own_effects=False)
    if probe.verdict == "valid":
        view.admitted_declaration = probe.key_declaration
        view.admitted_rotation = probe.key_rotation


def _attempt_record_pass(view: RecordView, context: Context, *, own_effects: bool) -> None:
    """One run of the record pipeline (see :func:`attempt_record`)."""
    view.digest = view.loaded.digest
    view.envelope = None
    view.placeholder = None
    view.verdict = None
    view.errors = []
    view.notices = []
    view.refs = []
    view.sigs = []
    view.attestation = None
    view.verified_keys = frozenset()
    view.signature_algs_by_key = {}
    view.key_declaration = None
    view.key_rotation = None
    view.key_revocation = None
    view.grant_record = None
    view.grant_revocation = None
    view.consent_revocation = None
    view.deferred_signer_error = None
    view.nonsubject_signature_failed = False
    view.nonsubject_signatures_passed = False
    try:
        value = view.loaded.value
        if value is None:
            raise WeaveError("E_JSON_INVALID", "record file is not canonical JSON")
        if erase.looks_like_placeholder(value):
            placeholder = erase.validate_placeholder(value)
            view.placeholder = placeholder
            resolution = context.resolve(placeholder.attestation)
            view.attestation = {
                "digest": placeholder.attestation.digest,
                "state": resolution.state,
            }
            if resolution.notice is not None:
                view.notices.append(resolution.notice)
            view.verdict = "erased"
            return
        envelope = envelope_module.validate_envelope(value)
        view.envelope = envelope
        _check_signature_presence(view, envelope)
        if envelope.kind == kinds.KIND_DECLARED:
            # T1/§9.1 rule 1 (S2/F39/F50): a missing or malformed
            # ``body.public_key`` is decided before key resolution (step (4)):
            # the declared key's own material is what the self-signature would
            # resolve to, so no signature check runs (``sigs`` stays ``[]``)
            # and no other body defect (``body.key`` included) can precede it.
            decode_public_key_material(envelope.body.get("public_key"))
        if envelope.kind == kinds.KIND_ROTATED:
            # T13: the declared key-material structure (strict base64url, 32
            # bytes, key-id derivation) is a body/kind check that runs before the
            # signature pass; curve-point decoding stays with the §3.4 crypto.
            check_rotated_material(envelope.body)
        _verify_signatures(view, envelope, context, own_effects=own_effects)
        _check_required_signers(view, envelope, context)
        kinds.validate_body_schema(envelope.kind, envelope.body)
        _check_kind_semantics(view, envelope, context)
        _check_actor_and_authorization(view, envelope, context)
        _check_labels(view, envelope, context)
        _check_references(view, envelope, context)
        if not envelope.kind_known:
            view.notices.append("N_KIND_UNKNOWN_OPAQUE")
        if envelope.stage == "accepted" and not _has_human_signature(view, context):
            view.notices.append("N_NO_HUMAN_SIGNATURE")
        view.verdict = "valid"
    except WeaveError as error:
        view.errors.append(error.code)
        if error.notice is not None:
            view.notices.append(error.notice)
        view.verdict = record_verdict(view.errors)


def _has_human_signature(view: RecordView, context: Context) -> bool:
    """Whether some valid signature was made by a key declared ``human``.

    §4.4 (S4): "declared ``human`` in the verification context" is the key's
    governing class (§5.3), taken from the structurally valid declarations of
    the context *including the record being verified* (the §4.4 step 5
    definition of a declared key); trust is not part of it, and explicit
    rotation material is not a declaration. A record target is not registered
    in its own context, so a target that declares the key itself, and that
    the keyset does not declare, supplies the class.
    """
    own = _structural_declaration_class(view)
    for key in view.verified_keys:
        key_class = context.governing_class(key, view.digest or "")
        if key_class is None and own is not None and own[0] == key:
            key_class = own[1]
        if key_class == "human":
            return True
    return False


# ---------------------------------------------------------------------------
# Fixed-point verification of a record set
# ---------------------------------------------------------------------------


def _is_key_revocation(view: RecordView) -> bool:
    """Whether a record is a ``weave.key.revoked`` record (a rung of the §9.5 ladder)."""
    value = view.loaded.value
    return isinstance(value, dict) and value.get("kind") == kinds.KIND_REVOKED


def _ladder_order(view: RecordView) -> tuple[Any, ...]:
    """The §9.5 order of a revocation record: ``(recorded_at, record digest)``.

    A record whose ``recorded_at`` is not a TS literal cannot be valid, so it
    revokes nothing; it is placed after every other revocation.
    """
    value = view.loaded.value
    recorded_at = value.get("recorded_at") if isinstance(value, dict) else None
    digest = view.loaded.digest or ""
    try:
        return (0, timestamp_sort_key(recorded_at), digest)
    except ValueError:
        return (1, (), digest)


def _reset_view(view: RecordView) -> None:
    """Return *view* to the state of a record not yet attempted."""
    fresh = RecordView(loaded=view.loaded)
    for item in fields(RecordView):
        setattr(view, item.name, getattr(fresh, item.name))


# ---------------------------------------------------------------------------
# S5-FIX3/W, S5-FIX3/N (§5.3): windows, semantic validity and negative reads
# decided together by an alternating fixed point
# ---------------------------------------------------------------------------

#: Diagnostic probe lines (``HWPROBE ...`` on standard error) when this
#: environment variable is set: one line per world, round and computation, in
#: the same format as the Rust verifier, so that a test tool can compare the
#: two verifiers step by step. It never changes an outcome.
PROBE_ENV = "HYPHAWEAVE_PROBE"


def _probe(line: str) -> None:
    if os.environ.get(PROBE_ENV):
        import sys

        print("HWPROBE " + line, file=sys.stderr)


def _short(digest: str | None) -> str:
    """A record or key identity in probe lines: the first 16 hex digits."""
    text = digest or ""
    return text.split(":", 1)[-1][:16]


def _side(view: RecordView) -> str:
    return "keyset" if view.loaded.source == "keyset" else "context"


def _semantically_valid_declaration(view: RecordView) -> bool:
    """A declaration that passes every check but its subject key's §9.4 effects (§5.3)."""
    return (view.verdict == "valid" and view.key_declaration is not None) or (
        view.admitted_declaration is not None
    )


def _rotation_material(view: RecordView) -> bool:
    """A rotation that supplies its explicit key material (§5.3, §9.2 rule 5)."""
    return (view.verdict == "valid" and view.key_rotation is not None) or (
        view.admitted_rotation is not None
    )


def _outcome_lines(views: Iterable[RecordView]) -> tuple[list[str], list[str]]:
    """The facts of an outcome: its positive facts and the state a pass reads.

    A positive fact is a valid record (``V``), a semantically valid
    declaration (``D``), a rotation supplying material (``R``), a declaration
    whose signatures other than its subject key's all passed (``M``: it
    supplies declared material when it is structurally valid) and a signature
    that passed (``S``). Every pass of a computation keeps the positive facts
    of the pass before (§5.3 step 4). A pass reads an outcome only through
    these facts and the verdict of each record (a reference to a record that
    is present but invalid is judged differently from one to a record that
    cannot be established), so a computation ends when the second list
    repeats.
    """
    positive: list[str] = []
    state: list[str] = []
    for view in views:
        digest = view.loaded.digest
        if not digest:
            continue
        identity = "%s:%s" % (_side(view), _short(digest))
        facts = []
        if view.verdict == "valid":
            facts.append("V")
        if _semantically_valid_declaration(view):
            facts.append("D")
        if _rotation_material(view):
            facts.append("R")
        if (
            view.nonsubject_signatures_passed
            and _structural_declaration_class(view) is not None
        ):
            facts.append("M")
        for index, entry in enumerate(view.sigs):
            if entry.get("state") == "valid":
                facts.append("S%d:%s" % (index, _short(entry.get("key"))))
        positive.extend("%s %s" % (fact, identity) for fact in facts)
        state.append("%s %s %s" % (identity, view.verdict or "-", ",".join(facts)))
    return sorted(positive), sorted(state)


def _lines_digest(lines: list[str]) -> str:
    import hashlib

    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()[:16]


def _taking_part(
    members: list[RecordView],
) -> dict[str, list[tuple[tuple[str, str], Any, tuple[str | None, str | None] | None]]]:
    """§5.3 step 1: the declarations taking part, by key id (S5-FIX3/W).

    Per key id that the keyset does not declare, its §14.1 structurally valid
    context declarations in declaration-resolution order, each as
    ``(identity, window, raw window)``: ``window`` is the normalised window
    (:func:`_window_value`, ``None`` for no window) and ``raw window`` the
    ``(valid_from, valid_until)`` pair, ``None`` for no window. A declaration
    with an inverted window takes part like any other (§9.1 rule 5 is not a
    §14.1 rule); it can never be semantically valid, so it never changes the
    outcome.
    """
    pinned: set[str] = set()
    for view in members:
        if view.loaded.source == "keyset":
            facts = _structural_declaration_window(view)
            if facts is not None:
                pinned.add(facts[0])
    groups: dict[str, list[tuple[Any, tuple[str, str], Any, Any]]] = {}
    for view in members:
        if view.loaded.source == "keyset":
            continue
        facts = _structural_declaration_window(view)
        if facts is None or facts[0] in pinned:
            continue
        window = _window_value(view)
        raw = None if window is None else facts[2]
        groups.setdefault(facts[0], []).append((facts[1], _declaration_identity(view), window, raw))
    return {
        key: [(identity, window, raw) for _order, identity, window, raw in sorted(group)]
        for key, group in sorted(groups.items())
    }


def _window_value(view: RecordView) -> Any:
    """The validity window a declaration names, ``None`` when it names none (§5.3 step 1).

    A window with neither bound restricts nothing, exactly as no window, so it
    is the same value; bounds compare as instants.
    """
    facts = _structural_declaration_window(view)
    if facts is None:
        return None
    bounds = []
    for bound in facts[2]:
        if bound is None:
            bounds.append(None)
            continue
        try:
            bounds.append((0, timestamp_sort_key(bound)))
        except ValueError:
            bounds.append((1, bound))
    return None if bounds == [None, None] else tuple(bounds)


def _possible_windows(
    groups: dict[str, list[tuple[tuple[str, str], Any, Any]]],
    certain: frozenset[tuple[str, str]],
    possible: frozenset[tuple[str, str]],
) -> dict[str, dict[Any, tuple[str | None, str | None] | None]]:
    """§5.3 step 2: the windows each key id taking part may take, by normalised window.

    A key id may take the window of each of its declarations in the possible
    set U, in declaration-resolution order, up to and including its first
    declaration in the certain set L (a later one can never be its first
    semantically valid declaration), and no window when none of its
    declarations is in L.
    """
    out: dict[str, dict[Any, tuple[str | None, str | None] | None]] = {}
    for key_id, group in groups.items():
        windows: dict[Any, tuple[str | None, str | None] | None] = {}
        settled = False
        for identity, window, raw in group:
            if identity in possible:
                windows.setdefault(window, raw)
            if identity in certain:
                settled = True
                break
        if not settled:
            windows.setdefault(None, None)
        out[key_id] = windows
    return out


def _window_label(raw: tuple[str | None, str | None] | None) -> str:
    if raw is None:
        return "none"
    return "[%s,%s]" % (raw[0] or "-", raw[1] or "-")


def _window_sets(
    windows: dict[str, dict[Any, Any]], strict: bool
) -> dict[str, keys_module.WindowSet]:
    return {
        key_id: keys_module.WindowSet(windows=tuple(options.values()), strict=strict)
        for key_id, options in windows.items()
    }


def _semantic_declarations(
    views: list[RecordView], taking_part: frozenset[tuple[str, str]]
) -> frozenset[tuple[str, str]]:
    """The declarations taking part that are semantically valid in an outcome (§5.3)."""
    return frozenset(
        _declaration_identity(view)
        for view in views
        if _semantically_valid_declaration(view)
        and _declaration_identity(view) in taking_part
    )


def _negative_facts(
    views: list[RecordView],
) -> tuple[
    frozenset[str],
    tuple[ConsentRevocation, ...],
    tuple[GrantRevocationRecord, ...],
    tuple[tuple[str, str], ...],
]:
    """The valid records of an outcome, with their consent and grant revocations (S5-FIX3/N).

    The revocation records of the ladder (§9.5) are members too: their
    validity in a world is the one the ladder decided before it. The last
    member (S5-FIX4) is the ``(old_key, new_key)`` pair of every rotation that
    supplies its facts in the outcome (valid, or admitted), in member order.
    """
    valid = [view for view in views if view.verdict == "valid" and view.loaded.digest]
    rotations = []
    for view in views:
        rotation = view.key_rotation if view.verdict == "valid" else view.admitted_rotation
        if rotation is not None:
            rotations.append((rotation.old_key, rotation.new_key))
    return (
        frozenset(view.loaded.digest or "" for view in valid),
        tuple(view.consent_revocation for view in valid if view.consent_revocation is not None),
        tuple(view.grant_revocation for view in valid if view.grant_revocation is not None),
        tuple(rotations),
    )


def _least_fixed_point(
    members: list[RecordView],
    attempted: list[RecordView],
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...],
    timestamp_evidence_present: bool,
    revocations: tuple[KeyRevocation, ...],
    window_sets: dict[str, keys_module.WindowSet],
    negative: NegativeReads,
    possible_revocations: tuple[KeyRevocation, ...] = (),
) -> tuple[Context, list[str]]:
    """§5.3 step 4: one computation from no outcome to its least fixed point.

    Every attempted record starts from no outcome. Each pass judges every
    record against the outcome of the pass before only (the context is built
    from a copy of that outcome, references included), with the windows and
    the negative reads held fixed. A pass only adds positive facts to the
    outcome of the pass before (asserted), so the computation ends when the
    state a pass reads repeats, whatever order the records are judged in.
    Returns the context of the last pass and the positive-fact digest of
    every pass.

    ``possible_revocations`` (S6/X2) are the key revocations the ladder leaves
    possibly valid; only a strict computation holds them (a lenient one
    applies the certain revocations alone).
    """
    import copy

    for view in attempted:
        _reset_view(view)
    digests: list[str] = []
    previous_positive: list[str] = []
    previous_state: list[str] | None = None
    while True:
        snapshot = [copy.copy(view) for view in members]
        context = Context(
            verified_timestamps=verified_timestamps,
            timestamp_evidence_present=timestamp_evidence_present,
            revocations=revocations,
            window_sets=window_sets,
            negative=negative,
            possible_revocations=possible_revocations if negative.strict else (),
        )
        for view in snapshot:
            context.register(view)
        context.rebuild()
        for view in attempted:
            attempt_record(view, context)
        positive, state = _outcome_lines(attempted)
        assert set(previous_positive) <= set(positive), (
            "a pass lost a positive fact: %s" % sorted(set(previous_positive) - set(positive))
        )
        digests.append(_lines_digest(positive))
        if state == previous_state:
            return context, digests
        previous_positive, previous_state = positive, state


class SettledWorld(NamedTuple):
    """S6/X2: one ladder world's strict outcome and the lenient computation of its last round."""

    strict: Context
    lenient: Context


def _settle_world(
    members: list[RecordView],
    rungs: frozenset[int],
    *,
    world: str,
    verified_timestamps: tuple[VerifiedTimestamp, ...],
    timestamp_evidence_present: bool,
    revocations: tuple[KeyRevocation, ...],
    possible_revocations: tuple[KeyRevocation, ...] = (),
    possible_rungs: frozenset[str] = frozenset(),
) -> SettledWorld:
    """Every record except the revocation records, in one world of the ladder (§5.3).

    ``revocations`` is the set of certainly valid key revocations of this
    world (C); ``possible_revocations`` (S6/X2, the three-valued ladder) are
    the possibly valid ones (P), held by the strict computations only, and
    ``possible_rungs`` the record digests of those revocations, which join
    the possible set Uv of every round. The
    revocation records themselves (``rungs``, by ``id()``) are registered for
    reference resolution but not re-evaluated here (:func:`_verify_on_ladder`
    decides them). Every other member starts from no outcome, so a world's
    outcome is a function of its key state, never of an earlier world's.

    S5-FIX3/W, S5-FIX3/N: governing windows and semantic validity depend on
    each other (only a semantically valid declaration governs a window, and a
    signature outside its key's window fails §9.4), and so do the negative
    reads (a valid revocation, or a valid target that a reference check
    reads, fails another record). They are decided together by an
    alternating fixed point: a certain set L and a possible set U of the
    declarations taking part give the windows each key id may take
    (:func:`_possible_windows`); a certain set Lv and a possible set Uv of
    the records give the negative reads. Each round computes, from no
    outcome, once with every window check strict and the negative reads
    reading Uv (the next L and Lv), and once with every window check lenient
    and the negative reads reading Lv (the next U and Uv), until the four
    sets repeat. The outcome is the strict computation of the last round. No
    choice is enumerated and no bound is involved; every round that does not
    end moves a declaration out of U \\ L or a record out of Uv \\ Lv.

    Uv starts as the records valid in a lenient computation whose negative
    reads find no record valid (round 0); a record not valid there is valid
    in no computation, so this is the same as starting with every record.

    Returns the strict computation of the last round (the world's outcome)
    and the lenient computation of the last round, against which
    :func:`_verify_on_ladder` judges a revocation record a second time (S6/X2).
    """
    attempted = [view for view in members if id(view) not in rungs]
    groups = _taking_part(members)
    taking_part = frozenset(identity for group in groups.values() for identity, _w, _r in group)
    compute = functools.partial(
        _least_fixed_point,
        members,
        attempted,
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
        revocations=revocations,
        possible_revocations=possible_revocations,
    )
    _probe(
        "W world=%s D=[%s]"
        % (world, ",".join(sorted("%s:%s" % (side, _short(digest)) for side, digest in taking_part)))
    )
    certain: frozenset[tuple[str, str]] = frozenset()
    possible = taking_part
    certain_valid: frozenset[str] = frozenset()
    certain_consent: tuple[ConsentRevocation, ...] = ()
    certain_grant: tuple[GrantRevocationRecord, ...] = ()

    def probe_round(index: int, windows: dict[str, dict[Any, Any]], possible_valid: Any) -> None:
        if not os.environ.get(PROBE_ENV):
            return
        window_text = ",".join(
            "%s:[%s]" % (_short(key_id), ",".join(sorted(_window_label(raw) for raw in options.values())))
            for key_id, options in sorted(windows.items())
        )
        _probe(
            "R world=%s round=%d L=[%s] U=[%s] Lv=%s Uv=%s PW={%s}"
            % (
                world,
                index,
                ",".join(sorted("%s:%s" % (side, _short(d)) for side, d in certain)),
                ",".join(sorted("%s:%s" % (side, _short(d)) for side, d in possible)),
                _lines_digest(sorted(_short(d) for d in certain_valid)),
                "-" if possible_valid is None else _lines_digest(sorted(_short(d) for d in possible_valid)),
                window_text,
            )
        )

    def probe_computation(index: int, mode: str, digests: list[str]) -> None:
        _probe(
            "F world=%s round=%d mode=%s passes=%d facts=%s"
            % (world, index, mode, len(digests), ",".join(digests))
        )

    # Round 0: the possible set Uv.
    windows = _possible_windows(groups, certain, possible)
    probe_round(0, windows, None)
    _context, digests = compute(
        window_sets=_window_sets(windows, strict=False),
        negative=NegativeReads(strict=False, certain=frozenset(), possible=frozenset()),
    )
    probe_computation(0, "lenient", digests)
    possible_valid, possible_consent, possible_grant, possible_rotations = _negative_facts(members)
    # S6/X2: a possibly valid revocation record is in Uv (it may be valid).
    possible_valid = possible_valid | possible_rungs
    index = 0
    while True:
        index += 1
        windows = _possible_windows(groups, certain, possible)
        probe_round(index, windows, possible_valid)
        _context, digests = compute(
            window_sets=_window_sets(windows, strict=True),
            negative=NegativeReads(
                strict=True,
                certain=certain_valid,
                possible=possible_valid,
                consent_revocations=possible_consent,
                grant_revocations=possible_grant,
                rotations=possible_rotations,
            ),
        )
        probe_computation(index, "strict", digests)
        next_certain = _semantic_declarations(attempted, taking_part)
        next_certain_valid, next_certain_consent, next_certain_grant, _ = _negative_facts(members)
        _context, digests = compute(
            window_sets=_window_sets(windows, strict=False),
            negative=NegativeReads(
                strict=False,
                certain=certain_valid,
                possible=certain_valid,
                consent_revocations=certain_consent,
                grant_revocations=certain_grant,
            ),
        )
        probe_computation(index, "lenient", digests)
        lenient = _context
        next_possible = _semantic_declarations(attempted, taking_part)
        (
            next_possible_valid,
            next_possible_consent,
            next_possible_grant,
            next_possible_rotations,
        ) = _negative_facts(members)
        next_possible_valid = next_possible_valid | possible_rungs
        # §5.3 step 6: each round only narrows (L ⊆ L' ⊆ U' ⊆ U, Lv ⊆ Lv' ⊆ Uv' ⊆ Uv).
        assert certain <= next_certain <= next_possible <= possible, "windows not narrowing"
        assert (
            certain_valid <= next_certain_valid <= next_possible_valid <= possible_valid
        ), "negative reads not narrowing"
        if (next_certain, next_possible, next_certain_valid, next_possible_valid) == (
            certain,
            possible,
            certain_valid,
            possible_valid,
        ):
            break
        certain, possible = next_certain, next_possible
        certain_valid, possible_valid = next_certain_valid, next_possible_valid
        certain_consent, certain_grant = next_certain_consent, next_certain_grant
        possible_consent, possible_grant = next_possible_consent, next_possible_grant
        possible_rotations = next_possible_rotations
    # The outcome of the world: the strict computation of the last round.
    context, digests = compute(
        window_sets=_window_sets(windows, strict=True),
        negative=NegativeReads(
            strict=True,
            certain=certain_valid,
            possible=possible_valid,
            consent_revocations=possible_consent,
            grant_revocations=possible_grant,
            rotations=possible_rotations,
        ),
    )
    probe_computation(index, "final", digests)
    return SettledWorld(strict=context, lenient=lenient)


def _settle_worlds(
    keyset_views: list[RecordView],
    views: list[RecordView],
    rungs: frozenset[int],
    *,
    world: str,
    verified_timestamps: tuple[VerifiedTimestamp, ...],
    timestamp_evidence_present: bool,
    revocations: tuple[KeyRevocation, ...],
    possible_revocations: tuple[KeyRevocation, ...] = (),
    possible_rungs: frozenset[str] = frozenset(),
) -> SettledWorld:
    """One world of the ladder: the keyset and the set judged together.

    S5/X1 (§9.4, §5.3): the keyset is part of the verification context, so a
    keyset record is judged in the same context as the set's records — with
    the revocations of the world, the set's declarations (a keyset
    declaration cosigned by a key that only the set declares has that
    material) and the set's timestamp evidence (a receipt rescues a keyset
    signature exactly as it rescues a set signature) [S5-FIX1].
    """
    return _settle_world(
        keyset_views + views,
        rungs,
        world=world,
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
        revocations=revocations,
        possible_revocations=possible_revocations,
        possible_rungs=possible_rungs,
    )


#: The operator's ``--strict-revocations`` under ``--spec-version 1.0``; version 1.1
#: of the specification has this rule itself (§9.5, security/advisories, S-19):
#: every revocation record is judged
#: in the world without any revocation, so the time a revocation claims decides
#: nothing and no revocation disables another; all that are valid there take effect.
STRICT_REVOCATIONS: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "strict_revocations", default=False
)


def _verify_on_ladder(
    keyset_views: list[RecordView],
    views: list[RecordView],
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...],
    timestamp_evidence_present: bool,
    cutoff: tuple[Any, ...] | None = None,
) -> tuple[Context, list[tuple[tuple[Any, ...], KeyRevocation]]]:
    """S5/X1, S5/X2 (§9.4, §9.5): verify the keyset and a set with the revocations decided in order.

    §9.5 judges a revocation record R "against the key state produced by
    prior revocations", and "the effect of later records is ignored". The
    key state is more than the revocation list of R's signing key: which
    declarations supply material, govern a window and establish trust
    depends on §9.4 too (§5.3), and so on every revocation. So the key
    revocations of the verification context (the keyset's and the set's
    alike, §9.4) are decided one at a time in ascending ``(recorded_at,
    record digest)`` order: each is judged in the world of the revocations
    ordered before it — every other record, keyset declarations included,
    judged again in that world — and joins the key state of every later
    world. The last world is the one the other records are reported from.
    The order is total and every world only reads earlier decisions, so the
    outcome never depends on the internal computation order (§9.4,
    S2-FIX3/F79). The keyset and the set are judged together in every world
    (:func:`_settle_worlds`).

    S6/X2 (§5.3, §9.5, the three-valued ladder): a world holds the certainly
    valid revocations C and the possibly valid ones P ordered before it. Each
    revocation record is judged in the strict computation of its world; one
    found valid there is certainly valid and joins C. One that is not is
    judged again in the lenient computation of the world's last round: valid
    there, it is possibly valid and joins P (its own report is the strict
    one, ``unverifiable``); not valid there, it is certainly not valid and
    revokes nothing. A revocation in P takes no certain effect; a signature it
    alone fails is undecided (``E_KEY_UNKNOWN``). A record that the strict
    computation finds invalid is certainly not valid (the strict computation
    reports invalid only on certain facts); one that the lenient computation
    still finds valid would contradict that, is probed and kept out of P.

    With ``cutoff`` (a record target that is itself a revocation, which is
    not part of its own context) the returned world holds only the
    revocations ordered strictly before it.
    """
    rungs = sorted(
        (view for view in keyset_views + views if _is_key_revocation(view)), key=_ladder_order
    )
    rung_ids = frozenset(id(view) for view in rungs)
    decided: list[tuple[tuple[Any, ...], KeyRevocation]] = []
    possible: list[tuple[tuple[Any, ...], KeyRevocation]] = []
    worlds: SettledWorld | None = None

    def settle() -> SettledWorld:
        prefix = [_short(revocation.record_digest) for _, revocation in decided]
        undecided = [_short(revocation.record_digest) for _, revocation in possible]
        world = _lines_digest(prefix + ["?" + name for name in undecided])
        _probe(
            "L world=%s C=[%s]%s"
            % (world, ",".join(prefix), " P=[%s]" % ",".join(undecided) if undecided else "")
        )
        return _settle_worlds(
            keyset_views,
            views,
            rung_ids,
            world=world,
            verified_timestamps=verified_timestamps,
            timestamp_evidence_present=timestamp_evidence_present,
            revocations=tuple(revocation for _, revocation in decided),
            possible_revocations=tuple(revocation for _, revocation in possible),
            possible_rungs=frozenset(revocation.record_digest for _, revocation in possible),
        )

    strict_order = STRICT_REVOCATIONS.get() or not rules.version_1_0()
    joined = False
    for rung in rungs:
        if cutoff is not None and (strict_order or not _ladder_order(rung) < cutoff):
            # --strict-revocations: a revocation target is judged, like every
            # other revocation, in the world without revocations.
            break
        if worlds is None:
            worlds = settle()
        attempt_record(rung, worlds.strict)
        if rung.verdict == "valid" and rung.key_revocation is not None:
            decided.append((_ladder_order(rung), rung.key_revocation))
            if strict_order:
                joined = True
            else:
                worlds = None
            continue
        revocation = _lenient_revocation(rung, worlds.lenient)
        if revocation is None:
            continue
        if rung.verdict == "invalid":
            # The strict computation reports invalid only on certain facts, so
            # the lenient one cannot find the record valid; kept out of P.
            _probe(
                "X strict-invalid-lenient-valid %s %s"
                % (_short(rung.loaded.digest), ",".join(rung.errors))
            )
            continue
        _probe("X undecided-rung %s %s" % (_short(rung.loaded.digest), ",".join(rung.errors)))
        possible.append((_ladder_order(rung), revocation))
        if strict_order:
            joined = True
        else:
            worlds = None
    if joined:
        worlds = None
    if worlds is None:
        worlds = settle()
    return worlds.strict, decided


def _lenient_revocation(rung: RecordView, lenient: Context) -> KeyRevocation | None:
    """S6/X2: the revocation a record carries when the lenient computation finds it valid.

    The record is judged on a fresh view, so its own report stays the strict
    computation's.
    """
    probe = RecordView(loaded=rung.loaded)
    attempt_record(probe, lenient)
    if probe.verdict == "valid":
        return probe.key_revocation
    return None


def verify_record_set(
    loaded: Iterable[LoadedRecord],
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
    timestamp_evidence_present: bool = False,
    context_views: Iterable[RecordView] = (),
) -> list[RecordView]:
    """Verify every record of a set (a container or an external keyset).

    ``context_views`` are the views of the local keyset; their records are
    judged again together with the set (:func:`verify_record_set_with_context`).
    """
    views, _context = verify_record_set_with_context(
        loaded,
        [view.loaded for view in context_views],
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
    )
    return views


def verify_record_set_with_context(
    loaded: Iterable[LoadedRecord],
    context_records: Iterable[LoadedRecord] = (),
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
    timestamp_evidence_present: bool = False,
) -> tuple[list[RecordView], list[RecordView]]:
    """Verify a record set together with the keyset; return both sets of views.

    S5/X1 (§5.3, §9.4): the keyset is part of the verification context, and
    §9.4 collects every valid revocation of that context, so a revocation in
    the container affects the signatures of keyset records exactly like those
    of container records — a keyset declaration whose owner cosignature is
    made by a key revoked before its ``recorded_at`` supplies no material,
    whichever side the revocation sits on. The keyset records are therefore
    judged again here, in every world of the ladder (:func:`_verify_on_ladder`),
    and their views returned for the container steps that read the keyset's
    key state (the manifest signature, the previous link).
    """
    views, context_views, _context = verify_record_set_in_context(
        loaded,
        context_records,
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
    )
    return views, context_views


def verify_record_set_in_context(
    loaded: Iterable[LoadedRecord],
    context_records: Iterable[LoadedRecord] = (),
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
    timestamp_evidence_present: bool = False,
) -> tuple[list[RecordView], list[RecordView], Context]:
    """:func:`verify_record_set_with_context`, also returning the last world's context.

    The context is the one the records of the last world of the ladder were
    judged against: every valid revocation, the governing windows of the
    consistent window hypothesis and the semantically valid declarations
    (S5-FIX1/M). The manifest signature (§11.3) and a supplied previous
    container's manifest signature (§11.5) are judged against its key state.
    """
    context_views = [RecordView(loaded=record) for record in context_records]
    views = [RecordView(loaded=record) for record in loaded]
    context, _decided = _verify_on_ladder(
        context_views,
        views,
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
    )
    return views, context_views, context


def verify_single_record(
    target: LoadedRecord,
    context_records: Iterable[LoadedRecord] = (),
    *,
    verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
    timestamp_evidence_present: bool = False,
) -> tuple[RecordView, list[RecordView]]:
    """Verify one record target against an external context (the ``--keys`` keyset).

    The target is not part of its own context. A target that is itself a key
    revocation is judged in the world of the keyset revocations ordered
    before it (§9.5, S5/X2); any other target sees every valid revocation.
    S6/X2: either way the revocations the ladder leaves possibly valid are
    held as possible (a signature they alone fail is undecided).
    """
    target_view = RecordView(loaded=target)
    if _is_key_revocation(target_view):
        resolved_context = [RecordView(loaded=record) for record in context_records]
        worlds, _decided = _verify_on_ladder(
            resolved_context,
            [],
            verified_timestamps=verified_timestamps,
            timestamp_evidence_present=timestamp_evidence_present,
            cutoff=_ladder_order(target_view),
        )
        attempt_record(target_view, worlds)
        return target_view, resolved_context
    resolved_context, _keyset_views, ladder_context = verify_record_set_in_context(
        context_records,
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
    )
    context = Context(
        verified_timestamps=verified_timestamps,
        timestamp_evidence_present=timestamp_evidence_present,
        possible_revocations=ladder_context.possible_revocations,
    )
    for view in resolved_context:
        context.register(view)
    context.rebuild()
    attempt_record(target_view, context)
    return target_view, resolved_context


# ---------------------------------------------------------------------------
# Keyset loading (``--keys <dir>``)
# ---------------------------------------------------------------------------


def load_keyset_directory(path: Path) -> list[LoadedRecord]:
    """Load top-level ``*.json`` files of a keyset directory.

    Files are parsed and structurally validated as records; anything else is a
    usage error (exit 2). A record that parses and is structurally valid but
    fails its semantic or cryptographic checks does not establish trust; that is
    not a usage error.
    """
    # X3: lstat before listing; only a directory is accepted.
    operator_input.path_kind(path, "--keys", allowed=(operator_input.DIRECTORY,))
    loaded: list[LoadedRecord] = []
    try:
        entries = sorted(path.iterdir(), key=lambda item: item.name)
    except OSError as error:
        raise UsageError(
            "--keys %s cannot be listed: %s" % (path, error.strerror or error)
        ) from error
    for entry in entries:
        # W10/L6 (§14.1): every top-level entry whose name ends in ".json" is a
        # keyset file, including names that begin with "."; one that does not
        # resolve to a regular file (a directory, a dangling symbolic link, a
        # special file) is an operator error, never silently skipped.
        if not entry.name.endswith(".json"):
            continue
        # X3: lstat before opening (a FIFO entry never blocks the verifier).
        try:
            operator_input.path_kind(entry, "--keys entry", allowed=(operator_input.FILE,))
        except UsageError as error:
            raise UsageError(
                "--keys %s: entry %s is not a regular file" % (path, entry.name)
            ) from error
        try:
            descriptor = os.open(entry, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(descriptor, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise UsageError(
                        "--keys %s: entry %s is not a regular file" % (path, entry.name)
                    )
                # §13: one keyset file is one record; read at most one byte past
                # MAX_RECORD_BYTES so an oversize file is rejected without a
                # full read (it then fails as E_JSON_SIZE below).
                raw = handle.read(MAX_RECORD_BYTES + 1)
        except OSError as error:
            raise UsageError(
                "--keys %s: entry %s cannot be read: %s"
                % (path, entry.name, error.strerror or error)
            ) from error
        try:
            record = load_record_bytes(raw, source="keyset")
            if record.value is None or erase.looks_like_placeholder(record.value):
                raise WeaveError("E_JSON_INVALID", "keyset file is not a normal record")
            envelope = envelope_module.validate_envelope(record.value)
            # §14.1 structural group (S2-FIX1 T5): "sigs presence and format
            # (§4.3, including a record that requires per-record signatures
            # but has sigs absent or empty)"; every keyset kind is signed per
            # record, so `"sigs": []` is an operator error, not a record that
            # quietly establishes no trust.
            if envelope_module.signing_required(envelope.kind, envelope.stage) and not envelope.sigs:
                raise WeaveError("E_SIG_REQUIRED", "a keyset record requires per-record signatures")
            # S8.9/§14.1: the structural side of the boundary includes the
            # registered-kind body *schema*; a semantic, lifecycle, actor,
            # authorisation or cryptographic failure is not a usage error and
            # simply establishes no trust.
            kinds.validate_body_schema(envelope.kind, envelope.body)
            # V5/M2: the declared/rotated key material encoding is part of the
            # structural group. A keyset that carries a structurally invalid
            # declaration is an operator error (exit 2), not a silently ignored
            # file.
            _check_keyset_material_structure(envelope.kind, envelope.body)
        except WeaveError as error:
            raise UsageError(
                "--keys %s: entry %s is not a valid record: %s" % (path, entry.name, error.code)
            ) from error
        loaded.append(record)
    _check_keyset_declaration_conflicts(loaded)
    return loaded


def _check_keyset_material_structure(kind: str, body: dict[str, Any]) -> None:
    """V5/§14.1: structurally validate the key material of a keyset record.

    ``public_key``/``new_public_key``/``old_public_key`` must be strictly-encoded
    base64url decoding to exactly 32 bytes; otherwise the declaration is not in
    the structural group and the keyset is a usage error.
    """
    if kind == kinds.KIND_DECLARED:
        keys_module.decode_public_key_material(body.get("public_key"))
    elif kind == kinds.KIND_ROTATED:
        keys_module.decode_public_key_material(body.get("new_public_key"))
        if body.get("old_public_key") is not None:
            keys_module.decode_public_key_material(body["old_public_key"])


def _check_keyset_declaration_conflicts(records: list[LoadedRecord]) -> None:
    """T4/§14.1: conflicting keyset declarations of one key id are a usage error.

    Two structurally valid ``weave.key.declared`` records for the same key id
    with a different class, or a different validity window (present versus absent
    counts as different), are an operator error: exit 2, no report. The
    deterministic "earlier" order (recorded_at, record digest) only applies when
    the declarations agree.
    """
    seen: dict[str, tuple[str, str | None, str | None]] = {}
    for record in records:
        value = record.value
        if not isinstance(value, dict) or value.get("kind") != kinds.KIND_DECLARED:
            continue
        body = value.get("body")
        if not isinstance(body, dict):
            continue
        key_id = body.get("key")
        key_type = body.get("key_type")
        if not isinstance(key_id, str) or not isinstance(key_type, str):
            continue
        window = (key_type, body.get("valid_from"), body.get("valid_until"))
        existing = seen.get(key_id)
        if existing is None:
            seen[key_id] = window
            continue
        if existing != window:
            raise UsageError(
                "conflicting keyset declarations for key id %s" % key_id
            )
