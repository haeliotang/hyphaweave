# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Key lifecycle: declarations, rotations, revocations and their effects.

Implements the key-lifecycle rules (decisions #34 and #42):

* a declaration publishes the key structurally: the public key only has to be
  32 strict-base64url bytes and to derive the declared key id; point validity
  and subgroup membership are checked when a signature is verified (S1);
* a declaration must be self-signed, and additionally cosigned (S4/Q33): an
  agent/program/device key by its declared ``owner`` (a human/organization key),
  a human/organization key by a previously established human/organization key,
  except for the bootstrap root key which may be self-attested (notice
  ``N_SELF_ATTESTED_ROOT_KEY``);
* ``valid_until``/``valid_from`` bound the claimed signing time (Q20);
* ``retired``/``other`` revocations apply to signatures at or after
  ``effective_at``; a ``key-compromise`` revocation invalidates *every* signature
  of that key unless a verified external RFC 3161 timestamp with
  ``genTime_ms <= effective_at_ms`` covers the record (S2);
* the same key id declared more than once resolves to the earliest declaration
  by ``(recorded_at, digest)`` (Q12); signature key material is never inferred
  by following an ``old_key -> new_key`` rotation chain (M-12) — a rotation
  record may only be used where it explicitly lists the public key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol

from . import encoding
from .errors import WeaveError
from .times import parse_timestamp, timestamp_sort_key


@dataclass(frozen=True)
class WindowSet:
    """The validity windows a key id taking part in §5.3 may take (S5-FIX3/W).

    ``windows`` holds each window as ``(valid_from, valid_until)``, ``None``
    standing for no window. A signature outside every window is
    ``E_KEY_EXPIRED``; with ``strict`` a signature inside some but not all of
    them is undecided (``E_KEY_UNKNOWN`` after the revocation effects), and
    without it a signature inside one of them passes the window check.
    """

    windows: tuple[tuple[str | None, str | None] | None, ...]
    strict: bool


class UndecidedSignature(WeaveError):
    """A signature whose key's window at its instant §5.3 leaves undecided (S5-FIX3/W).

    S6/X2 (§9.5): also a signature that passes the certain revocation effects
    and fails them with the revocations the ladder leaves possibly valid in
    force as well. It is reported like a signature whose key cannot be established:
    ``E_KEY_UNKNOWN`` (unverifiable); a manifest signature entry of this kind
    lets the record pipeline run (§11.3).
    """

    def __init__(self, message: str) -> None:
        super().__init__("E_KEY_UNKNOWN", message)


def _inside_window(window: tuple[str | None, str | None] | None, recorded_at: str) -> bool:
    """Whether ``recorded_at`` is inside a ``(valid_from, valid_until)`` window."""
    if window is None:
        return True
    valid_from, valid_until = window
    at = timestamp_sort_key(recorded_at)
    if valid_from is not None and at < timestamp_sort_key(valid_from):
        return False
    if valid_until is not None and at > timestamp_sort_key(valid_until):
        return False
    return True


@dataclass(frozen=True)
class VerifiedTimestamp:
    """A verified L2 timestamp as far as compromise rescue is concerned.

    ``gen_time_us`` is genTime in integer microseconds and ``accuracy_us`` is
    the TSTInfo accuracy (seconds/millis/micros, absent fields = 0). S2/R3
    rescue requires ``gen_time_us + accuracy_us < effective_at_us`` (strictly
    earlier; equality does not rescue).
    """

    gen_time: str
    gen_time_ms: int
    gen_time_us: int = 0
    accuracy_us: int = 0

    @property
    def covered_until_us(self) -> int:
        """The last microsecond the receipt provably covers (exclusive bound +1).

        T3(4)/§9.4: ``genTime`` is truncated to integer milliseconds before the
        rescue comparison, so sub-millisecond digits never affect it.
        """
        return self.gen_time_ms * 1000 + self.accuracy_us


@dataclass(frozen=True)
class KeyDeclaration:
    """A valid ``weave.key.declared`` record's facts."""

    key_id: str
    key_type: str
    public_key: bytes
    owner: str | None
    valid_from: str | None
    valid_until: str | None
    recorded_at: str
    record_digest: str
    #: Where the declaration came from: ``"keyset"`` (the local trust input),
    #: ``"container"`` or ``"record"``. Keyset declarations govern class/window (S1).
    source: str = "context"


@dataclass(frozen=True)
class KeyRotation:
    """A valid ``weave.key.rotated`` record; explicitly lists extra public keys."""

    old_key: str
    new_key: str
    old_public_key: bytes | None
    new_public_key: bytes
    recorded_at: str
    record_digest: str


@dataclass(frozen=True)
class KeyRevocation:
    """A valid ``weave.key.revoked`` record."""

    key_id: str
    reason: str
    effective_at: str
    effective_at_ms: int
    recorded_at: str
    record_digest: str


def _declaration_order(declaration: KeyDeclaration) -> tuple[tuple[int, ...], str]:
    """Deterministic "earlier" order: ``recorded_at`` then record digest (T4)."""
    return (timestamp_sort_key(declaration.recorded_at), declaration.record_digest)


def successors(pairs: list[tuple[str, str]], key_id: str, max_depth: int = 8) -> frozenset[str]:
    """Explicit ``old_key -> new_key`` successors of ``key_id`` through *pairs*, at most *max_depth* steps.

    Cycles are cut off (:meth:`KeyState.rotation_successors`).
    """
    result: set[str] = set()
    frontier = [key_id]
    for _ in range(max_depth):
        next_frontier: list[str] = []
        for current in frontier:
            for old_key, new_key in pairs:
                if old_key != current:
                    continue
                if new_key in result or new_key == key_id:
                    continue
                result.add(new_key)
                next_frontier.append(new_key)
        if not next_frontier:
            break
        frontier = next_frontier
    return frozenset(result)


class KeyState:
    """Key material and lifecycle state derived from valid context records."""

    def __init__(self) -> None:
        self.declarations: dict[str, KeyDeclaration] = {}
        self.rotations: list[KeyRotation] = []
        self.revocations: dict[str, list[KeyRevocation]] = {}
        #: The governing validity window of every key id that has one (§5.3).
        #: Set by the verification context: the keyset declaration's window
        #: ``(valid_from, valid_until)`` for a keyset key (S1), and for a key id
        #: taking part in §5.3 the :class:`WindowSet` of the windows it may take
        #: (S5-FIX3/W). ``None`` (a bare key state) falls back to
        #: :attr:`declarations`.
        self.windows: dict[str, tuple[str | None, str | None] | WindowSet] | None = None
        #: S6/X2 (§9.5, the three-valued ladder): the key revocations the
        #: ladder leaves possibly valid, by key id. They take no certain
        #: effect; see :meth:`check_signature_effects`.
        self.possible_revocations: dict[str, list[KeyRevocation]] = {}

    # -- construction -----------------------------------------------------

    def add_declaration(self, declaration: KeyDeclaration) -> None:
        """Record a declaration; the keyset governs class/window (S1), then Q12.

        A local-keyset declaration is authoritative for the key's class and
        validity window: an in-context re-declaration never replaces it, not
        even with a backdated ``recorded_at`` (S1). Among in-context
        declarations the earliest ``(recorded_at, digest)`` wins (Q12).
        """
        current = self.declarations.get(declaration.key_id)
        if current is None:
            self.declarations[declaration.key_id] = declaration
            return
        current_from_keyset = current.source == "keyset"
        new_from_keyset = declaration.source == "keyset"
        if current_from_keyset and not new_from_keyset:
            return
        if new_from_keyset and not current_from_keyset:
            self.declarations[declaration.key_id] = declaration
            return
        if _declaration_order(declaration) < _declaration_order(current):
            self.declarations[declaration.key_id] = declaration

    def add_rotation(self, rotation: KeyRotation) -> None:
        self.rotations.append(rotation)

    def add_revocation(self, revocation: KeyRevocation) -> None:
        self.revocations.setdefault(revocation.key_id, []).append(revocation)

    def add_possible_revocation(self, revocation: KeyRevocation) -> None:
        """S6/X2: a key revocation the ladder leaves possibly valid (§9.5)."""
        self.possible_revocations.setdefault(revocation.key_id, []).append(revocation)

    # -- queries ----------------------------------------------------------

    def public_key(self, key_id: str) -> bytes | None:
        """Resolve a key id to raw public-key bytes, or ``None`` if unknown.

        Only declarations and rotation records that explicitly list the public
        key are consulted; no ``old_key -> new_key`` inference is performed.
        """
        declaration = self.declarations.get(key_id)
        if declaration is not None:
            return declaration.public_key
        for rotation in self.rotations:
            if rotation.new_key == key_id:
                return rotation.new_public_key
            if rotation.old_key == key_id and rotation.old_public_key is not None:
                return rotation.old_public_key
        return None

    def key_type(self, key_id: str) -> str | None:
        declaration = self.declarations.get(key_id)
        return None if declaration is None else declaration.key_type

    def is_declared(self, key_id: str) -> bool:
        return self.public_key(key_id) is not None

    def window(self, key_id: str) -> tuple[str | None, str | None] | WindowSet | None:
        """The governing window of a key id, if any (§5.3; a :class:`WindowSet` under S5-FIX3/W)."""
        if self.windows is not None:
            return self.windows.get(key_id)
        declaration = self.declarations.get(key_id)
        if declaration is None:
            return None
        return (declaration.valid_from, declaration.valid_until)

    def rotation_successors(self, key_id: str, max_depth: int = 8) -> frozenset[str]:
        """Explicit ``old_key -> new_key`` successors of ``key_id`` (grant revocations).

        Only used for the *revocation authorisation* rule (Q10/M-5); signature key
        resolution never infers keys along this chain (M-12). Cycles are cut off.
        """
        return successors(
            [(rotation.old_key, rotation.new_key) for rotation in self.rotations],
            key_id,
            max_depth,
        )

    # -- effects ----------------------------------------------------------

    def check_signature_effects(
        self,
        key_id: str,
        recorded_at: str,
        *,
        verified_timestamps: tuple[VerifiedTimestamp, ...] = (),
        timestamp_evidence_present: bool = False,
        compromise_at_recorded_time: bool = False,
    ) -> None:
        """Apply declaration validity windows and revocation effects.

        T2: the retired/other family and the key-compromise family are evaluated
        independently and both can apply; there is no "compromise overrides
        retired" precedence. The worse deterministic result wins:

        * if any valid ``retired``/``other`` revocation of the key has
          ``recorded_at >= effective_at`` the signature is invalid
          ``E_KEY_REVOKED`` (never rescuable by timestamps), even when a
          compromise revocation also applies;
        * otherwise, if any valid ``key-compromise`` revocation exists, the
          three-outcome rescue rule applies with ``T`` = the earliest effective
          time among the compromise revocations: a verified trusted receipt with
          ``genTime_ms*1000 + accuracy_us < T_ms*1000`` rescues the signature;
          receipts present but none verified+trusted (including unusable
          accuracy, T3) make it unverifiable ``E_TS_UNTRUSTED``; no usable
          evidence or trusted evidence failing the bound makes it invalid
          ``E_KEY_COMPROMISED``.

        The revocations are those of the key state: for a ``weave.key.revoked``
        record that is the key state of the §9.5 ladder world it is judged in,
        which holds only revocations ordered before it, the certainly valid ones
        (C) taking effect and the possibly valid ones (P) only making a signature
        they alone would fail undecided (U3/T9, S5/X2, the three-valued ladder of
        S6/X2), so the record's own effect and later ones never take part.

        ``compromise_at_recorded_time`` is the §11.5 previous-link rule (S1-FIX5
        X2): a ``key-compromise`` revocation is judged exactly like a retired one,
        against ``recorded_at`` (the previous manifest's ``created_at``) -- the
        link breaks iff ``recorded_at >= T`` for the earliest compromise time
        ``T``. The previous manifest's digest is already pinned by the target's
        trusted signature, so a later compromise does not reach back into it.
        """
        window = self.window(key_id)
        undecided = False
        if isinstance(window, WindowSet):
            # S5-FIX3/W (§5.3 step 6, §9.4): outside every window the key may
            # take is a definite failure; inside some but not all of them is
            # undecided, reported after the revocation effects, whose outcome
            # (when it is not a pass) is the signature's.
            inside = [_inside_window(candidate, recorded_at) for candidate in window.windows]
            if not any(inside):
                raise WeaveError("E_KEY_EXPIRED", "signature made outside every window the key may take")
            undecided = window.strict and not all(inside)
        elif window is not None:
            valid_from, valid_until = window
            if valid_from is not None and timestamp_sort_key(
                recorded_at
            ) < timestamp_sort_key(valid_from):
                raise WeaveError("E_KEY_EXPIRED", "signature made before valid_from")
            if valid_until is not None and timestamp_sort_key(
                recorded_at
            ) > timestamp_sort_key(valid_until):
                raise WeaveError("E_KEY_EXPIRED", "signature made after valid_until")
        self._check_revocation_effects(
            key_id,
            recorded_at,
            verified_timestamps=verified_timestamps,
            timestamp_evidence_present=timestamp_evidence_present,
            compromise_at_recorded_time=compromise_at_recorded_time,
        )
        if undecided:
            raise UndecidedSignature("the key's governing window at this instant is undecided")
        if self.possible_revocations.get(key_id):
            # S6/X2 (§9.5, the three-valued ladder): the certain revocation
            # effects passed; a signature that fails them with the possibly
            # valid revocations in force as well is undecided, reported where
            # an undecided window is (after the certain effects, §14.5).
            try:
                self._check_revocation_effects(
                    key_id,
                    recorded_at,
                    verified_timestamps=verified_timestamps,
                    timestamp_evidence_present=timestamp_evidence_present,
                    compromise_at_recorded_time=compromise_at_recorded_time,
                    with_possible=True,
                )
            except WeaveError as error:
                raise UndecidedSignature(
                    "a key revocation the ladder leaves possibly valid applies"
                ) from error

    def _check_revocation_effects(
        self,
        key_id: str,
        recorded_at: str,
        *,
        verified_timestamps: tuple[VerifiedTimestamp, ...],
        timestamp_evidence_present: bool,
        compromise_at_recorded_time: bool,
        with_possible: bool = False,
    ) -> None:
        """The revocation effects of :meth:`check_signature_effects` (§9.4).

        With ``with_possible`` the revocations the ladder leaves possibly valid
        take part as well (S6/X2).
        """
        revocations = list(self.revocations.get(key_id, ()))
        if with_possible:
            revocations += self.possible_revocations.get(key_id, ())
        # Family 1: retired/other. A recorded-time revocation cannot be rescued.
        retired = [
            revocation for revocation in revocations if revocation.reason != "key-compromise"
        ]
        retired.sort(key=lambda revocation: (revocation.effective_at_ms, revocation.record_digest))
        for revocation in retired:
            if timestamp_sort_key(recorded_at) >= timestamp_sort_key(revocation.effective_at):
                raise WeaveError(
                    "E_KEY_REVOKED",
                    "signature made at or after a retired revocation",
                )
        # Family 2: key compromise with the three-outcome rescue rule.
        compromises = [
            revocation for revocation in revocations if revocation.reason == "key-compromise"
        ]
        if not compromises:
            return
        compromises.sort(
            key=lambda revocation: (revocation.effective_at_ms, revocation.record_digest)
        )
        if compromise_at_recorded_time:
            if timestamp_sort_key(recorded_at) >= timestamp_sort_key(
                compromises[0].effective_at
            ):
                raise WeaveError(
                    "E_KEY_COMPROMISED",
                    "signature made at or after a key-compromise revocation",
                )
            return
        effective_at_us = compromises[0].effective_at_ms * 1000
        rescued = any(
            timestamp.covered_until_us < effective_at_us
            for timestamp in verified_timestamps
        )
        if rescued:
            return
        if not verified_timestamps and timestamp_evidence_present:
            # Receipts exist but none is verified+trusted (an absent anchor, an
            # untrusted anchor or unusable accuracy): the missing information
            # makes the signature unverifiable, not invalid.
            raise WeaveError(
                "E_TS_UNTRUSTED",
                "timestamp receipts exist but none is verified and trusted",
            )
        raise WeaveError(
            "E_KEY_COMPROMISED",
            "signature by a compromised key without an earlier verified timestamp",
        )


# ---------------------------------------------------------------------------
# Declaration / rotation / revocation semantics
# ---------------------------------------------------------------------------


class DeclarationContext(Protocol):
    """What the keyset-root trust rules need from the verification context."""

    def declaration_material(self, key_id: str) -> tuple[bytes, str] | None:
        """Public key and key class of any declared record, valid or not."""

    def owner_declaration(self, key_id: str) -> tuple[bytes, str] | None:
        """Public key and class of a structurally valid declaration (S2-FIX3 F73)."""

    def trusted_human_org(self) -> frozenset[str]:
        """Human/organization key ids trusted via the keyset and its closure."""

    def is_declared_key(self, key_id: str) -> bool:
        """Whether the key id is declared anywhere in the context."""

    def trusted_by_another_record(self, key_id: str, record_digest: str, source: str) -> bool:
        """Whether a declaration other than *record_digest* trusts the key (S2-FIX3 F72)."""

    def governing_class(self, key_id: str, exclude_digest: str) -> str | None:
        """The class of the key's governing declaration, excluding one digest (S1)."""


def decode_public_key_material(value: object) -> bytes:
    """Decode declared key material: strict 32-byte base64url, no point checks.

    Point-canonicality and subgroup checks happen at signature verification
    (S1), so a declaration only fails here for structural encoding problems.
    """
    if not isinstance(value, str):
        raise WeaveError("E_KEY_PUBLIC_KEY", "public key must be a base64url string")
    try:
        return encoding.decode_base64url(value, 32)
    except ValueError as error:
        raise WeaveError(
            "E_KEY_PUBLIC_KEY", "public key is not 32 raw bytes in unpadded base64url"
        ) from error


def check_declared_semantics(
    *,
    body: dict,
    actor_key: str,
    actor_type: str,
    verified_signature_keys: frozenset[str],
    signature_entries_by_key: dict[str, frozenset[str]],
    recorded_at: str,
    record_digest: str,
    context: DeclarationContext,
    source: str,
    signer_error: "Callable[[str], WeaveError | None] | None" = None,
) -> KeyDeclaration:
    """Semantic checks for ``weave.key.declared`` (S4-style cosign, R2/R5).

    Keyset-root trust model (decision #42): a human/organization key is trusted only via the verifier's
    local keyset (``source == "keyset"``); keyset declarations pass their own
    checks and need no cosignature. Container/target human/organization
    declarations become valid only when the key is already trusted or the
    declaration is cosigned by a trusted human/organization key; otherwise they
    are unverifiable with ``E_KEY_UNTRUSTED`` (plus
    ``N_SELF_ATTESTED_ROOT_KEY`` when a self-signature is their only signature)
    and never become trusted. Automated keys (agent/program/device) require an owner
    that is a human/organization declaration, cosigned and trusted (R5: a wrong
    owner class is ``E_KEY_OWNER_MISSING``).
    """
    declared_key = body["key"]
    if actor_key != declared_key:
        raise WeaveError("E_ENV_ACTOR_KEY", "actor.key must equal the declared key")
    key_type = body["key_type"]
    if actor_type != key_type:
        raise WeaveError(
            "E_ACTOR_KEY_TYPE_MISMATCH", "actor.type must equal body.key_type"
        )
    owner = body.get("owner")
    if key_type in ("agent", "program", "device") and owner is None:
        raise WeaveError(
            "E_KEY_OWNER_MISSING",
            "agent/program/device key declarations require body.owner",
        )
    public_key = decode_public_key_material(body["public_key"])
    derived = encoding.key_id_from_public_key(public_key)
    if derived != declared_key:
        raise WeaveError("E_KEY_ID_MISMATCH", "declared key id does not derive from public_key")
    valid_from = body.get("valid_from")
    valid_until = body.get("valid_until")
    if valid_from is not None and valid_until is not None:
        if timestamp_sort_key(valid_from) > timestamp_sort_key(valid_until):
            raise WeaveError("E_KEY_VALIDITY", "valid_from is after valid_until")
    #: S2-FIX1 Q3: with no known-algorithm declared-key signature at all the
    #: signer rules are not evaluated; their step-5 outcome is reported by the
    #: caller after the other rules of step (7).
    signer_rules_deferred = False
    if declared_key not in verified_signature_keys:
        # §4.4 rule 4 / S7.4: unknown-algorithm entries are ignored (Q13), so an
        # unknown-algorithm self-signature leaves the declared key without a
        # valid self-signature. The dedicated kind code applies when some
        # known-algorithm declared-key signature verified (step 4); with none at
        # all, step 5 applies (S2/F46).
        if signer_error is not None:
            error = signer_error("E_KEY_DECLARED_NOT_SELF_SIGNED")
            if error is not None:
                raise error
            signer_rules_deferred = True
        else:
            raise WeaveError(
                "E_KEY_DECLARED_NOT_SELF_SIGNED",
                "no valid signature by the declared key",
            )

    # S1: a key id that already has a governing class (local keyset first, then
    # the earliest valid in-context declaration) may not be reclassified. A
    # same-class re-declaration is valid but never takes effect (see
    # KeyState.add_declaration); a different class is invalid.
    governing_class = context.governing_class(declared_key, record_digest)
    if governing_class is not None and governing_class != key_type:
        raise WeaveError(
            "E_KEY_CLASS_CONFLICT",
            "container declaration reclassifies a key that is already trusted",
        )

    if key_type in ("agent", "program", "device"):
        # R5: owner must be resolvable and be a human/organization declaration.
        if owner is None:  # pragma: no cover - checked above
            raise WeaveError("E_KEY_OWNER_MISSING", "missing owner")
        # S2-FIX3 F73 (§5.3, §9.1 rule 3): the owner resolves only through a
        # declaration that passes the §14.1 structural group; one that fails
        # it (for example a missing ``sigs``) never takes part in class
        # determination, so the owner is not resolved: E_KEY_UNKNOWN.
        owner_material = context.owner_declaration(owner)
        if owner_material is None:
            # Owner key is not declared anywhere in the context: unverifiable.
            raise WeaveError("E_KEY_UNKNOWN", "owner key is not declared in the context")
        # S5-FIX3/W (§5.3, §9.1 rule 3): the owner's class is its governing
        # class (structural, verdict-independent), so a declaration that later
        # supplies material can never change it within a computation.
        owner_class = context.governing_class(owner, record_digest) or owner_material[1]
        if owner_class not in ("human", "organization"):
            # A resolvable owner of the wrong class is an invalid declaration.
            raise WeaveError(
                "E_KEY_OWNER_MISSING",
                "owner declaration is not a human/organization key",
            )
        if owner not in verified_signature_keys and not signer_rules_deferred:
            raise WeaveError(
                "E_KEY_DECLARED_NOT_COSIGNED",
                "agent/program/device key declaration lacks the owner's cosignature",
            )
        if owner not in context.trusted_human_org():
            raise WeaveError(
                "E_KEY_UNTRUSTED",
                "the owner key is not trusted through the local keyset",
            )
    else:
        if source == "keyset":
            # Keyset human/organization declarations are the local trust roots.
            pass
        else:
            trusted = context.trusted_human_org()
            if declared_key in trusted and context.trusted_by_another_record(
                declared_key, record_digest, source
            ):
                pass  # duplicate declaration of an already trusted key
            elif (trusted & verified_signature_keys) - {declared_key}:
                pass  # cosigned by a trusted human/organization key
            elif signer_rules_deferred:
                pass  # S2-FIX1 Q3: trust by cosignature needs a signature (step 5)
            else:
                self_signed_only = verified_signature_keys == {declared_key}
                raise WeaveError(
                    "E_KEY_UNTRUSTED",
                    "container declaration cannot be chained to a keyset trust root",
                    notice="N_SELF_ATTESTED_ROOT_KEY" if self_signed_only else None,
                )
    return KeyDeclaration(
        key_id=declared_key,
        key_type=key_type,
        public_key=public_key,
        owner=owner,
        valid_from=valid_from,
        valid_until=valid_until,
        recorded_at=recorded_at,
        record_digest=record_digest,
        source=source if source == "keyset" else "context",
    )


def check_rotated_material(body: dict) -> tuple[bytes, bytes | None]:
    """Structural validation of a ``weave.key.rotated`` body's key material.

    T13/§9.2: the declared material must be strict unpadded base64url of exactly
    32 bytes and derive its declared key id. This is a kind-body structural check
    and therefore runs **before** signature verification, reporting
    ``E_KEY_ROTATION_KEYS``; curve-point decoding happens later, inside the §3.4
    signature check, and keeps its ``E_SIG_*`` code.
    """
    # S2/F61-3: ``new_key`` and ``old_key`` are key ids of the body table; a
    # missing or malformed key id is a body-schema defect (E_KIND_BODY_SCHEMA),
    # decided before the key-material rule of §9.2 rule 2, which presupposes a
    # well-formed key id to compare against.
    for member in ("new_key", "old_key"):
        if member not in body or not encoding.is_key_id(body[member]):
            raise WeaveError(
                "E_KIND_BODY_SCHEMA", "%s is missing or not a key id" % member
            )
    new_key = body.get("new_key")
    try:
        new_public_key = encoding.decode_base64url(body["new_public_key"], 32)
    except (KeyError, ValueError, TypeError) as error:
        raise WeaveError(
            "E_KEY_ROTATION_KEYS", "new_public_key is not 32 raw base64url bytes"
        ) from error
    if encoding.key_id_from_public_key(new_public_key) != new_key:
        raise WeaveError("E_KEY_ROTATION_KEYS", "new_public_key contradicts its key id")
    old_public_key: bytes | None = None
    # S6 (§9.2 rule 2, the H1 reading of the S5-FIX4/H neighbour): a present
    # ``old_public_key`` is key material whatever its value; ``null`` or a
    # non-string is a malformed value (E_KEY_ROTATION_KEYS, before the
    # signatures), not an absent member.
    if "old_public_key" in body:
        old_key = body.get("old_key")
        try:
            old_public_key = encoding.decode_base64url(body["old_public_key"], 32)
        except (ValueError, TypeError) as error:
            raise WeaveError(
                "E_KEY_ROTATION_KEYS", "old_public_key is not 32 raw base64url bytes"
            ) from error
        if encoding.key_id_from_public_key(old_public_key) != old_key:
            raise WeaveError("E_KEY_ROTATION_KEYS", "old_public_key contradicts its key id")
    return new_public_key, old_public_key


def check_rotated_semantics(
    *,
    body: dict,
    actor_key: str,
    verified_signature_keys: frozenset[str],
    signature_entries_by_key: dict[str, frozenset[str]],
    recorded_at: str,
    record_digest: str,
) -> KeyRotation:
    """Semantic checks for ``weave.key.rotated`` (S4/Q33 note, M-11)."""
    old_key = body["old_key"]
    new_key = body["new_key"]
    if actor_key != old_key:
        raise WeaveError("E_ENV_ACTOR_KEY", "actor.key must equal body.old_key")
    if old_key == new_key:
        raise WeaveError("E_KEY_ROTATION_KEYS", "old_key and new_key are the same key")
    new_public_key, old_public_key = check_rotated_material(body)
    return KeyRotation(
        old_key=old_key,
        new_key=new_key,
        old_public_key=old_public_key,
        new_public_key=new_public_key,
        recorded_at=recorded_at,
        record_digest=record_digest,
    )


@dataclass(frozen=True)
class RevocationContext:
    """Adapter handed to :func:`check_revoked_semantics`."""

    signature_keys: frozenset[str]
    verified_signature_keys: frozenset[str]
    key_state: KeyState
    signature_entries_by_key: dict[str, frozenset[str]]

    def is_declared_key(self, key_id: str) -> bool:
        return self.key_state.is_declared(key_id)


def check_revoked_semantics(
    *,
    body: dict,
    recorded_at: str,
    record_digest: str,
    verification_context: RevocationContext,
    signer_error: "Callable[[str], WeaveError | None] | None" = None,
) -> KeyRevocation:
    """Semantic checks for ``weave.key.revoked``."""
    effective_at = body["effective_at"]
    if timestamp_sort_key(effective_at) > timestamp_sort_key(recorded_at):
        raise WeaveError("E_KEY_REVOKE_EFFECTIVE", "effective_at is after recorded_at")
    revoked_key = body["key"]
    reason = body["reason"]

    signature_keys = verification_context.signature_keys
    verified_keys = verification_context.verified_signature_keys
    declared_human = frozenset(
        key
        for key in signature_keys
        if verification_context.key_state.key_type(key) in ("human", "organization")
    )
    allowed = set(declared_human)
    if reason != "key-compromise":
        allowed.add(revoked_key)
    if not (allowed & verified_keys):
        if signer_error is not None:
            # §4.4 steps 4-5 (S2/F46): the dedicated code needs some verified
            # known-algorithm signature; with none at all the record is
            # unverifiable, reported by the caller after step (7) (S2-FIX1 Q3).
            error = signer_error("E_KEY_REVOKE_SIGNER")
            if error is not None:
                raise error
        else:
            # Q13: when the only present entries by an allowed signer use unknown
            # algorithms, the signer cannot be checked at all.
            unverifiable_candidate = any(
                key in allowed and verification_context.signature_entries_by_key.get(key)
                for key in signature_keys
            )
            if unverifiable_candidate:
                if any(
                    verification_context.is_declared_key(key) for key in allowed & signature_keys
                ):
                    raise WeaveError(
                        "E_SIG_UNVERIFIABLE",
                        "revocation signer only has unknown-algorithm entries",
                    )
                raise WeaveError(
                    "E_KEY_UNKNOWN", "revocation signer is not declared in the context"
                )
            raise WeaveError("E_KEY_REVOKE_SIGNER", "revocation lacks an acceptable signer")
    return KeyRevocation(
        key_id=revoked_key,
        reason=reason,
        effective_at=effective_at,
        effective_at_ms=_timestamp_ms(effective_at),
        recorded_at=recorded_at,
        record_digest=record_digest,
    )


def _timestamp_ms(value: str) -> int:
    """Convert a TS literal to integer milliseconds since 1970 (S2 comparison unit).

    Integer arithmetic in the proleptic Gregorian calendar over the whole range of
    §2.8, years 0000 to 9999. ``datetime`` has no year 0000 and was used here before:
    a revocation effective in that year stopped the verifier without a report.
    """
    year, month, day, hour, minute, second, millisecond = parse_timestamp(value)
    # Days from 1970-01-01 (the civil-from-days algorithm, months counted from March).
    shifted_year = year - (1 if month <= 2 else 0)
    era = shifted_year // 400
    year_of_era = shifted_year - era * 400
    day_of_year = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    days = era * 146097 + day_of_era - 719468
    return ((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millisecond


