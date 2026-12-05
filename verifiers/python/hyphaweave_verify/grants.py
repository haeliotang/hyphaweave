# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Grants, delegated sub-grants, revocations and authorisation (S3/Q10/Q11/M-3/M-5).

Revision-1 rules (decision #34):

* a delegated sub-grant must be a **subset** of its parent: kinds, actions and
  scope are subsets, the validity window lies inside the parent's, and ``grant``
  itself must be among the parent's actions to be re-delegated;
* the delegated-chain precedence is normative (spec §5.5.2, P5): steps 1 to 5
  link by link from the cited grant towards the root -- unresolvable parent
  (``E_GRANT_UNRESOLVED``), parent is not an authorising grant
  (``E_GRANT_GRANTER``), non-transferable (``E_GRANT_NOT_TRANSFERABLE``), granter
  mismatch (``E_GRANT_GRANTER``), parent does not allow granting
  (``E_GRANT_GRANTER``), authority exceeded (``E_GRANT_DELEGATION_EXCEEDS``);
  then step 6 over the whole chain -- every certain revocation, every undecided
  revocation, every validity window (``E_GRANT_REVOKED``/``E_GRANT_EXPIRED``,
  §5.3 step 5 *Order*); then step 7, chain depth / cycles
  (``E_GRANT_UNRESOLVED``);
* every stage of an agent record needs grant coverage (including ``propose``,
  ``reject``, ``withdraw``, ``supersede``);
* a grant may list the keys allowed to revoke it (``revocation``); the default is
  the granter's key plus its rotation successors, the keys reachable from it
  through 1 to 8 valid explicit rotations (spec §5.5.4, P4);
* revocation boundaries are inclusive: a grant revoked with
  ``effective_at <= recorded_at`` is revoked for that record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol

from . import kinds, refs
from .envelope import Envelope
from .errors import WeaveError
from .refs import Reference, Resolution
from .times import timestamp_sort_key

MAX_CHAIN_DEPTH = 8


@dataclass
class GrantRecord:
    """A valid ``weave.grant`` record with ``action == "grant"``."""

    digest: str
    actor_key: str
    actor_type: str
    recorded_at: str
    grantee_key: str
    kind_names: tuple[str, ...]
    actions: tuple[str, ...]
    scopes: tuple[str, ...]
    valid_from: str
    valid_until: str | None
    transferable: bool
    revocation_keys: tuple[str, ...] | None
    parent_reference: Reference | None
    envelope: Envelope


@dataclass
class GrantRevocationRecord:
    """A valid ``weave.grant`` record with ``action == "revoke"``."""

    digest: str
    actor_key: str
    effective_at: str
    target_digest: str
    envelope: Envelope


class GrantState:
    """Grants and grant revocations derived from valid context records."""

    def __init__(self) -> None:
        self.grants: dict[str, GrantRecord] = {}
        self.revocations: list[GrantRevocationRecord] = []
        #: S5-FIX3/N (§5.3 step 5): the fixed reads of a ladder world's
        #: computation (``verifier.NegativeReads``), or ``None``: every
        #: revocation here is then a valid one.
        self.negative: object | None = None

    def add(self, grant: GrantRecord) -> None:
        self.grants.setdefault(grant.digest, grant)

    def add_revocation(self, revocation: GrantRevocationRecord) -> None:
        self.revocations.append(revocation)

    def revocation_as_of(self, digest: str, recorded_at: str) -> GrantRevocationRecord | None:
        """Return a revocation that is effective at or before ``recorded_at``.

        Under the fixed reads of S5-FIX3/N only a revocation they find
        certainly valid is returned; see :meth:`revocation_undecided`.
        """
        for revocation in self._effective(digest, recorded_at):
            if self.negative is None or self.negative.status(revocation.digest) == "certain":
                return revocation
        return None

    def revocation_undecided(self, digest: str, recorded_at: str) -> bool:
        """S5-FIX3/N: an effective revocation exists that the fixed reads find only possibly valid."""
        if self.negative is None:
            return False
        return any(
            self.negative.status(revocation.digest) != "certain"
            for revocation in self._effective(digest, recorded_at)
        )

    def _effective(self, digest: str, recorded_at: str) -> list[GrantRevocationRecord]:
        return [
            revocation
            for revocation in sorted(
                self.revocations,
                key=lambda item: (timestamp_sort_key(item.effective_at), item.digest),
            )
            if revocation.target_digest == digest
            and timestamp_sort_key(revocation.effective_at) <= timestamp_sort_key(recorded_at)
        ]


def grant_record_from_envelope(envelope: Envelope, digest: str) -> GrantRecord:
    """Build the state view of a valid ``action: "grant"`` record."""
    grant = envelope.body["grant"]
    revocation_value = grant.get("revocation")
    return GrantRecord(
        digest=digest,
        actor_key=envelope.actor_key,
        actor_type=envelope.actor_type,
        recorded_at=envelope.recorded_at,
        grantee_key=grant["grantee"]["key"],
        kind_names=tuple(grant["kinds"]),
        actions=tuple(grant["actions"]),
        scopes=tuple(grant["scope"]),
        valid_from=grant["valid_from"],
        valid_until=grant["valid_until"],
        transferable=grant["transferable"],
        revocation_keys=(
            None if revocation_value is None else tuple(revocation_value)
        ),
        parent_reference=envelope.actor_grant,
        envelope=envelope,
    )


class GrantContext(Protocol):
    """What grant evaluation needs from the verifier's live context."""

    @property
    def grant_state(self) -> GrantState:
        ...

    @property
    def key_state(self) -> "object":
        """A :class:`hyphaweave_verify.keys.KeyState` (rotation successors)."""

    def resolve(self, reference: Reference) -> Resolution:
        ...

    def is_declared_key(self, key_id: str) -> bool:
        """Whether the key id is declared anywhere in the context."""

    def target_possibly_valid(self, resolution: Resolution) -> bool:
        """S5-FIX4: a target the computation does not find valid is possibly valid (in Uv)."""

    def possible_rotation_successors(self, key_id: str) -> frozenset[str]:
        """S5-FIX4: rotation successors through the rotations of the possible outcome too."""


# ---------------------------------------------------------------------------
# Chain validation
# ---------------------------------------------------------------------------


def _as_grant(envelope: Envelope, digest: str) -> GrantRecord:
    if envelope.kind != kinds.KIND_GRANT or envelope.body.get("action") != "grant":
        raise WeaveError("E_GRANT_GRANTER", "reference does not resolve to an authorising grant")
    return grant_record_from_envelope(envelope, digest)


def _raise_unestablished(resolution: Resolution, what: str) -> None:
    """§5.5.2 step 1 in two tiers (S2-FIX2 U2, decision 2026-11-15 #22; Q6).

    A grant record that is **present but itself invalid** is not an
    authorising grant: ``E_GRANT_GRANTER`` (invalid), the same shape as the
    erasure basis tier of S2-FIX1 Q1. A grant that is absent, pending or
    present but not valid for another reason (for example unverifiable) cannot
    be established: ``E_GRANT_UNRESOLVED`` (unverifiable).
    """
    target = resolution.target
    if target is not None and target.verdict == "invalid":
        raise WeaveError("E_GRANT_GRANTER", "%s is present but itself invalid" % what)
    raise WeaveError("E_GRANT_UNRESOLVED", "%s cannot be resolved" % what)


def _resolve_grant(
    reference: Reference | None, context: GrantContext
) -> tuple[GrantRecord, str]:
    """Resolve a grant reference to a valid authorising grant record."""
    if reference is None:
        raise WeaveError("E_GRANT_UNRESOLVED", "no grant reference")
    resolution = context.resolve(reference)
    if resolution.state != refs.FOUND or resolution.target is None:
        _raise_unestablished(resolution, "parent grant")
    target = resolution.target
    digest = target.computed_digest or ""
    record = getattr(target.record, "envelope", None)
    if record is None or target.kind != kinds.KIND_GRANT:
        raise WeaveError("E_GRANT_GRANTER", "reference does not resolve to a grant record")
    return _as_grant(record, digest), digest


def _check_window(grant: GrantRecord, at_time: str) -> None:
    if timestamp_sort_key(at_time) < timestamp_sort_key(grant.valid_from) or (
        grant.valid_until is not None
        and timestamp_sort_key(at_time) > timestamp_sort_key(grant.valid_until)
    ):
        raise WeaveError("E_GRANT_EXPIRED", "grant is outside its validity window")


def _check_delegation(
    child: GrantRecord,
    parent: GrantRecord,
    context: GrantContext,
) -> None:
    """Steps 2-5 of the delegated sub-grant rules (fixed order).

    The parent's revocation and window at the evaluated time are step 6, which
    :func:`validate_grant_chain` judges over the whole chain (S2-FIX6).
    """
    if "weave.grant" not in parent.kind_names or "grant" not in parent.actions:
        raise WeaveError(
            "E_GRANT_GRANTER", "parent grant does not authorise granting weave.grant"
        )
    if not parent.transferable:
        raise WeaveError("E_GRANT_NOT_TRANSFERABLE", "parent grant is not transferable")
    if parent.grantee_key != child.actor_key:
        raise WeaveError("E_GRANT_GRANTER", "parent grantee is not the sub-granting key")
    if not set(child.kind_names).issubset(set(parent.kind_names)):
        raise WeaveError(
            "E_GRANT_DELEGATION_EXCEEDS", "sub-grant grants kinds outside the parent"
        )
    if not set(child.actions).issubset(set(parent.actions)):
        raise WeaveError(
            "E_GRANT_DELEGATION_EXCEEDS", "sub-grant grants actions outside the parent"
        )
    if not set(child.scopes).issubset(set(parent.scopes)):
        raise WeaveError(
            "E_GRANT_DELEGATION_EXCEEDS", "sub-grant scope exceeds the parent"
        )
    if timestamp_sort_key(child.valid_from) < timestamp_sort_key(parent.valid_from):
        raise WeaveError(
            "E_GRANT_DELEGATION_EXCEEDS", "sub-grant starts before the parent grant"
        )
    if parent.valid_until is None:
        parent_until = None
    else:
        parent_until = timestamp_sort_key(parent.valid_until)
    if parent_until is not None and (
        child.valid_until is None
        or timestamp_sort_key(child.valid_until) > parent_until
    ):
        raise WeaveError(
            "E_GRANT_DELEGATION_EXCEEDS", "sub-grant ends after the parent grant"
        )


def validate_grant_chain(
    grant: GrantRecord,
    context: GrantContext,
    at_time: str,
    *,
    depth: int = 0,
    seen: frozenset[str] = frozenset(),
) -> None:
    """Validate a grant and its ancestor chain at ``at_time`` (S3, fixed order).

    S2-FIX1 Q5 (§5.5.2): steps 1-6 walk the entire chain up to its root,
    links beyond the depth bound included, stopped only by a cycle; the depth
    bound of step 7 is decided after the walk. ``depth`` is the number of links
    already counted before ``grant``.

    S2-FIX6 (decision 2026-11-16 #13; §5.5.2 step 6): step 6 is judged over the
    whole chain once the walk is done, every link's revocation before any
    link's window, so a revoked link anywhere is ``E_GRANT_REVOKED`` even when
    a nearer link is already outside its window. Within one grant this is the
    S2-FIX5 order (decision 2026-11-16 #9; §5.4): revoked before expired.
    """
    links = depth
    chain: list[tuple[GrantRecord, str]] = []
    while True:
        if grant.digest in seen:
            raise WeaveError("E_GRANT_UNRESOLVED", "grant chain is cyclic")
        seen = seen | {grant.digest}
        chain.append((grant, at_time))
        if grant.actor_type in ("human", "organization"):
            break  # root grant
        parent, _parent_digest = _resolve_grant(grant.parent_reference, context)
        # The whole authorisation chain, ancestors included, is evaluated at the
        # verified record's claimed time. This single assignment is the anti-
        # verification anchor for the old §5.5.2 step-6 reading: mutating it to the
        # grant's own time must make grant/ancestor-revoked-before-record fail.
        ancestor_time = at_time
        _check_delegation(grant, parent, context)
        grant, at_time = parent, ancestor_time
        links += 1
    for link, when in chain:
        if context.grant_state.revocation_as_of(link.digest, when) is not None:
            raise WeaveError("E_GRANT_REVOKED", "grant is revoked")
    # S5-FIX3/N (§5.3 step 5, §9.6): a revocation whose validity is undecided
    # leaves the authorisation unresolved, after every certain revocation.
    for link, when in chain:
        if context.grant_state.revocation_undecided(link.digest, when):
            raise WeaveError(
                "E_GRANT_UNRESOLVED", "a grant revocation whose validity is undecided applies"
            )
    for link, when in chain:
        _check_window(link, when)
    if links > MAX_CHAIN_DEPTH:
        raise WeaveError("E_GRANT_UNRESOLVED", "grant chain is too deep")


def check_grant_semantics(
    envelope: Envelope,
    digest: str,
    context: GrantContext,
    verified_signature_keys: frozenset[str] = frozenset(),
    signer_error: Callable[[str], WeaveError | None] | None = None,
    granter_check: Callable[[], None] | None = None,
) -> GrantRecord | GrantRevocationRecord:
    """Cross-record semantic checks for a ``weave.grant`` record.

    ``granter_check`` is the granter signer rule of an ``action == "grant"``
    record; it runs after the grant's own body rule (``E_KEY_VALIDITY``) and
    before any delegated-chain check (S2-FIX1 Q3, F55-1).
    """
    body = envelope.body
    action = body["action"]
    if action == "revoke":
        return _check_grant_revocation(
            envelope, digest, context, verified_signature_keys, signer_error
        )
    grant = grant_record_from_envelope(envelope, digest)
    valid_until = grant.valid_until
    if valid_until is not None and timestamp_sort_key(grant.valid_from) > timestamp_sort_key(
        valid_until
    ):
        raise WeaveError("E_KEY_VALIDITY", "grant valid_from is after valid_until")
    if granter_check is not None:
        granter_check()
    if envelope.actor_type in ("human", "organization"):
        return grant  # root grant
    # Delegated sub-grant: steps 1-8 at the sub-grant's recorded_at.
    # T8/§5.5.2 step 7: the depth bound counts parent links from the cited grant
    # to the root, so the grant record being verified is not itself a link of its
    # own chain: the parent chain starts at depth 0.
    parent, _ = _resolve_grant(envelope.actor_grant, context)
    _check_delegation(grant, parent, context)
    validate_grant_chain(parent, context, envelope.recorded_at, depth=0, seen=frozenset({digest}))
    return grant


def _check_grant_revocation(
    envelope: Envelope,
    digest: str,
    context: GrantContext,
    verified_signature_keys: frozenset[str],
    signer_error: Callable[[str], WeaveError | None] | None = None,
) -> GrantRevocationRecord:
    """Semantic checks for a grant-revocation record."""
    revoke = envelope.body["revoke"]
    reference = refs.validate_reference(revoke["revokes"])
    resolution = context.resolve(reference)
    if resolution.state != refs.FOUND or resolution.target is None:
        # S5-FIX4 (§5.3 step 5, §5.5.4): an authorising grant that is only
        # possibly valid leaves the revocation unresolved; a target that is not
        # an authorising grant, or that the kind claim contradicts, fails it
        # either way.
        if _possible_authorising_grant(reference, resolution, context):
            raise WeaveError(
                "E_GRANT_UNRESOLVED", "the grant revokes names is only possibly valid"
            )
        raise WeaveError("E_GRANT_REVOKE_REF", "revoked grant cannot be resolved")
    target = resolution.target
    if target.kind != kinds.KIND_GRANT:
        raise WeaveError("E_GRANT_REVOKE_REF", "revoked target is not a grant record")
    target_envelope = getattr(target.record, "envelope", None)
    if target_envelope is None or target_envelope.body.get("action") != "grant":
        raise WeaveError("E_GRANT_REVOKE_REF", "revoked target is not an authorising grant")
    if refs.kind_claim_mismatch(reference, resolution):
        raise WeaveError("E_REF_KIND_MISMATCH", "revokes kind claim contradicts target kind")
    target_grant = grant_record_from_envelope(target_envelope, target.computed_digest or "")
    allowed = _allowed_revocation_keys(target_grant, context)
    signature_keys = frozenset(signature.key for signature in envelope.sigs)
    if not allowed & verified_signature_keys:
        # S5-FIX4 (§5.3 step 5, §5.5.4): a signer that is an authorised
        # successor only through a rotation the computation does not find
        # valid, but that is possibly valid, leaves the revocation unresolved.
        if (
            target_grant.revocation_keys is None
            and context.possible_rotation_successors(target_grant.actor_key)
            & verified_signature_keys
        ):
            raise WeaveError(
                "E_GRANT_UNRESOLVED",
                "the signer is an authorised successor only through a possibly valid rotation",
            )
        if signer_error is not None:
            # §4.4 steps 4-5 (S2/F46); a step-5 outcome is held back to the end
            # of step (7) by the caller (S2-FIX1 Q3), signalled by ``None``.
            error = signer_error("E_GRANT_REVOKE_SIGNER")
            if error is not None:
                raise error
            return GrantRevocationRecord(
                digest=digest,
                actor_key=envelope.actor_key,
                effective_at=revoke["effective_at"],
                target_digest=target_grant.digest,
                envelope=envelope,
            )
        candidate_unknown = any(
            key in allowed
            and any(
                entry.alg != "ed25519"
                for entry in envelope.sigs
                if entry.key == key
            )
            for key in signature_keys
        )
        if candidate_unknown:
            if any(context.is_declared_key(key) for key in allowed & signature_keys):
                raise WeaveError(
                    "E_SIG_UNVERIFIABLE",
                    "revocation signer only has unknown-algorithm entries",
                )
            raise WeaveError(
                "E_KEY_UNKNOWN", "revocation signer is not declared in the context"
            )
        raise WeaveError(
            "E_GRANT_REVOKE_SIGNER", "revocation lacks an authorised signer"
        )
    return GrantRevocationRecord(
        digest=digest,
        actor_key=envelope.actor_key,
        effective_at=revoke["effective_at"],
        target_digest=target_grant.digest,
        envelope=envelope,
    )


def _possible_authorising_grant(
    reference: Reference, resolution: Resolution, context: GrantContext
) -> bool:
    """S5-FIX4: the unresolved ``revokes`` target is an authorising grant that is possibly valid."""
    target = resolution.target
    if target is None or target.kind != kinds.KIND_GRANT:
        return False
    if reference.kind not in (None, target.kind):
        return False
    target_envelope = _target_envelope(target)
    if target_envelope is None or target_envelope.body.get("action") != "grant":
        return False
    return context.target_possibly_valid(resolution)


def _target_envelope(target: refs.TargetView) -> Envelope | None:
    """The envelope of a reference target, whether or not it was judged in this pass."""
    from .labels import _structural_envelope

    return _structural_envelope(target)


def _allowed_revocation_keys(grant: GrantRecord, context: GrantContext) -> frozenset[str]:
    if grant.revocation_keys is not None:
        return frozenset(grant.revocation_keys)
    key_state = context.key_state
    successors = getattr(key_state, "rotation_successors", lambda _key: frozenset())(
        grant.actor_key
    )
    return frozenset({grant.actor_key}) | frozenset(successors)


# ---------------------------------------------------------------------------
# Authorisation of records by their cited grant
# ---------------------------------------------------------------------------


def _action_for_stage(stage: str) -> str:
    try:
        return kinds.STAGE_ACTION[stage]
    except KeyError as error:  # pragma: no cover - envelope validated the stage
        raise WeaveError("E_ENV_STAGE", "unknown stage") from error


def check_agent_authorization(envelope: Envelope, context: GrantContext) -> None:
    """Check that a record's cited grant covers kind and stage action.

    Required for **every** stage of an agent record (M-3, decision #34), except
    key-lifecycle records (key classes, not delegated actions) and ``weave.grant``
    records (governed by the delegation rules).
    """
    if envelope.kind in kinds.KEY_LIFECYCLE_KINDS:
        return
    if envelope.kind == kinds.KIND_GRANT:
        return
    reference = envelope.actor_grant
    if reference is None:
        raise WeaveError(
            "E_ENV_ACTOR_GRANT_MISSING", "agent record cites no authorisation"
        )
    resolution = context.resolve(reference)
    if resolution.state != refs.FOUND or resolution.target is None:
        _raise_unestablished(resolution, "cited authorisation")
    target = resolution.target
    if target.kind != kinds.KIND_GRANT:
        raise WeaveError("E_GRANT_GRANTER", "cited authorisation is not a grant record")
    grant_envelope = getattr(target.record, "envelope", None)
    if grant_envelope is None or grant_envelope.body.get("action") != "grant":
        raise WeaveError("E_GRANT_GRANTER", "cited authorisation is not an authorising grant")
    grant = grant_record_from_envelope(grant_envelope, target.computed_digest or "")
    if grant.grantee_key != envelope.actor_key:
        raise WeaveError(
            "E_GRANT_GRANTEE_MISMATCH", "record is not written by the grant's grantee"
        )
    if envelope.kind not in grant.kind_names:
        raise WeaveError(
            "E_GRANT_NOT_APPLICABLE", "grant does not cover the record's kind"
        )
    action = _action_for_stage(envelope.stage)
    if action not in grant.actions:
        raise WeaveError(
            "E_GRANT_NOT_APPLICABLE", "grant does not cover the record's action"
        )
    validate_grant_chain(
        grant, context, envelope.recorded_at, depth=0, seen=frozenset()
    )
