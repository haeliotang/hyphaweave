# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Labels, consent references and strictest-label propagation (spec §8).

Labels are claims on a signed record (H1): the verifier checks their syntax, the
strictest-wins propagation along ``derived_from`` references (H2) and the
``local-only`` export refusal. It does not verify that a claim is true.
"""

from __future__ import annotations

from typing import Protocol

from . import grammar, kinds, refs
from .envelope import Envelope
from .errors import WeaveError


class LabelContext(Protocol):
    """What label checking needs from the verifier's live context."""

    def resolve(self, reference: refs.Reference) -> refs.Resolution:
        ...

    def consent_revoked_as_of(self, consent_digest: str, recorded_at: str):
        """A valid consent revocation effective at or before ``recorded_at``."""

    def negative_target(self, resolution: refs.Resolution) -> str | None:
        """``"certain"``, ``"possible"`` or ``None``: the target's validity as read here."""


#: S5-FIX3/N: the two answers of :meth:`LabelContext.negative_target`.
CERTAIN = "certain"
POSSIBLE = "possible"


def _structural_envelope(target: refs.TargetView) -> Envelope | None:
    """The envelope of a reference target, whether or not it was judged yet."""
    view = target.record
    envelope = getattr(view, "envelope", None)
    if envelope is not None:
        return envelope
    loaded = getattr(view, "loaded", None)
    value = getattr(loaded, "value", None)
    if value is None:
        return None
    from .envelope import validate_envelope

    try:
        return validate_envelope(value)
    except WeaveError:
        return None


def check_label_propagation(envelope: Envelope, context: LabelContext) -> tuple[list[str], bool]:
    """Check strictest-label propagation; return the notices and whether it is undecided.

    ``E_LABEL_DOWNGRADE`` is raised for a resolved ``derived_from`` input whose
    sensitivity rank exceeds the referring record's rank, including when the
    referring record has no sensitivity and the input is not public (conservative
    reading, Q16). Unresolved inputs leave propagation unchecked
    (``N_LABEL_PROPAGATION_UNCHECKED``). The check is made only when the input
    is valid, so it reads :meth:`LabelContext.negative_target` (S5-FIX3/N): an
    input that is only possibly valid and would be downgraded makes the step
    undecided (the second member of the result), reported by the caller after
    the step's other checks.
    """
    notices: list[str] = []
    undecided = False
    for entry in envelope.refs:
        if entry.rel not in grammar.DERIVATION_RELS:
            continue
        resolution = context.resolve(entry.ref)
        status = context.negative_target(resolution)
        target_envelope = (
            _structural_envelope(resolution.target)
            if status is not None and resolution.target is not None
            else None
        )
        if status is None or target_envelope is None:
            notices.append("N_LABEL_PROPAGATION_UNCHECKED")
            continue
        target_rank = target_envelope.sensitivity_rank
        record_rank = envelope.sensitivity_rank
        if record_rank < 0:
            violated = target_rank > 0
            why = "derived record has no sensitivity while its input is not public"
        else:
            violated = record_rank < target_rank
            why = "derived record is less sensitive than its input"
        if not violated:
            continue
        if status == CERTAIN:
            raise WeaveError("E_LABEL_DOWNGRADE", why)
        undecided = True
    return sorted(set(notices)), undecided


def check_consent_reference(envelope: Envelope, context: LabelContext) -> tuple[list[str], bool]:
    """Check ``labels.consent`` including withdrawal (M-7).

    Returns the notices and whether the check is undecided (S5-FIX3/N): the
    cited consent is read valid only as :meth:`LabelContext.negative_target`
    reads it, and a failure that only a possibly valid record causes (the
    target itself, or a consent revocation) is undecided, reported by the
    caller after the step's other checks.
    """
    if envelope.consent is None:
        return [], False
    resolution = context.resolve(envelope.consent)
    if resolution.state == refs.ERASED:
        # v1.0.1: a placeholder does not carry the erased record's kind, so a
        # reference resolved to ``erased`` is not kind-checked
        # (spec/error-codes.md E_REF_KIND_MISMATCH; §6.3 exception; Q32), and
        # the consent checks are made only when the target is valid (§5.3
        # step 5). Neither the cited consent nor its withdrawal can be
        # established: the notice, and no change to the verdict (§8.6). This
        # returns before the target's kind is read, so the last line of this
        # function cannot report the placeholder's kind as a non-consent kind.
        return ["N_CONSENT_UNRESOLVED"], False
    status = context.negative_target(resolution)
    target = resolution.target
    if status is None or target is None:
        return ["N_CONSENT_UNRESOLVED"], False

    def fail(code: str, why: str) -> tuple[list[str], bool]:
        if status == CERTAIN:
            raise WeaveError(code, why)
        return [], True

    claim = envelope.consent.kind
    if claim is not None and target.kind is not None and target.kind != claim:
        return fail("E_REF_KIND_MISMATCH", "consent kind claim contradicts the target kind")
    if target.kind == kinds.KIND_CONSENT_GRANTED:
        try:
            revocation = context.consent_revoked_as_of(
                target.computed_digest or "", envelope.recorded_at
            )
        except WeaveError as error:
            if error.code != "E_DEPENDENCY_UNDECIDED":
                raise
            return [], True
        if revocation is not None:
            return fail(
                "E_CONSENT_REVOKED",
                "the cited consent was withdrawn at or before the record's recorded_at",
            )
        return [], False
    if target.kind == kinds.KIND_CONSENT_REVOKED:
        target_envelope = _structural_envelope(target)
        if target_envelope is not None:
            from .times import timestamp_sort_key

            effective_at = target_envelope.body.get("effective_at")
            if effective_at is not None and timestamp_sort_key(
                effective_at
            ) <= timestamp_sort_key(envelope.recorded_at):
                return fail("E_CONSENT_REVOKED", "the cited consent is already withdrawn")
        return [], False
    return fail("E_REF_KIND_MISMATCH", "consent reference resolves to a non-consent kind")
