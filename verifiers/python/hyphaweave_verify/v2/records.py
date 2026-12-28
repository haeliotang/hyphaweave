# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Record steps R1-R4 (§4, §5.3, §7, §10): what one file shows on its own.

Shape helpers raise :class:`_Shape` (no code); the caller that owns the member
gives the code of its table row.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .. import canonical, encoding as v1_encoding, grammar, kinds
from ..errors import WeaveError
from . import encoding, suites
from .codes import V2Error
from .encoding import is_digest, is_identity, is_integer, is_key_id, is_ts
from .suites import COMPOSITE, SLH_DSA

MAX_RECORD_BYTES = 1_048_576

IDENTITY = "weave.identity"
GRANT = "weave.grant"
CONSENT = "weave.consent.granted"
CONSENT_REVOKED = "weave.consent.revoked"
ERASURE = "weave.erasure"
ERASED = "weave.erased"
SEAL = "weave.seal"
#: The registered kinds of §4.7 except the placeholder.
REGISTERED = frozenset({IDENTITY, GRANT, CONSENT, CONSENT_REVOKED, ERASURE, SEAL})

STAGES = ("proposed", "accepted", "rejected", "withdrawn", "superseded")
CLASSES = ("human", "organization", "agent", "program", "device")
RANKS = {"public": 0, "internal": 1, "personal": 2, "local-only": 3}
ACTIONS = ("propose", "accept", "reject", "withdraw", "supersede", "erase")
ERASURE_REASONS = (
    "data-subject-request", "legal", "safety", "mistaken-inclusion", "retention-expired", "other",
)
REQUIRED = (
    "format", "kind", "origin", "id", "stage", "actor", "recorded_at", "body", "signers", "sigs",
)
OPTIONAL = ("occurred_at", "refs", "labels", "salt")
AGENT_ONLY = ("model", "idempotency_key", "on_behalf_of", "grant")
PLACEHOLDER_MEMBERS = ("attestation", "digest", "format", "id", "kind", "origin")


@dataclass(eq=False)
class RecordFile:
    """One record file, whether or not it is well-formed.

    ``value`` is set when R1 and R2 passed, ``error`` is the first failing step
    of R1-R5. Files are compared by object identity: identical bytes are merged
    before a context is built.
    """

    file_digest: str | None
    value: dict[str, Any] | None = None
    digest: str | None = None
    error: str | None = None
    #: The file belongs to the target (a container record or the record target).
    is_target: bool = False
    signatures: tuple[bytes, ...] = field(default=(), repr=False)

    @property
    def well_formed(self) -> bool:
        return self.error is None

    @property
    def kind(self) -> str:
        return self.value["kind"]

    @property
    def is_placeholder(self) -> bool:
        return self.value["kind"] == ERASED

    @property
    def signers(self) -> list[dict[str, Any]]:
        return self.value.get("signers", [])

    @property
    def work(self) -> int:
        return sum(suites.suite_of(signer["key"]).work for signer in self.signers)


class _Shape(Exception):
    """A value does not have the required shape."""


def _need(condition: bool) -> None:
    if not condition:
        raise _Shape


def _closed(value: Any, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> None:
    _need(isinstance(value, dict))
    _need(all(name in value for name in required))
    _need(all(name in required or name in optional for name in value))


def _array(value: Any, minimum: int, maximum: int) -> list:
    _need(isinstance(value, list) and minimum <= len(value) <= maximum)
    return value


def _one_of(value: Any, choices) -> None:
    _need(isinstance(value, str) and value in choices)


def _text(value: Any, minimum: int, maximum: int) -> None:
    _need(grammar.is_valid_text(value, minimum, maximum))


def _text_or_null(value: Any, maximum: int) -> None:
    if value is not None:
        _text(value, 0, maximum)


def _ts_or_null(value: Any) -> None:
    _need(value is None or is_ts(value))


def _distinct(values: list) -> None:
    _need(len(set(values)) == len(values))


def _ascending(values: list[str]) -> None:
    """Strictly ascending; all callers compare ASCII strings."""
    _need(all(a < b for a, b in zip(values, values[1:])))


def check_origin(value: Any, instance: Callable[[Any], bool] = is_identity) -> None:
    _closed(value, ("project", "instance"))
    _need(grammar.is_valid_project_slug(value["project"]) and instance(value["instance"]))


def check_reference(value: Any, *, allow_v1: bool = False) -> None:
    """A reference of §4.5; the v1 form only where ``allow_v1`` is set."""
    _closed(value, ("origin", "id", "digest"), ("kind", "hints"))
    v1_form = allow_v1 and encoding.is_v1_digest(value["digest"])
    if v1_form:
        check_origin(value["origin"], v1_encoding.is_key_id)
    else:
        _need(is_digest(value["digest"]))
        check_origin(value["origin"])
    _need(grammar.is_valid_id(value["id"]))
    if "kind" in value:
        _need(kinds.is_kind_syntax(value["kind"]))
    if "hints" in value:
        for hint in _array(value["hints"], 0, grammar.MAX_HINTS):
            _need(grammar.is_valid_hint(hint))
            # v1 excludes white space only; here the rest of the URI is U+0021-U+007E.
            _need(all("\x21" <= character <= "\x7e" for character in hint))


def _reference_or_null(value: Any) -> None:
    if value is not None:
        check_reference(value)


def is_v1_reference(reference: dict[str, Any]) -> bool:
    return encoding.is_v1_digest(reference["digest"])


def check_signers(value: Any, minimum: int, maximum: int, *, identity_event: bool) -> None:
    """The shape rules shared by records and manifests (§4.3)."""
    for signer in _array(value, minimum, maximum):
        _closed(signer, ("event", "identity", "key"))
        _need(signer["event"] is None if identity_event else is_digest(signer["event"]))
        _need(is_identity(signer["identity"]) and is_key_id(signer["key"]))
    _ascending([signer["key"] for signer in value])
    if not identity_event:
        _distinct([signer["identity"] for signer in value])


def check_sigs(value: Any) -> None:
    _need(isinstance(value, list))
    for entry in value:
        _closed(entry, ("key", "value"))
        _need(isinstance(entry["key"], str) and isinstance(entry["value"], str))


def match_signatures(signers: list, sigs: list) -> tuple[bytes, ...]:
    """§4.3 rules 3 and 4; returns the decoded signatures."""
    if [entry["key"] for entry in sigs] != [signer["key"] for signer in signers]:
        raise V2Error("E_SIG_MISMATCH")
    decoded = []
    for entry in sigs:
        raw = suites.decode_signature(entry["key"], entry["value"])
        if raw is None:
            raise V2Error("E_SIG_VALUE")
        decoded.append(raw)
    return tuple(decoded)


def require_known_suites(keys) -> None:
    if any(suites.suite_of(key) is None for key in keys):
        raise V2Error("E_SUITE_UNKNOWN")


# ---------------------------------------------------------------------------
# R2: the envelope
# ---------------------------------------------------------------------------


def _check_stage(record: dict[str, Any]) -> None:
    _one_of(record["stage"], STAGES)
    _need(record["kind"] not in REGISTERED or record["stage"] == "accepted")


def _check_actor(record: dict[str, Any]) -> None:
    actor = record["actor"]
    _need(isinstance(actor, dict) and "type" in actor)
    _one_of(actor["type"], CLASSES)
    agent = actor["type"] == "agent" and record["kind"] != IDENTITY
    _closed(actor, ("type", "identity") + (AGENT_ONLY if agent else ()))
    _need(is_identity(actor["identity"]))
    if agent:
        _need(grammar.is_valid_model(actor["model"]))
        key = actor["idempotency_key"]
        _text(key, 1, 256)
        _need(not grammar.has_control_characters(key))
        _need(is_identity(actor["on_behalf_of"]))
        check_reference(actor["grant"])


def _check_refs(record: dict[str, Any]) -> None:
    _need(record["kind"] != IDENTITY)
    seen = set()
    for entry in _array(record["refs"], 0, grammar.MAX_REFS):
        _closed(entry, ("rel", "ref"))
        _one_of(entry["rel"], grammar.RELS)
        check_reference(entry["ref"], allow_v1=True)
        seen.add(canonical.canonicalize(entry))
    _need(len(seen) == len(record["refs"]))


def is_licence(value: Any) -> bool:
    """§4.6: only U+0020, U+0009, U+000A and U+000D separate licence tokens."""
    if not isinstance(value, str):
        return False
    if any(character.isspace() and character not in " \t\n\r" for character in value):
        return False
    return grammar.is_valid_spdx_expression(value)


def _check_labels(record: dict[str, Any]) -> None:
    _need(record["kind"] != IDENTITY)
    labels = record["labels"]
    _closed(labels, (), ("sensitivity", "licence", "consent"))
    if "sensitivity" in labels:
        _one_of(labels["sensitivity"], RANKS)
    if "licence" in labels:
        _need(is_licence(labels["licence"]))
    if "consent" in labels:
        _need(record["kind"] not in REGISTERED)
        check_reference(labels["consent"])


def _check_salt(record: dict[str, Any]) -> None:
    if "salt" in record:
        _need(
            isinstance(record["salt"], str) and suites.decode_exact(record["salt"], 32) is not None
        )
    else:
        _need(sensitivity_rank(record) < RANKS["personal"])


def _check_signers_member(record: dict[str, Any]) -> None:
    event = record["kind"] == IDENTITY
    check_signers(record["signers"], 0, 9 if event else 4, identity_event=event)
    identities = [signer["identity"] for signer in record["signers"]]
    actor = record["actor"]["identity"]
    if event:
        _need(all(identity == actor for identity in identities))
    else:
        _need(not identities or actor in identities)


#: The members in the order of the table of §4.1, with their codes.
_MEMBERS: tuple[tuple[str, str, Callable[[dict[str, Any]], None]], ...] = (
    ("kind", "E_ENV_KIND_SYNTAX", lambda r: _need(kinds.is_kind_syntax(r["kind"]))),
    ("origin", "E_ENV_ORIGIN", lambda r: check_origin(r["origin"])),
    ("id", "E_ENV_ID", lambda r: _need(grammar.is_valid_id(r["id"]))),
    ("stage", "E_ENV_STAGE", _check_stage),
    ("actor", "E_ENV_ACTOR", _check_actor),
    ("recorded_at", "E_ENV_TIME", lambda r: _need(is_ts(r["recorded_at"]))),
    ("occurred_at", "E_ENV_TIME", lambda r: _need(is_ts(r["occurred_at"]))),
    ("refs", "E_ENV_REFS", _check_refs),
    ("labels", "E_ENV_LABELS", _check_labels),
    ("salt", "E_ENV_SALT", _check_salt),
    ("body", "E_ENV_BODY", lambda r: _need(isinstance(r["body"], dict))),
    ("signers", "E_ENV_SIGNERS", _check_signers_member),
    ("sigs", "E_ENV_SIGS", lambda r: check_sigs(r["sigs"])),
)


def sensitivity_rank(record: dict[str, Any]) -> int:
    """The rank of §8.2 of v1, or -1 without a sensitivity."""
    return RANKS.get(record.get("labels", {}).get("sensitivity"), -1)


def _check_placeholder(record: dict[str, Any]) -> None:
    _closed(record, PLACEHOLDER_MEMBERS)
    check_reference(record["attestation"])
    _need(is_digest(record["digest"]) and grammar.is_valid_id(record["id"]))
    check_origin(record["origin"])


def check_envelope(record: dict[str, Any]) -> None:
    """R2."""
    if record.get("format") != encoding.FORMAT:
        raise V2Error("E_ENV_FORMAT")
    if record.get("kind") == ERASED:
        try:
            _check_placeholder(record)
        except _Shape:
            raise V2Error("E_KIND_BODY_SCHEMA") from None
        return
    if any(name not in record for name in REQUIRED):
        raise V2Error("E_ENV_MISSING_FIELD")
    if any(name not in REQUIRED and name not in OPTIONAL for name in record):
        raise V2Error("E_ENV_UNKNOWN_FIELD")
    for name, code, check in _MEMBERS:
        if name in record or name == "salt":
            try:
                check(record)
            except _Shape:
                raise V2Error(code) from None


# ---------------------------------------------------------------------------
# R4: bodies of registered kinds
# ---------------------------------------------------------------------------


def _body_identity(body: dict[str, Any]) -> None:
    _closed(
        body,
        (
            "type", "class", "seq", "epoch", "prev", "keys", "recovery", "recovery_key",
            "reason", "cutoffs", "history_cutoff",
        ),
    )
    _one_of(body["type"], ("inception", "rotation", "recovery", "deactivation"))
    _one_of(body["class"], CLASSES)
    _need(is_integer(body["seq"], 0, 1023) and is_integer(body["epoch"], 0, 1023))
    _need(body["prev"] is None or is_digest(body["prev"]))
    for entry in _array(body["keys"], 0, 16):
        _closed(entry, ("key", "public_key", "purpose", "valid_until"))
        _need(is_key_id(entry["key"]) and isinstance(entry["public_key"], str))
        _one_of(entry["purpose"], ("control", "record", "manifest"))
        _ts_or_null(entry["valid_until"])
    _ascending([entry["key"] for entry in body["keys"]])
    _need(is_key_id(body["recovery"]))
    if body["recovery_key"] is not None:
        _closed(body["recovery_key"], ("key", "public_key"))
        _need(is_key_id(body["recovery_key"]["key"]))
        _need(isinstance(body["recovery_key"]["public_key"], str))
    if body["reason"] is not None:
        _one_of(body["reason"], ("planned", "key-compromise", "algorithm-failure"))
    for entry in _array(body["cutoffs"], 0, 256):
        _closed(entry, ("at", "key", "reason"))
        _need(is_ts(entry["at"]) and is_key_id(entry["key"]))
        _one_of(entry["reason"], ("retired", "compromised"))
    _ascending([entry["key"] for entry in body["cutoffs"]])
    _ts_or_null(body["history_cutoff"])


def _body_grant(body: dict[str, Any]) -> None:
    _need("action" in body)
    _one_of(body["action"], ("grant", "revoke"))
    _closed(body, ("action", body["action"]))
    if body["action"] == "revoke":
        revoke = body["revoke"]
        _closed(revoke, ("grant", "at", "cause", "reason"))
        check_reference(revoke["grant"])
        _need(is_ts(revoke["at"]))
        _one_of(revoke["cause"], ("ended", "compromised"))
        _text_or_null(revoke["reason"], 1024)
        return
    grant = body["grant"]
    _closed(
        grant,
        ("grantee", "kinds", "actions", "scope", "valid_until", "depth", "evidence", "remedy"),
    )
    _closed(grant["grantee"], ("identity", "inception"))
    _need(is_identity(grant["grantee"]["identity"]) and is_digest(grant["grantee"]["inception"]))
    for name in _array(grant["kinds"], 1, 64):
        _need(kinds.is_kind_syntax(name))
    _distinct(grant["kinds"])
    for name in _array(grant["actions"], 1, 6):
        _one_of(name, ACTIONS)
    _distinct(grant["actions"])
    for item in _array(grant["scope"], 1, 32):
        _text(item, 1, 256)
    _distinct(grant["scope"])
    _ts_or_null(grant["valid_until"])
    _need(is_integer(grant["depth"], 0, 7))
    _reference_or_null(grant["evidence"])
    _text_or_null(grant["remedy"], 1024)


def _body_consent(body: dict[str, Any]) -> None:
    _closed(body, ("purpose", "scope", "valid_from", "valid_until", "data_subject", "terms"))
    _text(body["purpose"], 1, 1024)
    for item in _array(body["scope"], 1, 32):
        _text(item, 1, 256)
    _need(is_ts(body["valid_from"]))
    _ts_or_null(body["valid_until"])
    _reference_or_null(body["data_subject"])
    _text_or_null(body["terms"], 65536)


def _body_consent_revoked(body: dict[str, Any]) -> None:
    _closed(body, ("revokes", "at", "reason"))
    check_reference(body["revokes"])
    _need(is_ts(body["at"]))
    _text_or_null(body["reason"], 1024)


def _body_erasure(body: dict[str, Any]) -> None:
    _closed(body, ("erased", "reason", "reason_note", "basis", "executed_at"))
    check_reference(body["erased"])
    _one_of(body["reason"], ERASURE_REASONS)
    _text_or_null(body["reason_note"], 1024)
    _reference_or_null(body["basis"])
    _ts_or_null(body["executed_at"])


def _body_seal(body: dict[str, Any]) -> None:
    _closed(body, ("sealed_format", "form", "digest", "size", "blob"))
    _need(body["sealed_format"] == encoding.V1_FORMAT)
    _one_of(body["form"], ("zip", "tree"))
    _need(is_digest(body["digest"]) and is_integer(body["size"], 0, canonical.MAX_SAFE_INTEGER))
    _need(body["blob"] is None or (body["form"] == "zip" and is_digest(body["blob"])))


_BODIES = {
    IDENTITY: _body_identity,
    GRANT: _body_grant,
    CONSENT: _body_consent,
    CONSENT_REVOKED: _body_consent_revoked,
    ERASURE: _body_erasure,
    SEAL: _body_seal,
}


def _check_event(record: dict[str, Any]) -> None:
    """The rules of a single identity event (§5.3)."""
    body = record["body"]
    keys, recovery_key = body["keys"], body["recovery_key"]
    named = [entry["key"] for entry in keys]
    require_known_suites(
        named
        + [body["recovery"]]
        + ([recovery_key["key"]] if recovery_key is not None else [])
        + [entry["key"] for entry in body["cutoffs"]]
    )
    for entry in keys + ([recovery_key] if recovery_key is not None else []):
        if not suites.public_key_matches(entry["key"], entry["public_key"]):
            raise V2Error("E_KEY_ID")
    try:
        actor = record["actor"]
        _need(record["origin"]["instance"] == actor["identity"] and actor["type"] == body["class"])
        committed = [body["recovery"]] + ([recovery_key["key"]] if recovery_key is not None else [])
        _need(all(suites.suite_name(key) == SLH_DSA and key not in named for key in committed))
        if body["type"] != "deactivation":  # its recovery key ends the log (§5.4)
            _distinct(committed)
        control = [entry for entry in keys if entry["purpose"] == "control"]
        _need(all(entry["valid_until"] is None for entry in control))
        _need(not any(entry["key"] in named for entry in body["cutoffs"]))
        _check_event_row(body, len(control), {suites.suite_name(key) for key in named})
    except _Shape:
        raise V2Error("E_IDENTITY_EVENT") from None


def _check_event_row(body: dict[str, Any], controls: int, key_suites: set[str]) -> None:
    """The row of the event type in the table of §5.3."""
    kind = body["type"]
    if kind == "inception":
        _need(body["prev"] is None and body["seq"] == 0 and body["epoch"] == 0)
        _need(controls == 1 and key_suites == {COMPOSITE})
        _need(not body["cutoffs"])
    else:
        _need(body["prev"] is not None and body["seq"] >= 1)
    if kind == "rotation":
        _need(controls == 1 and len(key_suites) == 1)
    if kind == "deactivation":
        _need(not body["keys"])
        if body["recovery_key"] is not None:
            _need(body["epoch"] >= 1 and body["recovery_key"]["key"] == body["recovery"])
    if kind != "recovery":
        _need(body["reason"] is None and (body["recovery_key"] is None or kind == "deactivation"))
        _need(body["history_cutoff"] is None)
        return
    _need(body["epoch"] >= 1 and controls == 1 and len(key_suites) == 1)
    _need(body["recovery_key"] is not None and body["reason"] is not None)
    if body["reason"] == "algorithm-failure":
        _need(key_suites == {SLH_DSA} and body["history_cutoff"] is not None)
    elif body["reason"] == "planned":
        _need(body["history_cutoff"] is None)


def is_revocation(record: dict[str, Any]) -> bool:
    return record["kind"] == CONSENT_REVOKED or (
        record["kind"] == GRANT and record["body"]["action"] == "revoke"
    )


def _check_kind(record: dict[str, Any]) -> None:
    """R4."""
    kind = record["kind"]
    if kind not in REGISTERED:
        if kind.startswith("weave."):
            raise V2Error("E_KIND_UNREGISTERED")
        return
    try:
        _BODIES[kind](record["body"])
    except _Shape:
        raise V2Error("E_KIND_BODY_SCHEMA") from None
    if kind == IDENTITY:
        _check_event(record)
    if is_revocation(record) and len(record["signers"]) != 1:
        raise V2Error("E_ENV_SIGNERS")


def parse_canonical(data: bytes, limit: int) -> dict[str, Any]:
    """A digested JSON file: canonical file form, an object, within ``limit``."""
    try:
        return canonical.parse_file_bytes(data, max_bytes=limit, require_object=True)
    except WeaveError as error:
        raise V2Error(error.code) from error


def load_record(data: bytes, *, is_target: bool) -> RecordFile:
    """Steps R1-R4 of one file."""
    if len(data) > MAX_RECORD_BYTES:
        return RecordFile(None, error="E_JSON_SIZE", is_target=is_target)
    record = RecordFile(encoding.digest(encoding.FILE, data), is_target=is_target)
    try:
        value = parse_canonical(data, MAX_RECORD_BYTES)
        check_envelope(value)
        record.value = value
        record.digest = encoding.record_digest(value)
        if value["kind"] == ERASED:
            return record
        signers = value["signers"]
        if not signers and value["stage"] == "accepted":
            raise V2Error("E_SIG_REQUIRED")
        require_known_suites(signer["key"] for signer in signers)
        record.signatures = match_signatures(signers, value["sigs"])
        _check_kind(value)
    except V2Error as error:
        record.error = error.code
    return record
