#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Expected ``weave-record/2`` reports, derived from the specification.

This is a model for the vector generator, not a verifier: it is written from
``spec/weave-record-2.md`` and ``spec/error-codes-2.md`` only, it imports no
verifier, and it is used on inputs the generator itself has built.  Three
things are therefore *stated by the case* and not detected here:

* a structural defect of a zip file or a directory (``gate_fault``);
* the work limit of the one case that exceeds it (``gate_fault``);
* the content of a time-stamp receipt and its defect, if any (``facts``).

All other rules are evaluated.

Every case also carries a hand-written outcome (``gen_vectors.py``), and the
generator stops when the model and the hand-written outcome differ.
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from typing import Any

from common import (
    FORMAT,
    MIX,
    PUBLIC_LENGTH,
    QUANTUM,
    SIGNATURE_LENGTH,
    SLH,
    WORK,
    canon,
    digest,
    imprint,
    key_id,
    manifest_digest,
    message,
    ms_to_ts,
    record_digest,
    registry,
    sha384,
    signature_error,
    strip_lf,
    ts_to_ms,
    unb64,
    wcj,
)

VERDICT = registry()
LAYOUT = re.compile(  # 8.1
    r"manifest\.json|signatures/(manifest\.sig\.json|timestamp-[1-9][0-9]*\.tsr)|records/[0-9a-f]{96}\.json"
    r"|blobs/sha384/[0-9a-f]{96}|previous/manifest\.json"
    r"|evidence/[1-9][0-9]*/(manifest\.json|manifest\.sig\.json|timestamp-[1-9][0-9]*\.tsr)"
)
CLASSES = ("human", "organization", "agent", "program", "device")
STAGES = ("proposed", "accepted", "rejected", "withdrawn", "superseded")
STAGE_ACTION = dict(zip(STAGES, ("propose", "accept", "reject", "withdraw", "supersede")))
ACTIONS = tuple(STAGE_ACTION.values()) + ("erase",)
RELS = (
    "derived_from handed_off_to receipt_of executed_as assessed_by compensated_by "
    "migrated_from reshaped_from supersedes correction_of"
).split()
PROPAGATING = ("derived_from", "reshaped_from", "migrated_from", "correction_of")
SENSITIVITY = ("public", "internal", "personal", "local-only")
REASONS = (
    "data-subject-request", "legal", "safety", "mistaken-inclusion", "retention-expired", "other",
)
REGISTERED = (
    "weave.identity", "weave.grant", "weave.consent.granted", "weave.consent.revoked",
    "weave.erasure", "weave.erased", "weave.seal",
)
MAX_RECORD = 1_048_576
MAX_MANIFEST = 33_554_432
MAX_WORK = 200_000


# --- grammars (sections 2, 4 and the referenced v1 sections) ----------------------------------


def match(pattern: str, value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def is_int(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def is_ts(value: Any) -> bool:
    if not match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value):
        return False
    year, month, day = int(value[:4]), int(value[5:7]), int(value[8:10])
    if not 1 <= month <= 12:
        return False
    days = calendar.monthrange(year or 2000, month)[1]
    return 1 <= day <= days and value[11:13] < "24" and value[14:16] < "60" and value[17:19] < "60"


def ts_or_null(value: Any) -> bool:
    return value is None or is_ts(value)


def is_identity(value: Any) -> bool:
    return match(r"weave-id:[0-9a-f]{64}", value)


def is_digest(value: Any) -> bool:
    return match(r"sha384:[0-9a-f]{96}", value)


def is_key_id(value: Any) -> bool:
    return match(r"[a-z][a-z0-9-]{0,63}:[0-9a-f]{96}", value)


def is_kind(value: Any) -> bool:
    return (
        match(r"[a-z][a-z0-9]*(?:[.-][a-z][a-z0-9]*)*", value) and "." in value and len(value) <= 128
    )


def is_id(value: Any) -> bool:
    return text(value, 1, 256) and not re.search("[\0-\x1f\x7f-\x9f]", value) and value.strip(" ") == value


def text(value: Any, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= len(value) <= high


def text_or_null(value: Any, high: int) -> bool:
    return value is None or text(value, 0, high)


def closed(value: Any, required: str, optional: str = "") -> bool:
    if not isinstance(value, dict):
        return False
    need, may = set(required.split()), set(optional.split())
    return need <= set(value) <= need | may


def unique(values: Any, low: int, high: int, rule: Any) -> bool:
    return (
        isinstance(values, list)
        and low <= len(values) <= high
        and all(rule(v) for v in values)
        and len(set(values)) == len(values)
    )


def ascending(values: list[str]) -> bool:
    return all(a.encode() < b.encode() for a, b in zip(values, values[1:]))


def is_project(value: Any) -> bool:
    return match(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", value) and len(value) <= 64


def is_origin(value: Any) -> bool:
    return closed(value, "project instance") and is_project(value["project"]) and is_identity(value["instance"])


def is_hint(value: Any) -> bool:
    return match(r"[A-Za-z][A-Za-z0-9+.-]*:[!-~]+", value) and len(value) <= 2048


def is_ref(value: Any, v1: bool = False) -> bool:
    if not closed(value, "origin id digest", "kind hints") or not is_id(value["id"]):
        return False
    if "kind" in value and not is_kind(value["kind"]):
        return False
    if "hints" in value:
        hints = value["hints"]
        if not isinstance(hints, list) or len(hints) > 8 or not all(is_hint(h) for h in hints):
            return False
    if is_origin(value["origin"]) and is_digest(value["digest"]):
        return True
    origin = value["origin"]
    return (
        v1
        and closed(origin, "project instance")
        and is_project(origin["project"])
        and match(r"ed25519:[0-9a-f]{32}", origin["instance"])
        and match(r"sha256:[0-9a-f]{64}", value["digest"])
    )


def ref_or_null(value: Any) -> bool:
    return value is None or is_ref(value)


def is_licence(value: Any) -> bool:
    """The SPDX expression grammar of v1 section 8.7 with a nesting limit of 16."""
    if not isinstance(value, str) or re.search(r"[^ \t\n\rA-Za-z0-9.+()-]", value):
        return False
    tokens = re.findall(r"[()]|[A-Za-z0-9.+-]+", value)
    position = 0

    def take() -> str:
        nonlocal position
        position += 1
        return tokens[position - 1] if position <= len(tokens) else ""

    def peek() -> str:
        return tokens[position] if position < len(tokens) else ""

    def identifier() -> bool:
        token = take()
        return match(r"[A-Za-z0-9][A-Za-z0-9.+-]*", token) and token not in ("AND", "OR", "WITH")

    def simple(depth: int) -> bool:
        if peek() == "(":
            take()
            return depth < 16 and expression(depth + 1) and take() == ")"
        if not identifier():
            return False
        if peek() == "WITH":
            take()
            return identifier()
        return True

    def expression(depth: int) -> bool:
        if not simple(depth):
            return False
        while peek() in ("AND", "OR"):
            take()
            if not simple(depth):
                return False
        return True

    return expression(0) and position == len(tokens)


# --- one JSON file and one record in isolation (R1 to R4) --------------------------------------


_PARSED: dict[tuple[bytes, int], tuple[Any, str | None]] = {}


def depth(value: Any) -> int:
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return 1 + max((depth(v) for v in inner), default=0)


def load(data: bytes, limit: int, canonical: bool = True) -> tuple[Any, str | None]:
    """(value, None) or (None, code).  Generator inputs have one JSON defect at a time."""
    key = (data, limit)
    if key not in _PARSED:
        try:
            value = wcj.parse_strict(data, max_bytes=limit, require_canonical=canonical)
            if depth(value) > 32:
                _PARSED[key] = (None, "E_JSON_SIZE")
            elif not isinstance(value, dict):
                _PARSED[key] = (None, "E_JSON_INVALID")
            else:
                _PARSED[key] = (value, None)
        except wcj.WcjError as exc:
            _PARSED[key] = (None, exc.code)
    return _PARSED[key]


def check_actor(actor: Any, kind: str) -> bool:
    agent = isinstance(actor, dict) and actor.get("type") == "agent" and kind != "weave.identity"
    extra = " model idempotency_key on_behalf_of grant" if agent else ""
    if not closed(actor, "type identity" + extra):
        return False
    if actor["type"] not in CLASSES or not is_identity(actor["identity"]):
        return False
    if not agent:
        return True
    part = r"[A-Za-z0-9][A-Za-z0-9._-]*"
    return (
        match(part + "/" + part + "@[A-Za-z0-9][A-Za-z0-9._+-]*", actor["model"])
        and len(actor["model"]) <= 256
        and text(actor["idempotency_key"], 1, 256)
        and not re.search("[\0-\x1f\x7f-\x9f]", actor["idempotency_key"])
        and is_identity(actor["on_behalf_of"])
        and is_ref(actor["grant"])
    )


def check_refs(refs: Any, kind: str) -> bool:
    if kind == "weave.identity" or not isinstance(refs, list) or len(refs) > 256:
        return False
    for entry in refs:
        if not closed(entry, "rel ref") or entry["rel"] not in RELS or not is_ref(entry["ref"], v1=True):
            return False
    return len({canon(entry) for entry in refs}) == len(refs)


def check_labels(labels: Any, kind: str) -> bool:
    if kind == "weave.identity" or not closed(labels, "", "sensitivity licence consent"):
        return False
    if "sensitivity" in labels and labels["sensitivity"] not in SENSITIVITY:
        return False
    if "licence" in labels and not is_licence(labels["licence"]):
        return False
    return "consent" not in labels or (kind not in REGISTERED and is_ref(labels["consent"]))


def check_signers(signers: Any, limit: int, own: str | None, identity_event: bool) -> bool:
    if not isinstance(signers, list) or len(signers) > limit:
        return False
    for entry in signers:
        if not closed(entry, "event identity key") or not is_key_id(entry["key"]):
            return False
        if identity_event:
            if entry["event"] is not None or entry["identity"] != own:
                return False
        elif not is_digest(entry["event"]) or not is_identity(entry["identity"]):
            return False
    if not ascending([entry["key"] for entry in signers]):
        return False
    if identity_event:
        return True
    names = [entry["identity"] for entry in signers]
    return len(set(names)) == len(names) and (own is None or not names or own in names)


def check_sigs(sigs: Any) -> bool:
    return isinstance(sigs, list) and all(
        closed(s, "key value") and isinstance(s["key"], str) and isinstance(s["value"], str) for s in sigs
    )


def check_envelope(r: dict[str, Any]) -> str | None:
    """R2."""
    if r.get("format") != FORMAT:
        return "E_ENV_FORMAT"
    if r.get("kind") == "weave.erased":
        good = (
            closed(r, "attestation digest format id kind origin")
            and is_origin(r["origin"])
            and is_id(r["id"])
            and is_digest(r["digest"])
            and is_ref(r["attestation"])
        )
        return None if good else "E_KIND_BODY_SCHEMA"
    required = "kind origin id stage actor recorded_at body signers sigs".split()
    if any(name not in r for name in required):
        return "E_ENV_MISSING_FIELD"
    if set(r) - set(required) - {"format", "occurred_at", "refs", "labels", "salt"}:
        return "E_ENV_UNKNOWN_FIELD"
    kind = r["kind"]
    if not is_kind(kind):
        return "E_ENV_KIND_SYNTAX"
    if not is_origin(r["origin"]):
        return "E_ENV_ORIGIN"
    if not is_id(r["id"]):
        return "E_ENV_ID"
    if r["stage"] not in STAGES or (kind in REGISTERED and r["stage"] != "accepted"):
        return "E_ENV_STAGE"
    if not check_actor(r["actor"], kind):
        return "E_ENV_ACTOR"
    if not is_ts(r["recorded_at"]) or ("occurred_at" in r and not is_ts(r["occurred_at"])):
        return "E_ENV_TIME"
    if "refs" in r and not check_refs(r["refs"], kind):
        return "E_ENV_REFS"
    if "labels" in r and not check_labels(r["labels"], kind):
        return "E_ENV_LABELS"
    if "salt" in r:
        salt = unb64(r["salt"]) if isinstance(r["salt"], str) else None
        if salt is None or len(salt) != 32:
            return "E_ENV_SALT"
    elif r.get("labels", {}).get("sensitivity") in ("personal", "local-only"):
        return "E_ENV_SALT"
    if not isinstance(r["body"], dict):
        return "E_ENV_BODY"
    event = kind == "weave.identity"
    if not check_signers(r["signers"], 9 if event else 4, r["actor"]["identity"], event):
        return "E_ENV_SIGNERS"
    return None if check_sigs(r["sigs"]) else "E_ENV_SIGS"


def check_sig_values(signers: list[Any], sigs: list[Any]) -> str | None:
    """Rules 3 and 4 of section 4.3."""
    if [s["key"] for s in sigs] != [s["key"] for s in signers]:
        return "E_SIG_MISMATCH"
    for entry in sigs:
        value = unb64(entry["value"])
        if value is None or len(value) != SIGNATURE_LENGTH[suite(entry["key"])]:
            return "E_SIG_VALUE"
    return None


def suite(key: str) -> str:
    return key.split(":")[0]


def check_grant_body(body: dict[str, Any]) -> bool:
    if closed(body, "action grant") and body["action"] == "grant":
        g = body["grant"]
        return (
            closed(g, "grantee kinds actions scope valid_until depth evidence remedy")
            and closed(g["grantee"], "identity inception")
            and is_identity(g["grantee"]["identity"])
            and is_digest(g["grantee"]["inception"])
            and unique(g["kinds"], 1, 64, is_kind)
            and unique(g["actions"], 1, 6, lambda a: a in ACTIONS)
            and unique(g["scope"], 1, 32, lambda s: text(s, 1, 256))
            and ts_or_null(g["valid_until"])
            and is_int(g["depth"], 0, 7)
            and ref_or_null(g["evidence"])
            and text_or_null(g["remedy"], 1024)
        )
    if closed(body, "action revoke") and body["action"] == "revoke":
        v = body["revoke"]
        return (
            closed(v, "grant at cause reason")
            and v["cause"] in ("ended", "compromised")
            and is_ref(v["grant"])
            and is_ts(v["at"])
            and text_or_null(v["reason"], 1024)
        )
    return False


def check_body(kind: str, b: dict[str, Any]) -> bool:
    if kind == "weave.grant":
        return check_grant_body(b)
    if kind == "weave.consent.granted":
        return (
            closed(b, "purpose scope valid_from valid_until data_subject terms")
            and text(b["purpose"], 1, 1024)
            and isinstance(b["scope"], list)
            and 1 <= len(b["scope"]) <= 32
            and all(text(s, 1, 256) for s in b["scope"])
            and is_ts(b["valid_from"])
            and ts_or_null(b["valid_until"])
            and ref_or_null(b["data_subject"])
            and text_or_null(b["terms"], 65536)
        )
    if kind == "weave.consent.revoked":
        return (
            closed(b, "revokes at reason")
            and is_ref(b["revokes"])
            and is_ts(b["at"])
            and text_or_null(b["reason"], 1024)
        )
    if kind == "weave.erasure":
        return (
            closed(b, "erased reason reason_note basis executed_at")
            and is_ref(b["erased"])
            and b["reason"] in REASONS
            and text_or_null(b["reason_note"], 1024)
            and ref_or_null(b["basis"])
            and ts_or_null(b["executed_at"])
        )
    if kind == "weave.seal":
        return (
            closed(b, "sealed_format form digest size blob")
            and b["sealed_format"] == "weave-record/1"
            and b["form"] in ("zip", "tree")
            and is_digest(b["digest"])
            and is_int(b["size"], 0, 2**53 - 1)
            and (b["blob"] is None or (b["form"] == "zip" and is_digest(b["blob"])))
        )
    if kind == "weave.identity":
        return (
            closed(b, "type class seq epoch prev keys recovery recovery_key reason cutoffs history_cutoff")
            and b["type"] in ("inception", "rotation", "recovery", "deactivation")
            and b["class"] in CLASSES
            and is_int(b["seq"], 0, 1023)
            and is_int(b["epoch"], 0, 1023)
            and (b["prev"] is None or is_digest(b["prev"]))
            and isinstance(b["keys"], list)
            and len(b["keys"]) <= 16
            and all(
                closed(k, "key public_key purpose valid_until")
                and is_key_id(k["key"])
                and isinstance(k["public_key"], str)
                and k["purpose"] in ("control", "record", "manifest")
                and ts_or_null(k["valid_until"])
                for k in b["keys"]
            )
            and ascending([k["key"] for k in b["keys"]])
            and is_key_id(b["recovery"])
            and (
                b["recovery_key"] is None
                or (
                    closed(b["recovery_key"], "key public_key")
                    and is_key_id(b["recovery_key"]["key"])
                    and isinstance(b["recovery_key"]["public_key"], str)
                )
            )
            and b["reason"] in ("planned", "key-compromise", "algorithm-failure", None)
            and isinstance(b["cutoffs"], list)
            and len(b["cutoffs"]) <= 256
            and all(
                closed(c, "at key reason")
                and is_ts(c["at"])
                and is_key_id(c["key"])
                and c["reason"] in ("retired", "compromised")
                for c in b["cutoffs"]
            )
            and ascending([c["key"] for c in b["cutoffs"]])
            and ts_or_null(b["history_cutoff"])
        )
    raise AssertionError(kind)


def check_event(r: dict[str, Any]) -> str | None:
    """Section 5.3."""
    b = r["body"]
    carried = b["keys"] + ([b["recovery_key"]] if b["recovery_key"] else [])
    names = [k["key"] for k in carried] + [b["recovery"]] + [c["key"] for c in b["cutoffs"]]
    if any(suite(n) not in PUBLIC_LENGTH for n in names):
        return "E_SUITE_UNKNOWN"
    for k in carried:
        public = unb64(k["public_key"])
        if public is None or len(public) != PUBLIC_LENGTH[suite(k["key"])]:
            return "E_KEY_ID"
        if key_id(suite(k["key"]), public) != k["key"]:
            return "E_KEY_ID"
    keys = [k["key"] for k in b["keys"]]
    reserve = [b["recovery"]] + ([b["recovery_key"]["key"]] if b["recovery_key"] else [])
    suites = {suite(k) for k in keys}
    control = [k for k in b["keys"] if k["purpose"] == "control"]
    good = (
        r["origin"]["instance"] == r["actor"]["identity"]
        and r["actor"]["type"] == b["class"]
        and all(suite(k) == SLH and k not in keys for k in reserve)
        and (b["type"] == "deactivation" or len(set(reserve)) == len(reserve))
        and all(k["valid_until"] is None for k in control)
        and not {c["key"] for c in b["cutoffs"]} & set(keys)
    )
    kind = b["type"]
    if kind == "inception":
        good = good and (
            b["prev"] is None and (b["seq"], b["epoch"]) == (0, 0) and suites == {MIX}
            and not b["cutoffs"]
        )
    else:
        good = good and b["prev"] is not None and b["seq"] >= 1
    good = good and len(control) == (0 if kind == "deactivation" else 1)
    if kind == "deactivation":
        good = good and not keys
    else:
        good = good and len(suites) == 1
    if kind == "recovery":
        good = good and b["epoch"] >= 1 and b["recovery_key"] is not None and b["reason"] is not None
        if b["reason"] == "algorithm-failure":
            good = good and suites == {SLH} and b["history_cutoff"] is not None
        if b["reason"] == "planned":
            good = good and b["history_cutoff"] is None
    else:
        good = good and b["reason"] is None and b["history_cutoff"] is None
        if kind == "deactivation" and b["recovery_key"]:
            good = good and b["epoch"] >= 1 and b["recovery_key"]["key"] == b["recovery"]
        else:
            good = good and b["recovery_key"] is None
    return None if good else "E_IDENTITY_EVENT"


def isolated(r: dict[str, Any]) -> tuple[bool, str | None]:
    """R2 to R4: (R2 passed, first code)."""
    code = check_envelope(r)
    if code or r["kind"] == "weave.erased":
        return code is None, code
    if not r["signers"] and r["stage"] == "accepted":
        return True, "E_SIG_REQUIRED"
    if any(suite(s["key"]) not in PUBLIC_LENGTH for s in r["signers"]):
        return True, "E_SUITE_UNKNOWN"
    code = check_sig_values(r["signers"], r["sigs"])
    if code:
        return True, code
    kind = r["kind"]
    if kind not in REGISTERED:
        return True, "E_KIND_UNREGISTERED" if kind.startswith("weave.") else None
    if not check_body(kind, r["body"]):
        return True, "E_KIND_BODY_SCHEMA"
    if kind == "weave.identity":
        return True, check_event(r)
    if (kind == "weave.consent.revoked" or r["body"].get("action") == "revoke") and len(r["signers"]) != 1:
        return True, "E_ENV_SIGNERS"
    return True, None


# --- the model -------------------------------------------------------------------------------


@dataclass
class Item:
    """One record file."""

    raw: bytes
    own: bool
    value: dict[str, Any] | None = None
    readable: bool = False  # R1 and R2 passed
    error: str | None = None  # R1 to R5
    digest: str | None = None
    file_digest: str | None = None
    bound: tuple[int, str] | None = None  # (upper bound in ms, evidence status)

    @property
    def kind(self) -> str:
        return self.value["kind"]


@dataclass
class Receipt:
    set: int
    index: int
    hash: str
    state: str = "invalid"
    algorithm: str | None = None
    gen_time: int | None = None
    quantum: str | None = None
    upper: int = 0
    status: str | None = None


def worst(codes: list[str | None]) -> str | None:
    """The signature rule of section 11.4."""
    for verdict in ("invalid", "unverifiable"):
        for code in codes:
            if code and VERDICT[code] == verdict:
                return code
    return None


class Model:
    def __init__(
        self,
        target: str,
        data: bytes | None,
        files: dict[str, bytes] | None,
        policy: dict[str, Any],
        context: dict[str, bytes],
        facts: dict[bytes, dict[str, Any]],
        gate_fault: str | None = None,
    ) -> None:
        self.target, self.data, self.files = target, data, files
        self.policy, self.facts, self.gate_fault = policy, facts, gate_fault
        self.now = ts_to_ms(policy["evaluation_time"])
        self.anchors = {a["identity"]: a for a in policy["anchors"]}
        self.manifest: dict[str, Any] | None = None
        self.attestation: dict[str, Any] | None = None
        self.receipts: list[Receipt] = []
        self.own: list[Item] = []
        self.coverage: dict[str, tuple[int, str]] = {}
        self.own_bound: tuple[int, str] | None = None
        self.authenticated = False
        self.memo: dict[Any, Any] = {}
        self.identities: dict[tuple[str, str], dict[str, Any]] = {}
        # Section 11.1: only files of the directory itself whose name ends in .json are read.
        read = [raw for name, raw in context.items() if name.endswith(".json") and "/" not in name]
        self.outside = [self.item(raw, False) for raw in dict.fromkeys(read)]
        for item in self.outside:
            if item.error:
                raise SystemExit("context file is a usage error: " + item.error)

    # -- small helpers

    def item(self, raw: bytes, own: bool) -> Item:
        result = Item(raw, own)
        if len(raw) <= MAX_RECORD:
            result.file_digest = digest("file", raw)
        result.value, result.error = load(raw, MAX_RECORD)
        if result.error is None:
            result.readable, result.error = isolated(result.value)
            if result.readable:
                result.digest = record_digest(result.value)
        return result

    def past(self, cutoff: str | None, bound: tuple[int, str] | None) -> bool:
        """not pass(C) of section 5.8."""
        if cutoff is None:
            return False
        limit = ts_to_ms(cutoff)
        return self.now >= limit and not (bound is not None and bound[0] <= limit)

    # -- context and lookups (4.8)

    def build_context(self) -> None:
        self.by_digest: dict[str, list[Item]] = {}
        seen: set[bytes] = set()
        for item in self.own + self.outside:
            item.bound = self.coverage.get(item.file_digest or "")
            if item.error is None and item.raw not in seen:
                seen.add(item.raw)
                self.by_digest.setdefault(item.digest, []).append(item)

    def lookup(self, name: str | None) -> Item | None:
        copies = self.by_digest.get(name or "", [])
        if len(copies) <= 1:
            return copies[0] if copies else None
        if ("copy", name) not in self.memo:

            def rank(item: Item) -> tuple[Any, ...]:
                r = item.value
                signers = r.get("signers", [])
                if item.kind == "weave.identity":
                    good = self.event_error(item) is None
                else:
                    good = all(e is None for e in self.s1(item))
                late = item.bound is None
                return (
                    not good,
                    not (not signers and item.own),
                    late,
                    0 if late else item.bound[0],
                    item.file_digest,
                )

            self.memo["copy", name] = min(copies, key=rank)
        return self.memo["copy", name]

    def all_records(self) -> list[Item]:
        return [self.lookup(name) for name in self.by_digest]

    # -- identity events (5.3, 5.4, I1 to I3)

    def event(self, name: str | None, identity: str) -> Item | None:
        found = self.lookup(name) if name and len(self.by_digest.get(name, [])) else None
        if found and found.kind == "weave.identity" and found.value["actor"]["identity"] == identity:
            return found
        return None

    def content(self, name: str | None, identity: str) -> dict[str, Any] | None:
        """Content of an event; independent of the choice of a copy."""
        for item in self.by_digest.get(name or "", []):
            if item.kind == "weave.identity" and item.value["actor"]["identity"] == identity:
                return item.value["body"]
        return None

    def ancestors(self, body: dict[str, Any], identity: str) -> list[dict[str, Any]] | None:
        out = []
        while body["prev"] is not None:
            body = self.content(body["prev"], identity)
            if body is None:
                return None
            out.append(body)
        return out

    def event_codes(self, item: Item) -> tuple[str | None, list[str | None]]:
        """(failure of I1 or I2, outcome of I3 for each entry)."""
        key = ("event", item.raw)
        if key not in self.memo:
            self.memo[key] = self._event_codes(item)
        return self.memo[key]

    def _event_codes(self, item: Item) -> tuple[str | None, list[str | None]]:
        r, b = item.value, item.value["body"]
        entries = r["signers"]
        nothing: list[str | None] = [None] * len(entries)
        line = self.ancestors(b, r["actor"]["identity"])
        if line is None:
            return "E_IDENTITY_LOG", nothing
        new = {k["key"]: k for k in b["keys"]}
        publics = {k["key"]: k["public_key"] for k in b["keys"]}
        if b["type"] == "inception":
            need = set(new)
        else:
            p = line[0]
            old = {k["key"]: k for k in p["keys"]}
            occurs = set()
            for a in line:
                occurs |= {k["key"] for k in a["keys"]} | {a["recovery"]}
                occurs |= {a["recovery_key"]["key"]} if a["recovery_key"] else set()
            authority = [k["key"] for k in p["keys"] if k["purpose"] == "control"]
            ordinary = {k["key"] for a in line for k in a["keys"] if k["purpose"] != "control"}
            good = b["seq"] == p["seq"] + 1 and b["class"] == p["class"] and p["type"] != "deactivation"
            good = good and {c["key"] for c in b["cutoffs"]} <= ordinary
            if b["type"] == "recovery":
                rk = b["recovery_key"]
                good = good and b["epoch"] == p["epoch"] + 1 and rk["key"] == p["recovery"]
                good = good and not ({b["recovery"]} | set(new)) & occurs
                if {suite(k) for k in new} == {SLH} and b["reason"] != "algorithm-failure":
                    good = good and suite(authority[0]) == SLH
                if b["reason"] == "key-compromise" and b["history_cutoff"] is None:
                    online = {k for k in old if old[k]["purpose"] != "control"}
                    good = good and not online - {c["key"] for c in b["cutoffs"]}
                publics[rk["key"]] = rk["public_key"]
                need = {rk["key"]} | set(new)
            else:
                good = good and b["recovery"] == p["recovery"]
                good = good and b["epoch"] - p["epoch"] == (1 if b["recovery_key"] else 0)
                if b["type"] == "rotation":
                    good = good and bool(authority) and all(suite(k) == suite(authority[0]) for k in new)
                    good = good and all(old[k] == new[k] if k in old else k not in occurs for k in new)
                    need = set(authority) | (set(new) - set(old))
                else:
                    last = {k for k in old if old[k]["purpose"] != "control"}
                    good = good and last <= {c["key"] for c in b["cutoffs"]}
                    if b["recovery_key"]:
                        authority = []
                        publics[p["recovery"]] = b["recovery_key"]["public_key"]
                    need = set(authority) or {p["recovery"]}
                publics.update({k: old[k]["public_key"] for k in authority})
            if not good:
                return "E_IDENTITY_SUCCESSION", nothing
        if {e["key"] for e in entries} != need:
            return "E_IDENTITY_AUTH", nothing
        codes = []
        for entry, sig in zip(entries, r["sigs"]):
            msg = message("identity-event", entry["identity"], None, entry["key"], item.digest)
            codes.append(
                signature_error(suite(entry["key"]), unb64(publics[entry["key"]]), msg, unb64(sig["value"]))
            )
        return None, codes

    def event_error(self, item: Item) -> str | None:
        common, codes = self.event_codes(item)
        return common or worst(codes)

    # -- logs (5.6 to 5.8)

    def log(self, identity: str, root: str | None, source: str | None) -> dict[str, Any]:
        key = ("log", identity, root, source)
        if key not in self.memo:
            self.memo[key] = self._log(identity, root, source)
        return self.memo[key]

    def _log(self, identity: str, root: str | None, source: str | None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "identity": identity, "root": root, "source": source, "error": None, "head": None,
            "seq": None, "epoch": None, "pinned": False, "conflict": False, "tree": {}, "path": [],
        }
        if root is None:
            return out | {"error": "E_IDENTITY_UNTRUSTED"}
        tree: dict[str, dict[str, Any]] = {}
        start = self.event(root, identity)
        if start and start.value["body"]["type"] == "inception" and self.event_error(start) is None:
            tree[root] = start.value["body"]
            grown = True
            while grown:
                grown = False
                for name in self.by_digest:
                    item = self.event(name, identity)
                    if item and name not in tree and item.value["body"]["prev"] in tree:
                        if self.event_error(item) is None:
                            tree[name] = item.value["body"]
                            grown = True
        out["tree"] = tree
        if not tree:
            return out | {"error": "E_IDENTITY_LOG"}
        pin = self.anchors[identity]["head"] if source == "policy" else None
        if pin is not None and pin not in tree:
            return out | {"error": "E_IDENTITY_PIN"}
        toward = set(self.back(tree, pin)) if pin else set()

        def children(names: set[str], recovery: bool) -> list[str]:
            return [
                n for n, b in tree.items() if b["prev"] in names and (b["recovery_key"] is not None) == recovery
            ]

        path, conflict, fork = [root], False, False
        while True:
            here = path[-1]
            area, todo = {here}, [here]
            while todo:
                for n in children({todo.pop()}, False):
                    area.add(n)
                    todo.append(n)
            options = children(area, True)
            chosen = [q for q in options if q in toward]
            if chosen and len(options) > 1:
                conflict, options = True, chosen
            if len(options) == 1:
                step = self.back(tree, options[0])
                path += step[step.index(here) + 1:]
                continue
            if not options:
                options = children({here}, False)
                chosen = [n for n in options if n in toward]
                if chosen and len(options) > 1:
                    conflict, options = True, chosen
                if len(options) == 1:
                    path.append(options[0])
                    continue
            fork = bool(options)
            break
        out["path"] = path
        if fork or (pin and pin not in path):
            return out | {"error": "E_IDENTITY_FORK"}
        settled = {root} | toward
        for name in path:
            if tree[name]["recovery_key"]:
                settled |= set(self.back(tree, name)) - {name}
        for name in path:
            if name in settled:
                continue
            b = tree[name]
            before = tree[b["prev"]]
            by = (
                b["recovery_key"]["key"]
                if b["recovery_key"]
                else next(k["key"] for k in before["keys"] if k["purpose"] == "control")
            )
            if self.suite_test(suite(by), self.lookup(name).bound):
                return out | {"error": "E_IDENTITY_POLICY"}
        head = tree[path[-1]]
        return out | {
            "head": path[-1], "seq": head["seq"], "epoch": head["epoch"],
            "pinned": pin == path[-1], "conflict": conflict,
        }

    @staticmethod
    def back(tree: dict[str, dict[str, Any]], name: str) -> list[str]:
        """The chain from the root to ``name``, both included."""
        out = [name]
        while tree[out[-1]]["prev"] is not None:
            out.append(tree[out[-1]]["prev"])
        return out[::-1]

    def suite_test(self, name: str, bound: tuple[int, str] | None) -> str | None:
        state = self.policy["suites"][name]
        if state["state"] == "prohibited":
            return "E_SUITE_PROHIBITED"
        return "E_SUITE_CUTOFF" if self.past(state["cutoff"], bound) else None

    def key_cutoff(self, log: dict[str, Any], key: str, skip_retired: bool = False) -> str | None:
        tree, path = log["tree"], log["path"]
        found = []
        for i, name in enumerate(path):
            b = tree[name]
            for c in b["cutoffs"]:
                if c["key"] == key and not (skip_retired and c["reason"] == "retired"):
                    found.append(c["at"])
            earlier = any(key == k["key"] for a in path[:i] for k in tree[a]["keys"])
            if b["history_cutoff"] and earlier:
                if b["reason"] != "algorithm-failure" or suite(key) == MIX:
                    found.append(b["history_cutoff"])
        return min(found) if found else None

    # -- signatures of records and manifests (S1 to S3)

    def s1(self, item: Item) -> list[str | None]:
        r = item.value
        if "signers" not in r:
            return []
        return [
            self.s1_entry(e, s["value"], "record", item.digest) for e, s in zip(r["signers"], r["sigs"])
        ]

    def s1_entry(self, entry: dict[str, Any], value: str, purpose: str, target: str) -> str | None:
        if not self.by_digest.get(entry["event"]):
            return "E_KEY_UNKNOWN"
        body = self.content(entry["event"], entry["identity"])
        key = next(
            (k for k in (body or {"keys": []})["keys"] if k["key"] == entry["key"] and k["purpose"] == purpose),
            None,
        )
        if key is None:
            return "E_SIGNER_KEY"
        msg = message(purpose, entry["identity"], entry["event"], entry["key"], target)
        return signature_error(suite(entry["key"]), unb64(key["public_key"]), msg, unb64(value))

    def root(self, entry: dict[str, Any], record: Item | None) -> tuple[str | None, str | None]:
        """(root, source) of section 5.6 for one signer entry."""
        name = entry["identity"]
        if name in self.anchors:
            return self.anchors[name]["inception"], "policy"
        if record is None:
            return None, None
        if record.kind == "weave.identity":
            body = record.value["body"]
            line = self.ancestors(body, name)
            if line is None:
                return None, None
            if line:
                first = body
                while first["prev"] is not None:
                    start, first = first["prev"], self.content(first["prev"], name)
            else:
                start, first = record.digest, body
            for grant in self.all_records():
                if grant.kind == "weave.grant" and grant.value["body"]["action"] == "grant":
                    if grant.value["body"]["grant"]["grantee"] == {"identity": name, "inception": start}:
                        if self.verdict(grant) == "valid":
                            return start, "grant"
            return None, None
        reference = self.authorising(record)
        if name == record.value["actor"]["identity"] and reference:
            if self.dependency(reference, "weave.grant", "grant") is None:
                grantee = self.lookup(reference["digest"]).value["body"]["grant"]["grantee"]
                if grantee["identity"] == name:
                    return grantee["inception"], "grant"
        return None, None

    def signature(
        self, entry: dict[str, Any], s1: str | None, record: Item | None, bound: tuple[int, str] | None
    ) -> dict[str, Any]:
        """S1 to S3 of one entry of a record or manifest, as section 12.5 reports it."""
        log = self.log(entry["identity"], *self.root(entry, record))
        event, key = entry["event"], entry["key"]
        s2 = log["error"]
        if s2 is None and event not in log["path"]:
            s2 = "E_IDENTITY_SUPERSEDED" if event in log["tree"] else "E_IDENTITY_LOG"
        s3 = state = cutoff = None
        if s1 is None and s2 is None:
            cutoff = self.key_cutoff(log, key)
            head = log["tree"][log["head"]]["keys"]
            state = "current" if any(k["key"] == key for k in head) else "retired"
            until = next(k for k in log["tree"][event]["keys"] if k["key"] == key)["valid_until"]
            s3 = self.suite_test(suite(key), bound)
            if s3 is None and self.past(cutoff, bound):
                s3 = "E_KEY_CUTOFF"
            if s3 is None and self.past(until, bound):
                s3 = "E_KEY_EXPIRED"
        return {"s": (s1, s2, s3), "log": log, "key_state": state, "cutoff": cutoff, "entry": entry}

    def signatures(self, item: Item) -> list[dict[str, Any]]:
        key = ("sigs", item.raw)
        if key not in self.memo:
            entries = item.value.get("signers", [])
            if item.kind == "weave.identity":
                self.memo[key] = self.event_signatures(item)
            else:
                self.memo[key] = [
                    self.signature(e, code, item, item.bound) for e, code in zip(entries, self.s1(item))
                ]
        return self.memo[key]

    def event_signatures(self, item: Item) -> list[dict[str, Any]]:
        common, codes = self.event_codes(item)
        out = []
        for entry, code in zip(item.value["signers"], codes):
            log = self.log(entry["identity"], *self.root(entry, item))
            last = log["error"]
            if last is None and item.digest not in log["tree"]:
                last = "E_IDENTITY_LOG"
            out.append(
                {"s": (common, code, last), "log": log, "key_state": None, "cutoff": None, "entry": entry}
            )
        return out

    # -- dependencies, grants, consent (7)

    def dependency(self, ref: dict[str, Any], kind: str, action: str | None = None) -> str | None:
        found = self.lookup(ref["digest"])
        if found is None:
            return "E_DEP_MISSING"
        r = found.value
        if (r["origin"], r["id"]) != (ref["origin"], ref["id"]) or r["kind"] != kind:
            return "E_DEP_MISMATCH"
        if ref.get("kind", kind) != kind or (action and r["body"]["action"] != action):
            return "E_DEP_MISMATCH"
        return None if self.verdict(found) == "valid" else "E_DEP_NOT_VALID"

    @staticmethod
    def authorising(item: Item) -> dict[str, Any] | None:
        if item.kind in ("weave.identity", "weave.erased"):
            return None
        actor = item.value["actor"]
        if actor["type"] == "agent":
            return actor["grant"]
        if item.kind == "weave.erasure" and actor["type"] in ("program", "device"):
            return item.value["body"]["basis"]
        return None

    def chain(self, item: Item) -> list[Item]:
        """The grants from the authorising grant of a record to the root grant."""
        out = []
        ref = self.authorising(item)
        while ref:
            out.append(self.lookup(ref["digest"]))
            ref = self.authorising(out[-1])
        return out

    def disowned_or_unproved(self, item: Item) -> bool:
        """True if a revocation does not count (7.3)."""
        if self.verdict(item) == "invalid":
            return True
        sig = self.signatures(item)[0]
        if sig["s"][0] or sig["s"][1]:
            return True
        cutoff = self.key_cutoff(sig["log"], sig["entry"]["key"], skip_retired=True)
        if self.past(cutoff, item.bound):
            return True
        if item.kind == "weave.grant" and item.value["actor"]["type"] == "agent":
            under = self.lookup(item.value["actor"]["grant"]["digest"])
            for other in self.grant_revocations(under) if under else ():
                terms = other.value["body"]["revoke"]
                if terms["cause"] == "compromised" and self.past(terms["at"], item.bound):
                    if not self.disowned_or_unproved(other):
                        return True
        return False

    def grant_revocations(self, grant: Item) -> list[Item]:
        out = []
        for item in self.all_records():
            if item.kind != "weave.grant" or item.value["body"]["action"] != "revoke":
                continue
            if item.value["body"]["revoke"]["grant"]["digest"] == grant.digest:
                if self.may_revoke(item, grant):
                    out.append(item)
        return out

    @staticmethod
    def may_revoke(item: Item, grant: Item) -> bool:
        mine, theirs = item.value["actor"], grant.value["actor"]
        if (mine["identity"], mine["type"]) != (theirs["identity"], theirs["type"]):
            return False
        return mine["type"] != "agent" or mine["grant"]["digest"] == theirs["grant"]["digest"]

    def consent_revocations(self, name: str) -> list[Item]:
        consent = self.lookup(name)
        out = []
        for item in self.all_records():
            if item.kind == "weave.consent.revoked" and item.value["body"]["revokes"]["digest"] == name:
                if consent is None or item.value["actor"]["identity"] == consent.value["actor"]["identity"]:
                    out.append(item)
        return out

    def authorise(self, item: Item) -> str | None:
        r = item.value
        ref = self.authorising(item)
        if ref is None:
            return None
        code = self.dependency(ref, "weave.grant", "grant")
        if code:
            return code
        g = self.lookup(ref["digest"]).value["body"]["grant"]
        name = r["actor"]["identity"]
        if g["grantee"]["identity"] != name:
            return "E_GRANT_GRANTEE"
        if name in self.anchors and self.anchors[name]["inception"] != g["grantee"]["inception"]:
            return "E_GRANT_GRANTEE"
        agent = r["actor"]["type"] == "agent"
        if r["kind"] == "weave.grant" and r["body"]["action"] == "grant":
            mine = r["body"]["grant"]
            within = g["depth"] >= 1 and mine["depth"] < g["depth"]
            for part in ("kinds", "actions", "scope"):
                within = within and set(mine[part]) <= set(g[part])
            if g["valid_until"] is not None:
                within = within and mine["valid_until"] is not None and mine["valid_until"] <= g["valid_until"]
            if not within:
                return "E_GRANT_EXCEEDS"
        elif r["kind"] != "weave.grant":
            need = {STAGE_ACTION[r["stage"]]} if agent else set()
            if r["kind"] == "weave.erasure":
                need.add("erase")
            if r["kind"] not in g["kinds"] or not need <= set(g["actions"]):
                return "E_GRANT_SCOPE"
        chain = self.chain(item)
        if agent and r["actor"]["on_behalf_of"] != chain[-1].value["actor"]["identity"]:
            return "E_GRANT_PRINCIPAL"
        for grant in chain:
            for revocation in self.grant_revocations(grant):
                if self.past(revocation.value["body"]["revoke"]["at"], item.bound):
                    if not self.disowned_or_unproved(revocation):
                        return "E_GRANT_REVOKED"
        for grant in chain:
            if self.past(grant.value["body"]["grant"]["valid_until"], item.bound):
                return "E_GRANT_EXPIRED"
        return None

    # -- one record (11.4)

    def verdict(self, item: Item) -> str:
        code = self.error(item)
        if code:
            return VERDICT[code]
        return "erased" if item.kind == "weave.erased" else "valid"

    def error(self, item: Item) -> str | None:
        key = ("error", item.raw, item.own)
        if key not in self.memo:
            self.memo[key] = item.error or self._error(item)
        return self.memo[key]

    def _error(self, item: Item) -> str | None:
        r = item.value
        if item.kind == "weave.erased":
            code = self.dependency(r["attestation"], "weave.erasure")
            if code:
                return code
            erased = self.lookup(r["attestation"]["digest"]).value["body"]["erased"]
            same = all(erased[k] == r[k] for k in ("origin", "id", "digest"))
            return None if same else "E_ERASE_MISMATCH"
        if item.kind == "weave.identity":
            code = self.event_error(item)
            if code:
                return code
            return next((s["s"][2] for s in self.signatures(item)), None)
        if not r["signers"] and not (item.own and self.authenticated):
            return "E_SIG_ABSENT"
        code = worst(self.s1(item))
        return code or self.rest(item)

    def rest(self, item: Item) -> str | None:
        """R7 to R12."""
        r, kind, actor = item.value, item.kind, item.value["actor"]
        person = actor["type"] in ("human", "organization")
        if kind == "weave.grant" and actor["type"] in ("program", "device"):
            return "E_GRANT_ISSUER"
        if kind.startswith("weave.consent.") and not person:
            return "E_CONSENT_ACTOR"
        if kind == "weave.erasure" and actor["type"] in ("program", "device") and r["body"]["basis"] is None:
            return "E_ERASE_BASIS"
        code = self.authorise(item)
        if code:
            return code
        sigs = self.signatures(item)
        code = worst([s["s"][1] for s in sigs])
        if code:
            return code
        for signer in r["signers"]:
            name = self.content(signer["event"], signer["identity"])["class"]
            if signer["identity"] == actor["identity"] or not person:
                if name != actor["type"]:
                    return "E_ACTOR_CLASS"
            elif name not in ("human", "organization"):
                return "E_ACTOR_CLASS"
        code = worst([s["s"][2] for s in sigs])
        return code or self.kind_rules(item) or self.reference_rules(item)

    def kind_rules(self, item: Item) -> str | None:
        r, b = item.value, item.value["body"]
        if item.kind == "weave.grant" and b["action"] == "revoke":
            code = self.dependency(b["revoke"]["grant"], "weave.grant", "grant")
            if code:
                return code
            if not self.may_revoke(item, self.lookup(b["revoke"]["grant"]["digest"])):
                return "E_GRANT_REVOKER"
        if item.kind == "weave.consent.granted":
            if b["valid_until"] is not None and b["valid_from"] > b["valid_until"]:
                return "E_CONSENT_VALIDITY"
        if item.kind == "weave.consent.revoked":
            code = self.dependency(b["revokes"], "weave.consent.granted")
            if code:
                return code
            consent = self.lookup(b["revokes"]["digest"])
            if consent.value["actor"]["identity"] != r["actor"]["identity"]:
                return "E_CONSENT_REVOKER"
        if item.kind == "weave.seal" and self.seal_checked(item):
            sizes = {e["digest"]: e["size"] for e in self.manifest["blobs"]}
            if b["blob"] not in sizes or sizes[b["blob"]] != b["size"]:
                return "E_SEAL_MISMATCH"
            data = self.files["blobs/sha384/" + b["blob"][7:]]
            if digest("seal-zip", data) != b["digest"]:
                return "E_SEAL_MISMATCH"
        return None

    def seal_checked(self, item: Item) -> bool:
        return self.target == "container" and item.own and item.value["body"]["blob"] is not None

    def reference_rules(self, item: Item) -> str | None:
        r = item.value
        for entry in r.get("refs", []):
            found, ref = self.lookup(entry["ref"]["digest"]), entry["ref"]
            if found:
                t = found.value
                if (t["origin"], t["id"]) != (ref["origin"], ref["id"]) or ref.get("kind", t["kind"]) != t["kind"]:
                    return "E_DEP_MISMATCH"
        mine = self.rank(r)
        for target in self.sources(r):
            if target and self.rank(target.value) > max(mine, 0):
                return "E_LABEL_DOWNGRADE"
        consent = r.get("labels", {}).get("consent")
        if consent:
            code = self.dependency(consent, "weave.consent.granted")
            if code and code != "E_DEP_MISSING":
                return code
            for revocation in self.consent_revocations(consent["digest"]):
                if self.past(revocation.value["body"]["at"], item.bound):
                    if not self.disowned_or_unproved(revocation):
                        return "E_CONSENT_UNDECIDED" if code else "E_CONSENT_REVOKED"
        return None

    @staticmethod
    def rank(r: dict[str, Any]) -> int:
        name = r.get("labels", {}).get("sensitivity")
        return SENSITIVITY.index(name) if name else 0

    def sources(self, r: dict[str, Any]) -> list[Item | None]:
        out = []
        for entry in r.get("refs", []):
            if entry["rel"] in PROPAGATING:
                found = self.lookup(entry["ref"]["digest"])
                out.append(found if found and found.kind != "weave.erased" else None)
        return out

    def ref_state(self, ref: dict[str, Any]) -> str:
        if ref["digest"].startswith("sha256:"):
            return "v1"
        found = self.lookup(ref["digest"])
        if found:
            return "found" if self.verdict(found) == "valid" else "unverifiable"
        same = [
            i for i in self.all_records()
            if (i.value["origin"], i.value["id"]) == (ref["origin"], ref["id"])
        ]
        holders = [i for i in same if i.kind == "weave.erased" and i.value["digest"] == ref["digest"]]
        if any(self.verdict(i) == "erased" for i in holders):
            return "erased"
        return "unverifiable" if same else "missing"

    # -- notices (registry, section 3)

    def notices(self, item: Item) -> list[str]:
        if self.verdict(item) not in ("valid", "erased"):
            return []
        r, kind, out = item.value, item.kind, set()
        sigs = self.signatures(item)
        if kind == "weave.erased":
            by = self.lookup(r["attestation"]["digest"]).value["actor"]
            if by.get("on_behalf_of", by["identity"]) != r["origin"]["instance"]:
                out.add("N_ERASE_OTHER_PARTY")
            return sorted(out)
        if any(s["key_state"] == "retired" for s in sigs):
            out.add("N_KEY_RETIRED")
        authority = [s["entry"]["key"] for s in sigs]
        if kind == "weave.identity":
            b = r["body"]
            if b["type"] == "inception":
                authority = []
            elif b["recovery_key"]:
                authority = [b["recovery_key"]["key"]]
            else:
                before = self.content(b["prev"], r["actor"]["identity"])
                authority = [k["key"] for k in before["keys"] if k["purpose"] == "control"]
            if any(item.digest not in s["log"]["path"] for s in sigs):
                out.add("N_EVENT_SUPERSEDED")
        elif r["stage"] == "accepted":
            classes = {self.content(s["event"], s["identity"])["class"] for s in r["signers"]}
            if "human" not in classes:
                out.add("N_NO_HUMAN_SIGNATURE")
        if any(self.policy["suites"][suite(k)]["state"] == "deprecated" for k in authority):
            out.add("N_SUITE_DEPRECATED")
        if kind not in REGISTERED:
            out.add("N_KIND_OPAQUE")
        ended = [v for grant in self.chain(item) for v in self.grant_revocations(grant)]
        consent = r.get("labels", {}).get("consent")
        if consent:
            ended += self.consent_revocations(consent["digest"])
            if self.lookup(consent["digest"]) is None:
                out.add("N_CONSENT_UNRESOLVED")
        if any(self.disowned_or_unproved(v) for v in ended):
            out.add("N_REVOCATION_IGNORED")
        if self.authentication(item) == "container":
            out.add("N_CONTAINER_ONLY")
        if None in self.sources(r):
            out.add("N_LABEL_UNCHECKED")
        if item.bound and ts_to_ms(r["recorded_at"]) >= item.bound[0]:
            out.add("N_TIME_CLAIM")
        if kind == "weave.seal" and not self.seal_checked(item):
            out.add("N_SEAL_DETACHED")
        return sorted(out)

    def authentication(self, item: Item) -> str:
        if item.error:
            return "none"
        if not item.value.get("signers"):
            return "container" if item.own and self.authenticated else "none"
        return "signed" if all(not any(s["s"]) for s in self.signatures(item)) else "none"

    # -- containers (8, 9, 11.3)

    def gate(self) -> str | None:
        """The layout of 8.1 and G2 to G8; other defects of G1 are stated by the case."""
        files = self.files
        if not all(LAYOUT.fullmatch(path) for path in files):
            return "E_CONTAINER_ENTRY"
        if "manifest.json" not in files:
            return "E_MANIFEST_MISSING"
        value, code = load(files["manifest.json"], MAX_MANIFEST)
        code = code or check_manifest(value)
        if code:
            return code
        self.manifest = value
        if "signatures/manifest.sig.json" not in files:
            return "E_ATTESTATION_MISSING"
        code = check_attestation(files["signatures/manifest.sig.json"], files["manifest.json"], value)
        if isinstance(code, str):
            return code
        self.attestation = code
        listed = set()
        for entry in value["records"]:
            path = "records/" + entry["digest"][7:] + ".json"
            listed.add(path)
            if path not in files:
                return "E_RECORD_MISSING"
            if len(files[path]) > MAX_RECORD:
                return "E_JSON_SIZE"
            if digest("file", files[path]) != entry["file_digest"]:
                return "E_RECORD_FILE"
        if any(p.startswith("records/") and p not in listed for p in files):
            return "E_RECORD_EXTRA"
        listed = set()
        for entry in value["blobs"]:
            path = "blobs/sha384/" + entry["digest"][7:]
            listed.add(path)
            data = files.get(path)
            if data is None or len(data) != entry["size"] or digest("blob", data) != entry["digest"]:
                return "E_BLOB"
        if any(p.startswith("blobs/") and p not in listed for p in files):
            return "E_BLOB"
        return self.previous_error()

    def previous_error(self) -> str | None:
        link, data = self.manifest["previous_manifest"], self.files.get("previous/manifest.json")
        if link is None:
            return None if data is None else "E_PREVIOUS_UNEXPECTED"
        if data is None:
            return "E_PREVIOUS_MISSING"
        value, code = load(data, MAX_MANIFEST)
        if code or value.get("format") != link["format"]:
            return "E_PREVIOUS_LINK"
        if link["format"] == FORMAT:
            name = manifest_digest(data)
        else:
            prefix = b"weave-record/1/manifest-digest\n"
            name = wcj.sha256_digest(prefix + strip_lf(data))
        origin = value.get("origin")
        origin = origin if isinstance(origin, dict) else {}
        same = origin.get("project") == self.manifest["origin"]["project"]
        if link["format"] == FORMAT:
            same = same and origin.get("instance") == self.manifest["origin"]["instance"]
        return None if name == link["digest"] and same else "E_PREVIOUS_LINK"

    def carried(self, errors: set[str]) -> dict[int, tuple[dict[str, bytes], dict[str, Any], dict[str, Any]]]:
        """Well-formed carried evidence sets (9.3)."""
        parts: dict[int, dict[str, bytes]] = {}
        for path, data in self.files.items():
            if path.startswith("evidence/"):
                _, number, name = path.split("/")
                parts.setdefault(int(number), {})[name] = data
        if sorted(parts) != list(range(1, len(parts) + 1)) or len(parts) > 64:
            errors.add("E_EVIDENCE_SET")
            return {}
        out = {}
        for number in sorted(parts):
            part = parts[number]
            good = "manifest.json" in part and "manifest.sig.json" in part
            if good:
                value, code = load(part["manifest.json"], MAX_MANIFEST)
                code = code or check_manifest(value)
                if not code:
                    att = check_attestation(part["manifest.sig.json"], part["manifest.json"], value)
                good = not code and not isinstance(att, str)
                good = good and all(t["hash"] == "sha384" for t in att["timestamps"])
            if good:
                out[number] = (part, value, att)
            else:
                errors.add("E_EVIDENCE_SET")
        return out

    def judge_set(
        self, number: int, tsr: dict[int, bytes], files: dict[str, bytes], att: dict[str, Any], errors: set[str]
    ) -> list[Receipt]:
        listed = att["timestamps"]
        out = [Receipt(number, i + 1, t["hash"]) for i, t in enumerate(listed)]
        good = set(tsr) == set(range(1, len(listed) + 1))
        good = good and all(
            len(tsr[i + 1]) <= MAX_RECORD and digest("file", tsr[i + 1]) == t["digest"]
            for i, t in enumerate(listed)
        )
        if not good:
            errors.add("E_TS_FILE")
            return out
        for i, receipt in enumerate(out):
            fact = self.facts[tsr[i + 1]]
            want = imprint(files, att["signatures"], [tsr[j + 1] for j in range(i)], receipt.hash)
            code = fact["early"]
            if receipt.hash == "sha512" and any(
                p.startswith("evidence/") and len(d) > (MAX_MANIFEST if p.endswith("/manifest.json") else MAX_RECORD)
                for p, d in files.items()
            ):
                want = None  # 9.2: F is not computed
            if code is None and (fact["hash"], fact["imprint"]) != (receipt.hash, want):
                code = "E_TS_IMPRINT"
            code = code or fact["late"]
            if code:
                errors.add(code)
                continue
            receipt.algorithm, receipt.quantum = fact["algorithm"], fact["quantum"]
            receipt.gen_time = fact["gen_time_us"] // 1000
            receipt.upper = receipt.gen_time + 1 + -(-fact["accuracy_us"] // 1000)
            anchor = [a for a in self.policy["tsa"] if a["certificate"] == fact["certificate"]]
            if fact["accuracy_us"] > 86_400_000_000 or ms_to_ts(receipt.upper) is None or not anchor:
                receipt.state = "unusable"
                continue
            if receipt.gen_time > self.now:
                errors.add("E_TIME_STALE")
            limits = [anchor[0]["cutoff"]]
            if receipt.hash == "sha384":
                limits.append(self.policy["digest_cutoff"])
            limits = [ts_to_ms(v) for v in limits if v is not None]
            receipt.state = "pending %d" % min(limits) if limits else "pending"
        return out

    @staticmethod
    def decide(receipts: list[Receipt], own: list[Receipt], now: int) -> None:
        """Good, expired and the evidence status, from the last receipt to the first (9.5)."""
        for i in range(len(receipts) - 1, -1, -1):
            r = receipts[i]
            if not r.state.startswith("pending"):
                continue
            limit = int(r.state[8:]) if len(r.state) > 7 else None
            renewers = [j for j in receipts[i + 1:] if j.state == "good"]
            if r.set:
                renewers += [j for j in own if j.state == "good" and j.hash == "sha512"]
            alive = limit is None or now < limit
            in_time = [j for j in renewers if limit is not None and j.upper <= limit]
            r.state = "good" if alive or in_time else "expired"
            if r.state == "good":
                # The best status whose every step, own signature or one renewal, holds.
                for status in ("hash-based", "lattice", "classical"):
                    enough = {"hash-based": 1, "lattice": 2, "classical": 3}
                    fits = [j for j in in_time if enough[j.status] <= enough[status]]
                    if enough[r.quantum] <= enough[status] and (alive or fits):
                        r.status = status
                        break

    def evidence(self, errors: set[str]) -> None:
        own_tsr = {
            int(p[len("signatures/timestamp-"):-4]): d
            for p, d in self.files.items()
            if p.startswith("signatures/timestamp-")
        }
        own = self.judge_set(0, own_tsr, self.files, self.attestation, errors)
        self.decide(own, [], self.now)
        self.receipts = list(own)
        sets = [(self.manifest, own)]
        self.kept = self.carried(errors)
        for number, (part, value, att) in self.kept.items():
            tsr = {int(n[len("timestamp-"):-4]): d for n, d in part.items() if n.endswith(".tsr")}
            found = self.judge_set(number, tsr, part, att, errors)
            self.decide(found, own, self.now)
            self.receipts += found
            sets.append((value, found))
        for value, found in sets:
            for r in found:
                if r.state != "good":
                    continue
                for entry in value["records"]:
                    old = self.coverage.get(entry["file_digest"])
                    if old is None or r.upper < old[0]:
                        self.coverage[entry["file_digest"]] = (r.upper, r.status)
        for r in own:
            if r.state == "good" and (self.own_bound is None or r.upper < self.own_bound[0]):
                self.own_bound = (r.upper, r.status)

    def work(self) -> int:
        entries = list(self.manifest["signers"]) if self.manifest else []
        for raw in {i.raw: i for i in self.own + self.outside if i.error in (None, "E_RECORD_ENTRY")}.values():
            entries += raw.value.get("signers", [])
        total = sum(WORK[suite(e["key"])] for e in entries)
        if self.attestation:
            total += 10 * len(self.attestation["timestamps"])
            total += sum(10 * len(att["timestamps"]) for _, _, att in self.carried(set()).values())
        return total

    def cut(self) -> bool:
        value = self.policy["digest_cutoff"]
        return value is not None and self.now >= ts_to_ms(value)

    # -- reports (12)

    def report(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "report_version": "2",
            "spec": FORMAT,
            "target": self.target,
            "verdict": None,
            "policy": {
                "digest": digest("policy", canon(self.policy)),
                "evaluation_time": self.policy["evaluation_time"],
                "version": self.policy["version"],
            },
            "input": {"digest": None, "size": None},
            "container": None,
            "records": [],
            "identities": [],
            "summary": {},
            "limitations": ["L_OFFLINE_CONTEXT"],
        }
        if self.data is not None and not (self.target == "record" and len(self.data) > MAX_RECORD):
            out["input"] = {"digest": sha384(self.data), "size": len(self.data)}
        if self.target == "record":
            item = self.item(self.data, True)
            if item.error is None and self.cut():
                item.error = "E_DIGEST_CUTOFF"
            self.own = [item]
            self.build_context()
            out["records"] = [self.record_entry(item, None)]
            out["verdict"] = out["records"][0]["verdict"]
            complete = item.error is None
        else:
            out["container"], complete = self.container(out)
        if complete:
            self.finish(out)
        out["summary"] = {
            v: sum(r["verdict"] == v for r in out["records"])
            for v in ("erased", "invalid", "unverifiable", "valid")
        }
        return out

    def container(self, out: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        errors: set[str] = set()
        notices: set[str] = set()
        c: dict[str, Any] = {
            "errors": [], "notices": [], "origin": None, "created_at": None, "manifest_digest": None,
            "previous_manifest": None, "record_count": 0, "evidence_digest": None,
            "authenticated": False, "signatures": [], "evidence": None, "receipts": [],
        }
        early = self.gate_fault not in (None, "E_WORK_LIMIT")
        code = self.gate_fault if early else self.gate()
        if self.manifest:
            m = self.manifest
            c |= {k: m[k] for k in ("origin", "created_at", "previous_manifest")}
            c |= {
                "manifest_digest": manifest_digest(self.files["manifest.json"]),
                "record_count": len(m["records"]),
            }
        if self.attestation:
            body = imprint(self.files, self.attestation["signatures"], [], "sha384")
            c["evidence_digest"] = "sha384:" + body.hex()
        if code is None and self.gate_fault is None:
            for entry in self.manifest["records"]:
                item = self.item(self.files["records/" + entry["digest"][7:] + ".json"], True)
                if item.error is None:
                    same = (item.digest, item.value["id"], item.kind)
                    if same != (entry["digest"], entry["id"], entry["kind"]):
                        item.error = "E_RECORD_ENTRY"
                self.own.append(item)
            if self.work() > MAX_WORK:
                code = "E_WORK_LIMIT"
        code = code or self.gate_fault
        if code:
            c["errors"], out["verdict"] = [code], "invalid"
            return c, False
        self.evidence(errors)
        self.build_context()
        limit = self.policy["digest_cutoff"]
        if self.cut() and not any(
            r.set == 0 and r.state == "good" and r.hash == "sha512" and r.upper <= ts_to_ms(limit)
            for r in self.receipts
        ):
            errors.add("E_DIGEST_CUTOFF")
        name = c["manifest_digest"]
        sigs = [
            self.signature(e, self.s1_entry(e, s["value"], "manifest", name), None, self.own_bound)
            for e, s in zip(self.manifest["signers"], self.attestation["signatures"])
        ]
        code = worst([next((c for c in s["s"] if c), None) for s in sigs])  # 11.3: once, not by step
        if code:
            errors.add(code)
        self.authenticated = all(not any(s["s"]) for s in sigs)
        if any(s["key_state"] == "retired" for s in sigs):
            notices.add("N_KEY_RETIRED")
        if any(self.policy["suites"][suite(s["entry"]["key"])]["state"] == "deprecated" for s in sigs):
            notices.add("N_SUITE_DEPRECATED")
        if (self.manifest["previous_manifest"] or {}).get("format") == "weave-record/1":
            notices.add("N_PREVIOUS_V1")
        self.container_rules(errors, notices)
        out["records"] = [self.record_entry(i, e) for i, e in zip(self.own, self.manifest["records"])]
        found = {VERDICT[e] for e in errors} | {r["verdict"] for r in out["records"]}
        out["verdict"] = next((v for v in ("invalid", "unverifiable") if v in found), "valid")
        c |= {
            "errors": sorted(errors),
            "notices": sorted(notices),
            "authenticated": self.authenticated,
            "signatures": [self.signature_entry(s) for s in sigs],
            "evidence": self.evidence_entry(self.own_bound),
            "receipts": [
                {
                    "algorithm": r.algorithm,
                    "gen_time": None if r.gen_time is None else ms_to_ts(r.gen_time),
                    "hash": r.hash,
                    "index": r.index,
                    "quantum": r.quantum,
                    "set": r.set,
                    "state": r.state,
                }
                for r in self.receipts
            ],
        }
        return c, True

    def container_rules(self, errors: set[str], notices: set[str]) -> None:
        formed = [i for i in self.own if i.error is None]
        if any(i.value.get("labels", {}).get("sensitivity") == "local-only" for i in formed):
            errors.add("E_LABEL_LOCAL_ONLY")
        holders = [i.value for i in formed if i.kind == "weave.erased"]
        for item in formed:
            if item.kind == "weave.erasure" and self.verdict(item) == "valid":
                erased = item.value["body"]["erased"]
                if not any(all(h[k] == erased[k] for k in ("origin", "id", "digest")) for h in holders):
                    errors.add("E_ERASE_PLACEHOLDER")
        names = [h["digest"] for h in holders]
        if len(set(names)) != len(names) or set(names) & {e["digest"] for e in self.manifest["records"]}:
            errors.add("E_ERASE_CONTRADICTION")
        seen = set()
        for item in formed:
            actor = item.value.get("actor", {})
            if "idempotency_key" in actor:
                key = (canon(item.value["origin"]), actor["idempotency_key"])
                if key in seen:
                    notices.add("N_IDEMPOTENCY_DUPLICATE")
                seen.add(key)

    def evidence_entry(self, bound: tuple[int, str] | None) -> dict[str, Any] | None:
        return bound and {"bound": ms_to_ts(bound[0]), "quantum": bound[1]}

    def signature_entry(self, sig: dict[str, Any]) -> dict[str, Any]:
        log, entry = sig["log"], sig["entry"]
        self.identities[entry["identity"], log["root"] or ""] = log
        code = next((c for c in sig["s"] if c), None)
        return {
            "cutoff": sig["cutoff"],
            "error": code,
            "event": entry["event"],
            "identity": entry["identity"],
            "key": entry["key"],
            "key_state": sig["key_state"],
            "quantum": QUANTUM[suite(entry["key"])],
            "state": VERDICT[code] if code else "valid",
        }

    def record_entry(self, item: Item, listed: dict[str, Any] | None) -> dict[str, Any]:
        r = item.value if item.readable else None
        formed = item.error is None
        sigs = [self.signature_entry(s) for s in self.signatures(item)] if formed else []
        how = self.authentication(item)
        basis = sigs
        if how == "container":
            basis = [{"quantum": QUANTUM[suite(s["key"])]} for s in self.manifest["signers"]]
        quantum = "none"
        if how != "none":
            quantum = "hybrid" if any(s["quantum"] == "hybrid" for s in basis) else "hash-based"
        head = listed or {
            "digest": item.digest,
            "file_digest": item.file_digest,
            "id": r and r["id"],
            "kind": r and r["kind"],
        }
        return {
            **head,
            "origin": r and r["origin"],
            "stage": r and r.get("stage"),
            "verdict": self.verdict(item),
            "error": self.error(item),
            "notices": self.notices(item) if formed else [],
            "authentication": how,
            "quantum": quantum,
            "evidence": self.evidence_entry(item.bound) if formed else None,
            "signatures": sigs,
            "refs": [
                {"rel": e["rel"], "state": self.ref_state(e["ref"])} for e in r.get("refs", [])
            ] if formed else [],
        }

    def finish(self, out: dict[str, Any]) -> None:
        """Identities and limitations of a target that passed its gate."""
        members = "identity root source error head seq epoch pinned conflict".split()
        out["identities"] = [
            {k: self.identities[key][k] for k in members} for key in sorted(self.identities)
        ]
        found = {"L_OFFLINE_CONTEXT"}
        entries, notes = out["identities"], {n for r in out["records"] for n in r["notices"]}
        if any(i["error"] is None and not i["pinned"] for i in entries):
            found.add("L_IDENTITY_FRESHNESS")
        if any(i["conflict"] for i in entries):
            found.add("L_IDENTITY_CONFLICT")
        sigs = [s for r in out["records"] for s in r["signatures"]]
        sigs += out["container"]["signatures"] if out["container"] else []
        if any(s["key_state"] == "retired" for s in sigs):
            found.add("L_RETIRED_KEY")
        for note in ("REVOCATION_IGNORED", "CONTAINER_ONLY", "LABEL_UNCHECKED", "KIND_OPAQUE"):
            if "N_" + note in notes:
                found.add("L_" + note)
        if any(r.state == "good" and r.quantum == "classical" for r in self.receipts):
            found.add("L_TS_CLASSICAL")
        if any(r.state in ("unusable", "expired") for r in self.receipts):
            found.add("L_TS_NO_EVIDENCE")
        if self.manifest and self.manifest["previous_manifest"]:
            found.add("L_PREVIOUS_UNVERIFIED")
        formed = [i for i in self.own if i.error is None]
        if any("labels" in i.value for i in formed):
            found.add("L_LABELS_ARE_CLAIMS")
        if any(i.kind == "weave.seal" for i in formed):
            found.add("L_SEAL_ONLY_BYTES")
        out["limitations"] = sorted(found)


def check_manifest(m: dict[str, Any]) -> str | None:
    """Section 8.3."""
    if m.get("format") != FORMAT:
        return "E_MANIFEST_FORMAT"

    def link(value: Any) -> bool:
        if value is None:
            return True
        if not closed(value, "digest format"):
            return False
        if value["format"] == FORMAT:
            return is_digest(value["digest"])
        return value["format"] == "weave-record/1" and match(r"sha256:[0-9a-f]{64}", value["digest"])

    good = (
        closed(m, "format origin created_at records blobs previous_manifest signers")
        and is_origin(m["origin"])
        and is_ts(m["created_at"])
        and isinstance(m["records"], list)
        and 1 <= len(m["records"]) <= 50000
        and all(
            closed(e, "digest file_digest id kind")
            and is_digest(e["digest"])
            and is_digest(e["file_digest"])
            and is_id(e["id"])
            and is_kind(e["kind"])
            for e in m["records"]
        )
        and ascending([e["digest"] for e in m["records"]])
        and isinstance(m["blobs"], list)
        and len(m["blobs"]) <= 10000
        and all(
            closed(e, "digest size") and is_digest(e["digest"]) and is_int(e["size"], 0, 1073741824)
            for e in m["blobs"]
        )
        and ascending([e["digest"] for e in m["blobs"]])
        and link(m["previous_manifest"])
        and check_signers(m["signers"], 4, None, False)
        and len(m["signers"]) >= 1
    )
    if not good:
        return "E_MANIFEST_SCHEMA"
    if any(suite(s["key"]) not in PUBLIC_LENGTH for s in m["signers"]):
        return "E_SUITE_UNKNOWN"
    if m["origin"]["instance"] not in [s["identity"] for s in m["signers"]]:
        return "E_MANIFEST_SIGNER"
    return None


def check_attestation(data: bytes, manifest_file: bytes, manifest: dict[str, Any]) -> str | dict[str, Any]:
    """Section 8.4: the value, or the first code."""
    a, code = load(data, MAX_RECORD)
    if code:
        return code
    good = (
        closed(a, "format digest signatures timestamps")
        and a["format"] == FORMAT
        and is_digest(a["digest"])
        and check_sigs(a["signatures"])
        and isinstance(a["timestamps"], list)
        and len(a["timestamps"]) <= 64
        and all(
            closed(t, "digest hash") and is_digest(t["digest"]) and t["hash"] in ("sha384", "sha512")
            for t in a["timestamps"]
        )
    )
    if not good:
        return "E_ATTESTATION_SCHEMA"
    if a["digest"] != manifest_digest(manifest_file):
        return "E_MANIFEST_DIGEST"
    return check_sig_values(manifest["signers"], a["signatures"]) or a
