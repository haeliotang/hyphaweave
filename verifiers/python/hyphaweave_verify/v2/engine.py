# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Record verdicts: signatures, dependencies, authorisation and kind rules (§11.4).

A verdict depends on other verdicts through digest references, which a hostile
context can chain as deep as it is large. The judging functions are therefore
generators: ``yield task`` asks for the result of another task, and
:meth:`Engine.solve` runs them on an explicit stack with a memo.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generator

from .. import grammar
from . import identity, records, suites
from .codes import ERASED, INVALID, VALID, choose, verdict_of
from .container import Container
from .evidence import Bound, Evidence
from .identity import Event, Forest, Log
from .policy import DEPRECATED, Policy
from .records import RecordFile

STAGE_ACTIONS = {
    "proposed": "propose",
    "accepted": "accept",
    "rejected": "reject",
    "withdrawn": "withdraw",
    "superseded": "supersede",
}

Task = tuple[str, Any]
Steps = Generator[Task, Any, Any]


@dataclass
class SignatureState:
    """One entry of ``signatures`` (§12.5) with the outcome of S1, S2 and S3."""

    signer: dict[str, Any]
    s1: str | None = None
    s2: str | None = None
    s3: str | None = None
    root: str | None = None
    #: ``policy``, ``grant`` or ``None``.
    source: str | None = None
    log: Log | None = None
    is_event: bool = False

    @property
    def error(self) -> str | None:
        return self.s1 or self.s2 or self.s3

    @property
    def located(self) -> bool:
        """An ordinary signature that passed S1 and S2."""
        return not self.is_event and self.s1 is None and self.s2 is None

    @property
    def key_state(self) -> str | None:
        if not self.located:
            return None
        return "current" if self.signer["key"] in self.log.head_keys else "retired"

    @property
    def suite(self) -> suites.Suite:
        return suites.suite_of(self.signer["key"])

    def report(self) -> dict[str, Any]:
        return {
            "cutoff": self.log.cutoffs.get(self.signer["key"]) if self.located else None,
            "error": self.error,
            "event": self.signer["event"],
            "identity": self.signer["identity"],
            "key": self.signer["key"],
            "key_state": self.key_state,
            "quantum": self.suite.quantum,
            "state": verdict_of(self.error),
        }


@dataclass
class Outcome:
    """The judgement of one record file."""

    verdict: str
    error: str | None
    notices: set[str] = field(default_factory=set)
    signatures: list[SignatureState] = field(default_factory=list)


@dataclass(frozen=True)
class Revocations:
    """The revocations of one grant or consent (§7.3, §7.6).

    Only the earliest instant matters: ``pass(at)`` fails for it whenever it
    fails for any other.
    """

    at: str | None
    ignored: bool
    #: The earliest instant of those of a grant that say its grantee was compromised.
    compromised: str | None = None


def _same_subject(reference: dict[str, Any], record: dict[str, Any]) -> bool:
    return (
        reference["origin"] == record["origin"]
        and reference["id"] == record["id"]
        and reference.get("kind", record["kind"]) == record["kind"]
    )


def authorising_reference(record: dict[str, Any]) -> dict[str, Any] | None:
    """The reference to the authorising grant of §7.3."""
    actor = record["actor"]
    if actor["type"] == "agent":
        return actor.get("grant")
    if record["kind"] == records.ERASURE and actor["type"] in ("program", "device"):
        return record["body"]["basis"]
    return None


def _revokes(record: dict[str, Any], grant: dict[str, Any]) -> bool:
    """The revoker rule of §7.2."""
    actor, granter = record["actor"], grant["actor"]
    if (actor["identity"], actor["type"]) != (granter["identity"], granter["type"]):
        return False
    return actor["type"] != "agent" or actor["grant"]["digest"] == granter["grant"]["digest"]


class Engine:
    """All judgements for one context, one policy and one target."""

    def __init__(
        self,
        files: list[RecordFile],
        policy: Policy,
        evidence: Evidence,
        container: Container | None = None,
    ) -> None:
        """``files``: the well-formed files of the target and of ``--context``."""
        self.policy = policy
        self.evidence = evidence
        self.container = container
        self.authenticated = False
        self.context: dict[str, list[RecordFile]] = {}
        merged: dict[str, RecordFile] = {}
        for record in files:
            # Identical files are one copy, which belongs to the target if any does.
            kept = merged.setdefault(record.file_digest, record)
            if kept is record:
                self.context.setdefault(record.digest, []).append(record)
            elif record.is_target:
                kept.is_target = True
        self._merged = merged
        self._memo: dict[Task, Any] = {}
        self._s1: dict[tuple[RecordFile, int], str | None] = {}
        self._copies: dict[str, RecordFile] = {}
        self._logs: dict[tuple[str, str | None], Log] = {}
        self._introductions: dict[tuple[str, str], list[str]] = {}
        self._grant_revocations: dict[str, list[str]] = {}
        self._consent_revocations: dict[str, list[str]] = {}
        self._placeholders: dict[tuple, list[str]] = {}
        self._subjects: set[tuple] = set()
        self._index()
        self.forest = Forest(identity.events_of(self.context))

    # -- the context ------------------------------------------------------

    def _index(self) -> None:
        for digest, copies in self.context.items():
            record = copies[0].value
            origin = record["origin"]
            subject = (origin["project"], origin["instance"], record["id"])
            self._subjects.add(subject)
            kind = record["kind"]
            if kind == records.ERASED:
                self._placeholders.setdefault((*subject, record["digest"]), []).append(digest)
            elif kind == records.CONSENT_REVOKED:
                target = record["body"]["revokes"]["digest"]
                self._consent_revocations.setdefault(target, []).append(digest)
            elif kind == records.GRANT and record["body"]["action"] == "revoke":
                target = record["body"]["revoke"]["grant"]["digest"]
                self._grant_revocations.setdefault(target, []).append(digest)
            elif kind == records.GRANT:
                grantee = record["body"]["grant"]["grantee"]
                key = (grantee["identity"], grantee["inception"])
                self._introductions.setdefault(key, []).append(digest)

    def file(self, record: RecordFile) -> RecordFile:
        """The merged copy that stands for a well-formed target file."""
        return self._merged[record.file_digest]

    def content(self, digest: str) -> dict[str, Any] | None:
        """The content of the record with this digest; every copy has the same."""
        copies = self.context.get(digest)
        return copies[0].value if copies else None

    def bound(self, record: RecordFile) -> Bound | None:
        return self.evidence.bound(record.file_digest)

    def _time(self, record: RecordFile) -> str | None:
        bound = self.bound(record)
        return bound.time if bound is not None else None

    def copy(self, digest: str) -> RecordFile:
        """The copy that a lookup by digest uses (§4.8)."""
        copies = self.context[digest]
        if len(copies) == 1:
            return copies[0]
        if digest not in self._copies:

            def rank(record: RecordFile) -> tuple:
                time = self._time(record)
                return (
                    not self._copy_verifies(record),
                    not (record.signers or record.is_target),
                    time is None,
                    time or "",
                    record.file_digest,
                )

            self._copies[digest] = min(copies, key=rank)
        return self._copies[digest]

    def _copy_verifies(self, record: RecordFile) -> bool:
        if record.kind == records.IDENTITY and self.forest.events[record.digest].error is not None:
            return False
        return all(self._entry(record, i) is None for i in range(len(record.signers)))

    # -- signatures -------------------------------------------------------

    def _entry(self, record: RecordFile, index: int) -> str | None:
        """S1 of one signer entry, or I3 of an event that passed I1 and I2."""
        key = (record, index)
        if key not in self._s1:
            signer, signature = record.signers[index], record.signatures[index]
            if record.kind == records.IDENTITY:
                public_key = self.forest.events[record.digest].public_keys[signer["key"]]
                code = self._verify("identity-event", signer, public_key, record.digest, signature)
            else:
                code = self.check_signer("record", signer, record.digest, signature)
            self._s1[key] = code
        return self._s1[key]

    @staticmethod
    def _verify(
        purpose: str, signer: dict[str, Any], public_key: str, digest: str, signature: bytes
    ) -> str | None:
        suite = suites.suite_of(signer["key"])
        message = suites.signature_message(
            purpose=purpose,
            identity=signer["identity"],
            event=signer["event"],
            key=signer["key"],
            digest=digest,
        )
        raw_key = suites.decode_exact(public_key, suite.public_key_length)
        return suite.verify(raw_key, message, signature)

    def check_signer(
        self, purpose: str, signer: dict[str, Any], digest: str, signature: bytes
    ) -> str | None:
        """S1 for a record or manifest."""
        event = self.content(signer["event"])
        if event is None:
            return "E_KEY_UNKNOWN"
        if (
            event["kind"] != records.IDENTITY
            or event["actor"]["identity"] != signer["identity"]
        ):
            return "E_SIGNER_KEY"
        entry = identity.key_entry(event["body"], signer["key"])
        if entry is None or entry["purpose"] != purpose:
            return "E_SIGNER_KEY"
        return self._verify(purpose, signer, entry["public_key"], digest, signature)

    def log(self, subject: str, root: str | None) -> Log:
        key = (subject, root)
        if key not in self._logs:
            anchor = self.policy.anchors.get(subject)
            events = self.forest.events
            foreign = root in events and self.content(root)["actor"]["identity"] != subject
            self._logs[key] = (
                Log("E_IDENTITY_LOG")
                if foreign
                else identity.resolve(
                    self.forest,
                    self.policy,
                    root,
                    anchor.head if anchor is not None else None,
                    lambda digest: self._copy_verifies(self.copy(digest)),
                    lambda digest: self._time(self.copy(digest)),
                )
            )
        return self._logs[key]

    def _anchored(self, state: SignatureState) -> bool:
        """Root rule (a) of §5.6."""
        anchor = self.policy.anchors.get(state.signer["identity"])
        if anchor is None:
            return False
        state.root, state.source = anchor.inception, "policy"
        return True

    def _locate(self, state: SignatureState, time: str | None) -> None:
        """S2 and S3 of an entry whose root is known."""
        signer = state.signer
        state.log = self.log(signer["identity"], state.root)
        if state.log.error is not None:
            state.s2 = state.log.error
        elif signer["event"] not in state.log.on_path:
            in_tree = signer["event"] in state.log.tree
            state.s2 = "E_IDENTITY_SUPERSEDED" if in_tree else "E_IDENTITY_LOG"
        elif state.s1 is None:
            key = signer["key"]
            entry = identity.key_entry(self.content(signer["event"])["body"], key)
            state.s3 = self.policy.suite_error(suites.suite_name(key), time)
            if state.s3 is None and not self.policy.passes(state.log.cutoffs.get(key), time):
                state.s3 = "E_KEY_CUTOFF"
            if state.s3 is None and not self.policy.passes(entry["valid_until"], time):
                state.s3 = "E_KEY_EXPIRED"

    def manifest_signatures(self) -> list[SignatureState]:
        """§8.6: roots from policy anchors only."""
        states = []
        bound = self.evidence.manifest_bound
        for signer, signature in zip(self.container.manifest["signers"], self.container.signatures):
            state = SignatureState(signer)
            state.s1 = self.check_signer(
                "manifest", signer, self.container.manifest_digest, signature
            )
            self._anchored(state)
            self._locate(state, bound.time if bound is not None else None)
            states.append(state)
        self.authenticated = all(state.error is None for state in states)
        return states

    # -- the task runner --------------------------------------------------

    def solve(self, task: Task) -> Any:
        """Run a task and everything it asks for, without recursion."""
        if task in self._memo:
            return self._memo[task]
        stack = [(task, self._start(task))]
        active = {task}
        answer = None
        while stack:
            current, steps = stack[-1]
            try:
                wanted = steps.send(answer)
            except StopIteration as stop:
                stack.pop()
                active.discard(current)
                answer = self._memo[current] = stop.value
                continue
            if wanted in self._memo:
                answer = self._memo[wanted]
                continue
            if wanted in active:
                raise RuntimeError("cyclic evaluation")  # §11.4: cannot happen
            active.add(wanted)
            stack.append((wanted, self._start(wanted)))
            answer = None
        return answer

    def _start(self, task: Task) -> Steps:
        name, argument = task
        return getattr(self, "_task_" + name)(argument)

    def judge(self, record: RecordFile) -> Outcome:
        """The verdict of a well-formed file."""
        return self.solve(("record", record))

    # -- tasks ------------------------------------------------------------

    def _task_record(self, record: RecordFile) -> Steps:
        if record.is_placeholder:
            return (yield from self._judge_placeholder(record))
        if record.kind == records.IDENTITY:
            return (yield from self._judge_event(record))
        return (yield from self._judge_normal(record))

    def _task_introduced(self, key: tuple[str, str]) -> Steps:
        """Root rule (c): a valid grant of the context names identity and inception."""
        for digest in self._introductions.get(key, ()):
            outcome = yield ("record", self.copy(digest))
            if outcome.verdict == VALID:
                return True
        return False

    def _task_grant_revocations(self, digest: str) -> Steps:
        grant = self.content(digest)
        revocations = [
            other
            for other in self._grant_revocations.get(digest, ())
            if _revokes(self.content(other), grant)
        ]
        disowned = None
        if revocations and grant["actor"]["type"] == "agent":
            # §7.3: the grant under which the agent revokes was itself revoked as compromised.
            above = yield ("grant_revocations", grant["actor"]["grant"]["digest"])
            disowned = above.compromised
        return (yield from self._effective(revocations, lambda body: body["revoke"], disowned))

    def _task_consent_revocations(self, digest: str) -> Steps:
        consent = self.content(digest)
        revocations = [
            other
            for other in self._consent_revocations.get(digest, ())
            if consent is None
            or consent.get("actor", {}).get("identity")
            == self.content(other)["actor"]["identity"]
        ]
        return (yield from self._effective(revocations, lambda body: body))

    def _effective(self, digests: list[str], part, disowned: str | None = None) -> Steps:
        """Which revocations count (§7.3); the revoker rule was tested before."""
        times, compromised, ignored = [], [], False
        for digest in digests:
            record = self.copy(digest)
            outcome = yield ("record", record)
            state = outcome.signatures[0]
            if (
                outcome.verdict != INVALID
                and state.located
                and self.policy.passes(
                    state.log.hard_cutoffs.get(state.signer["key"]), self._time(record)
                )
                and self.policy.passes(disowned, self._time(record))
            ):
                terms = part(record.value["body"])
                times.append(terms["at"])
                if terms.get("cause") == "compromised":
                    compromised.append(terms["at"])
            else:
                ignored = True
        return Revocations(min(times, default=None), ignored, min(compromised, default=None))

    # -- dependencies and authorisation -----------------------------------

    def _dependency(
        self, reference: dict[str, Any], kind: str, action: str | None = None
    ) -> Steps:
        """§4.5; returns ``(target content, error code)``."""
        target = self.content(reference["digest"])
        if target is None:
            return None, "E_DEP_MISSING"
        if (
            not _same_subject(reference, target)
            or target["kind"] != kind
            or (action is not None and target["body"]["action"] != action)
        ):
            return target, "E_DEP_MISMATCH"
        outcome = yield ("record", self.copy(reference["digest"]))
        return target, None if outcome.verdict == VALID else "E_DEP_NOT_VALID"

    def _chain(self, digest: str) -> list[tuple[str, dict[str, Any]]]:
        """The grants from a valid grant up to the root grant."""
        chain = []
        while True:
            grant = self.content(digest)
            chain.append((digest, grant))
            if grant["actor"]["type"] != "agent":
                return chain
            digest = grant["actor"]["grant"]["digest"]

    def _authorise(
        self, record: RecordFile, grant: dict[str, Any], notices: set[str]
    ) -> Steps:
        """Steps 2-6 of §7.3 for a valid authorising grant."""
        value, actor = record.value, record.value["actor"]
        terms = grant["body"]["grant"]
        anchor = self.policy.anchors.get(actor["identity"])
        if terms["grantee"]["identity"] != actor["identity"] or (
            anchor is not None and anchor.inception != terms["grantee"]["inception"]
        ):
            return "E_GRANT_GRANTEE"
        error = _coverage_error(value, terms)
        if error is not None:
            return error
        chain = self._chain(authorising_reference(value)["digest"])
        if actor["type"] == "agent" and actor["on_behalf_of"] != chain[-1][1]["actor"]["identity"]:
            return "E_GRANT_PRINCIPAL"
        time = self._time(record)
        revoked = False
        for digest, _grant in chain:
            revocations = yield ("grant_revocations", digest)
            if revocations.ignored:
                notices.add("N_REVOCATION_IGNORED")
            revoked = revoked or not self.policy.passes(revocations.at, time)
        if revoked:
            return "E_GRANT_REVOKED"
        if any(
            not self.policy.passes(link["body"]["grant"]["valid_until"], time)
            for _digest, link in chain
        ):
            return "E_GRANT_EXPIRED"
        return None

    # -- records ----------------------------------------------------------

    def _judge_normal(self, record: RecordFile) -> Steps:
        value = record.value
        notices: set[str] = set()
        reference = authorising_reference(value)
        grant, grant_error = None, None
        if reference is not None:
            grant, grant_error = yield from self._dependency(reference, records.GRANT, "grant")
        states = []
        for index, signer in enumerate(record.signers):
            state = SignatureState(signer, s1=self._entry(record, index))
            if not self._anchored(state) and reference is not None and grant_error is None:
                grantee = grant["body"]["grant"]["grantee"]
                if signer["identity"] == value["actor"]["identity"] == grantee["identity"]:
                    state.root, state.source = grantee["inception"], "grant"
            self._locate(state, self._time(record))
            states.append(state)
        error = yield from self._first_error(record, states, reference, grant, grant_error, notices)
        if error is None:
            self._add_notices(record, states, notices)
        return Outcome(verdict_of(error), error, set() if error else notices, states)

    def _first_error(
        self, record: RecordFile, states: list[SignatureState],
        reference: dict[str, Any] | None, grant: dict[str, Any] | None,
        grant_error: str | None, notices: set[str],
    ) -> Steps:
        """R6-R12."""
        value = record.value
        # R6
        if not states and not (self.authenticated and record.is_target):
            return "E_SIG_ABSENT"
        error = choose(state.s1 for state in states)
        # R7
        error = error or _kind_actor_error(value)
        if error is None and reference is not None:
            error = grant_error or (yield from self._authorise(record, grant, notices))
        # R8, R9, R10
        error = (
            error
            or choose(state.s2 for state in states)
            or self._class_error(value)
            or choose(state.s3 for state in states)
        )
        # R11
        error = error or (yield from self._kind_error(record))
        # R12
        return error or (yield from self._reference_error(value, self._time(record), notices))

    def _class(self, signer: dict[str, Any]) -> str:
        return self.content(signer["event"])["body"]["class"]

    def _class_error(self, value: dict[str, Any]) -> str | None:
        """§7.5; every cited event exists because R6 passed."""
        actor = value["actor"]
        people = ("human", "organization")
        for signer in value["signers"]:
            own = signer["identity"] == actor["identity"]
            allowed = people if actor["type"] in people and not own else (actor["type"],)
            if self._class(signer) not in allowed:
                return "E_ACTOR_CLASS"
        return None

    def _kind_error(self, record: RecordFile) -> Steps:
        """R11."""
        value, body = record.value, record.value["body"]
        kind = value["kind"]
        if kind == records.GRANT and body["action"] == "revoke":
            target, error = yield from self._dependency(
                body["revoke"]["grant"], records.GRANT, "grant"
            )
            return error or (None if _revokes(value, target) else "E_GRANT_REVOKER")
        if kind == records.CONSENT:
            until = body["valid_until"]
            late = until is not None and body["valid_from"] > until
            return "E_CONSENT_VALIDITY" if late else None
        if kind == records.CONSENT_REVOKED:
            target, error = yield from self._dependency(body["revokes"], records.CONSENT)
            same = error or target["actor"]["identity"] == value["actor"]["identity"]
            return error or (None if same else "E_CONSENT_REVOKER")
        if kind == records.SEAL and self._seal_at_hand(record):
            path = "blobs/sha384/" + body["blob"].partition(":")[2]
            blob = self.container.files.get(path)  # G6: present if and only if listed
            if (
                blob is None
                or blob.size != body["size"]
                or blob.seal_digest != body["digest"]
            ):
                return "E_SEAL_MISMATCH"
        return None

    def _seal_at_hand(self, record: RecordFile) -> bool:
        """Whether the sealed bytes have to be checked (§10)."""
        return (
            record.value["body"]["blob"] is not None
            and self.container is not None
            and record.is_target
        )

    def _source(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """The well-formed normal record that a derivation reference names."""
        target = self.content(entry["ref"]["digest"])
        return target if target is not None and target["kind"] != records.ERASED else None

    def _reference_error(
        self, value: dict[str, Any], time: str | None, notices: set[str]
    ) -> Steps:
        """R12."""
        refs = value.get("refs", [])
        for entry in refs:
            target = self.content(entry["ref"]["digest"])
            if target is not None and not _same_subject(entry["ref"], target):
                return "E_DEP_MISMATCH"
        rank = records.sensitivity_rank(value)
        for entry in refs:
            if entry["rel"] in grammar.DERIVATION_RELS:
                source = self._source(entry)
                if source is None:
                    notices.add("N_LABEL_UNCHECKED")
                elif records.sensitivity_rank(source) > max(rank, 0):
                    return "E_LABEL_DOWNGRADE"
        consent = value.get("labels", {}).get("consent")
        if consent is None:
            return None
        _target, error = yield from self._dependency(consent, records.CONSENT)
        if error == "E_DEP_MISSING":
            notices.add("N_CONSENT_UNRESOLVED")
        elif error is not None:
            return error
        revocations = yield ("consent_revocations", consent["digest"])
        if revocations.ignored:
            notices.add("N_REVOCATION_IGNORED")
        if self.policy.passes(revocations.at, time):
            return None
        # §7.6: without the consent nobody can say whether its giver withdrew it.
        return "E_CONSENT_UNDECIDED" if error is not None else "E_CONSENT_REVOKED"

    def _add_notices(
        self, record: RecordFile, states: list[SignatureState], notices: set[str]
    ) -> None:
        value = record.value
        kind = value["kind"]
        if any(state.key_state == "retired" for state in states):
            notices.add("N_KEY_RETIRED")
        if any(self._deprecated(state.signer["key"]) for state in states):
            notices.add("N_SUITE_DEPRECATED")
        if kind not in records.REGISTERED:
            notices.add("N_KIND_OPAQUE")
        if value["stage"] == "accepted" and not any(
            self._class(state.signer) == "human" for state in states
        ):
            notices.add("N_NO_HUMAN_SIGNATURE")
        if not states:
            notices.add("N_CONTAINER_ONLY")
        if kind == records.SEAL and not self._seal_at_hand(record):
            notices.add("N_SEAL_DETACHED")
        self._add_time_notice(record, notices)

    def _add_time_notice(self, record: RecordFile, notices: set[str]) -> None:
        time = self._time(record)
        if time is not None and record.value["recorded_at"] >= time:
            notices.add("N_TIME_CLAIM")

    def _deprecated(self, key: str) -> bool:
        return self.policy.suites[suites.suite_name(key)].state == DEPRECATED

    # -- identity events (I1-I5) ------------------------------------------

    def _judge_event(self, record: RecordFile) -> Steps:
        event: Event = self.forest.events[record.digest]
        subject = record.value["actor"]["identity"]
        states = [SignatureState(signer, is_event=True) for signer in record.signers]
        root, source = None, None
        anchor = self.policy.anchors.get(subject)
        if anchor is not None:
            root, source = anchor.inception, "policy"
        elif event.inception is not None:
            if (yield ("introduced", (subject, event.inception))):
                root, source = event.inception, "grant"
        log = self.log(subject, root)
        common = log.error or (None if record.digest in log.tree else "E_IDENTITY_LOG")
        for index, state in enumerate(states):
            state.root, state.source, state.log = root, source, log
            state.s1 = event.error or self._entry(record, index)
            state.s2 = common
        error = event.error or choose(state.s1 for state in states) or common
        notices: set[str] = set()
        if error is None:
            if record.digest not in log.on_path:
                notices.add("N_EVENT_SUPERSEDED")
            if event.authorising is not None and self._deprecated(event.authorising):
                notices.add("N_SUITE_DEPRECATED")
            self._add_time_notice(record, notices)
        return Outcome(verdict_of(error), error, notices, states)

    # -- placeholders (§7.7) ----------------------------------------------

    def _judge_placeholder(self, record: RecordFile) -> Steps:
        value = record.value
        attestation, error = yield from self._dependency(value["attestation"], records.ERASURE)
        if error is None:
            erased = attestation["body"]["erased"]
            if any(erased[name] != value[name] for name in ("origin", "id", "digest")):
                error = "E_ERASE_MISMATCH"
        if error is not None:
            return Outcome(verdict_of(error), error)
        actor = attestation["actor"]
        principal = actor["on_behalf_of"] if actor["type"] == "agent" else actor["identity"]
        other = principal != value["origin"]["instance"]
        return Outcome(ERASED, None, {"N_ERASE_OTHER_PARTY"} if other else set())

    # -- states of refs (§4.5), after all verdicts ------------------------

    def reference_state(self, reference: dict[str, Any]) -> str:
        if records.is_v1_reference(reference):
            return "v1"
        origin = reference["origin"]
        subject = (origin["project"], origin["instance"], reference["id"])
        return self.solve(("reference", (*subject, reference["digest"])))

    def _task_reference(self, key: tuple[str, str, str, str]) -> Steps:
        if key[3] in self.context:
            outcome = yield ("record", self.copy(key[3]))
            return "found" if outcome.verdict == VALID else "unverifiable"
        placeholders = self._placeholders.get(key, ())
        for digest in placeholders:
            outcome = yield ("record", self.copy(digest))
            if outcome.verdict == ERASED:
                return "erased"
        if placeholders or key[:3] in self._subjects:
            return "unverifiable"
        return "missing"


def _kind_actor_error(value: dict[str, Any]) -> str | None:
    """The first part of R7."""
    kind, actor_type = value["kind"], value["actor"]["type"]
    automated = actor_type in ("program", "device")
    if kind == records.GRANT and automated:
        return "E_GRANT_ISSUER"
    if kind in (records.CONSENT, records.CONSENT_REVOKED) and (
        actor_type not in ("human", "organization")
    ):
        return "E_CONSENT_ACTOR"
    if kind == records.ERASURE and automated and value["body"]["basis"] is None:
        return "E_ERASE_BASIS"
    return None


def _coverage_error(value: dict[str, Any], terms: dict[str, Any]) -> str | None:
    """Step 3 of §7.3."""
    kind = value["kind"]
    if kind == records.GRANT:
        if value["body"]["action"] == "revoke":
            return None
        child = value["body"]["grant"]
        limit, until = terms["valid_until"], child["valid_until"]
        within = (
            terms["depth"] >= 1
            and child["depth"] < terms["depth"]
            and all(set(child[name]) <= set(terms[name]) for name in ("kinds", "actions", "scope"))
            and (limit is None or (until is not None and until <= limit))
        )
        return None if within else "E_GRANT_EXCEEDS"
    if kind == records.ERASURE and value["actor"]["type"] != "agent":
        needed = {"erase"}
    else:
        needed = {STAGE_ACTIONS[value["stage"]]}
        if kind == records.ERASURE:
            needed.add("erase")
    covered = kind in terms["kinds"] and needed <= set(terms["actions"])
    return None if covered else "E_GRANT_SCOPE"
