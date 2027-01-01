# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Identity logs (§5): succession, trees, paths and key state.

The tree of the events is walked with explicit stacks: a hostile log can be as
deep as the context is large.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from . import suites
from .policy import Policy
from .records import IDENTITY, RecordFile
from .suites import COMPOSITE, SLH_DSA


@dataclass
class Log:
    """The state of the log of one identity for one root (§5.6)."""

    error: str | None
    #: ``T(X, root)``.
    tree: frozenset[str] = frozenset()
    #: The rest is set only for a resolved log.
    path: tuple[str, ...] = ()
    on_path: frozenset[str] = frozenset()
    head: str | None = None
    seq: int | None = None
    epoch: int | None = None
    head_keys: frozenset[str] = frozenset()
    conflict: bool = False
    #: Key id -> cutoff of the key (§5.8), and the same without ``retired`` entries.
    cutoffs: dict[str, str] = field(default_factory=dict)
    hard_cutoffs: dict[str, str] = field(default_factory=dict)


@dataclass
class Event:
    """What an event shows together with its ancestors; signatures excluded."""

    body: dict[str, Any]
    #: ``E_IDENTITY_LOG`` (I1), ``E_IDENTITY_SUCCESSION`` or ``E_IDENTITY_AUTH`` (I2).
    error: str | None = "E_IDENTITY_LOG"
    #: The inception event reached through ``prev``, if every ancestor is present.
    inception: str | None = None
    #: Key id -> public key, for the signers of the event.
    public_keys: dict[str, str] = field(default_factory=dict)
    #: The key that authorises the event; ``None`` for an inception.
    authorising: str | None = None


def key_entry(body: dict[str, Any], key: str) -> dict[str, Any] | None:
    return next((entry for entry in body["keys"] if entry["key"] == key), None)


def _control(body: dict[str, Any]) -> dict[str, Any] | None:
    return next((entry for entry in body["keys"] if entry["purpose"] == "control"), None)


def _occurring(body: dict[str, Any]) -> list[str]:
    """The key ids that occur in an event (§5.4)."""
    keys = [entry["key"] for entry in body["keys"]] + [body["recovery"]]
    if body["recovery_key"] is not None:
        keys.append(body["recovery_key"]["key"])
    return keys


def _limitable(body: dict[str, Any]) -> list[str]:
    return [entry["key"] for entry in body["keys"] if entry["purpose"] != "control"]


def _is_recovering(body: dict[str, Any]) -> bool:
    """Whether the committed recovery key authorises the event (§5.4)."""
    return body["recovery_key"] is not None


def _ends_every_key(body: dict[str, Any], before: dict[str, Any]) -> bool:
    """Whether ``cutoffs`` has an entry for each record and manifest key of ``p``."""
    declared = {entry["key"] for entry in body["cutoffs"]}
    return all(key in declared for key in _limitable(before))


def _succession_holds(
    body: dict[str, Any], before: dict[str, Any], occurs: Counter, limitable: Counter
) -> bool:
    """The succession rules of §5.4; ``before`` is ``p``, the counters are the ancestors."""
    if (
        body["seq"] != before["seq"] + 1
        or body["class"] != before["class"]
        or before["type"] == "deactivation"
        or any(not limitable[entry["key"]] for entry in body["cutoffs"])
    ):
        return False
    old = {entry["key"]: entry for entry in before["keys"]}
    control_suite = suites.suite_name(_control(before)["key"])
    if body["type"] == "recovery":
        return (
            body["epoch"] == before["epoch"] + 1
            and body["recovery_key"]["key"] == before["recovery"]
            and (
                body["reason"] != "key-compromise"
                or body["history_cutoff"] is not None
                or _ends_every_key(body, before)
            )
            and not occurs[body["recovery"]]
            and not any(occurs[entry["key"]] for entry in body["keys"])
            and (
                suites.suite_name(body["keys"][0]["key"]) != SLH_DSA
                or body["reason"] == "algorithm-failure"
                or control_suite == SLH_DSA
            )
        )
    if (
        body["epoch"] != before["epoch"] + _is_recovering(body)
        or body["recovery"] != before["recovery"]
    ):
        return False
    if body["type"] == "deactivation":
        return _ends_every_key(body, before)
    return all(
        suites.suite_name(entry["key"]) == control_suite
        and (
            entry == old[entry["key"]] if entry["key"] in old else not occurs[entry["key"]]
        )
        for entry in body["keys"]
    )


def _set_signers(event: Event, before: dict[str, Any] | None) -> None:
    """The exact signer set of §5.4 with the public keys."""
    body = event.body
    keys = {entry["key"]: entry["public_key"] for entry in body["keys"]}
    if body["type"] == "inception":
        event.public_keys = keys
        return
    if _is_recovering(body):
        authorising = body["recovery_key"]
    else:
        authorising = _control(before)
        old = {entry["key"] for entry in before["keys"]}
        keys = {key: value for key, value in keys.items() if key not in old}
    event.authorising = authorising["key"]
    event.public_keys = {**keys, authorising["key"]: authorising["public_key"]}


class Forest:
    """All identity events of a context, judged by I1 and I2 (§11.4)."""

    def __init__(self, events: dict[str, RecordFile]) -> None:
        """``events``: record digest -> any copy (all copies have the same content)."""
        self.events = {digest: Event(record.value["body"]) for digest, record in events.items()}
        self.children: dict[str, list[str]] = {}
        actors = {digest: record.value["actor"]["identity"] for digest, record in events.items()}
        starts = []
        for digest, event in self.events.items():
            previous = event.body["prev"]
            if previous is None:
                starts.append(digest)
            elif actors.get(previous) == actors[digest]:
                self.children.setdefault(previous, []).append(digest)
        for siblings in self.children.values():
            siblings.sort()
        signers = {
            digest: {signer["key"] for signer in record.signers}
            for digest, record in events.items()
        }
        for start in starts:
            self._judge_tree(start, signers)

    def _judge_tree(self, start: str, signers: dict[str, set[str]]) -> None:
        """Depth first; the counters always describe the ancestors of the event."""
        occurs: Counter = Counter()
        limitable: Counter = Counter()
        pending: list[tuple[str, dict[str, Any] | None, bool]] = [(start, None, False)]
        while pending:
            digest, before, leaving = pending.pop()
            event = self.events[digest]
            if leaving:
                occurs.subtract(_occurring(event.body))
                limitable.subtract(_limitable(event.body))
                continue
            event.inception = start
            if before is not None and not _succession_holds(event.body, before, occurs, limitable):
                event.error = "E_IDENTITY_SUCCESSION"
            else:
                _set_signers(event, before)
                exact = signers[digest] == set(event.public_keys)
                event.error = None if exact else "E_IDENTITY_AUTH"
            occurs.update(_occurring(event.body))
            limitable.update(_limitable(event.body))
            pending.append((digest, before, True))
            pending.extend((child, event.body, False) for child in self.children.get(digest, ()))

    def tree(self, root: str, accepts: Callable[[str], bool]) -> frozenset[str]:
        """``T(X, root)``; ``accepts`` says whether an event passes §5.4 completely."""
        if root not in self.events or self.events[root].body["type"] != "inception":
            return frozenset()
        found = set()
        pending = [root]
        while pending:
            digest = pending.pop()
            if accepts(digest):
                found.add(digest)
                pending.extend(self.children.get(digest, ()))
        return frozenset(found)

    def lineage(self, digest: str) -> set[str]:
        """The event and its ancestors."""
        found = set()
        current: str | None = digest
        while current is not None:
            found.add(current)
            current = self.events[current].body["prev"]
        return found


class _Conflict(Exception):
    pass


def _select(
    candidates: list[str], leading: set[str], removed: list[str]
) -> str | None:
    """At most one candidate; the pin decides between several (§5.6)."""
    pinned = [digest for digest in candidates if digest in leading]
    if pinned and len(candidates) > 1:
        removed.extend(digest for digest in candidates if digest not in pinned)
        candidates = pinned
    if len(candidates) > 1:
        raise _Conflict
    return candidates[0] if candidates else None


def _find_path(
    forest: Forest, tree: frozenset[str], root: str, leading: set[str]
) -> tuple[list[str], bool]:
    """The path of §5.6 and whether a pin removed an alternative."""
    events = forest.events

    def successors(digest: str) -> list[str]:
        return [child for child in forest.children.get(digest, ()) if child in tree]

    path, removed = [root], []
    look_for_recovery = True
    while True:
        last = path[-1]
        if look_for_recovery:
            # A: reachable from the last event through events of the control key.
            recoveries, pending = [], [last]
            while pending:
                for child in successors(pending.pop()):
                    if _is_recovering(events[child].body):
                        recoveries.append(child)
                    else:
                        pending.append(child)
            recovery = _select(recoveries, leading, removed)
            if recovery is not None:
                segment = [recovery]
                while events[segment[-1]].body["prev"] != last:
                    segment.append(events[segment[-1]].body["prev"])
                path.extend(reversed(segment))
                continue
            # No recovery in all of A: none after any later event of this epoch.
            look_for_recovery = False
        following = _select(successors(last), leading, removed)
        if following is None:
            return path, bool(removed)
        path.append(following)


def _earlier(cutoffs: dict[str, str], key: str, at: str) -> None:
    if key not in cutoffs or at < cutoffs[key]:
        cutoffs[key] = at


def _collect_cutoffs(log: Log, bodies: list[dict[str, Any]]) -> None:
    """The cutoffs of §5.8 over the events of the path."""
    earlier_keys: set[str] = set()
    for body in bodies:
        for entry in body["cutoffs"]:
            _earlier(log.cutoffs, entry["key"], entry["at"])
            if entry["reason"] != "retired":
                _earlier(log.hard_cutoffs, entry["key"], entry["at"])
        history = body["history_cutoff"]
        if history is not None:
            only_composite = body["reason"] == "algorithm-failure"
            for key in earlier_keys:
                if not only_composite or suites.suite_name(key) == COMPOSITE:
                    _earlier(log.cutoffs, key, history)
                    _earlier(log.hard_cutoffs, key, history)
        earlier_keys.update(entry["key"] for entry in body["keys"])


def _settled_count(forest: Forest, path: list[str], leading: set[str]) -> int:
    """How many events at the start of the path are settled (§5.7)."""
    settled = 1
    for position, digest in enumerate(path):
        if digest in leading:
            settled = max(settled, position + 1)
        if _is_recovering(forest.events[digest].body):
            settled = max(settled, position)
    return settled


def resolve(
    forest: Forest,
    policy: Policy,
    root: str | None,
    pin: str | None,
    accepts: Callable[[str], bool],
    bound: Callable[[str], "str | None"],
) -> Log:
    """The state of the log for ``root``; ``pin`` is the ``head`` of the anchor."""
    if root is None:
        return Log("E_IDENTITY_UNTRUSTED")
    tree = forest.tree(root, accepts)
    if not tree:
        return Log("E_IDENTITY_LOG")
    if pin is not None and pin not in tree:
        return Log("E_IDENTITY_PIN", tree)
    leading = forest.lineage(pin) if pin is not None else set()
    try:
        path, conflict = _find_path(forest, tree, root, leading)
    except _Conflict:
        return Log("E_IDENTITY_FORK", tree)
    if pin is not None and pin not in path:
        return Log("E_IDENTITY_FORK", tree)
    for digest in path[_settled_count(forest, path, leading):]:
        suite = suites.suite_name(forest.events[digest].authorising)
        if policy.suite_error(suite, bound(digest)) is not None:
            return Log("E_IDENTITY_POLICY", tree)
    head = forest.events[path[-1]].body
    log = Log(
        None,
        tree=tree,
        path=tuple(path),
        on_path=frozenset(path),
        head=path[-1],
        seq=head["seq"],
        epoch=head["epoch"],
        head_keys=frozenset(entry["key"] for entry in head["keys"]),
        conflict=conflict,
    )
    _collect_cutoffs(log, [forest.events[digest].body for digest in path])
    return log


def events_of(by_digest: dict[str, list[RecordFile]]) -> dict[str, RecordFile]:
    return {
        digest: copies[0] for digest, copies in by_digest.items() if copies[0].kind == IDENTITY
    }
