# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Signed ``weave-record/2`` material for the tests.

Everything is built here from the constructions of ``spec/weave-record-2.md``,
without the package under test, so that a wrong construction in the verifier
cannot be hidden by the same mistake in the test. All keys are derived from
public strings; they are test keys and protect nothing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import zipfile
from functools import lru_cache
from typing import Any

from Crypto.PublicKey import MLDSA, SLHDSA
from Crypto.Signature import mldsa, slhdsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

COMPOSITE = "mldsa65-ed25519-sha512"
SLH = "slhdsa-sha2-192s"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
NOW = "2026-12-26T00:00:00.000Z"
T1 = "2026-01-01T00:00:00.000Z"
T2 = "2026-02-01T00:00:00.000Z"
T3 = "2026-03-01T00:00:00.000Z"
LATER = "2027-06-01T00:00:00.000Z"
PROJECT = "test-project"


def cj(value: Any) -> bytes:
    """WR-CJ; the member names in these tests are ASCII, so code-point order is right."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def digest(purpose: str, data: bytes) -> str:
    prefix = "weave-record/2/%s\n" % purpose
    return "sha384:" + hashlib.sha384(prefix.encode() + data).hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    return digest("record", cj({k: v for k, v in record.items() if k != "sigs"}))


def file_digest(data: bytes) -> str:
    return digest("file", data)


def _randfunc(seed: str):
    stream = hashlib.shake_256(b"weave-record/2 public test key\n" + seed.encode()).digest(256)
    position = [0]

    def read(count: int) -> bytes:
        position[0] += count
        return stream[position[0] - count : position[0]]

    return read


class Key:
    """A deterministic test key of one suite."""

    def __init__(self, name: str, suite: str = COMPOSITE) -> None:
        self.name, self.suite = name, suite
        read = _randfunc(suite + "/" + name)
        if suite == COMPOSITE:
            self._pq = MLDSA.generate(param_set=MLDSA.ML_DSA_65, randfunc=read)
            self._ed = Ed25519PrivateKey.from_private_bytes(read(32))
            self.public = self._pq.pk + self._ed.public_key().public_bytes_raw()
        else:
            self._pq = SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHA2_192s, randfunc=read)
            self.public = self._pq.pk
        material = b"weave-record/2/key-id\n" + suite.encode() + b"\n" + self.public
        self.id = suite + ":" + hashlib.sha384(material).hexdigest()

    @lru_cache(maxsize=None)  # noqa: B019 - keys live as long as the test session
    def sign(self, message: bytes) -> bytes:
        if self.suite == SLH:
            scheme = slhdsa.new(self._pq, context=b"weave-record/2", deterministic=True)
            return scheme.sign(message)
        first, second = self.components(message)
        return first + second

    def components(self, message: bytes) -> tuple[bytes, bytes]:
        body = b"CompositeAlgorithmSignatures2025" + LABEL + b"\0" + hashlib.sha512(message).digest()
        scheme = mldsa.new(self._pq, context=LABEL, deterministic=True)
        return scheme.sign(body), self._ed.sign(body)


@lru_cache(maxsize=None)
def key(name: str, suite: str = COMPOSITE) -> Key:
    return Key(name, suite)


def message(purpose: str, signer: dict[str, Any], subject_digest: str) -> bytes:
    return "\n".join(
        (
            "weave-record/2/signature", purpose, signer["key"].partition(":")[0],
            signer["identity"], signer["event"] or "-", signer["key"], subject_digest,
        )
    ).encode()


def identity_id(name: str) -> str:
    return "weave-id:" + hashlib.sha256(b"test identity " + name.encode()).hexdigest()


def key_entry(k: Key, purpose: str, valid_until: str | None = None) -> dict[str, Any]:
    return {
        "key": k.id, "public_key": b64(k.public), "purpose": purpose, "valid_until": valid_until,
    }


def attach(value: dict[str, Any], purpose: str, keys: list[Key]) -> dict[str, Any]:
    """Return ``value`` with ``sigs`` by ``keys`` for its ``signers``."""
    by_id = {k.id: k for k in keys}
    value = {k: v for k, v in value.items() if k != "sigs"}
    content = record_digest(value)
    value["sigs"] = [
        {"key": s["key"], "value": b64(by_id[s["key"]].sign(message(purpose, s, content)))}
        for s in value["signers"]
    ]
    return value


class Person:
    """An identity with its log; ``head`` is the event that new records cite."""

    def __init__(self, name: str, cls: str = "human", **options: Any) -> None:
        self.name, self.cls, self.id = name, cls, identity_id(name)
        self.count = 0
        self.epoch_recovery = key(name + "/recovery0", SLH)
        self.control = key(name + "/control0")
        self.record_key = key(name + "/record0")
        self.manifest_key = key(name + "/manifest0")
        body = self._body(
            type="inception", seq=0, epoch=0, prev=None, recovery=self.epoch_recovery.id,
            keys=self.key_entries(**options),
        )
        self.inception = self.sign_event(body, self.current_keys())
        self.head = self.inception
        self.log = [self.inception]

    def current_keys(self) -> list[Key]:
        return [self.control, self.record_key, self.manifest_key]

    def key_entries(self, valid_until: str | None = None) -> list[dict[str, Any]]:
        return sorted(
            (
                key_entry(self.control, "control"),
                key_entry(self.record_key, "record", valid_until),
                key_entry(self.manifest_key, "manifest"),
            ),
            key=lambda entry: entry["key"],
        )

    def _body(self, **members: Any) -> dict[str, Any]:
        body = {
            "class": self.cls, "recovery_key": None, "reason": None, "cutoffs": [],
            "history_cutoff": None,
        }
        return {**body, **members}

    def sign_event(
        self, body: dict[str, Any], signers: list[Key], **changes: Any
    ) -> dict[str, Any]:
        value = {
            "format": "weave-record/2", "kind": "weave.identity",
            "origin": {"project": PROJECT, "instance": self.id},
            "id": "event-%d-%s" % (body["seq"], body["type"]), "stage": "accepted",
            "actor": {"type": self.cls, "identity": self.id}, "recorded_at": T1, "body": body,
            "signers": sorted(
                ({"event": None, "identity": self.id, "key": k.id} for k in signers),
                key=lambda signer: signer["key"],
            ),
        }
        value.update(changes)
        return attach(value, "identity-event", signers)

    def next_body(self, kind: str, prev: dict[str, Any], **members: Any) -> dict[str, Any]:
        before = prev["body"]
        base = {
            "type": kind, "seq": before["seq"] + 1, "epoch": before["epoch"],
            "prev": record_digest(prev), "recovery": before["recovery"], "keys": before["keys"],
        }
        return self._body(**{**base, **members})

    def rotation(
        self, tag: str, prev: dict[str, Any] | None = None, *, control: Key | None = None,
        replace: tuple[str, ...] = ("record",), suite: str = COMPOSITE,
        extra_signers: tuple[Key, ...] = (), **members: Any,
    ) -> dict[str, Any]:
        """An event that replaces the keys of the purposes in ``replace``."""
        prev = prev or self.head
        fresh = {p: key("%s/%s/%s" % (self.name, p, tag), suite) for p in replace}
        entries = [e for e in prev["body"]["keys"] if e["purpose"] not in fresh]
        entries += [key_entry(k, p) for p, k in fresh.items()]
        body = self.next_body(
            "rotation", prev, keys=sorted(entries, key=lambda e: e["key"]), **members
        )
        return self.sign_event(body, [control or self.control, *fresh.values(), *extra_signers])

    def recovery(
        self, tag: str, prev: dict[str, Any] | None = None, *, reason: str = "key-compromise",
        suite: str = COMPOSITE, recovery: Key | None = None, **members: Any,
    ) -> dict[str, Any]:
        prev = prev or self.head
        used = recovery or self.epoch_recovery
        fresh = [
            (key("%s/%s/%s" % (self.name, p, tag), suite), p)
            for p in ("control", "record", "manifest")
        ]
        options = {
            "epoch": prev["body"]["epoch"] + 1, "reason": reason,
            "recovery": key("%s/recovery/%s" % (self.name, tag), SLH).id,
            "recovery_key": {"key": used.id, "public_key": b64(used.public)},
            "keys": sorted((key_entry(k, p) for k, p in fresh), key=lambda e: e["key"]),
        }
        if reason == "key-compromise" and not {"cutoffs", "history_cutoff"} & set(members):
            # §5.4: the owner states a cutoff for every key; this one is without effect.
            options["cutoffs"] = [
                {"at": LATER, "key": entry["key"], "reason": "retired"}
                for entry in prev["body"]["keys"] if entry["purpose"] != "control"
            ]
        body = self.next_body("recovery", prev, **{**options, **members})
        return self.sign_event(body, [used, *(k for k, _ in fresh)])

    def adopt(self, event: dict[str, Any], tag: str, suite: str = COMPOSITE) -> dict[str, Any]:
        """Make ``event`` the head and use its keys (tag of the event that made them)."""
        self.head = event
        self.log.append(event)
        listed = {entry["key"] for entry in event["body"]["keys"]}
        for purpose, name in (
            ("control", "control"), ("record", "record_key"), ("manifest", "manifest_key"),
        ):
            candidate = key("%s/%s/%s" % (self.name, purpose, tag), suite)
            if candidate.id in listed:
                setattr(self, name, candidate)
        return event

    def signer(self, k: Key | None = None, event: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "event": record_digest(event or self.head), "identity": self.id,
            "key": (k or self.record_key).id,
        }


def person(name: str, cls: str = "human", **options: Any) -> Person:
    return Person(name, cls, **options)


def reference(record: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        "origin": record["origin"], "id": record["id"], "digest": record_digest(record), **changes,
    }


def unsigned(actor: Person, /, kind: str = "test-project.note", **changes: Any) -> dict[str, Any]:
    """A record without signers (stage ``proposed``)."""
    value: dict[str, Any] = {
        "format": "weave-record/2", "kind": kind,
        "origin": {"project": PROJECT, "instance": actor.id}, "id": "record-1",
        "stage": "proposed", "actor": {"type": actor.cls, "identity": actor.id},
        "recorded_at": T2, "body": {}, "signers": [], "sigs": [],
    }
    value.update(changes)
    return value


def signed(
    actor: Person, /, kind: str = "test-project.note", *, cosigners: tuple[Person, ...] = (),
    keys: list[Key] | None = None, signers: list[dict[str, Any]] | None = None, **changes: Any,
) -> dict[str, Any]:
    value = unsigned(actor, kind, **{"stage": "accepted", **changes})
    people = (actor, *cosigners)
    value["signers"] = signers if signers is not None else sorted(
        (p.signer() for p in people), key=lambda s: s["key"]
    )
    return attach(value, "record", keys or [p.record_key for p in people])


def grant(
    granter: Person, grantee: Person, *, id: str = "grant-1", actor: dict[str, Any] | None = None,
    **terms: Any,
) -> dict[str, Any]:
    body = {
        "grantee": {"identity": grantee.id, "inception": record_digest(grantee.inception)},
        "kinds": ["test-project.note"], "actions": ["accept", "propose"], "scope": ["all"],
        "valid_until": None, "depth": 0, "evidence": None, "remedy": None, **terms,
    }
    changes = {"actor": actor} if actor else {}
    return signed(granter, "weave.grant", id=id, body={"action": "grant", "grant": body}, **changes)


def agent_actor(agent: Person, by: dict[str, Any], principal: Person) -> dict[str, Any]:
    return {
        "type": "agent", "identity": agent.id, "model": "acme/model@1",
        "idempotency_key": "action-1", "on_behalf_of": principal.id, "grant": reference(by),
    }


def revoke_grant(
    granter: Person, target: dict[str, Any], at: str = T3, id: str = "revoke-1", **changes: Any
) -> dict[str, Any]:
    body = {"action": "revoke", "revoke": {"grant": reference(target), "at": at, "cause": "ended", "reason": None}}
    return signed(granter, "weave.grant", id=id, body=body, **changes)


def consent(giver: Person, **changes: Any) -> dict[str, Any]:
    body = {
        "purpose": "research", "scope": ["all"], "valid_from": T1, "valid_until": None,
        "data_subject": None, "terms": None, **changes,
    }
    return signed(giver, "weave.consent.granted", id="consent-1", body=body)


def revoke_consent(
    giver: Person, target: dict[str, Any], at: str = T3, **changes: Any
) -> dict[str, Any]:
    body = {"revokes": reference(target), "at": at, "reason": None}
    return signed(giver, "weave.consent.revoked", id="consent-revoked-1", body=body, **changes)


def erasure(actor: Person, /, erased: dict[str, Any], basis: Any = None, **changes: Any) -> dict[str, Any]:
    body = {
        "erased": reference(erased), "reason": "legal", "reason_note": None, "basis": basis,
        "executed_at": None,
    }
    return signed(actor, "weave.erasure", body=body, **{"id": "erasure-1", **changes})


def placeholder(erased: dict[str, Any], attestation: dict[str, Any]) -> dict[str, Any]:
    return {
        "attestation": reference(attestation), "digest": record_digest(erased),
        "format": "weave-record/2", "id": erased["id"], "kind": "weave.erased",
        "origin": erased["origin"],
    }


def policy(
    *people: Person, pins: dict[str, str] | None = None, now: str = NOW,
    composite: tuple[str, str | None] = ("approved", None),
    slh: tuple[str, str | None] = ("approved", None), digest_cutoff: str | None = None,
    tsa: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    return {
        "format": "weave-policy/1", "version": 1, "evaluation_time": now,
        "suites": {
            COMPOSITE: {"state": composite[0], "cutoff": composite[1]},
            SLH: {"state": slh[0], "cutoff": slh[1]},
        },
        "digest_cutoff": digest_cutoff,
        "anchors": sorted(
            (
                {
                    "identity": p.id, "inception": record_digest(p.inception),
                    "head": (pins or {}).get(p.id),
                }
                for p in people
            ),
            key=lambda anchor: anchor["identity"],
        ),
        "tsa": [
            {"certificate": name, "cutoff": cutoff} for name, cutoff in sorted((tsa or {}).items())
        ],
    }


# ---------------------------------------------------------------------------
# Containers
# ---------------------------------------------------------------------------


def manifest_digest(data: bytes) -> str:
    return digest("manifest", data[:-1] if data.endswith(b"\n") else data)


class Box:
    """The files of a container, with receipts added one by one."""

    def __init__(
        self, publisher: Person, contents: list[dict[str, Any]], *,
        blobs: tuple[bytes, ...] = (), previous: tuple[str, bytes] | None = None,
        raw: dict[str, bytes] | None = None, manifest_changes: dict[str, Any] | None = None,
        signers: list[dict[str, Any]] | None = None, keys: list[Key] | None = None,
    ) -> None:
        self.files: dict[str, bytes] = {}
        entries = []
        for record in contents:
            name, data = record_digest(record), cj(record)
            self.files["records/%s.json" % name[7:]] = data
            entries.append(
                {
                    "digest": name, "file_digest": file_digest(data), "id": record["id"],
                    "kind": record["kind"],
                }
            )
        listed = []
        for blob in blobs:
            name = digest("blob", blob)
            self.files["blobs/sha384/" + name[7:]] = blob
            listed.append({"digest": name, "size": len(blob)})
        link = None
        if previous is not None:
            form, data = previous
            self.files["previous/manifest.json"] = data
            if form == "weave-record/1":
                name = "sha256:" + hashlib.sha256(
                    b"weave-record/1/manifest-digest\n" + data
                ).hexdigest()
            else:
                name = manifest_digest(data)
            link = {"digest": name, "format": form}
        self.files.update(raw or {})
        self.manifest = {
            "format": "weave-record/2", "origin": {"project": PROJECT, "instance": publisher.id},
            "created_at": T2, "records": sorted(entries, key=lambda e: e["digest"]),
            "blobs": sorted(listed, key=lambda e: e["digest"]), "previous_manifest": link,
            "signers": signers or [publisher.signer(publisher.manifest_key)],
            **(manifest_changes or {}),
        }
        self.timestamps: list[dict[str, str]] = []
        self.receipts: list[bytes] = []
        self.reseal(keys or [publisher.manifest_key])

    def reseal(self, keys: list[Key]) -> None:
        """Sign the current manifest."""
        data = cj(self.manifest)
        self.files["manifest.json"] = data
        name = manifest_digest(data)
        by_id = {k.id: k for k in keys}
        self.signatures = [
            {
                "key": s["key"],
                "value": b64(by_id[s["key"]].sign(message("manifest", s, name))),
            }
            for s in self.manifest["signers"]
        ]
        self.write_attestation()

    def write_attestation(self, **changes: Any) -> None:
        value = {
            "format": "weave-record/2", "digest": manifest_digest(self.files["manifest.json"]),
            "signatures": self.signatures, "timestamps": self.timestamps, **changes,
        }
        self.files["signatures/manifest.sig.json"] = cj(value)

    def imprint(self, name: str = "sha384") -> bytes:
        """The message imprint of the next receipt (§9.2)."""

        def h(data: bytes) -> str:
            return hashlib.new(name, b"weave-record/2/file\n" + data).hexdigest()

        listing = None
        if name == "sha512":
            listing = [
                {"digest": h(data), "path": path}
                for path, data in sorted(self.files.items())
                if not path.startswith("signatures/")
            ]
        value = {
            "files": listing, "hash": name, "manifest": h(self.files["manifest.json"]),
            "receipts": [h(data) for data in self.receipts], "signatures": self.signatures,
        }
        return hashlib.new(name, b"weave-record/2/evidence\n" + cj(value)).digest()

    def stamp(self, tsa: Any, at: str, name: str = "sha384", **options: Any) -> "Box":
        """Add a receipt; ``at`` is a GeneralizedTime such as ``20260201000000Z``."""
        data = tsa.receipt(options.pop("imprint", None) or self.imprint(name), at, name, **options)
        return self.add_receipt(data, name)

    def add_receipt(self, data: bytes, name: str = "sha384") -> "Box":
        self.receipts.append(data)
        self.timestamps.append({"digest": file_digest(data), "hash": name})
        self.files["signatures/timestamp-%d.tsr" % len(self.receipts)] = data
        self.write_attestation()
        return self

    def as_evidence(self, number: int) -> dict[str, bytes]:
        """The files that carry this container's evidence as ``evidence/<number>/``."""
        base = "evidence/%d/" % number
        carried = {
            base + "manifest.json": self.files["manifest.json"],
            base + "manifest.sig.json": self.files["signatures/manifest.sig.json"],
        }
        for index, data in enumerate(self.receipts, 1):
            carried[base + "timestamp-%d.tsr" % index] = data
        return carried

    def write(self, directory: pathlib.Path) -> pathlib.Path:
        for path, data in self.files.items():
            target = directory / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return directory

    def write_zip(self, path: pathlib.Path, extra: tuple[tuple[str, bytes], ...] = ()) -> pathlib.Path:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in (*self.files.items(), *extra):
                # A deflated empty member has two octets: a directory must be stored.
                method = zipfile.ZIP_STORED if name.endswith("/") else zipfile.ZIP_DEFLATED
                archive.writestr(name, data, compress_type=method)
        return path


# ---------------------------------------------------------------------------
# A time-stamping authority
# ---------------------------------------------------------------------------


def tlv(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    length = len(content)
    if length < 128:
        return bytes([tag, length]) + content
    size = (length.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + length.to_bytes(size, "big") + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, *parts)


def set_of(*parts: bytes) -> bytes:
    return tlv(0x31, *sorted(parts))


def integer(value: int) -> bytes:
    return tlv(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def oid(dotted: str) -> bytes:
    first, second, *rest = (int(part) for part in dotted.split("."))
    content = bytearray([40 * first + second])
    for value in rest:
        groups = [value & 0x7F]
        while value := value >> 7:
            groups.append(value & 0x7F | 0x80)
        content += bytes(reversed(groups))
    return tlv(6, bytes(content))


NULL = b"\x05\x00"
HASH = {
    "sha256": oid("2.16.840.1.101.3.4.2.1"), "sha384": oid("2.16.840.1.101.3.4.2.2"),
    "sha512": oid("2.16.840.1.101.3.4.2.3"),
}
TIMESTAMPING = "1.3.6.1.5.5.7.3.8"


class Tsa:
    """A TSA whose certificate and tokens are assembled octet by octet."""

    #: algorithm -> (digest, signature algorithm identifier)
    ROWS = {
        "ml-dsa-65": ("sha512", seq(oid("2.16.840.1.101.3.4.3.18"))),
        "slh-dsa-sha2-192s": ("sha512", seq(oid("2.16.840.1.101.3.4.3.22"))),
        "rsa-pkcs1-sha256": ("sha256", seq(oid("1.2.840.113549.1.1.11"), NULL)),
        "rsa-pkcs1-sha384": ("sha384", seq(oid("1.2.840.113549.1.1.1"), NULL)),
        "ecdsa-p256-sha256": ("sha256", seq(oid("1.2.840.10045.4.3.2"))),
        "ecdsa-p384-sha384": ("sha384", seq(oid("1.2.840.10045.4.3.3"))),
    }

    def __init__(
        self, name: str = "tsa", algorithm: str = "ml-dsa-65", *, usage: str = TIMESTAMPING,
        validity: tuple[str, str] = ("20200101000000Z", "20491231235959Z"),
        spki: bytes | None = None,
    ) -> None:
        self.algorithm = algorithm
        if algorithm == "ml-dsa-65":
            self._key = MLDSA.generate(
                param_set=MLDSA.ML_DSA_65, randfunc=_randfunc("tsa/" + name)
            )
            own_spki = seq(self.ROWS[algorithm][1], tlv(3, b"\0" + self._key.pk))
        elif algorithm == "slh-dsa-sha2-192s":
            self._key = SLHDSA.generate(
                param_set=SLHDSA.SLH_DSA_SHA2_192s, randfunc=_randfunc("tsa/" + name)
            )
            own_spki = seq(self.ROWS[algorithm][1], tlv(3, b"\0" + self._key.pk))
        else:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec, rsa

            if algorithm.startswith("rsa"):
                self._key = rsa.generate_private_key(65537, 2048)
            else:
                curve = ec.SECP256R1() if "p256" in algorithm else ec.SECP384R1()
                self._key = ec.generate_private_key(curve)
            own_spki = self._key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        self.issuer = seq(set_of(seq(oid("2.5.4.3"), tlv(12, name.encode()))))
        filler = seq(oid("1.2.840.10045.4.3.2"))
        extension = seq(oid("2.5.29.37"), tlv(4, seq(oid(usage))))
        begin, end = (tlv(24, moment.encode()) for moment in validity)
        tbs = seq(
            tlv(0xA0, integer(2)), integer(7), filler, self.issuer, seq(begin, end), self.issuer,
            spki or own_spki, tlv(0xA3, seq(extension)),
        )
        # The signature of the certificate is not checked (§9.5): a filler is enough.
        self.certificate = seq(tbs, filler, tlv(3, b"\0" + seq(integer(1), integer(1))))
        self.fingerprint = "sha384:" + hashlib.sha384(self.certificate).hexdigest()

    def _sign(self, data: bytes, digest_name: str) -> bytes:
        if self.algorithm == "ml-dsa-65":
            return mldsa.new(self._key, deterministic=True).sign(data)
        if self.algorithm == "slh-dsa-sha2-192s":
            return slhdsa.new(self._key, deterministic=True).sign(data)
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding

        chosen = getattr(hashes, digest_name.upper())()
        if self.algorithm.startswith("rsa"):
            return self._key.sign(data, padding.PKCS1v15(), chosen)
        return self._key.sign(data, ec.ECDSA(chosen))

    def receipt(
        self, imprint: bytes, at: str, name: str = "sha384", *, accuracy: bytes = b"",
        digest_name: str | None = None, signature_algorithm: bytes | None = None,
        digest_parameters: bytes = b"", with_certificate: bool = True, status: int = 0,
        ess_hash: str = "sha512", ess_of: bytes | None = None, imprint_name: str | None = None,
        break_signature: bool = False, attributes: bool = True, omit: int | None = None,
        signature: bytes | None = None,
    ) -> bytes:
        row_digest, row_signature = self.ROWS[self.algorithm]
        digest_name = digest_name or row_digest
        info = seq(
            integer(1), oid("1.2.3.4"), seq(seq(HASH[imprint_name or name]), tlv(4, imprint)),
            integer(99), tlv(24, at.encode()), accuracy,
        )
        certificate_hash = hashlib.new(ess_hash, ess_of or self.certificate).digest()
        ess = seq(
            seq(seq(*([] if ess_hash == "sha256" else [seq(HASH[ess_hash])]),
                    tlv(4, certificate_hash)))
        )
        attribute_list = [
            seq(oid("1.2.840.113549.1.9.3"), set_of(oid("1.2.840.113549.1.9.16.1.4"))),
            seq(
                oid("1.2.840.113549.1.9.4"),
                set_of(tlv(4, hashlib.new(digest_name, info).digest())),
            ),
            seq(oid("1.2.840.113549.1.9.16.2.47"), set_of(ess)),
            seq(oid("1.2.3.5"), set_of(NULL)),  # an unknown attribute is ignored
        ]
        if omit is not None:
            del attribute_list[omit]
        signed_attributes = set_of(*attribute_list)
        signature = signature or self._sign(signed_attributes, digest_name)
        if break_signature:
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        digest_algorithm = seq(HASH[digest_name], digest_parameters)
        signer = seq(
            integer(1), seq(self.issuer, integer(7)), digest_algorithm,
            b"\xa0" + signed_attributes[1:] if attributes else b"",
            signature_algorithm or row_signature, tlv(4, signature),
        )
        content = seq(oid("1.2.840.113549.1.9.16.1.4"), tlv(0xA0, tlv(4, info)))
        certificates = tlv(0xA0, self.certificate) if with_certificate else b""
        data = seq(integer(3), set_of(digest_algorithm), content, certificates, set_of(signer))
        token = seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, data))
        return seq(seq(integer(status)), token)


@lru_cache(maxsize=None)
def tsa(name: str = "tsa", algorithm: str = "ml-dsa-65") -> Tsa:
    return Tsa(name, algorithm)
