#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
"""Gate: no private key material in the repository except the listed public test keys.

Every file that git tracks, and every untracked file that git does not ignore, is
searched for

- ``pem``       a PEM private key block of any type (also escaped inside a string);
- ``der``       a complete DER private key (PKCS #8, PKCS #1 or SEC1), as a file or
                as base64 in a text;
- ``openssh``   the body of an OpenSSH private key;
- ``keyfile``   content of the encrypted key file format of the writer library;
- ``filename``  a file whose name says that it is a private key or seed;
- ``seed``      a member, variable or constant named like a secret (seed, private
                key, secret key, ...) that is assigned 32 or more octets of
                high-entropy hex, base64 or an octet list;
- ``token``     well-known access-token formats.

A finding is accepted only when ``security/public-test-keys.json`` lists the path
with the SHA-256 of the complete file, the rules that may match, and a reason.
A listed file that changed, vanished or no longer matches is a failure, so the
list cannot go stale. The findings name the file, line and rule, never the value.

Limits. This is a pattern search. It does not find a secret with a neutral name,
one that is encrypted, compressed or split, and it reads the working tree, not the
git history.

Exit status: 0 = pass, 1 = finding, 2 = usage or environment error.

Usage:
    python tools/check_secrets.py               # CI gate
    python tools/check_secrets.py --self-test   # positive controls: every rule fires
    python tools/check_secrets.py --suggest     # entries for unlisted findings (review them)
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import re
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

REPO = Path(__file__).resolve().parent.parent
ALLOWLIST_REL = "security/public-test-keys.json"
ALLOWLIST_FORMAT = "hyphaweave-public-test-keys/1"

# The markers are assembled so that this file does not contain them.
_KEY_WORD = "PRIVATE" + " KEY"
_KEYFILE_WORD = "hw-" + "keyfile/"

_NL = r"(?:\\r|\\n|\s|\"|'|\\)"
PEM = re.compile(
    rf"-----BEGIN (?:[A-Z0-9]+ )*{_KEY_WORD}(?: BLOCK)?-----(?:{_NL}|[A-Za-z-]+: [^\n]*)*"
    rf"[A-Za-z0-9+/]{{16,}}"
)
OPENSSH = re.compile("b3BlbnNzaC1rZXk" + "tdjE[A-Za-z0-9+/]{40,}")
#: The format line followed by further lines of the file, not a mention in prose.
KEYFILE = re.compile(
    rf"(?m)^[\"'\s]*{re.escape(_KEYFILE_WORD)}\d+(?:\\n|\s|\"|')+[a-z][a-z0-9_-]*[ :=]"
)
TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|AKIA[0-9A-Z]{16}|"
    r"crates?\.io[_-]token\s*=\s*\"\w{32,}|pypi-AgE[A-Za-z0-9_-]{50,}|"
    r"xox[abprs]-[A-Za-z0-9-]{20,})\b"
    r"|AGE-SECRET-" + r"KEY-1[A-Z0-9]{50,}"
)
BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{60,}={0,2}")
FILENAME = re.compile(
    r"(?i)(?:\.(?:seed|key|p8|pk8|pkcs8|p12|pfx|jks|keystore|ppk|kdbx|sk|skey|secret|hwkey)|"
    r"\.key\.(?:pem|der|bin|txt)|\.(?:sk|priv|private|secret|seed)\.(?:pem|der|bin|hex|txt|b64))$"
    r"|(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.npmrc|\.pypirc|\.netrc|\.env(?:\.[a-z]+)?)$"
)
SECRET_WORD = re.compile(
    r"(?i)seed|secret|priv|signing[_-]?key|passphrase|password|entropy|(?<![a-z0-9])sk(?![a-z0-9])"
)
#: A run of 32 or more octets in hex or base64, and a list of 32 or more octets.
VALUE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{43,}={0,2}(?![A-Za-z0-9+/=_-])")
#: Hex that a document wraps over several lines, as RFCs print keys.
WRAPPED = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{16,63}(?:\s+[0-9a-fA-F]{16,64}(?![A-Za-z0-9]))+")
OCTETS = re.compile(
    r"(?i)(?<![\w,])(?:0x[0-9a-f]{1,2}|\d{1,3})(?:u8)?(?:\s*,\s*(?:0x[0-9a-f]{1,2}|\d{1,3})(?:u8)?\b){31,}"
)
#: What may stand between a secret's name and its value: the end of the text before the value.
BEFORE_VALUE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<name>(?:(?:secret|private) )?[A-Za-z0-9_-]{1,64})[\"']?"  # name
    r"\s*(?::[A-Za-z_&\[\]<>;'0-9 .]{0,40}=|:|=|,|\()\s*"  # separator, with a type if any
    r"&?(?:[A-Za-z_][\w.:]{0,60}!?\s*\(\s*){0,3}"  # calls such as bytes.fromhex(
    r"&?(?:b|br|r)?[\"'\[{(]?\s*\Z"
)
BEFORE = 200
MAX_FILE = 64 * 1024 * 1024
RULES = ("pem", "der", "openssh", "keyfile", "filename", "seed", "token")


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    line: int


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #


def entropy(symbols: str | bytes) -> float:
    """Shannon entropy of the symbol frequencies, in bits per symbol."""
    counts = Counter(symbols)
    total = len(symbols)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def looks_random(value: str) -> bool:
    """True for hex or base64 text that decodes to 32 or more octets of high entropy.

    32 random octets have about 4.9 bits per octet and hardly ever less than 4.3;
    names, repeated octets and counters used as test input are below or excluded.
    """
    body = value.rstrip("=")
    if re.fullmatch(r"[0-9a-fA-F]+", body):
        if len(body) % 2 or len(body) < 64:
            return False
        raw = bytes.fromhex(body)
    else:
        if len(body) % 4 == 1 or not re.search(r"\d", body) or not re.search(r"[A-Z]", body):
            return False
        try:
            raw = base64.urlsafe_b64decode(
                body.translate(str.maketrans("+/", "-_")) + "=" * (-len(body) % 4)
            )
        except (binascii.Error, ValueError):  # pragma: no cover - alphabet is checked
            return False
    return len(raw) >= 32 and _random_octets(raw)


def _random_octets(raw: bytes) -> bool:
    if len({(b - a) % 256 for a, b in zip(raw, raw[1:])}) <= 2:  # constant or counting
        return False
    return entropy(raw) >= 4.0


def _der_header(raw: bytes) -> tuple[int, int, int] | None:
    """(tag, start of content, end of content) of the first TLV of *raw*."""
    if len(raw) < 2:
        return None
    length, start = raw[1], 2
    if length & 0x80:
        size = length & 0x7F
        if not 1 <= size <= 4 or len(raw) < 2 + size:
            return None
        length, start = int.from_bytes(raw[2 : 2 + size], "big"), 2 + size
    return raw[0], start, start + length


def is_der_private_key(raw: bytes) -> bool:
    """PKCS #8, encrypted PKCS #8 with PBES2, PKCS #1 or SEC1, by structure."""
    outer = _der_header(raw)
    if outer is None or outer[0] != 0x30 or not outer[1] < outer[2] <= len(raw):
        return False
    if outer[2] < len(raw) - 2:
        return False
    content = raw[outer[1] : outer[2]]
    first = _der_header(content)
    if first is None:
        return False
    if first[0] == 0x30:  # EncryptedPrivateKeyInfo: AlgorithmIdentifier with PBES2
        return bytes.fromhex("06092a864886f70d01050d") in content[:20]
    if first[0] != 0x02 or first[2] - first[1] != 1:
        return False
    version, second = content[first[1]], _der_header(content[first[2] :])
    if second is None:
        return False
    if version in (0, 1) and second[0] == 0x30:  # PKCS #8: AlgorithmIdentifier, OCTET STRING
        algorithm = content[first[2] :][second[1] : second[2]]
        after = content[first[2] + second[2] :]
        return algorithm[:1] == b"\x06" and after[:1] == b"\x04"
    if version == 0 and second[0] == 0x02:  # PKCS #1: at least nine INTEGERs
        rest, integers = content, 0
        while rest:
            header = _der_header(rest)
            if header is None or header[0] != 0x02:
                return False
            integers, rest = integers + 1, rest[header[2] :]
        return integers >= 9
    return version == 1 and second[0] == 0x04 and second[2] - second[1] >= 24  # SEC1


def _base64_keys(text: str) -> Iterator[int]:
    for match in BASE64_RUN.finditer(text):
        run = match.group(0)
        if run[0] != "M":  # base64 of 0x30..: every DER SEQUENCE starts with "M"
            continue
        body = run.rstrip("=").translate(str.maketrans("-_", "+/"))
        body = body[: len(body) - (len(body) % 4 == 1)]
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
        if is_der_private_key(raw):
            yield match.start()


def _secret_name(text: str, value_at: int) -> int | None:
    """Offset of the name of a secret to which the value at *value_at* is given."""
    start = max(0, value_at - BEFORE)
    before = text[start:value_at]
    if not SECRET_WORD.search(before):
        return None
    match = BEFORE_VALUE.search(before)
    if match is None or not SECRET_WORD.search(match.group("name")):
        return None
    return start + match.start("name")


def scan_bytes(path: str, data: bytes) -> list[Finding]:
    found: set[Finding] = set()
    if FILENAME.search(path):
        found.add(Finding(path, "filename", 0))
    if is_der_private_key(data):
        found.add(Finding(path, "der", 0))
    # Latin-1 maps every octet, so text inside binary files is searched as well.
    text = data.decode("latin-1")

    def add(rule: str, offset: int) -> None:
        found.add(Finding(path, rule, text.count("\n", 0, offset) + 1))

    if _KEY_WORD in text:
        for match in PEM.finditer(text):
            add("pem", match.start())
    for rule, pattern in (("openssh", OPENSSH), ("keyfile", KEYFILE), ("token", TOKEN)):
        for match in pattern.finditer(text):
            add(rule, match.start())
    for offset in _base64_keys(text):
        add("der", offset)
    for match in VALUE.finditer(text):
        name_at = _secret_name(text, match.start())
        if name_at is not None and looks_random(match.group(0)):
            add("seed", name_at)
    for match in WRAPPED.finditer(text):
        value = re.sub(r"\s+", "", match.group(0))[:64]  # a second value can follow the first
        name_at = _secret_name(text, match.start())
        if name_at is not None and looks_random(value):
            add("seed", name_at)
    for match in OCTETS.finditer(text):
        name_at = _secret_name(text, match.start())
        if name_at is None:
            continue
        numbers = [int(item, 0) for item in
                   re.findall(r"0x[0-9a-f]+|\d+", match.group(0).lower().replace("u8", ""))]
        if max(numbers) < 256 and _random_octets(bytes(numbers)):
            add("seed", name_at)
    return sorted(found, key=lambda item: (item.path, item.line, item.rule))


# --------------------------------------------------------------------------- #
# Repository and allowlist
# --------------------------------------------------------------------------- #


def list_files(repo: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        capture_output=True, check=True,
    )
    names = {name.decode("utf-8", "surrogateescape") for name in result.stdout.split(b"\0") if name}
    if not names:
        raise ValueError("git lists no files")
    return sorted(names)


def load_allowlist(repo: Path) -> dict[str, dict]:
    path = repo / ALLOWLIST_REL
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("format") != ALLOWLIST_FORMAT:
        raise ValueError(f"{ALLOWLIST_REL}: format is not {ALLOWLIST_FORMAT!r}")
    entries: dict[str, dict] = {}
    for entry in document["files"]:
        if set(entry) != {"path", "sha256", "rules", "reason"}:
            raise ValueError(f"{ALLOWLIST_REL}: an entry has other members than "
                             "path, sha256, rules, reason")
        if entry["path"] in entries:
            raise ValueError(f"{ALLOWLIST_REL}: {entry['path']} is listed twice")
        if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) or not entry["reason"].strip():
            raise ValueError(f"{ALLOWLIST_REL}: {entry['path']}: bad sha256 or empty reason")
        if not entry["rules"] or not set(entry["rules"]) <= set(RULES):
            raise ValueError(f"{ALLOWLIST_REL}: {entry['path']}: bad rules")
        entries[entry["path"]] = entry
    return entries


def check(repo: Path, names: list[str], allowlist: dict[str, dict]) -> tuple[list[str], list[Finding]]:
    """Return (problems, unlisted findings)."""
    problems: list[str] = []
    unlisted: list[Finding] = []
    matched: set[str] = set()
    for name in names:
        path = repo / name
        if path.is_symlink():
            data = str(path.readlink()).encode("utf-8", "surrogateescape")
        elif not path.is_file():
            continue  # deleted in the working tree, or a submodule directory
        elif path.stat().st_size > MAX_FILE:
            problems.append(f"{name}: larger than {MAX_FILE} octets, not searched")
            continue
        else:
            data = path.read_bytes()
        findings = scan_bytes(name, data)
        entry = allowlist.get(name)
        if entry is not None:
            matched.add(name)
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                problems.append(f"{name}: differs from its SHA-256 in {ALLOWLIST_REL}")
            stale = set(entry["rules"]) - {finding.rule for finding in findings}
            if stale:
                problems.append(f"{name}: allowlist rules without a finding: "
                                f"{', '.join(sorted(stale))}")
            findings = [finding for finding in findings if finding.rule not in entry["rules"]]
        unlisted.extend(findings)
    for name in sorted(set(allowlist) - matched):
        problems.append(f"{name}: in {ALLOWLIST_REL} but not in the repository")
    return problems, unlisted


# --------------------------------------------------------------------------- #
# Positive controls
# --------------------------------------------------------------------------- #


def control_samples() -> dict[str, tuple[str, bytes]]:
    """Planted material for each rule, derived here and used for nothing else."""
    blob = b"".join(hashlib.sha256(b"check-secrets control %d" % i).digest() for i in range(8))
    seed = blob[:32]
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed
    body = base64.b64encode(pkcs8).decode()
    pem = f"-----BEGIN {_KEY_WORD}-----\n{body}\n-----END {_KEY_WORD}-----\n"
    octets = ", ".join("0x%02x" % octet for octet in seed)
    url = base64.urlsafe_b64encode(seed).decode().rstrip("=")
    return {
        "pem file": ("pem", pem.encode()),
        "pem in a string literal": ("pem", ("KEY = %r\n" % pem).encode()),
        "encrypted pem": ("pem", pem.replace("BEGIN ", "BEGIN ENCRYPTED ").encode()),
        "der file": ("der", pkcs8),
        "der in base64": ("der", f'{{"value": "{body}"}}'.encode()),
        "openssh body": ("openssh", b"b3BlbnNzaC1rZXk" + b"tdjE" + base64.b64encode(blob)),
        "encrypted key file": ("keyfile", f"{_KEYFILE_WORD}1\nalgorithm ed25519\n".encode()),
        "seed in json": ("seed", json.dumps({"seed": seed.hex()}).encode()),
        "seed in python": ("seed", f'ROOT_SEED = bytes.fromhex("{seed.hex()}")\n'.encode()),
        "seed in rust": ("seed", f'const SIGNING_KEY: &str = "{url}";\n'.encode()),
        "seed as octets": ("seed", f"let secret_key: [u8; 32] = [{octets}];\n".encode()),
        "seed in a config file": ("seed", f"private_key={seed.hex()}\n".encode()),
        "wrapped hex": (
            "seed", f"SECRET {'KEY'}:\n   {seed.hex()[:32]}\n   {seed.hex()[32:]}\n".encode()),
        "access token": ("token", b"token: gh" + b"p_" + seed.hex()[:40].encode()),
    }


def self_test() -> list[str]:
    """Return the controls that did not behave as required."""
    failures: list[str] = []
    samples = control_samples()
    for title, (rule, data) in samples.items():
        if rule not in {finding.rule for finding in scan_bytes("control.txt", data)}:
            failures.append(f"{title}: rule {rule!r} did not fire")
    for name in ("a/root.seed", "tsa.key.pem", "id_ed25519", "x.p12", ".env"):
        if not scan_bytes(name, b"") or scan_bytes(name, b"")[0].rule != "filename":
            failures.append(f"file name {name}: rule 'filename' did not fire")
    covered = {rule for rule, _ in samples.values()} | {"filename"}
    failures.extend(f"rule {rule!r} has no control" for rule in RULES if rule not in covered)

    benign = {
        "constant seed": b'seed = "' + b"07" * 32 + b'"',
        "counting seed": b'seed = "' + bytes(range(32)).hex().encode() + b'"',
        "digest": b'"digest": "sha256:' + hashlib.sha256(b"x").hexdigest().encode() + b'"',
        "marker in prose": f"a file with BEGIN {_KEY_WORD} is refused".encode(),
        "format named in prose": f"see {_KEYFILE_WORD}1 in the writer".encode(),
    }
    for title, data in benign.items():
        if scan_bytes("control.txt", data):
            failures.append(f"{title}: reported although it is harmless")

    # The allowlist: accepted when listed, refused when changed, stale or absent.
    with tempfile.TemporaryDirectory(prefix="check-secrets-") as directory:
        repo = Path(directory)
        data = samples["pem file"][1]
        (repo / "k.txt").write_bytes(data)
        entry = {"path": "k.txt", "sha256": hashlib.sha256(data).hexdigest(),
                 "rules": sorted({f.rule for f in scan_bytes("k.txt", data)}), "reason": "control"}
        cases = (
            ("listed key", {"k.txt": entry}, False),
            ("unlisted key", {}, True),
            ("changed key", {"k.txt": {**entry, "sha256": "0" * 64}}, True),
            ("other rule listed", {"k.txt": {**entry, "rules": ["token"]}}, True),
            ("vanished key", {"k.txt": entry, "gone.txt": {**entry, "path": "gone.txt"}}, True),
        )
        for title, allowlist, must_fail in cases:
            problems, unlisted = check(repo, ["k.txt"], allowlist)
            if bool(problems or unlisted) != must_fail:
                failures.append(f"allowlist: {title}: wrong outcome")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Secret gate with a hashed allowlist.")
    parser.add_argument("--self-test", action="store_true", help="run the positive controls only")
    parser.add_argument("--suggest", action="store_true",
                        help="print allowlist entries for unlisted findings; still fails")
    parser.add_argument("--repo", type=Path, default=REPO, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.self_test:
        failures = self_test()
        for failure in failures:
            print(f"[check-secrets] SELF-TEST {failure}", file=sys.stderr)
        print("FAILED: self-test" if failures else
              f"OK: self-test, {len(control_samples())} planted samples found")
        return 1 if failures else 0
    try:
        names = list_files(args.repo)
        allowlist = load_allowlist(args.repo)
        problems, unlisted = check(args.repo, names, allowlist)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print(f"[check-secrets] ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"[check-secrets] PROBLEM {problem}", file=sys.stderr)
    for finding in unlisted:
        print(f"[check-secrets] FOUND {finding.path}:{finding.line}: {finding.rule}",
              file=sys.stderr)
    if args.suggest and unlisted:
        rules: dict[str, set[str]] = {}
        for finding in unlisted:
            rules.setdefault(finding.path, set()).add(finding.rule)
        print(json.dumps([
            {"path": path, "sha256": hashlib.sha256((args.repo / path).read_bytes()).hexdigest(),
             "rules": sorted(found), "reason": ""}
            for path, found in sorted(rules.items())
        ], indent=2))
    if problems or unlisted:
        print(f"FAILED: {len(problems)} problem(s), {len(unlisted)} unlisted finding(s)",
              file=sys.stderr)
        return 1
    print(f"OK: {len(names)} files searched, {len(allowlist)} listed public test key files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
