# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""weave-record/2: encodings, suites, policy file, command line (§1, §2, §3, §6, §11.1)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

import v2_material as m
from conftest import V1_VECTORS
from hyphaweave_verify import operator_input, v2
from hyphaweave_verify.errors import UsageError
from hyphaweave_verify.v2 import codes, encoding, suites
from hyphaweave_verify.v2 import cli as v2_cli
from v2_harness import LIMITATIONS, NOTICES, REGISTRY, Bench, command

PACKAGE = pathlib.Path(v2.__file__).parent
SOURCES = {path.name: path.read_text(encoding="utf-8") for path in PACKAGE.glob("*.py")}


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


# -- registry ---------------------------------------------------------------


def test_codes_are_exactly_the_registry():
    assert codes.ERROR_CODES == REGISTRY and len(REGISTRY) > 90
    assert codes.NOTICES == NOTICES and codes.LIMITATIONS == LIMITATIONS


def test_source_uses_every_registered_code_and_no_other():
    text = "\n".join(source for name, source in SOURCES.items() if name != "codes.py")
    used = set(re.findall(r"\"([ENL]_[A-Z0-9_]+)\"", text))
    known = set(REGISTRY) | NOTICES | LIMITATIONS
    assert used <= known
    # The JSON codes come from the shared canonical-JSON module, and four
    # limitations repeat a notice under the same name.
    unused = {code for code in known - used if not code.startswith("E_JSON_")}
    assert unused == {
        "L_CONTAINER_ONLY", "L_KIND_OPAQUE", "L_LABEL_UNCHECKED", "L_REVOCATION_IGNORED",
    }


def test_unregistered_code_cannot_be_raised():
    with pytest.raises(KeyError):
        codes.V2Error("E_NOT_REGISTERED")


def test_only_the_suite_module_names_a_cryptographic_library():
    for name, source in SOURCES.items():
        imports = re.findall(r"^\s*(?:from|import)\s+(Crypto|cryptography)\b", source, re.M)
        assert bool(imports) == (name == "suites.py"), name


def test_signature_rule_prefers_the_first_invalid_outcome():
    assert codes.choose([None, "E_KEY_UNKNOWN", "E_SIG_MLDSA", "E_SIGNER_KEY"]) == "E_SIG_MLDSA"
    assert codes.choose(["E_KEY_UNKNOWN", None, "E_KEY_CUTOFF"]) == "E_KEY_UNKNOWN"
    assert codes.choose([None, None]) is None


# -- appendix A -------------------------------------------------------------

KEY_A = (
    "mldsa65-ed25519-sha512:249098e1c54f18425c93642307835d9e00f45e71175858dbe372b649aff5959a"
    "b150fead3ee19d17c49dee3c2f02d40c"
)
DIGEST_A = (
    "sha384:1b458936b0e4dcb0024d850702c2f01ed12e928d4201b20ba104e17f1c0b9962507b68c1265645f9"
    "45a6094643b27753"
)


def test_worked_values_of_appendix_a():
    assert encoding.key_id(suites.COMPOSITE, bytes(1984)) == KEY_A
    assert encoding.key_id(suites.SLH_DSA, bytes(48)) == (
        "slhdsa-sha2-192s:d3827b8440b33ff382d9e85f275f92d02e2ddcde6596465e989a03f3ae757700a794b9"
        "4e521bd7809b3c96b3f8e51637"
    )
    assert encoding.digest(encoding.RECORD, b"{}") == DIGEST_A
    assert encoding.digest(encoding.MANIFEST, b"{}") == (
        "sha384:828126612d1a0ad9eb6865488b18ef43dc70387135e751098eed68c4740005ecf3aa799ed7ff75b5"
        "0760a2467d1a7a48"
    )
    assert encoding.digest(encoding.FILE, b"{}") == (
        "sha384:92890601b18448cf21c7aface9aaa0efdc9517bc1f88cec00f2d60c83a60980e06247e497c324c3d"
        "2cec6918332ff1a1"
    )
    message = suites.signature_message(
        purpose="record", identity="weave-id:" + "0" * 64, event=DIGEST_A, key=KEY_A, digest=DIGEST_A
    )
    assert len(message) == 456
    assert hashlib.sha512(message).hexdigest() == (
        "f3834f2f38f3387a3a642cfed1c279ece2082fb18615c3a971a6e54f1ba3627d20e1159d89cc26f3868f7cb0"
        "bd55fe2d03d8584eefac4d49b6884084db5b93a7"
    )
    representative = (
        suites._COMPOSITE_PREFIX + suites._COMPOSITE_LABEL + b"\0" + hashlib.sha512(message).digest()
    )
    assert len(representative) == 127
    assert hashlib.sha384(representative).hexdigest() == (
        "db3bfca6403069fe88ebdfdaad93ec6ed7e7d6f18fedc84647c0dbeae5a4de8af9c615cbb6c57a33e1e0fc33"
        "1a9a39e8"
    )


def test_evidence_digest_of_appendix_a():
    from hyphaweave_verify.v2.evidence import evidence_digest

    assert evidence_digest(b"{}", []) == (
        "sha384:c1d3b4b630e7fcf040ddc4b91525a804f22907dbdde70a07a7701fdc1cb6504edf7e29656fe55004"
        "e14be04f47ffa0e8"
    )


@pytest.mark.parametrize(
    "fields",
    [
        (0, 1, 1, 0, 0, 0, 0), (0, 2, 29, 1, 2, 3, 4), (3, 12, 31, 23, 59, 59, 999),
        (4, 1, 1, 0, 0, 0, 0), (1900, 2, 28, 23, 59, 59, 999), (9999, 12, 31, 23, 59, 59, 999),
    ],
)
def test_millisecond_arithmetic_covers_all_years(fields):
    value = encoding.civil_ms(*fields)
    assert encoding.ms_to_ts(value) == "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ" % fields
    if fields != (9999, 12, 31, 23, 59, 59, 999):
        assert encoding.ms_to_ts(value + 1) > encoding.ms_to_ts(value)


def test_millisecond_arithmetic_refuses_what_does_not_exist():
    with pytest.raises(ValueError):
        encoding.civil_ms(2025, 2, 29, 0, 0, 0, 0)
    with pytest.raises(ValueError):
        encoding.civil_ms(2025, 1, 1, 0, 0, 60, 0)
    with pytest.raises(ValueError):
        encoding.ms_to_ts(encoding.END_OF_TIME_MS)


@pytest.mark.parametrize(
    "check, good",
    [
        (encoding.is_digest, DIGEST_A), (encoding.is_key_id, KEY_A),
        (encoding.is_identity, "weave-id:" + "0" * 64), (encoding.is_v1_digest, "sha256:" + "a" * 64),
        (encoding.is_ts, m.T1),
    ],
)
def test_grammars_match_the_whole_string(check, good):
    assert check(good)
    for bad in (good + "\n", " " + good, good.swapcase(), good[:-1], good + "0", None, 7, [good]):
        assert not check(bad)


# -- suites -----------------------------------------------------------------

MESSAGE = b"a message"


@pytest.mark.parametrize("name", [m.COMPOSITE, m.SLH])
def test_suite_verifies_and_refuses(name):
    suite, key = suites.SUITES[name], m.key("suite-test", name)
    signature = key.sign(MESSAGE)
    failure = "E_SIG_MLDSA" if name == m.COMPOSITE else "E_SIG_SLHDSA"
    assert suite.verify(key.public, MESSAGE, signature) is None
    assert suite.verify(key.public, MESSAGE + b"!", signature) == failure
    assert suite.verify(m.key("other", name).public, MESSAGE, signature) == failure
    assert suite.verify(key.public, MESSAGE, bytes([signature[0] ^ 1]) + signature[1:]) == failure
    for damaged in (b"", signature[:-1], signature + b"\0", bytes(len(signature))):
        assert suite.verify(key.public, MESSAGE, damaged) is not None
    for damaged in (b"", key.public[:-1], bytes(len(key.public))):
        assert suite.verify(damaged, MESSAGE, signature) is not None


def test_composite_needs_both_components():
    suite, key, other = suites.SUITES[m.COMPOSITE], m.key("suite-test"), m.key("other")
    lattice, curve = key.components(MESSAGE)
    lattice2, curve2 = other.components(MESSAGE)
    assert suite.verify(key.public, MESSAGE, lattice + curve2) == "E_SIG_ED25519"
    assert suite.verify(key.public, MESSAGE, lattice2 + curve) == "E_SIG_MLDSA"
    assert suite.verify(key.public, MESSAGE, lattice + bytes(64)) == "E_SIG_ED25519"
    assert suite.verify(key.public, MESSAGE, bytes(3309) + curve) == "E_SIG_MLDSA"
    # Exchanged order of the components.
    assert suite.verify(key.public, MESSAGE, curve + lattice) == "E_SIG_MLDSA"
    # S + L: accepted by a lax verifier, refused by the strict profile.
    order = 2**252 + 27742317777372353535851937790883648493
    scalar = int.from_bytes(curve[32:], "little") + order
    malleated = curve[:32] + scalar.to_bytes(32, "little")
    assert suite.verify(key.public, MESSAGE, lattice + malleated) == "E_SIG_ED25519"
    # A small-order public key.
    small = key.public[:1952] + bytes([1]) + bytes(31)
    assert suite.verify(small, MESSAGE, lattice + bytes([1]) + bytes(63)) == "E_SIG_ED25519"


def test_components_alone_sign_nothing_else():
    """The parts of the composite do not verify over the plain message or another context."""
    from Crypto.Signature import mldsa, slhdsa

    key = m.key("suite-test")
    lattice, curve = key.components(MESSAGE)
    suite = suites.SUITES[m.COMPOSITE]
    plain = mldsa.new(key._pq, context=m.LABEL, deterministic=True).sign(MESSAGE)
    assert suite.verify(key.public, MESSAGE, plain + curve) == "E_SIG_MLDSA"
    body = b"CompositeAlgorithmSignatures2025" + m.LABEL + b"\0" + hashlib.sha512(MESSAGE).digest()
    empty = mldsa.new(key._pq, deterministic=True).sign(body)
    assert suite.verify(key.public, MESSAGE, empty + curve) == "E_SIG_MLDSA"
    assert suite.verify(key.public, MESSAGE, lattice + key._ed.sign(MESSAGE)) == "E_SIG_ED25519"
    hash_key = m.key("suite-test", m.SLH)
    without = slhdsa.new(hash_key._pq, deterministic=True).sign(MESSAGE)
    assert suites.SUITES[m.SLH].verify(hash_key.public, MESSAGE, without) == "E_SIG_SLHDSA"


@pytest.mark.parametrize("value", ["", "A" * 63, "A" * 65, "A" * 63 + "=", "A" * 63 + "\n", "é" * 64])
def test_base64url_of_exact_length(value):
    assert suites.decode_exact("A" * 64, 48) == bytes(48)
    assert suites.decode_exact(value, 48) is None


def test_base64url_refuses_non_zero_trailing_bits():
    assert suites.decode_exact("AA", 1) == b"\0"
    assert suites.decode_exact("AB", 1) is None


# -- the policy file --------------------------------------------------------


def _policy(**changes):
    return {**m.policy(m.person("alice")), **changes}


def _anchor(**changes):
    return [{**m.policy(m.person("alice"))["anchors"][0], **changes}]


SUITES = m.policy()["suites"]
FINGERPRINT = "sha384:" + "0" * 96
BAD_POLICIES = {
    "format": _policy(format="weave-policy/2"),
    "extra": _policy(note="x"),
    "missing": {k: v for k, v in _policy().items() if k != "tsa"},
    "version 0": _policy(version=0),
    "version bool": _policy(version=True),
    "time": _policy(evaluation_time="2026-12-26"),
    "time null": _policy(evaluation_time=None),
    "digest cutoff": _policy(digest_cutoff="soon"),
    "suite missing": _policy(suites={m.SLH: SUITES[m.SLH]}),
    "suite unknown": _policy(suites={**SUITES, "ed25519": SUITES[m.SLH]}),
    "suite state": _policy(suites={**SUITES, m.SLH: {"state": "fine", "cutoff": None}}),
    "suite cutoff without deprecation": _policy(
        suites={**SUITES, m.SLH: {"state": "approved", "cutoff": m.T1}}
    ),
    "suite cutoff of prohibited": _policy(
        suites={**SUITES, m.SLH: {"state": "prohibited", "cutoff": m.T1}}
    ),
    "suite member": _policy(suites={**SUITES, m.SLH: {"state": "approved"}}),
    "anchors object": _policy(anchors={}),
    "anchor twice": _policy(anchors=_anchor() * 2),
    "anchor member": _policy(anchors=_anchor(note=None)),
    "anchor identity": _policy(anchors=_anchor(identity="alice")),
    "anchor identity type": _policy(anchors=_anchor(identity=None)),
    "anchor inception": _policy(anchors=_anchor(inception=None)),
    "anchor head": _policy(anchors=_anchor(head="sha384:0")),
    "tsa order": _policy(
        tsa=[
            {"certificate": "sha384:" + "1" * 96, "cutoff": None},
            {"certificate": FINGERPRINT, "cutoff": None},
        ]
    ),
    "tsa limit": _policy(
        tsa=[{"certificate": "sha384:%096x" % i, "cutoff": None} for i in range(257)]
    ),
    "tsa cutoff": _policy(tsa=[{"certificate": FINGERPRINT, "cutoff": 1}]),
    "not json": b"{",
    "empty": b"",
    "array": b"[]",
    "not utf-8": b'{"\xff":1}',
    "bom": b"\xef\xbb\xbf" + m.cj(_policy()),
    "duplicate": b'{"format":"weave-policy/1",' + m.cj(_policy())[1:],
    "float": m.cj(_policy()).replace(b'"version":1', b'"version":1.0'),
    "surrogate": m.cj(_policy()).replace(b"weave-policy/1", b"\\ud800"),
    "oversized": m.cj(_policy()) + b" " * 1_048_576,
    "deep": b'{"a":' * 5000 + b"1" + b"}" * 5000,
}


@pytest.mark.parametrize("name", BAD_POLICIES)
def test_policy_defect_is_a_usage_error(bench, name):
    path = bench.path("record.json")
    path.write_bytes(m.cj(m.signed(m.person("alice"))))
    code, output, errors = command("record", str(path), "--policy", bench.policy(BAD_POLICIES[name]))
    assert (code, output) == (2, b"") and "--policy" in errors and "Traceback" not in errors


def test_policy_need_not_be_canonical(bench):
    alice = m.person("alice")
    pretty = json.dumps(m.policy(alice), indent=3).encode()
    first = bench.record(m.signed(alice), pretty, [alice.inception])
    second = bench.record(m.signed(alice), m.policy(alice), [alice.inception])
    assert first == second and first["verdict"] == "valid"


# -- the command line -------------------------------------------------------


@pytest.fixture
def good(bench):
    alice = m.person("alice")
    path = bench.path("record.json")
    path.write_bytes(m.cj(m.signed(alice)))
    return str(path), bench.policy(m.policy(alice)), bench.context([alice.inception])


def test_exit_code_zero_in_any_order_of_the_options(good):
    path, policy, context = good
    for arguments in (
        (path, "--policy", policy, "--context", context),
        ("--context", context, "--policy", policy, path),
        ("--policy", policy, path, "--context", context),
    ):
        code, output, _ = command("record", *arguments)
        assert code == 0 and json.loads(output)["verdict"] == "valid"


@pytest.mark.parametrize(
    "arguments",
    [
        ("record", "{path}", "--policy", "{policy}", "--policy", "{policy}"),
        ("record", "{path}", "--policy", "{policy}", "--context", "{context}", "--context", "{context}"),
        ("record", "{path}", "--policy", "{policy}", "--keyset", "{context}"),
        ("record", "{path}", "--policy", "{policy}", "--json"),
        ("container", "{context}", "--policy", "{policy}", "--previous", "{context}"),
        ("vectors", "{context}", "--policy", "{policy}"),
        ("record", "{path}", "--policy"),
        ("record", "{path}", "--polic", "{policy}"),
        ("record", "--policy", "{policy}"),
        ("record", "{path}", "{path}", "--policy", "{policy}"),
        ("record", "{path}.none", "--policy", "{policy}"),
        ("record", "{path}", "--policy", "{policy}.none"),
        ("record", "{context}", "--policy", "{policy}"),
        ("record", "{path}", "--policy", "{context}"),
        ("record", "{path}", "--policy", "{policy}", "--context", "{path}"),
        ("record", "{path}", "--policy", "{policy}", "--context", "{path}.none"),
        ("container", "{path}.none", "--policy", "{policy}"),
        ("--policy", "{policy}"),
        # §11.1: no `=` form, and nothing else that starts with `-`.
        ("record", "{path}", "--policy={policy}"),
        ("record", "{path}", "--policy", "{policy}", "--context={context}"),
        ("record", "{path}", "--policy", "{policy}", "--help"),
        ("record", "-h", "--policy", "{policy}"),
        ("container", "--version", "--policy", "{policy}"),
        ("--version", "--policy", "{policy}"),
        ("--policy", "{policy}", "record", "{path}"),
        ("record", "{path}", "--policy", "-h"),
        ("record", "{path}", "--policy", "{policy}", "--context", "-h"),
        ("record", "{path}", "--policy", "{policy}", "--"),
        ("record", "--policy", "{policy}", "--", "{path}"),
        ("record", "{path}", "--context", "{context}"),
        ("record", "{path}", "--policy", "{policy}", "-"),
    ],
)
def test_usage_errors(good, arguments):
    names = dict(zip(("path", "policy", "context"), good))
    code, output, errors = command(*(a.format(**names) for a in arguments))
    assert (code, output) == (2, b"") and errors and "Traceback" not in errors


def test_help_and_version_are_the_only_other_requests():
    from hyphaweave_verify import __version__

    code, output, errors = command("--help")
    assert code == 0 and b"--policy" in output and not errors
    code, output, errors = command("--version")
    assert (code, errors) == (0, "") and output.decode().split() == [
        "hyphaweave-verify", __version__, "(weave-record/2)"
    ]
    for arguments in ((), ("--help", "--help"), ("--version", "x"), ("-h",), ("vectors", "--help")):
        assert command(*arguments)[:2] == (2, b"")


def test_version_1_is_refused(good):
    """Without --policy no format is guessed; with it a version 1 file is invalid."""
    path, policy, _ = good
    sample = V1_VECTORS / "stage" / "accepted-signed" / "record.json"
    for arguments in (("record", str(sample)), ("record", path), ("container", str(sample.parent))):
        code, output, errors = command(*arguments)
        assert (code, output) == (2, b"") and "weave-record/1 is retired" in errors
    code, output, _ = command("record", str(sample), "--policy", policy)
    report = json.loads(output)
    assert code == 1 and report["verdict"] == "invalid"
    assert report["records"][0]["error"] == "E_ENV_FORMAT"


def test_internal_failure_gives_no_report_and_no_traceback(good, monkeypatch):
    def explode(*_):
        raise RecursionError("boom")

    monkeypatch.setattr(v2_cli.report, "report_record", explode)
    code, output, errors = command("record", good[0], "--policy", good[1])
    assert (code, output) == (2, b"") and "internal error" in errors and "Traceback" not in errors


def test_special_files_are_refused_without_blocking(bench, good):
    pipe = bench.path("pipe")
    os.mkfifo(pipe)
    for arguments in (
        ("record", str(pipe), "--policy", good[1]),
        ("container", str(pipe), "--policy", good[1]),
        ("record", good[0], "--policy", str(pipe)),
    ):
        code, output, _ = command(*arguments)
        assert (code, output) == (2, b"")


def test_input_errors_have_no_report(good, monkeypatch):
    path, policy, _ = good
    pathlib.Path(policy).write_bytes(b" " * 1_048_577)
    code, output, errors = command("record", path, "--policy", policy)
    assert (code, output) == (2, b"") and "1048576" in errors

    def fail(*_):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(v2_cli.policy_module, "load", fail)
    code, output, errors = command("record", path, "--policy", policy)
    assert (code, output) == (2, b"") and "I/O error" in errors


def test_closed_output_gives_no_traceback(good):
    path, policy, context = good
    reader, writer = os.pipe()
    os.close(reader)
    done = subprocess.run(
        [sys.executable, "-c", "from hyphaweave_verify.cli import main; raise SystemExit(main())",
         "record", path, "--policy", policy, "--context", context],
        stdout=writer, stderr=subprocess.PIPE, check=False,
        cwd=pathlib.Path(v2_cli.__file__).resolve().parents[2],
    )
    os.close(writer)
    assert done.returncode == 2 and b"I/O error" in done.stderr
    assert b"Traceback" not in done.stderr and b"Exception" not in done.stderr


# -- --context --------------------------------------------------------------


def test_context_ignores_other_entries_and_accepts_copies(bench, good):
    path, policy, context = good
    directory = pathlib.Path(context)
    (directory / "notes.txt").write_bytes(b"\xff")
    (directory / "sub.json").mkdir()
    (directory / "same.json").write_bytes((directory / "0.json").read_bytes())
    assert command("record", path, "--policy", policy, "--context", context)[0] == 0


def test_context_file_must_be_regular_and_well_formed(bench, good):
    path, policy, context = good
    directory = pathlib.Path(context)
    link = directory / "link.json"
    link.symlink_to(directory / "0.json")
    assert command("record", path, "--policy", policy, "--context", context)[0] == 2
    link.unlink()
    broken = copy.deepcopy(m.person("alice").inception)
    broken["stage"] = "proposed"
    for data in (b"{}", b"", b"\xff", m.cj(broken), b" " * 1_048_577):
        (directory / "bad.json").write_bytes(data)
        code, output, errors = command("record", path, "--policy", policy, "--context", context)
        assert (code, output) == (2, b"") and "--context" in errors


def test_context_limits(good, monkeypatch):
    path, policy, context = good
    monkeypatch.setattr(v2_cli, "MAX_CONTEXT_FILES", 0)
    assert command("record", path, "--policy", policy, "--context", context)[0] == 2
    monkeypatch.setattr(v2_cli, "MAX_CONTEXT_FILES", 1)
    assert command("record", path, "--policy", policy, "--context", context)[0] == 0
    weight = v2_cli.container_module.json_weight((pathlib.Path(context) / "0.json").read_bytes())
    monkeypatch.setattr(v2_cli.container_module, "MAX_JSON_WEIGHT", weight)
    assert command("record", path, "--policy", policy, "--context", context)[0] == 0
    monkeypatch.setattr(v2_cli.container_module, "MAX_JSON_WEIGHT", weight - 1)
    assert command("record", path, "--policy", policy, "--context", context)[0] == 2
    monkeypatch.undo()
    monkeypatch.setattr(v2_cli, "MAX_CONTEXT_BYTES", 100)
    assert command("record", path, "--policy", policy, "--context", context)[0] == 2


def test_digest_cutoff_of_a_record_target(bench):
    alice = m.person("alice")
    record, late = m.signed(alice), m.policy(alice, digest_cutoff=m.NOW)
    assert bench.error(record, late) == "E_DIGEST_CUTOFF"
    path = bench.path("record.json")
    path.write_bytes(m.cj(record))
    context = bench.context([alice.inception])
    assert command("record", str(path), "--policy", bench.policy(late), "--context", context)[0] == 2
    early = m.policy(alice, digest_cutoff=m.LATER)
    assert bench.record(record, early, [alice.inception])["verdict"] == "valid"


def test_operator_files_have_a_kind_and_a_bound(tmp_path) -> None:
    file, pipe = tmp_path / "file", tmp_path / "pipe"
    file.write_bytes(bytes(10))
    os.mkfifo(pipe)
    assert operator_input.read_bounded_file(file, "--policy", 10) == bytes(10)
    with pytest.raises(UsageError, match="larger than 9 bytes"):
        operator_input.read_bounded_file(file, "--policy", 9)
    with pytest.raises(UsageError, match="FIFO"):
        operator_input.path_kind(pipe, "record", allowed=(operator_input.FILE,))
