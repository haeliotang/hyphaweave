# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The security gates under ``tools/`` pass on the repository, and each can fail.

A gate that cannot fail proves nothing, so every rule has a positive control: a
temporary copy or a planted input with exactly one defect.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOLS = REPO_ROOT / "tools"


def _load(relative: str):
    name = "gate_" + pathlib.Path(relative).stem
    spec = importlib.util.spec_from_file_location(name, TOOLS / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


check_schemas = _load("check_schemas.py")
inventory = _load("crypto_inventory.py")
secrets_gate = _load("check_secrets.py")
conformance = _load("v2/run_conformance.py")


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #


@pytest.fixture()
def schemas(tmp_path: pathlib.Path) -> pathlib.Path:
    return pathlib.Path(shutil.copytree(REPO_ROOT / "schemas", tmp_path / "schemas"))


def _edit(path: pathlib.Path, change) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


def _v2_problems(schemas: pathlib.Path) -> str:
    return "\n".join(check_schemas.check_v2_schemas(schemas / "v2")[0])


def test_schema_sets_pass_unchanged(schemas: pathlib.Path) -> None:
    assert check_schemas.SchemaSet(schemas).load() == []
    problems, stats = check_schemas.check_v2_schemas(schemas / "v2")
    assert problems == []
    assert stats["files"] == len(check_schemas.V2_EXPECTED_SCHEMA_RELS)
    assert stats["refs"] > 0


@pytest.mark.parametrize("name", ["extra.json", "sub/extra.json", "notes.txt"])
def test_v2_schema_list_is_closed(schemas: pathlib.Path, name: str) -> None:
    path = schemas / "v2" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text("{}", encoding="utf-8")
    assert "unexpected file v2/" + name in _v2_problems(schemas)


def test_v2_missing_schema(schemas: pathlib.Path) -> None:
    (schemas / "v2" / "report.json").unlink()
    assert "missing expected schema file v2/report.json" in _v2_problems(schemas)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update({"type": 7}), "not a valid Draft 2020-12 schema"),
        (lambda d: d.update({"$id": "https://example.test/x.json"}), "$id is"),
        (lambda d: d.pop("$schema"), "$schema is not"),
        (lambda d: d["$defs"].update({"x": {"pattern": "("}}), "does not compile"),
        (lambda d: d["$defs"].update({"x": {"$ref": "common.json#/$defs/none"}}),
         "does not resolve"),
        (lambda d: d["$defs"].update({"x": {"$ref": "gone.json"}}), "does not resolve"),
        # The two sets are separate: version 2 must not lean on a version 1 schema.
        (lambda d: d["$defs"].update({"x": {"$ref": "../v1/envelope.json"}}), "does not resolve"),
        (lambda d: d["$defs"].update({"x": {"$ref": "#/$defs/origin/type"}}), "is not a schema"),
    ],
)
def test_v2_schema_defects(schemas: pathlib.Path, change, message: str) -> None:
    _edit(schemas / "v2" / "common.json", change)
    assert message in _v2_problems(schemas)


def test_v2_duplicate_member(schemas: pathlib.Path) -> None:
    path = schemas / "v2" / "policy.json"
    path.write_text(path.read_text(encoding="utf-8").replace("{", '{"title": "a",', 1),
                    encoding="utf-8")
    assert "duplicate JSON member" in _v2_problems(schemas)


@pytest.mark.parametrize("name", ["extra.json", "kinds/extra.json", "v3/envelope.json",
                                  "kinds/v2/envelope.json"])
def test_v1_schema_list_stays_closed(schemas: pathlib.Path, name: str) -> None:
    path = schemas / name
    path.parent.mkdir(exist_ok=True)
    path.write_text("{}", encoding="utf-8")
    assert any("unexpected schema file " + name in problem
               for problem in check_schemas.SchemaSet(schemas).load())


# --------------------------------------------------------------------------- #
# Cryptography inventory
# --------------------------------------------------------------------------- #

LOCAL = frozenset({"hyphaweave_verify"})
V2_PY = "verifiers/python/hyphaweave_verify/v2/x.py"
V2_RS = "verifiers/rust/hyphaweave-verify/src/v2/x.rs"


def _python(source: str, path: str = V2_PY):
    return inventory.scan_python(path, source, LOCAL)


def _judged(scan) -> list[str]:
    return scan.problems + inventory.judge(scan.uses, inventory.load_policy(REPO_ROOT))


def test_inventory_is_current() -> None:
    result = subprocess.run(
        [sys.executable, str(TOOLS / "crypto_inventory.py"), "--check"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr


def test_inventory_is_cyclonedx_with_the_required_facts() -> None:
    text = (REPO_ROOT / inventory.INVENTORY_REL).read_text(encoding="utf-8")
    assert inventory.schema_problems(text) == []
    document = json.loads(text)
    assert (document["bomFormat"], document["specVersion"]) == ("CycloneDX", "1.6")
    assets = [c for c in document["components"] if c["type"] == "cryptographic-asset"]
    assert assets
    for asset in assets:
        names = {item["name"] for item in asset["properties"]}
        assert {"hyphaweave:purpose", "hyphaweave:policy-state",
                "hyphaweave:quantum-status"} <= names
        for occurrence in asset["evidence"]["occurrences"]:
            assert (REPO_ROOT / occurrence["location"]).is_file()
    for library in (c for c in document["components"] if c["type"] == "library"):
        assert "version" in library or library["name"] == "hashlib"


def test_inventory_schema_check_can_fail() -> None:
    assert inventory.schema_problems('{"bomFormat": "CycloneDX", "specVersion": "1.6", "x": 1}')


@pytest.mark.parametrize(
    "source",
    [
        "import hashlib\nhashlib.md5(b'')\n",
        "from hashlib import sha1 as harmless\nharmless(b'')\n",
        "import hashlib as h\nh.new('sha1')\n",
        "import hashlib\ngetattr(hashlib, 'md5')(b'')\n",
        "__import__('hashlib').sha1(b'')\n",
        "from cryptography.hazmat.primitives import hashes\nhashes.SHA1()\n",
        "from cryptography.hazmat.primitives.asymmetric import mldsa\nmldsa.MLDSA44PublicKey\n",
        "from cryptography.hazmat.primitives.asymmetric import ec\nec.SECP521R1()\n",
        "from cryptography.hazmat.primitives.asymmetric import padding\npadding.PSS\n",
        "from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X\n",
        "from cryptography.hazmat.primitives.ciphers import aead\naead.AESGCM\n",
        "from Crypto.PublicKey import SLHDSA\nSLHDSA.ParamSet.SLH_DSA_SHAKE_192s\n",
        "from Crypto.PublicKey import Hybrid\nHybrid.ParamSet.MLDSA44_ED25519_SHA512\n",
        "from Crypto.Cipher import AES\n",
        "from Crypto.PublicKey import ECC\nECC.generate(curve='P-521')\n",
        # Approved elsewhere, but not for what version 2 code does.
        "import hashlib\nhashlib.sha256(b'')\n",
    ],
)
def test_unapproved_algorithm_in_v2_python_fails(source: str) -> None:
    assert _judged(_python(source))


@pytest.mark.parametrize(
    "source",
    [
        "import hashlib\ndef f(n): return hashlib.new(n)\n",
        "import hashlib\ndef f(n): return getattr(hashlib, n)\n",
        "from Crypto.PublicKey import SLHDSA\ndef f(n): return SLHDSA.ParamSet(n)\n",
        "from hashlib import *\n",
        "import importlib\ndef f(n): return importlib.import_module(n)\n",
        "import nacl.signing\n",
        "import hmac\n",
        "import ssl\n",
        "import subprocess\nsubprocess.run(['/usr/bin/openssl', 'dgst'])\n",
        "from Crypto.PublicKey import MLDSA\nMLDSA.construct\n",
        "def broken(:\n",
    ],
)
def test_python_code_that_cannot_be_judged_fails(source: str) -> None:
    assert _python(source).problems


def test_approved_python_passes_and_comments_do_not_count() -> None:
    scan = _python(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import mldsa\n"
        "# hashlib.md5\n"
        "'''hashlib.sha1'''\n"
        "hashlib.sha384(b''), mldsa.MLDSA65PublicKey\n"
    )
    assert _judged(scan) == []
    assert {use.algorithm for use in scan.uses} == {"SHA-384", "ML-DSA-65"}


@pytest.mark.parametrize(
    "source",
    [
        "use sha1::Sha1;",
        "fn f() { md5 :: compute(b\"\"); }",
        "use sha2::{Digest, Sha256};",
        "use sha2::Sha224;",
        "use ml_dsa::MlDsa44;",
        "use slh_dsa::{Shake192s, SigningKey};",
        "use slh_dsa::VerifyingKey;",
        "use p521::ecdsa::Signature;",
        "use rsa::pss::VerifyingKey;",
        "use rsa::{RsaPublicKey, pss::VerifyingKey};",
        "use rsa::{RsaPublicKey, Pkcs1v15Encrypt};",
        "use p256::{ecdsa, ecdh::EphemeralSecret};",
        "use curve25519_dalek::montgomery::MontgomeryPoint;",
        "use hmac::Hmac;",
        "use sha2 as harmless;",
        "extern \"C\" { fn EVP_sha1(); }",
        "/* a /* nested */ comment */ use sha1::Sha1;",
        "const Q: char = '\"'; use sha1::Sha1; const R: char = '\"';",
    ],
)
def test_unapproved_rust_fails(source: str) -> None:
    assert _judged(inventory.scan_rust(V2_RS, source))


def test_approved_rust_passes_and_comments_do_not_count() -> None:
    scan = inventory.scan_rust(
        V2_RS,
        "// use sha1::Sha1;\n/* use md5::Md5; /* Sha1 */ */\n"
        "use sha2::{Digest, Sha384};\nuse ml_dsa::MlDsa65;\n"
        "const T: &str = r#\"Sha1 \" md5::\"#; fn f<'a>(x: &'a str) {}\n",
    )
    assert _judged(scan) == []
    assert {use.algorithm for use in scan.uses} == {"SHA-384", "ML-DSA-65"}


def test_policy_decides_not_the_scanner() -> None:
    scan = _python("import hashlib\nhashlib.sha384(b'')\n")
    policy = inventory.load_policy(REPO_ROOT)
    assert inventory.judge(scan.uses, policy) == []
    assert inventory.judge(scan.uses, {**policy, "SHA-384": {**policy["SHA-384"],
                                                            "state": "prohibited"}})
    assert inventory.judge(scan.uses, {**policy, "SHA-384": {**policy["SHA-384"],
                                                            "purposes": ["timestamp"]}})
    assert inventory.judge(scan.uses, {})


def test_exceptions_are_pinned() -> None:
    policy = inventory.load_policy(REPO_ROOT)
    for item in inventory.EXCEPTIONS:
        use = inventory.Use(item.path, item.algorithm, "hashlib", ("x",), item.uses)
        assert inventory.judge([use], policy) == []
        more = inventory.Use(item.path, item.algorithm, "hashlib", ("x",), item.uses + 1)
        assert inventory.judge([more], policy)
        # No exception may hide an algorithm in version 2 verifier code.
        assert "/v2/" not in item.path or item.path.startswith("tools/v2/")
    assert inventory.stale_exceptions(REPO_ROOT, [])


@pytest.fixture()
def lock_copy(tmp_path: pathlib.Path) -> pathlib.Path:
    for relative in (*inventory.LOCK_FILES, inventory.PY_MANIFEST, inventory.POLICY_REL,
                     "verifiers/rust/Cargo.toml", "verifiers/rust/hyphaweave-verify/Cargo.toml"):
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO_ROOT / relative, tmp_path / relative)
    return tmp_path


def _append(path: pathlib.Path, text: str) -> None:
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def test_lock_files_pass_unchanged(lock_copy: pathlib.Path) -> None:
    assert inventory.read_locks(lock_copy).problems == []


@pytest.mark.parametrize(
    ("relative", "text"),
    [
        (inventory.PY_LOCK, "pynacl==1.5.0\n"),
        (inventory.PY_LOCK, "cryptography>=1\n"),
        (inventory.PY_CONSTRAINTS, "cryptography==1.0.0\n"),
        (inventory.RS_LOCK, '\n[[package]]\nname = "ring"\nversion = "0.17.0"\n'),
        (inventory.RS_LOCK, '\n[[package]]\nname = "sha2"\nversion = "0.0.1"\n'
                            'source = "git+https://example.test/x"\n'),
        # A path dependency under the name of a known crate, and a crate without a checksum.
        (inventory.RS_LOCK, '\n[[package]]\nname = "sha2"\nversion = "0.0.1"\n'),
        (inventory.RS_LOCK, '\n[[package]]\nname = "sha2"\nversion = "0.0.1"\nsource = '
                            '"registry+https://github.com/rust-lang/crates.io-index"\n'),
        ("verifiers/rust/hyphaweave-verify/Cargo.toml",
         '\n[build-dependencies]\nring = "0.17"\n'),
    ],
)
def test_lock_file_defects(lock_copy: pathlib.Path, relative: str, text: str) -> None:
    _append(lock_copy / relative, text)
    assert inventory.read_locks(lock_copy).problems


def test_new_lock_file_language_and_import_fail(lock_copy: pathlib.Path) -> None:
    (lock_copy / "tools").mkdir()
    (lock_copy / "tools" / "requirements-dev.txt").write_text("", encoding="utf-8")
    assert any("not in the inventory" in item for item in inventory.read_locks(lock_copy).problems)
    (lock_copy / "tools" / "helper.c").write_text("", encoding="utf-8")
    # A local file name must not make a cryptographic module look harmless.
    (lock_copy / "tools" / "hmac.py").write_text("", encoding="utf-8")
    (lock_copy / "tools" / "user.py").write_text("import hmac\nimport sodium\n", encoding="utf-8")
    problems = "\n".join(inventory.scan_repository(lock_copy).problems)
    assert "helper.c" in problems and "'hmac'" in problems and "'sodium'" in problems


def test_code_cannot_hide_in_a_directory_name(lock_copy: pathlib.Path) -> None:
    for name in ("venv", "target", "node_modules"):
        directory = lock_copy / "tools" / name
        directory.mkdir(parents=True)
        (directory / "x.py").write_text("import hmac\n", encoding="utf-8")
        assert any(f"tools/{name}/x.py" in item
                   for item in inventory.scan_repository(lock_copy).problems)


def test_changed_library_version_changes_the_inventory(lock_copy: pathlib.Path) -> None:
    policy = inventory.load_policy(lock_copy)

    def text() -> str:
        return inventory.render(inventory.build_inventory(
            lock_copy, inventory.Scan(), inventory.read_locks(lock_copy), policy))

    before = text()
    assert text() == before
    path = lock_copy / inventory.RS_LOCK
    content = path.read_text(encoding="utf-8")
    changed = content.replace('name = "subtle"\nversion = "', 'name = "subtle"\nversion = "9', 1)
    assert changed != content
    path.write_text(changed, encoding="utf-8")
    assert text() != before


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #


def _secrets(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOLS / "check_secrets.py"), *arguments],
                          capture_output=True, text=True, check=False)


def test_secret_gate_self_test() -> None:
    result = _secrets("--self-test")
    assert result.returncode == 0, result.stderr


def test_secret_gate_passes_on_the_repository() -> None:
    result = _secrets()
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("title", sorted(secrets_gate.control_samples()))
def test_each_secret_rule_fires(title: str) -> None:
    rule, data = secrets_gate.control_samples()[title]
    assert rule in {finding.rule for finding in secrets_gate.scan_bytes("a.txt", data)}


def test_secret_self_test_can_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(secrets_gate, "scan_bytes", lambda path, data: [])
    assert secrets_gate.self_test()


def test_real_key_encodings_are_found() -> None:
    """Keys written by the libraries themselves, not by the gate."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"security gate test").digest())
    for encoding in (serialization.Encoding.PEM, serialization.Encoding.DER):
        for encryption in (serialization.NoEncryption(),
                           serialization.BestAvailableEncryption(b"test")):
            data = key.private_bytes(encoding, serialization.PrivateFormat.PKCS8, encryption)
            assert secrets_gate.scan_bytes("a.txt", data)
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    assert not secrets_gate.scan_bytes("a.txt", public)


def test_secret_gate_command_fails_without_showing_the_value(tmp_path: pathlib.Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
    (tmp_path / "security").mkdir()
    (tmp_path / secrets_gate.ALLOWLIST_REL).write_text(
        json.dumps({"format": secrets_gate.ALLOWLIST_FORMAT, "files": []}), encoding="utf-8")
    assert _secrets("--repo", str(tmp_path)).returncode == 0
    value = hashlib.sha256(b"security gate command test").hexdigest()
    # Not added to git: an untracked file is searched as well.
    (tmp_path / "new.json").write_text(json.dumps({"seed": value}), encoding="utf-8")
    result = _secrets("--repo", str(tmp_path))
    assert result.returncode == 1
    assert "new.json:1: seed" in result.stderr
    assert value not in result.stderr + result.stdout
    (tmp_path / secrets_gate.ALLOWLIST_REL).write_text("{}", encoding="utf-8")
    assert _secrets("--repo", str(tmp_path)).returncode == 2


def test_random_base64_is_recognised_and_a_name_is_not() -> None:
    raw = hashlib.sha256(b"security gate base64").digest()
    text = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    assert secrets_gate.looks_random(text)
    assert not secrets_gate.looks_random("a-long-identifier-in-a-table-of-test-case-names-1")


# --------------------------------------------------------------------------- #
# Conformance runner
# --------------------------------------------------------------------------- #

#: A stand-in verifier: answers from the case directory, with one defect on request.
FAKE_VERIFIER = """
import pathlib, sys
defect, target, name, flag, policy = sys.argv[1:6]
case = pathlib.Path(name).parent
assert target == "record" and flag == "--policy" and pathlib.Path(policy).is_file()
assert (case.name == "with-context") == ("--context" in sys.argv)
expected = case / "expected.json"
if not expected.exists():
    if defect != "silent-usage":
        print("usage error", file=sys.stderr)
    sys.exit(2)
data = expected.read_bytes()
code = 0 if b'"valid"' in data else 1
if defect == "octet":
    data = data.replace(b"\\n", b" \\n")
if defect == "member":
    data = data.replace(b'"n":1', b'"n":2')
if defect == "exit":
    code = 1 - code
if defect == "crash":
    print("Traceback (most recent call last)", file=sys.stderr)
if defect == "slow":
    import time
    time.sleep(60)
sys.stdout.buffer.write(data)
sys.exit(code)
"""


@pytest.fixture()
def fake(tmp_path: pathlib.Path):
    cases = {"a/good": ("valid", 0), "a/with-context": ("valid", 0), "b/bad": ("invalid", 1),
             "b/usage": (None, 2)}
    vectors = tmp_path / "vectors"
    for case_id, (verdict, code) in cases.items():
        directory = vectors / case_id
        directory.mkdir(parents=True)
        (directory / "record.json").write_text("{}")
        (directory / "policy.json").write_text("{}")
        context = "context" if case_id.endswith("context") else None
        if context:
            (directory / context).mkdir()
        (directory / "case.json").write_text(json.dumps({
            "attacks": [], "category": case_id.split("/")[0], "context": context, "description": "", "id": case_id,
            "exit_code": code, "input": "record.json", "policy": "policy.json",
            "target": "record", "verdict": verdict}))
        if verdict:
            (directory / "expected.json").write_text('{"n":1,"verdict":"%s"}\n' % verdict)
    (vectors / "index.json").write_text(json.dumps({"cases": [{"id": name} for name in cases]}))
    script = tmp_path / "fake.py"
    script.write_text(FAKE_VERIFIER, encoding="utf-8")

    def command(defect: str) -> str:
        return f"{sys.executable} {script} {defect}"

    def run(*arguments: str) -> int:
        return conformance.main(["--vectors", str(vectors), *arguments])

    return vectors, command, run


def test_conformance_runner_passes_a_correct_verifier(fake) -> None:
    _, command, run = fake
    assert run("--verifier", command("none")) == 0
    assert run("--verifier", command("none"), "--against", command("none")) == 0


@pytest.mark.parametrize("defect", ["octet", "member", "exit", "crash", "silent-usage"])
def test_conformance_runner_finds_each_defect(fake, defect: str) -> None:
    _, command, run = fake
    assert run("--verifier", command(defect)) == 1
    assert run("--verifier", command("none"), "--against", command(defect)) == 1


def test_conformance_runner_stops_a_slow_verifier(fake) -> None:
    _, command, run = fake
    assert run("--verifier", command("slow"), "--only", "a/good", "--timeout", "2") == 1


def test_compare_only_finds_differences_and_only_those(fake, capsys) -> None:
    _, command, run = fake
    both = ("--compare-only", "--verifier")
    assert run(*both, command("member"), "--against", command("member")) == 0
    assert run(*both, command("none"), "--against", command("octet")) == 1
    capsys.readouterr()
    assert run(*both, command("none"), "--against", command("member")) == 1
    assert "$.n: '1' / '2'" in capsys.readouterr().out
    assert run(*both, command("none")) == 2


def test_conformance_case_list_is_closed(fake) -> None:
    vectors, command, run = fake
    verifier = ("--verifier", command("none"))
    assert run(*verifier, "--only", "no such case") == 2
    assert run("--verifier", "/no/such/verifier") == 2
    index = (vectors / "index.json").read_text()
    for cases in ([{"id": "a/good"}], [], [{"id": "a/good"}] * 2, [{"id": "a/gone"}]):
        (vectors / "index.json").write_text(json.dumps({"cases": cases}))
        assert run(*verifier) == 2
    (vectors / "index.json").write_text(index)
    (vectors / "b" / "bad" / "expected.json").unlink()
    assert run(*verifier) == 2


def test_committed_v2_cases_can_be_loaded() -> None:
    assert conformance.load_cases(REPO_ROOT / "vectors-v2")


# --------------------------------------------------------------------------- #
# Continuous integration
# --------------------------------------------------------------------------- #

NOT_SCHEDULED = "    if: github.event_name != 'schedule'\n"
ADVISORY_JOBS = {"python-advisories", "osv-advisories", "rust-advisories"}
GATE_COMMANDS = (
    "python tools/check_schemas.py\n",
    "python tools/crypto_inventory.py --check\n",
    "python tools/check_secrets.py --self-test\n",
    "python tools/check_secrets.py\n",
    "python tools/v2/check_kat.py\n",
    "python tools/v2/gen_vectors.py --check\n",
    "python tools/v2/run_conformance.py --verifier hyphaweave-verify\n",
    "--against verifiers/rust/target/release/hyphaweave-verify-rs\n",
)


def _ci_problems(text: str) -> list[str]:
    parts = re.split(r"(?m)^  ([a-z][a-z-]*):\n", text.split("\njobs:\n", 1)[1])
    jobs = dict(zip(parts[1::2], parts[2::2]))
    # Whole lines only: a comment that mentions a command does not run it.
    lines = [line for line in text.splitlines(keepends=True) if not line.lstrip().startswith("#")]
    problems = [f"not run: {command}" for command in GATE_COMMANDS
                if not any(line.endswith(command) for line in lines)]
    problems += [f"job is missing: {name}" for name in ADVISORY_JOBS - set(jobs)]
    problems += [f"wrong schedule condition: {name}" for name, body in jobs.items()
                 if (NOT_SCHEDULED in body) == (name in ADVISORY_JOBS)]
    if not re.search(r"(?m)^  schedule:\n    - cron: \"\d+ \d+ \* \* \d\"$", text):
        problems.append("no weekly schedule")
    if "continue-on-error" in text or "|| true" in text:
        problems.append("a step may fail without failing the job")
    problems += [f"action is not pinned to a commit: {name}"
                 for name in re.findall(r"uses: (\S+)", text)
                 if not re.search(r"@[0-9a-f]{40}$", name)]
    return problems


def test_ci_runs_every_gate_and_schedules_only_the_advisories() -> None:
    text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert _ci_problems(text) == []
    for command in GATE_COMMANDS:
        assert _ci_problems(text.replace(command, "true\n"))
    assert _ci_problems(text.replace(NOT_SCHEDULED, "", 1))
    assert _ci_problems(text.replace("  osv-advisories:\n", "  osv-advisories:\n" + NOT_SCHEDULED))
    assert _ci_problems(text.replace("* * 1", "* * *"))
    assert _ci_problems(re.sub(r"@[0-9a-f]{40}", "@v1", text, count=1))
