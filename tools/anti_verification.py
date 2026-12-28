#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0
"""H0 revision-1 gate 3(a): true source-level mutation ablation of the verifier.

This replaces the old "check family ablation" (which only filtered already-produced
error codes out of reports and was therefore a tautology - see review-a H-3).  Here
each mutation really changes the verifier source:

1. the ``hyphaweave_verify`` package is copied to ``.tmp-work/mutants/<id>/``;
2. exactly one anchored textual change is applied to one module; anchors are
   regular expressions that must match the expected number of sites exactly (a
   stale anchor is a hard failure, never a silent skip);
3. ``python -m hyphaweave_verify.cli vectors <vectors>`` is run in a fresh process
   with ``PYTHONPATH`` pointing at the mutated copy; the process first prints
   ``hyphaweave_verify.__file__`` so the log proves the mutated copy was imported;
4. the mutation is **killed** iff that run no longer matches every vector
   (non-zero exit / ``verdict != "valid"``).  A survivor means the vectors do not
   pin down that check and the gate fails (exit 1).  A mutant whose run outlives the
   per-mutant timeout is neither killed nor a survivor: a timeout is not evidence
   (S5-FIX3, review A low 1), so it fails the gate like a catalogue error.

The catalogue is a curated list of mutations covering every verifier check class,
including each of the 24 survivors reported by review-a (cross-purpose signature
domains in both directions, x=0 sign-bit A/R, mixed-order A, negative integer lower
bound, revoke-record-as-grant, delegated granter identity, parent grant
revoked/expired, sub-grant valid_from/valid_until bounds, erasure digest
cross-check, erasure attestation back-reference, chain-unexpected first branch,
``--previous`` comparison, L0-with-chain, TSA certificate validity, EKU, ESS,
``messageDigest``, and the remaining classes listed in ``CATALOGUE``).

Every mutation names the vector(s) expected to pin it (``pinned_by``) and the
review-a survivor it corresponds to where applicable, so the final report can show
"survivor X is now pinned by vector Y".

Usage:
    python tools/anti_verification.py [--list] [--json PATH] [--jobs N]
                                      [--only ID[,ID...]] [--self-test] [--verbose]
                                      [--suite DIR] [--pytest-survivors]

Exit status: 0 = every mutation killed, 1 = survivor(s), 2 = usage/IO/setup error
(baseline vectors not green, stale catalogue anchor, mutant package shadowing).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO / "verifiers" / "python" / "hyphaweave_verify"
DEFAULT_SUITE = REPO / "vectors"
MUTANT_ROOT = REPO / ".tmp-work" / "mutants"
REPORT_PATH = REPO / ".tmp-work" / "gates" / "fix1-ablation-report.json"
PYTHON = str(Path(sys.executable))


# --------------------------------------------------------------------------- catalogue


@dataclass(frozen=True)
class Mutation:
    """One anchored source mutation."""

    id: str
    module: str
    description: str
    check: str
    #: regular expression anchoring exactly one (or ``occurrences``) source site(s)
    anchor: str
    #: replacement template (``re.sub`` syntax; backreferences allowed)
    replacement: str
    pinned_by: tuple[str, ...] = ()
    review_a_survivor: bool = False
    #: expected number of occurrences of ``anchor`` (default exactly one)
    occurrences: int = 1
    replace_all: bool = False
    #: non-empty when the mutation is an *equivalent mutant*: removing the check cannot
    #: change any observable verdict because another layer produces the same result.
    #: Equivalent mutants are reported separately (they cannot be killed by a vector);
    #: the gate fails only on survivors that are not documented equivalents.
    equivalent_reason: str = ""
    #: further (module, anchor-regex, replacement) patches that implement the same
    #: semantic elsewhere.  When the single-site mutation survives, the harness applies
    #: this site *and* the co-sites together and requires the vectors to go red; that
    #: proves the semantic is pinned even though one redundant site is invisible alone.
    co_mutations: tuple[tuple[str, str, str], ...] = ()
    #: S3-FIX1 (review A low-2): the vectors this mutation turns red must be
    #: *exactly* ``pinned_by``, not merely some vector; a kill whose red set differs
    #: (a vector missing, or one more) is a catalogue error.
    exact_pinned: bool = False
    #: S5-FIX3: further (module, anchor-regex, replacement) patches applied together with
    #: this mutation, always (unlike ``co_mutations``). They turn off a debug assertion
    #: the mutation would trip, or bound a loop it could keep from ending, so that the
    #: vectors and not an assertion (a crash is a catalogue error, V2d) or the timeout
    #: decide the mutant. Each must anchor exactly one site (checked by --self-test).
    together: tuple[tuple[str, str, str], ...] = ()


@dataclass
class MutationResult:
    mutation: Mutation
    status: str  # "killed" | "survivor" | "redundant" | "timeout" | "error"
    detail: str = ""
    imported_file: str = ""
    pytest_caught: str = ""  # "yes" | "no" | "not-run"
    exit_code: int | None = None
    report_verdict: str | None = None
    mismatched_cases: int = 0
    mismatched_case_ids: tuple[str, ...] = ()
    kill_kind: str = ""  # "mismatch": a crash is a catalogue error (V2d), a timeout no kill


#: Curated mutation catalogue.  ``check`` groups mutations by verifier check class;
#: ``review_a_survivor`` marks the 24 survivors from review-a (they MUST all be killed
#: by vectors once the revision-1 vectors land).
CATALOGUE: list[Mutation] = []


def _add(*mutations: Mutation) -> None:
    CATALOGUE.extend(mutations)


def _m(
    mid: str,
    module: str,
    check: str,
    description: str,
    anchor: str,
    replacement: str,
    pinned_by: tuple[str, ...] = (),
    review_a_survivor: bool = False,
    occurrences: int = 1,
    replace_all: bool = False,
    equivalent_reason: str = "",
    co_mutations: tuple[tuple[str, str, str], ...] = (),
    exact_pinned: bool = False,
    together: tuple[tuple[str, str, str], ...] = (),
) -> Mutation:
    return Mutation(
        id=mid,
        module=module,
        description=description,
        check=check,
        anchor=anchor,
        replacement=replacement,
        pinned_by=pinned_by,
        review_a_survivor=review_a_survivor,
        occurrences=occurrences,
        replace_all=replace_all,
        equivalent_reason=equivalent_reason,
        co_mutations=co_mutations,
        exact_pinned=exact_pinned,
        together=together,
    )


#: S5-FIX3: patches applied together with every mutation of the fixed point. They
#: turn off the debug assertions of §5.3 step 6 (a pass only adds positive facts; each
#: round only narrows) and end a computation or the rounds at any repeated state, so a
#: mutation that breaks monotonicity is decided by the vectors, not by an assertion (a
#: crash is a catalogue error, V2d) or by the timeout (not evidence). Without a
#: mutation they change nothing: under monotonicity a repeated state is the previous one.
_S5F3_GUARDS_OFF: tuple[tuple[str, str, str], ...] = (
    ("verifier.py",
     re.escape(
         "        assert set(previous_positive) <= set(positive), (\n"
         "            \"a pass lost a positive fact: %s\" % sorted(set(previous_positive) - set(positive))\n"
         "        )\n"
     ),
     ""),
    ("verifier.py",
     re.escape(
         "        if state == previous_state:\n"
         "            return context, digests\n"
         "        previous_positive, previous_state = positive, state\n"
     ),
     "        if state == previous_state or state in seen_states:  # guard: any repeat ends\n"
     "            return context, digests\n"
     "        seen_states.append(state)\n"
     "        previous_positive, previous_state = positive, state\n"),
    ("verifier.py",
     re.escape("    previous_state: list[str] | None = None\n"),
     "    previous_state: list[str] | None = None\n"
     "    seen_states: list[Any] = []\n"),
    ("verifier.py",
     re.escape(
         "        assert certain <= next_certain <= next_possible <= possible, \"windows not narrowing\"\n"
         "        assert (\n"
         "            certain_valid <= next_certain_valid <= next_possible_valid <= possible_valid\n"
         "        ), \"negative reads not narrowing\"\n"
     ),
     ""),
    ("verifier.py",
     re.escape(
         "        if (next_certain, next_possible, next_certain_valid, next_possible_valid) == (\n"
         "            certain,\n"
         "            possible,\n"
         "            certain_valid,\n"
         "            possible_valid,\n"
         "        ):\n"
         "            break\n"
     ),
     "        sets = (next_certain, next_possible, next_certain_valid, next_possible_valid)\n"
     "        if sets == (certain, possible, certain_valid, possible_valid) or sets in seen_rounds:\n"
     "            break  # guard: any repeat ends\n"
     "        seen_rounds.append(sets)\n"),
    ("verifier.py",
     re.escape("    index = 0\n    while True:\n"),
     "    index = 0\n    seen_rounds: list[Any] = []\n    while True:\n"),
)


def _build_catalogue() -> None:
    """Populate :data:`CATALOGUE` (kept in one place for auditability)."""
    _add(
        # ------------------------------------------------------------------ canonical JSON
        _m("canonical-duplicate-key", "canonical.py", "canonical.duplicate-key",
           "stop rejecting duplicate object member names",
           r'self\._fail\("E_JSON_DUPLICATE_KEY", "duplicate object member name"\)',
           'pass  # ablation: duplicate-key check disabled',
           ("jcs/duplicate-top-level-key", "jcs/duplicate-nested-key")),
        _m("canonical-number-not-integer", "canonical.py", "canonical.number-not-integer",
           "accept well-formed floats/exponents as integers",
           r'self\._fail\("E_JSON_NUMBER_NOT_INTEGER", "number literal is not an integer"\)',
           'pass  # ablation: float/exponent rejection disabled',
           ("jcs/float-number", "jcs/exponent-number")),
        _m("canonical-negative-zero", "canonical.py", "canonical.negative-zero",
           "accept the non-canonical integer literal -0",
           r'self\._fail\("E_JSON_NOT_CANONICAL", "negative zero is not canonical"\)',
           'pass  # ablation: -0 rejection disabled',
           ("jcs/minus-zero",),
           equivalent_reason="the canonical-file byte comparison rejects the same -0 file as "
           "E_JSON_NOT_CANONICAL, so removing the token-level check cannot change any verdict"),
        _m("canonical-integer-lower-bound", "canonical.py", "canonical.integer-range",
           "drop the negative integer lower bound -(2^53-1)",
           r'if value < -MAX_SAFE_INTEGER or value > MAX_SAFE_INTEGER:',
           'if value > MAX_SAFE_INTEGER:  # ablation: lower bound dropped',
           ("jcs/integer-below-min",), review_a_survivor=True,
           occurrences=2, replace_all=True),
        _m("canonical-integer-upper-bound", "canonical.py", "canonical.integer-range",
           "drop the positive integer upper bound +(2^53-1)",
           r'if value < -MAX_SAFE_INTEGER or value > MAX_SAFE_INTEGER:',
           'if value < -MAX_SAFE_INTEGER:  # ablation: upper bound dropped',
           ("jcs/integer-out-of-range",), occurrences=2, replace_all=True),
        # V1 round (decision 2026-12-06 #2): a numeral of more than 4300 digits
        # is refused on its digit count before int() could raise.
        _m("canonical-integer-digits-guard", "canonical.py", "canonical.integer-range",
           "convert an integer numeral of any length with int()",
           r'if len\(token\) - \(1 if token\.startswith\("-"\) else 0\) > 16:',
           'if False:  # ablation: digit-count guard disabled',
           ("jcs/integer-beyond-4300-digits",), exact_pinned=True),
        _m("canonical-not-canonical-bytes", "canonical.py", "canonical.canonical-file-form",
           "skip the canonical-file byte comparison",
           r'raise WeaveError\(\s*"E_JSON_NOT_CANONICAL",[^)]*\)',
           'pass  # ablation: canonical-file byte comparison disabled',
           ("jcs/pretty-printed", "jcs/member-order", "jcs/crlf")),
        _m("canonical-lone-surrogate", "canonical.py", "canonical.lone-surrogate",
           "stop rejecting unpaired surrogate escapes in the parser",
           r'self\._fail\("E_JSON_LONE_SURROGATE",[^)]*\)',
           'pass  # ablation: parser lone-surrogate rejection disabled',
           ("jcs/lone-surrogate-escape",), occurrences=3, replace_all=True),
        _m("canonical-lone-surrogate-emit", "canonical.py", "canonical.lone-surrogate",
           "stop rejecting unpaired surrogates when serialising strings",
           r'raise WeaveError\(\n\s*"E_JSON_LONE_SURROGATE",\n\s*"string contains a lone Unicode surrogate U\+%04X" % code_point,\n\s*\)',
           'pass  # ablation: emitter lone-surrogate rejection disabled',
           ("jcs/lone-surrogate-escape",),
           equivalent_reason="the parser rejects a lone surrogate escape before serialisation "
           "is reached, so removing the emitter guard cannot change any accepted input"),
        # ----------------------------------------------------------------------- ed25519
        _m("ed25519-x0-sign-bit", "ed25519.py", "ed25519.decode.x0-sign",
           "accept x == 0 with the sign bit set",
           r'if sign:\n\s*# RFC 8032[^\n]*\n\s*raise WeaveError\(noncanonical_code, "x == 0 with the sign bit set"\)',
           'pass  # ablation: x==0 sign-bit rejection disabled',
           ("sig/x0-sign-bit-A", "sig/x0-sign-bit-R"),
        ),
        _m("ed25519-small-order-A", "ed25519.py", "ed25519.small-order-A",
           "accept small-order public keys",
           r'if order_class == "small":',
           'if False:  # ablation: small-order A rejection disabled',
           ("sig/small-order-A-00", "sig/small-order-A-01")),
        _m("ed25519-mixed-order-A", "ed25519.py", "ed25519.mixed-order-A",
           "accept mixed-order public keys (not in the prime-order subgroup)",
           r'if order_class == "mixed":',
           'if False:  # ablation: mixed-order A rejection disabled',
           ("sig/mixed-order-A",), review_a_survivor=True),
        _m("ed25519-small-order-R", "ed25519.py", "ed25519.small-order-R",
           "accept small-order R values",
           r'if _is_small_order\(r_point\):',
           'if False:  # ablation: small-order R rejection disabled',
           ("sig/small-order-R-00",)),
        _m("ed25519-s-out-of-range", "ed25519.py", "ed25519.s-out-of-range",
           "accept S >= L (non-canonical scalar)",
           r'if s >= L:',
           'if False:  # ablation: S range check disabled',
           ("sig/S-equals-L", "sig/S-L-plus-1"), occurrences=2, replace_all=True),
        _m("ed25519-signature-length", "ed25519.py", "ed25519.signature-length",
           "drop the 64-byte signature length check",
           r'if len\(signature\) != 64:',
           'if False:  # ablation: signature length check disabled',
           (),
           equivalent_reason="the envelope validates ed25519 signature entries as strict 64-byte "
           "base64url (E_ENV_SIG_VALUE), so this defence-in-depth check is unreachable"),
        _m("ed25519-public-key-length", "ed25519.py", "ed25519.public-key-length",
           "drop the 32-byte public key length check",
           r'if len\(public_key\) != 32:',
           'if False:  # ablation: public key length check disabled',
           (),
           equivalent_reason="declared/rotated key material is decoded to exactly 32 bytes before "
           "verification (E_KEY_PUBLIC_KEY/E_KEY_ROTATION_KEYS), so a wrong-length key never "
           "reaches this defence-in-depth check"),
        _m("ed25519-equation", "ed25519.py", "ed25519.equation",
           "skip the cofactorless verification equation",
           r'try:\n\s*Ed25519PublicKey\.from_public_bytes\(public_key\)\.verify\(signature, message\)\n\s*except \(InvalidSignature, ValueError, TypeError\) as error:\n\s*# U1 exception audit:[\s\S]*?\n\s*\) from error',
           'return  # ablation: cofactorless equation not verified',
           ("sig/invalid-value", "sig/wrong-key-value")),
        # ---------------------------------------------------------------------- envelope
        _m("envelope-stage-accepted", "envelope.py", "envelope.stage-accepted-kinds",
           "allow the special kinds to use a non-accepted stage",
           r'raise WeaveError\("E_ENV_STAGE", "this kind requires stage accepted"\)',
           'pass  # ablation: accepted-stage requirement disabled',
           ("stage/key-declared-not-accepted",)),
        _m("envelope-unknown-field", "envelope.py", "envelope.closed-top-level",
           "stop rejecting unknown top-level members",
           r'raise WeaveError\("E_ENV_UNKNOWN_FIELD", "unknown top-level member %r" % member\)',
           'pass  # ablation: closed-top-level check disabled',
           ("stage/unknown-envelope-member",)),
        _m("envelope-salt-missing", "envelope.py", "envelope.salt-required",
           "allow personal/local-only labels without a salt",
           r'raise WeaveError\("E_ENV_SALT_MISSING", "salt is required for this sensitivity"\)',
           'pass  # ablation: salt requirement disabled',
           ("labels/personal-missing-salt",)),
        _m("envelope-agent-grant-missing", "envelope.py", "envelope.agent-grant-required",
           "allow an agent record without actor.grant",
           r'raise WeaveError\("E_ENV_ACTOR_GRANT_MISSING", "agent actor requires grant"\)',
           'pass  # ablation: agent grant requirement disabled',
           ("actor/agent-missing-grant",),
           equivalent_reason="the agent-authorisation layer raises the same "
           "E_ENV_ACTOR_GRANT_MISSING for a missing grant, so the envelope check is redundant"),
        _m("envelope-sigs-order", "envelope.py", "envelope.sigs-order",
           "stop enforcing sorted/unique signature entries",
           r'raise WeaveError\("E_ENV_SIGS", "sigs must be sorted by key and have unique keys"\)',
           'pass  # ablation: sigs sorted/unique check disabled',
           ("sig/unsorted-sigs", "sig/duplicate-sigs")),
        _m("envelope-kind-syntax", "envelope.py", "envelope.kind-syntax",
           "stop rejecting malformed kind names",
           r'raise WeaveError\("E_ENV_KIND_SYNTAX", "kind is not a well-formed kind name"\)',
           'pass  # ablation: kind-name syntax check disabled',
           ("stage/kind-syntax",)),
        _m("envelope-id-grammar", "envelope.py", "envelope.id-grammar",
           "stop validating the record id grammar",
           r'raise WeaveError\("E_ENV_ID", "id violates the id grammar"\)',
           'pass  # ablation: id grammar check disabled',
           ("stage/bad-id",)),
        # ------------------------------------------------------- record signature pipeline
        _m("record-required-signature", "verifier.py", "verifier.sig.required",
           "allow a record that requires per-record signing to have no sigs",
           r'raise WeaveError\("E_SIG_REQUIRED", "record requires a per-record signature"\)',
           'pass  # ablation: required-signature presence check disabled',
           ("sig/missing-required-signature", "erasure/unsigned")),
        _m("record-sig-unverifiable", "verifier.py", "verifier.sig.unverifiable",
           "report invalid instead of unverifiable when the required signature only has unknown-alg entries",
           r'"E_SIG_UNVERIFIABLE",\n\s*"no known-algorithm signature by a declared key exists",',
           '"E_SIG_INVALID",\n        "ablation: unknown-alg required signature treated as invalid",',
           ("sig/unknown-alg",)),
        _m("record-sig-unknown-alg-ignored", "verifier.py", "verifier.sig.q13-unknown-alg",
           "treat unknown-algorithm signature entries as invalid instead of ignored",
           r'if not signature\.is_ed25519:\n\s*# Q13: unknown algorithms are ignored, never invalidating\.\n\s*states\.append\(\{"key": signature\.key, "state": "ignored"\}\)\n\s*continue',
           'if not signature.is_ed25519:\n                raise WeaveError("E_SIG_INVALID", "ablation: unknown algorithm rejected")\n                continue',
           ("sig/unknown-alg-with-known-valid", "sig/unknown-alg-optional")),
        _m("record-sig-cross-purpose-domain", "verifier.py", "verifier.sig.domain-separation",
           "accept a record signature made over the manifest domain prefix",
           r'        try:\n            ed25519\.verify_signature\(material, message, signature\.raw or b""\)\n        except WeaveError as error:\n            states\.append\(\{"key": signature\.key, "state": "invalid"\}\)\n            first_invalid = first_invalid or error\n            continue',
           '        try:\n            try:\n                ed25519.verify_signature(material, message, signature.raw or b"")\n            except WeaveError:\n                ed25519.verify_signature(\n                    material, encoding.manifest_sig_message(digest), signature.raw or b""\n                )  # ablation: manifest-domain signature accepted\n        except WeaveError as error:\n            states.append({"key": signature.key, "state": "invalid"})\n            first_invalid = first_invalid or error\n            continue',
           ("sig/manifest-prefix-in-record",), review_a_survivor=True),
        _m("record-ref-kind-mismatch", "verifier.py", "verifier.refs.kind-mismatch",
           "ignore contradicting kind claims on references",
           r'if contradiction == CERTAIN:\n\s*mismatched = True',
           'if False:  # ablation: ref kind mismatch ignored\n            mismatched = True',
           ("ref/kind-mismatch", "labels/consent-kind-mismatch")),
        _m("record-consent-validity", "verifier.py", "verifier.consent.validity",
           "accept consent records whose valid_from is after valid_until",
           r'raise WeaveError\("E_CONSENT_VALIDITY", "consent valid_from is after valid_until"\)',
           'pass  # ablation: consent validity check disabled',
           ("labels/consent-validity",)),
        _m("record-erase-actor-agent", "verifier.py", "verifier.erasure.signer",
           "allow an agent erasure without actor.grant",
           r'raise WeaveError\("E_ERASE_ACTOR", "agent erasure requires a grant"\)',
           'pass  # ablation: erasure actor grant requirement disabled',
           ("erasure/actor-program-without-grant",),
           equivalent_reason="the fallback path catches the authorisation error and re-raises the "
           "same E_ERASE_ACTOR, so removing the first branch cannot change the verdict"),
        _m("record-erase-actor-basis", "verifier.py", "verifier.erasure.signer",
           "allow a program/device erasure whose basis grant lacks the erase action",
           r'raise WeaveError\("E_ERASE_ACTOR", "basis grant does not allow erase"\)',
           'pass  # ablation: erasure basis grant action check disabled',
           ("erasure/actor-program-without-grant",)),
        _m("record-human-key-class", "verifier.py", "verifier.actor.key-class",
           "allow a human/organization key to co-sign a non-human record",
           r'raise WeaveError\(\s*"E_ACTOR_HUMAN_KEY",\n\s*"human/organization key co-signed a non-human record",?\n\s*\)',
           'pass  # ablation: human-key co-signature class check disabled',
           ("actor/agent-extra-human-signature", "actor/program-human-signature")),
        _m("record-actor-key-class", "verifier.py", "verifier.actor.key-class",
           "allow actor.type to disagree with a signing key class",
           r'raise WeaveError\(\s*"E_ACTOR_KEY_TYPE_MISMATCH",\n\s*"actor\.key class is incompatible with actor\.type",?\n\s*\)',
           'pass  # ablation: actor/signing-key class match disabled',
           ("actor/agent-with-human-key",)),
        _m("record-human-signature-notice", "verifier.py", "verifier.notice.human-signature",
           "stop emitting N_NO_HUMAN_SIGNATURE on accepted records",
           r'if envelope\.stage == "accepted" and not _has_human_signature\(view, context\):\n\s*view\.notices\.append\("N_NO_HUMAN_SIGNATURE"\)',
           'if False:  # ablation: human-signature notice disabled\n            pass',
           ("actor/agent-accepted-valid",)),
        _m("record-self-attested-root-notice", "keys.py", "verifier.notice.self-attested-root",
           "stop emitting N_SELF_ATTESTED_ROOT_KEY for untrusted self-attested container roots",
           r'notice="N_SELF_ATTESTED_ROOT_KEY" if self_signed_only else None,',
           'notice=None,  # ablation: self-attested-root notice suppressed',
           ("key-lifecycle/backdated-container-root",
            "container/self-attested-root-untrusted",
            "key-lifecycle/declared-human-self-attested-valid"),
           # S5-FIX3/W: the second site went with the undecided-declaration branch.
           occurrences=1),
        # ------------------------------------------------------------------------ grants
        _m("grant-revoke-as-authority", "grants.py", "grants.parent.action",
           "accept a weave.grant revoke record as an authorising grant",
           r'if envelope\.kind != kinds\.KIND_GRANT or envelope\.body\.get\("action"\) != "grant":\n\s*raise WeaveError\("E_GRANT_GRANTER", "reference does not resolve to an authorising grant"\)',
           'if False:  # ablation: revoke record accepted as authorising grant\n        pass',
           ("grant/revoke-record-as-authority",), review_a_survivor=True,
           equivalent_reason="reviewed-equivalent: the cited-authority action is checked twice with the "
           "same E_GRANT_GRANTER (grants.py _as_grant and check_agent_authorization), and removing both "
           "still cannot accept a revoke record: grant_record_from_envelope reinterprets the body and "
           "fails because body.grant is absent; grant/revoke-record-as-authority pins the "
           "E_GRANT_GRANTER outcome"),
        _m("grant-delegation-parent-action", "grants.py", "grants.delegation.parent-capabilities",
           "allow a parent grant that does not authorise granting",
           r'if "weave\.grant" not in parent\.kind_names or "grant" not in parent\.actions:',
           'if False:  # ablation: parent capability check disabled',
           ("grant/sub-grant-parent-lacks-grant-action",)),
        _m("grant-delegation-transferable", "grants.py", "grants.delegation.transferable",
           "allow delegation from a non-transferable parent grant",
           r'if not parent\.transferable:',
           'if False:  # ablation: transferable check disabled',
           ("grant/sub-grant-parent-not-transferable",)),
        _m("grant-delegation-granter", "grants.py", "grants.delegation.granter-identity",
           "stop checking that the parent grantee is the sub-granting key",
           r'if parent\.grantee_key != child\.actor_key:',
           'if False:  # ablation: delegated granter identity check disabled',
           ("grant/sub-grant-granter-mismatch",), review_a_survivor=True),
        _m("grant-delegation-kinds", "grants.py", "grants.delegation.kinds",
           "allow a sub-grant to expand the kinds of its parent",
           r'if not set\(child\.kind_names\)\.issubset\(set\(parent\.kind_names\)\):',
           'if False:  # ablation: delegation kinds subset check disabled',
           ("grant/sub-grant-expands-kinds",)),
        _m("grant-delegation-actions", "grants.py", "grants.delegation.actions",
           "allow a sub-grant to expand the actions of its parent",
           r'if not set\(child\.actions\)\.issubset\(set\(parent\.actions\)\):',
           'if False:  # ablation: delegation actions subset check disabled',
           ("grant/sub-grant-expands-actions",)),
        _m("grant-delegation-scope", "grants.py", "grants.delegation.scope",
           "allow a sub-grant to expand the scope of its parent",
           r'if not set\(child\.scopes\)\.issubset\(set\(parent\.scopes\)\):',
           'if False:  # ablation: delegation scope subset check disabled',
           ("grant/sub-grant-scope-expands",)),
        _m("grant-delegation-valid-from", "grants.py", "grants.delegation.window",
           "allow a sub-grant to start before its parent",
           r'if timestamp_sort_key\(child\.valid_from\) < timestamp_sort_key\(parent\.valid_from\):',
           'if False:  # ablation: delegation valid_from bound disabled',
           ("grant/sub-grant-window-starts-before-parent",), review_a_survivor=True),
        _m("grant-delegation-valid-until", "grants.py", "grants.delegation.window",
           "allow a sub-grant to end after its parent",
           r'if parent_until is not None and \(\n\s*child\.valid_until is None\n\s*or timestamp_sort_key\(child\.valid_until\) > parent_until\n\s*\):',
           'if False:  # ablation: delegation valid_until bound disabled',
           ("grant/sub-grant-window-ends-after-parent",), review_a_survivor=True),
        # S2-FIX6: the parent's revocation and window are judged with the whole chain in
        # validate_grant_chain (one site each); _check_delegation keeps steps 2-5 only.
        _m("grant-parent-revoked", "grants.py", "grants.delegation.parent-revoked",
           "ignore revocation of any grant in the chain (the parent included)",
           r'if context\.grant_state\.revocation_as_of\(link\.digest, when\) is not None:',
           'if False:  # ablation: chain revocation check disabled',
           ("grant/parent-revoked",), review_a_survivor=True),
        _m("grant-parent-expired", "grants.py", "grants.delegation.parent-window",
           "ignore that a grant in the chain (the parent included) is outside its window",
           r'        _check_window\(link, when\)\n',
           '        pass  # ablation: chain window check disabled\n',
           ("grant/parent-expired",), review_a_survivor=True),
        # FIX2 recheck counterexample (R1): literal old §5.5.2 step 6 - ancestors judged at
        # the descendant grant's claimed recorded_at instead of the verified record's.
        # FIX2 recheck counterexample (R1): literal old §5.5.2 step 6 - every ancestor is
        # evaluated at the direct descendant grant's recorded_at instead of the verified
        # record's recorded_at.  grants.py funnels both consumers through ``ancestor_time``
        # so this is a genuine single-line mutation.
        _m("grant-ancestor-evaluated-at-descendant-time", "grants.py", "grants.chain.ancestor-time",
           "evaluate ancestor grants at the descendant grant's recorded_at (literal old step 6)",
           r'ancestor_time = at_time',
           'ancestor_time = grant.recorded_at  # ablation: literal old step-6 semantics',
           ("grant/ancestor-revoked-before-record",)),
        _m("grant-chain-depth", "grants.py", "grants.chain.depth",
           "remove the grant chain depth guard",
           # S2-FIX1 Q5: the walk is not bounded; the depth is decided after it.
           r'    if links > MAX_CHAIN_DEPTH:\n',
           '    if False:  # ablation: chain depth guard removed\n',
           ("grant/chain-depth-9-links", "grant/chain-depth-exceeded",)),
        _m("grant-chain-cycle", "grants.py", "grants.chain.cycle",
           "remove the grant chain cycle guard",
           r'        if grant\.digest in seen:\n',
           '        if False:  # ablation: chain cycle guard removed\n',
           (),
           equivalent_reason="a grant-chain cycle is unconstructible in an authenticated "
           "content-addressed DAG (chain references point at already-signed grant digests); "
           "the guard is defensive only, and rotation-cycle coverage is provided by the "
           "keyset/lifecycle vectors"),
        _m("grant-agent-grantee", "grants.py", "grants.agent.grantee",
           "allow an agent record whose actor.key is not the grant's grantee",
           r'if grant\.grantee_key != envelope\.actor_key:',
           'if False:  # ablation: grantee mismatch check disabled',
           ("actor/agent-accepted-grantee-mismatch",)),
        _m("grant-agent-kind", "grants.py", "grants.agent.kind-coverage",
           "allow an agent record whose kind is not covered by its grant",
           r'if envelope\.kind not in grant\.kind_names:',
           'if False:  # ablation: grant kind coverage disabled',
           ("actor/agent-accepted-kind-not-granted",)),
        _m("grant-agent-action", "grants.py", "grants.agent.action-coverage",
           "allow an agent record whose stage action is not covered by its grant",
           r'if action not in grant\.actions:',
           'if False:  # ablation: grant action coverage disabled',
           ("actor/agent-accepted-action-not-granted",)),
        _m("grant-revoke-ref", "grants.py", "grants.revoke-ref",
           "report the wrong code for a non-authorising grant reference (ablation of the check)",
           r'if target_envelope is None or target_envelope\.body\.get\("action"\) != "grant":\n\s*raise WeaveError\("E_GRANT_REVOKE_REF", "revoked target is not an authorising grant"\)',
           'if target_envelope is None or target_envelope.body.get("action") != "grant":\n            raise WeaveError("E_REF_KIND_MISMATCH", "ablation: non-authorising grant reference accepted")',
           ("grant/revoke-ref-not-grant", "grant/revoke-record-as-authority"),
        ),
        # ------------------------------------------------------------------------ labels
        _m("label-downgrade-absent", "labels.py", "labels.propagation.absent",
           "allow a derived record with no sensitivity when its input is not public",
           r'violated = target_rank > 0\n',
           'violated = False  # ablation: absent-sensitivity downgrade check disabled\n',
           ("labels/downgrade-absent-sensitivity",)),
        _m("label-downgrade-rank", "labels.py", "labels.propagation.rank",
           "allow a derived record less sensitive than its input",
           r'violated = record_rank < target_rank\n',
           'violated = False  # ablation: label rank comparison disabled\n',
           ("labels/downgrade",)),
        _m("label-consent-revoked", "labels.py", "labels.consent.revoked",
           "allow a record citing a consent withdrawn before recorded_at",
           r'return fail\(\s*"E_CONSENT_REVOKED",\n\s*"the cited consent was withdrawn at or before the record\'s recorded_at",?\n\s*\)',
           'pass  # ablation: consent withdrawal check disabled',
           ("labels/consent-revoked-referenced",)),
        _m("label-local-only-export", "container.py", "labels.local-only",
           "allow local-only records in an export container",
           r'errors\.append\("E_LABEL_LOCAL_ONLY_EXPORTED"\)',
           'pass  # ablation: local-only export refusal disabled',
           ("labels/local-only-exported",)),
        # -------------------------------------------------------------------------- keys
        _m("key-expired-before-valid-from", "keys.py", "keys.validity.lower",
           "ignore declarations' valid_from lower window",
           r'raise WeaveError\("E_KEY_EXPIRED", "signature made before valid_from"\)',
           'pass  # ablation: valid_from check disabled',
           ("key-lifecycle/sign-before-valid-from",), review_a_survivor=False,
           # S5-FIX3/W: this site checks a key with one fixed window (a keyset key); a
           # key taking part in §5.3 is checked against its window set, whose lower
           # bound is the co-site.
           co_mutations=(
               ("keys.py",
                r'    if valid_from is not None and at < timestamp_sort_key\(valid_from\):\n        return False\n',
                '    pass  # co-ablation: valid_from of a window set ignored\n'),
           )),
        _m("key-expired-after-valid-until", "keys.py", "keys.validity.upper",
           "ignore declarations' valid_until upper window",
           r'raise WeaveError\("E_KEY_EXPIRED", "signature made after valid_until"\)',
           'pass  # ablation: valid_until check disabled',
           ("key-lifecycle/key-expired",)),
        _m("key-retired-boundary", "keys.py", "keys.revocation.retired",
           "ignore the retired/other revocation family (T2)",
           r'if timestamp_sort_key\(recorded_at\) >= timestamp_sort_key\(revocation\.effective_at\):',
           'if False:  # ablation: retired revocation effect disabled',
           ("key-lifecycle/retired-then-signed-after",
            "key-lifecycle/mixed-revocation-retired-then-compromise",
            "key-lifecycle/mixed-revocation-compromise-then-retired",
            "key-lifecycle/mixed-revocation-rescue-but-retired")),
        _m("key-compromise-never-rescued", "keys.py", "keys.revocation.compromise-rescue",
           "never rescue compromise signatures with an earlier verified timestamp",
           r'rescued = any\(\n\s*timestamp\.covered_until_us < effective_at_us\n\s*for timestamp in verified_timestamps\n\s*\)',
           'rescued = False  # ablation: compromise rescue disabled',
           ("key-lifecycle/compromise-rescued-by-timestamp",)),
        _m("key-compromise-always-rescued", "keys.py", "keys.revocation.compromise",
           "always rescue compromise signatures (never fail closed)",
           r'if rescued:\n            return',
           'if True:  # ablation: every compromise signature rescued\n            return',
           ("key-lifecycle/compromise-backdated-forgery", "key-lifecycle/compromise-retroactive"),
           review_a_survivor=True),
        # FIX2 recheck counterexample (R2): roots may only come from the verifier's local
        # keyset; disabling that gate lets container self-signed human/org declarations act
        # as trust roots (backdating then creates roots).
        _m("keyset-root-gate-always-true", "keys.py", "keys.declaration.root-source",
           "treat every human/organization declaration source as a trusted local root",
           r'if source == "keyset":',
           'if True:  # ablation: any declaration source treated as a local trust root',
           ("key-lifecycle/backdated-container-root",
            "key-lifecycle/keyset-root-not-invalidated",
            "container/self-attested-root-untrusted")),
        _m("key-owner-missing", "keys.py", "keys.declaration.owner",
           "allow agents/programs/devices without a declared owner "
           "(primary check; the second guard is unreachable dead code)",
           r'raise WeaveError\(\n\s*"E_KEY_OWNER_MISSING",\n\s*"agent/program/device key declarations require body\.owner",?\n\s*\)',
           'pass  # ablation: primary owner requirement disabled',
           ("key-lifecycle/declared-agent-without-owner",),
           co_mutations=(
               ("keys.py",
                r'raise WeaveError\("E_KEY_OWNER_MISSING", "missing owner"\)',
                'pass  # co-ablation: fallback owner guard disabled'),
           )),
        _m("key-id-mismatch", "keys.py", "keys.declaration.key-id",
           "stop deriving the key id from the declared public key",
           r'raise WeaveError\("E_KEY_ID_MISMATCH", "declared key id does not derive from public_key"\)',
           'pass  # ablation: key id derivation check disabled',
           ("key-lifecycle/key-id-mismatch",)),
        _m("key-validity-window", "keys.py", "keys.declaration.validity",
           "accept declarations with valid_from after valid_until",
           r'raise WeaveError\("E_KEY_VALIDITY", "valid_from is after valid_until"\)',
           'pass  # ablation: declaration validity window check disabled',
           ("key-lifecycle/declared-validity-inverted",)),
        _m("key-rotation-keys", "keys.py", "keys.rotation.keys",
           "accept a rotation using the same key as old and new",
           r'raise WeaveError\("E_KEY_ROTATION_KEYS", "old_key and new_key are the same key"\)',
           'pass  # ablation: rotation old/new distinctness disabled',
           ("key-lifecycle/rotation-same-key",)),
        _m("key-rotation-signatures", "verifier.py", "keys.rotation.signatures",
           "accept a rotation not signed by both old and new keys",
           r'_require_valid_signer\(view, context, view\.key_rotation\.(?:old|new)_key, "E_KEY_ROTATION_SIGS"\)',
           'pass  # ablation: rotation dual-signature check disabled',
           ("key-lifecycle/rotation-missing-new-sig",), occurrences=2, replace_all=True),
        _m("key-revoke-effective", "keys.py", "keys.revocation.effective-at",
           "accept revocations whose effective_at is after recorded_at",
           r'raise WeaveError\("E_KEY_REVOKE_EFFECTIVE", "effective_at is after recorded_at"\)',
           'pass  # ablation: revocation effective_at check disabled',
           ("key-lifecycle/revoke-effective-after-recorded",)),
        _m("key-revoke-signer", "keys.py", "keys.revocation.signer",
           "accept revocations from any signature",
           r'    if not \(allowed & verified_keys\):',
           '    if False:  # ablation: revocation signer rule disabled',
           ("key-lifecycle/revoke-signer-unqualified",)),
        _m("key-declared-not-self-signed", "keys.py", "keys.declaration.self-signature",
           "accept a declaration with no valid signature by the declared key",
           r'    if declared_key not in verified_signature_keys:',
           '    if False:  # ablation: self-signature requirement disabled',
           ("key-lifecycle/declared-not-self-signed",)),
        _m("key-agent-not-cosigned", "keys.py", "keys.declaration.cosignature",
           "accept an agent/program/device declaration without the owner cosignature",
           r'raise WeaveError\(\n\s*"E_KEY_DECLARED_NOT_COSIGNED",\n\s*"agent/program/device key declaration lacks the owner\'s cosignature",?\n\s*\)',
           'pass  # ablation: owner cosignature requirement disabled',
           ("key-lifecycle/declared-agent-not-cosigned",)),
        _m("key-container-declaration-untrusted", "keys.py", "keys.declaration.container-trust",
           "accept a container declaration without a keyset trust root",
           r'raise WeaveError\(\n\s*"E_KEY_UNTRUSTED",\n\s*"container declaration cannot be chained to a keyset trust root",\n\s*notice="N_SELF_ATTESTED_ROOT_KEY" if self_signed_only else None,\n\s*\)',
           'pass  # ablation: untrusted container declaration accepted',
           ("key-lifecycle/declared-human-self-attested-valid", "key-lifecycle/untrusted-owner-cosign"),
        ),
        # ---------------------------------------------------------------------- container
        _m("container-manifest-digest", "container.py", "container.manifest.digest",
           "accept a manifest attestation whose digest does not match the manifest",
           r'if attestation\.digest != manifest_digest:',
           'if False:  # ablation: manifest digest comparison disabled',
           ("container/manifest-digest-wrong",)),
        _m("container-manifest-unsigned", "container.py", "container.manifest.unsigned",
           "accept an unsigned manifest attestation",
           r'raise WeaveError\("E_MANIFEST_UNSIGNED", "manifest attestation has no signatures"\)',
           'pass  # ablation: non-empty manifest signature requirement disabled',
           ("container/manifest-unsigned",)),
        _m("container-manifest-signature", "container.py", "container.manifest.signature",
           "accept a manifest signature that does not verify",
           # retargeted by S2-FIX2 U5 (every entry is judged, the first invalid one raised last)
           r'            if first_invalid is None:\n                first_invalid = WeaveError\(\n'
           r'                    "E_MANIFEST_SIG_INVALID", "manifest signature does not verify"\n'
           r'                \)\n                first_invalid\.__cause__ = error\n            continue\n',
           '            pass  # ablation: manifest signature verification disabled\n',
           ("container/manifest-sig-invalid",)),
        _m("container-manifest-cross-purpose-domain", "container.py", "container.manifest.domain-separation",
           "accept a manifest signature made over the record domain prefix",
           r'        try:\n            ed25519\.verify_signature\(material, message, signature\.raw\)\n        except WeaveError as error:',
           '        try:\n            try:\n                ed25519.verify_signature(material, message, signature.raw)\n            except WeaveError:\n                ed25519.verify_signature(\n                    material, encoding.record_sig_message(manifest_digest), signature.raw\n                )\n        except WeaveError as error:',
           ("container/manifest-sig-record-prefix",), review_a_survivor=True),
        _m("container-previous-origin", "container.py", "container.chain.origin",
           "accept a previous manifest from a different origin",
           r'raise WeaveError\(\n\s*"E_MANIFEST_CHAIN", "previous manifest origin differs from the manifest origin"\n\s*\)',
           'pass  # ablation: previous-manifest origin check disabled',
           ("container/chain-origin-mismatch",)),
        _m("container-previous-digest", "container.py", "container.chain.digest",
           "accept an embedded previous manifest whose digest does not match",
           r'raise WeaveError\(\n\s*"E_MANIFEST_CHAIN", "embedded previous manifest digest does not match"\n\s*\)',
           'pass  # ablation: embedded previous digest check disabled',
           ("container/chain-digest-mismatch",)),
        _m("container-previous-external", "container.py", "container.chain.previous-flag",
           "ignore the --previous container comparison",
           r'raise WeaveError\(\n\s*"E_MANIFEST_CHAIN", "--previous manifest digest does not match"\n\s*\)',
           'pass  # ablation: --previous comparison disabled',
           ("container/previous-external-mismatch",), review_a_survivor=True,
           equivalent_reason="the committed mismatch vector is already rejected by the embedded "
           "previous/manifest.json digest check before the supplied --previous comparison runs; the "
           "supplied-digest comparison remains defence in depth for a chain whose embedded manifest "
           "matches but --previous differs"),
        _m("container-chain-unexpected-first", "container.py", "container.chain.unexpected",
           "ignore the first unexpected-previous branch (previous/manifest.json present)",
           r'if embedded is not None:\n\s*raise WeaveError\(\n\s*"E_MANIFEST_CHAIN_UNEXPECTED",\n\s*"previous_manifest is null but previous/manifest\.json is present",\n\s*\)',
           'if False:  # ablation: first unexpected-previous branch disabled\n            pass',
           ("container/chain-unexpected-first",), review_a_survivor=True,
           co_mutations=(
               ("container.py",
                r'raise WeaveError\(\n\s*"E_MANIFEST_CHAIN_UNEXPECTED",\n\s*"previous_manifest is null but previous/ contains a manifest",?\n\s*\)',
                'pass  # co-ablation: second unexpected-previous branch disabled'),
           )),
        _m("container-record-digest-name", "container.py", "container.records.digest",
           "accept a record file whose name does not match its computed digest",
           r'if match\.group\(1\) != record\.digest\.partition\(":"\)\[2\]:',
           'if False:  # ablation: record digest/filename check disabled',
           ("container/record-digest-mismatch",),
           equivalent_reason="the filename-vs-digest rule and the immediately following "
           "manifest-lookup fallback report the same E_MANIFEST_RECORD_DIGEST for every "
           "committed case (the tampered record's computed digest is not listed under any "
           "name), so removing this single site cannot change an observable verdict; the "
           "semantic is pinned by container/record-digest-mismatch through the fallback "
           "with the same code"),
        _m("container-record-id-kind", "container.py", "container.records.metadata",
           "accept a manifest entry whose id/kind disagrees with the record content",
           r'if record_entry\.id != value\.get\("id"\) or record_entry\.kind != value\.get\("kind"\):',
           'if False:  # ablation: manifest id/kind cross-check disabled (Q22)',
           ("container/manifest-id-kind-mismatch",)),
        _m("container-blobs-extra", "container.py", "container.blobs.set",
           "accept blobs/ files that are not listed in the manifest",
           r'if blob_files:\n\s*raise WeaveError\("E_MANIFEST_BLOB", "blobs/ contains a file not listed in the manifest"\)',
           'if False:  # ablation: extra-blob check disabled\n        pass',
           ("container/blobs-mismatch",)),
        _m("container-anchor-verified", "container.py", "container.l2.anchor",
           "report anchor_verified for a claimed L2 even when the timestamp chain is not anchored",
           r'container\["anchor_verified"\] = bool\(\n\s*manifest\.level == "L2" and archive\.anchor_verified\n\s*\)',
           'container["anchor_verified"] = manifest.level == "L2"  # ablation: anchor verification assumed',
           ("integrity-levels/l2-without-trust",)),
        _m("container-level-verified", "container.py", "container.report.level",
           "claim level_verified L2 without an anchor (report wide claim)",
           r'"level_verified": "L0",',
           '"level_verified": "L2",  # ablation: claim L2 without verification',
           ("integrity-levels/l1-valid", "integrity-levels/l2-without-trust"),
           occurrences=2, replace_all=True),
        _m("container-erase-digest", "container.py", "container.erasure.digest-cross-check",
           "skip the erasure/placeholder digest cross-check",
           r'found\.add\("E_ERASE_DIGEST_MISMATCH"\)',
           'pass  # ablation: erasure digest cross-check disabled',
           ("erasure/digest-mismatch",), review_a_survivor=True,
           occurrences=3, replace_all=True),
        _m("container-erase-attestation", "container.py", "container.erasure.attestation-backref",
           "skip the placeholder attestation back-reference check",
           r'found\.add\("E_ERASE_ATTESTATION"\)',
           'pass  # ablation: attestation back-reference check disabled',
           ("erasure/attestation-missing",), review_a_survivor=True,
           occurrences=4, replace_all=True),
        _m("container-erase-contradiction", "container.py", "container.erasure.contradiction",
           "skip live-record/placeholder contradiction detection",
           r'found\.add\("E_ERASE_CONTRADICTION"\)',
           'pass  # ablation: erasure contradiction check disabled',
           ("erasure/contradiction",), occurrences=2, replace_all=True),
        # -------------------------------------------------------------------- timestamps
        _m("ts-status-granted", "timestamps.py", "timestamps.status",
           "accept a TimeStampResp whose PKIStatus is not granted",
           r'raise WeaveError\("E_TS_SCHEMA", "TimeStampResp status is not granted"\)',
           'pass  # ablation: granted-status check disabled',
           ("integrity-levels/l2-status-not-granted",), review_a_survivor=True),
        _m("ts-digest-algorithm", "timestamps.py", "timestamps.digest-algorithm",
           "accept a signerInfo digest algorithm other than sha256",
           r'raise WeaveError\("E_TS_SCHEMA", "signerInfo digest algorithm is not sha256"\)',
           'pass  # ablation: sha256 digest-algorithm requirement disabled',
           ("integrity-levels/l2-signer-digest-algorithm-unsupported",)),
        _m("ts-imprint", "timestamps.py", "timestamps.imprint",
           "accept a messageImprint that does not match the manifest/anchor",
           r'raise WeaveError\("E_TS_IMPRINT", "messageImprint does not match the manifest/anchor"\)',
           'pass  # ablation: messageImprint comparison disabled',
           ("integrity-levels/l2-imprint-mismatch",), review_a_survivor=False),
        _m("ts-message-digest", "timestamps.py", "timestamps.message-digest",
           "accept signed attributes whose messageDigest does not match the eContent",
           r'raise WeaveError\("E_TS_CMS", "signed messageDigest does not match the eContent"\)',
           'pass  # ablation: signed messageDigest comparison disabled',
           ("integrity-levels/l2-message-digest-wrong",), review_a_survivor=True),
        _m("ts-content-type", "timestamps.py", "timestamps.content-type",
           "accept signed attributes whose content_type is not TSTInfo",
           r'raise WeaveError\("E_TS_CMS", "content_type attribute is not TSTInfo"\)',
           'pass  # ablation: content_type attribute check disabled',
           ("integrity-levels/l2-content-type-wrong",)),
        _m("ts-ess-signing-certificate-v2", "timestamps.py", "timestamps.ess-v2",
           "accept a token without ESS signingCertificateV2",
           r'if not signing_certificate_v2:\n\s*if signing_certificate_v1:\n\s*raise WeaveError\("E_TS_CMS", "only ESS signingCertificate v1 is present"\)\n\s*raise WeaveError\("E_TS_CMS", "ESS signingCertificateV2 attribute is missing"\)',
           'if False:  # ablation: ESS signingCertificateV2 requirement disabled\n        pass',
           ("integrity-levels/l2-ess-missing", "integrity-levels/l2-ess-v1-only"),
           review_a_survivor=True),
        _m("ts-certificate-in-token", "timestamps.py", "timestamps.certificate-in-token",
           "accept a signer certificate that is not carried in the token",
           r'raise WeaveError\("E_TS_CMS", "signer certificate not found in the token"\)',
           'return signed_data["certificates"][0].chosen.dump()  # ablation: fall back to the first token certificate',
           ("integrity-levels/l2-cert-not-in-token",), review_a_survivor=True,
           equivalent_reason="the signer certificate is consumed by the ESS signingCertificateV2 binding "
           "and by CMS signature verification, which fail with the same E_TS_CMS when the token does not "
           "carry the matching certificate; falling back to another token certificate is rejected by those "
           "checks, so the vector pins the outcome but no single site is individually observable"),
        _m("ts-cms-signature", "timestamps.py", "timestamps.cms-signature",
           "skip the CMS signature verification",
           r'\n        raise WeaveError\("E_TS_CMS", "CMS signature does not verify"\) from error',
           '\n        pass  # ablation: CMS signature verification disabled',
           ("integrity-levels/l2-cms-tampered",), review_a_survivor=True),
        _m("ts-eku", "timestamps.py", "timestamps.eku",
           "accept a signer certificate without the timeStamping EKU",
           r'raise WeaveError\("E_TS_CERT", "signer certificate has no timeStamping EKU"\)',
           'extended_key_usage = [cryptography_x509.oid.ExtendedKeyUsageOID.TIME_STAMPING]  # ablation: EKU requirement disabled',
           ("integrity-levels/l2-eku-missing",), review_a_survivor=True),
        _m("ts-eku-profile", "timestamps.py", "timestamps.eku",
           "accept a signer certificate that is not a timestamping certificate",
           r'raise WeaveError\("E_TS_CERT", "signer certificate is not a timestamping certificate"\)',
           'pass  # ablation: timestamping certificate profile check disabled',
           ("integrity-levels/l2-eku-missing",),
           co_mutations=(
               ("timestamps.py",
                r'raise WeaveError\("E_TS_CERT", "signer certificate has no timeStamping EKU"\)',
                'pass  # co-ablation: missing-EKU-extension check disabled'),
           )),
        _m("ts-key-usage", "timestamps.py", "timestamps.key-usage",
           "accept a signer certificate whose key usage lacks digitalSignature",
           r'raise WeaveError\("E_TS_CERT", "signer certificate key usage lacks digitalSignature"\)',
           'pass  # ablation: digitalSignature key-usage check disabled',
           ("integrity-levels/l2-key-usage-missing",)),
        _m("ts-certificate-validity", "timestamps.py", "timestamps.certificate-validity",
           "accept a signer certificate that is not valid at genTime",
           r'raise WeaveError\("E_TS_CERT", "signer certificate is not valid at genTime"\)',
           'pass  # ablation: certificate validity-at-genTime check disabled',
           ("integrity-levels/l2-cert-expired",), review_a_survivor=True),
        _m("ts-trust-anchor", "timestamps.py", "timestamps.trust-anchor",
           "accept any TSA certificate as trusted",
           r'if fingerprint not in trust_anchor_fingerprints:',
           'if False:  # ablation: trust-anchor fingerprint comparison disabled',
           ("integrity-levels/l2-anchor-mismatch",)),
        _m("ts-file-digest", "timestamps.py", "timestamps.archive.file-digest",
           "accept a listed timestamp file whose bytes do not hash to its listed digest",
           r'if "sha256:" \+ hashlib\.sha256\(data\)\.hexdigest\(\) != listed_digest:',
           'if False:  # ablation: timestamp file digest check disabled',
           ("integrity-levels/l2-ts-file-digest",)),
        _m("ts-renewal-chain", "timestamps.py", "timestamps.renewal-chain",
           "accept a broken timestamp renewal chain",
           r'archive\.errors\.append\("E_TS_RENEWAL"\)',
           'pass  # ablation: renewal chain check disabled',
           ("integrity-levels/l2-renewal-broken",)),
        # V1 round (decision 2026-12-06 #1, P6): the receipt number strictly
        # increases along the renewal chain, compared as (digit count, digits).
        _m("ts-renewal-number-order", "timestamps.py", "timestamps.renewal-chain",
           "accept a renewal chain whose receipt number does not increase",
           r'if order != sorted\(order\):',
           'if False:  # ablation: receipt number order along the chain disabled',
           ("integrity-levels/l2-renewal-number-beyond-4300-digits-decreasing",
            "integrity-levels/l2-renewal-number-decreases",
            "integrity-levels/l2-renewal-three-receipts-in-path-order"),
           exact_pinned=True),
        _m("ts-renewal-number-int", "timestamps.py", "timestamps.renewal-chain",
           "compare receipt numbers through int(), which refuses more than 4300 digits",
           r'return \(len\(value\), value\)',
           'return (int(value), "")  # ablation: receipt number converted with int()',
           ("integrity-levels/l2-renewal-number-beyond-4300-digits",
            "integrity-levels/l2-renewal-number-beyond-4300-digits-decreasing"),
           exact_pinned=True),
        _m("manifest-timestamp-digest-unique", "manifest.py", "manifest.timestamps.digest-unique",
           "accept a timestamp listing whose digests repeat",
           r'if len\(\{entry\.digest for entry in timestamps\}\) != len\(timestamps\):',
           'if False:  # ablation: timestamp digest uniqueness disabled',
           ("integrity-levels/l2-renewal-duplicate-digest-adjacent",
            "integrity-levels/l2-renewal-duplicate-digest-non-adjacent"),
           exact_pinned=True),
        # HW-V1-FIX1 (review A low 2): when a file check fails, an unlisted
        # receipt file included, the report keeps the receipts in array order
        # (§12.4), not in the order of a renewal chain that does not run.
        _m("ts-file-error-chain-order", "timestamps.py", "timestamps.file-checks",
           "report the receipts in renewal-chain order after a file check failure",
           r'error=invalid_code,\n            \)\n            for path in sorted\(entries\)\n',
           'error=invalid_code,\n            )\n'
           '            for path in (_build_renewal_chain(entries)[0] or sorted(entries))'
           '  # ablation: chain order after a file check failure\n',
           ("integrity-levels/l2-renewal-file-error-array-order",
            "integrity-levels/l2-renewal-unlisted-receipt-array-order"),
           exact_pinned=True),
        # ------------------------------------------------------------------- manifest level
        _m("manifest-l0-with-chain", "manifest.py", "manifest.level.l0-chain",
           "accept an L0 manifest carrying a chain head",
           r'_fail\("E_MANIFEST_LEVEL", "an L0 manifest must not carry a chain"\)',
           'pass  # ablation: L0-must-not-carry-chain check disabled',
           ("container/l0-with-chain",), review_a_survivor=True),
        _m("manifest-l1-no-head", "manifest.py", "manifest.level.l1-head",
           "accept a claimed L1 manifest without a chain head",
           r'_fail\("E_MANIFEST_L1_NO_HEAD", "an L1/L2 manifest requires chain"\)',
           'pass  # ablation: L1 chain-head requirement disabled',
           ("integrity-levels/l1-no-head",)),
        _m("manifest-l1-no-position", "manifest.py", "manifest.level.l1-position",
           "accept an L1 manifest whose records lack chain_index",
           r'_fail\(\n\s*"E_MANIFEST_L1_NO_POSITION",\n\s*"every L1/L2 record entry requires a unique chain_index",\n\s*\)',
           'pass  # ablation: L1 chain-position requirement disabled',
           ("integrity-levels/l1-no-position",)),
        _m("manifest-l2-no-timestamp", "manifest.py", "manifest.level.l2-timestamp",
           "accept a claimed L2 manifest without any timestamp",
           r'_fail\("E_MANIFEST_L2_NO_TIMESTAMP", "an L2 manifest must list a timestamp"\)',
           'pass  # ablation: L2 timestamp-listing requirement disabled',
           ("integrity-levels/l2-no-timestamp",)),
        # -------------------------------------------------------------------- refs resolution
        _m("refs-kind-claim", "refs.py", "refs.kind-claim",
           "never report a contradicting kind claim on a reference",
           r'return target_kind is not None and target_kind != reference\.kind',
           'return False  # ablation: reference kind claim mismatch disabled',
           ("ref/kind-mismatch",),
           # S5-FIX3/N: a claim on a target that is not erased is checked by the
           # negative read of Context.kind_claim_contradicts, the co-site.
           co_mutations=(
               ("verifier.py",
                r'        if target\.kind is None or target\.kind == reference\.kind:\n            return None\n',
                '        return None  # co-ablation: kind claim never contradicts\n'),
           )),

        # ------------------------------------------------------------------- S1 revision (S1-S14)
        _m("json-max-depth", "canonical.py", "canonical.depth.limit",
           "accept JSON nesting deeper than MAX_JSON_DEPTH",
           r'if self\.depth > MAX_JSON_DEPTH:',
           'if False:  # ablation: JSON nesting-depth limit disabled',
           ("jcs/depth-limit-plus-one",)),
        _m("licence-nesting-limit", "grammar.py", "grammar.licence.nesting",
           "accept an SPDX licence expression nested deeper than MAX_LICENCE_NESTING",
           r'if depth > MAX_LICENCE_NESTING:',
           'if False:  # ablation: licence nesting-depth limit disabled',
           ("labels/licence-nesting-plus-one",)),
        _m("zip64-accepted", "zipread.py", "container.zip.zip64",
           "reject a ZIP64 archive (T6 requires accepting it)",
           r'    end_record = _read_end_records\(handle, eocd_offset, settled=settled\)',
           '    end_record = _read_end_records(handle, eocd_offset, settled=settled)\n    if end_record.has_zip64:  # ablation: ZIP64 archive rejected\n        raise ZipStructureError("ablation: ZIP64 archive rejected")',
           ("container/zip64-valid",)),
        _m("zip-prefix-bytes", "container.py", "container.zip.prefix",
           "accept an archive with bytes before the first local file header",
           r'    return head in \(\n        zipread\.LOCAL_HEADER,\n        zipread\.END_OF_CENTRAL_DIRECTORY,\n        zipread\.ZIP64_END_OF_CENTRAL_DIRECTORY,\n    \)',
           '    return True  # ablation: zip signature probe disabled',
           ("container/zip-prefix",),
           co_mutations=(
               ("zipread.py",
                r'    if end_record\.count_total and end_record\.cd_offset != 0:',
                '    return  # co-ablation: the archive-prefix rule is disabled\n    if end_record.count_total and end_record.cd_offset != 0:'),
               ("zipread.py",
                r'        if entry\.local_offset != expected:',
                '        if False:  # co-ablation: gaps/overlaps tolerated'),
           )),
        _m("zip-trailing-bytes", "zipread.py", "container.zip.trailing",
           "accept trailing bytes after the end-of-central-directory record",
           r'            if position \+ _EOCD_SIZE \+ comment_length == len\(tail\):\n                return size - window \+ position, comment_length',
           '            if True:  # ablation: the EOCD need not end at EOF (trailing bytes accepted)\n                return size - window + position, comment_length',
           ("container/zip-trailing",)),
        _m("zip-dos-directory-data", "zipread.py", "container.zip.dos-directory",
           "accept a DOS-directory-attribute entry that carries data (rule 4, every entry, W2)",
           r'    if entry\.external_attr & 0x10 and \(entry\.uncompressed_size or entry\.compressed_size\):',
           '    if False:  # ablation: DOS directory attribute on a data entry accepted',
           ("container/zip-dos-directory-attribute-with-data",
            "container/previous-zip-rule4-dos-directory-attribute",
            "container/zip-dos-attribute-deflated-empty")),
        _m("previous-null-chain", "container.py", "container.chain.previous-null",
           "accept --previous when previous_manifest is null",
           r'raise WeaveError\(\n\s*"E_MANIFEST_CHAIN",\n\s*"a previous container was supplied but previous_manifest is null",\n\s*\)',
           'return  # ablation: a supplied previous container with a null chain is ignored',
           ("container/previous-without-chain",)),
        _m("sigs-empty-required", "verifier.py", "verifier.sigs.empty",
           "treat an empty sigs array as satisfying a required-signature record",
           r'if not envelope\.sigs:\n\s*raise WeaveError\("E_SIG_REQUIRED", "record requires a per-record signature"\)',
           'if False:  # ablation: empty sigs treated as satisfying the required signature\n        raise WeaveError("E_SIG_REQUIRED", "record requires a per-record signature")',
           ("sig/required-empty-sigs",)),
        _m("manifest-sig-unverifiable-continues", "container.py", "container.manifest.signature-unverifiable",
           "stop record processing after an unverifiable manifest signature",
           r'if error\.code in \("E_KEY_UNKNOWN", "E_SIG_UNVERIFIABLE"\) or active_skipper\.skip_error\(\n            error\.code\n        \):',
           'if False:  # ablation: an unverifiable manifest signature stops the pipeline',
           ("container/manifest-sig-unverifiable-continues",)),
        _m("manifest-listing-multi-error", "container.py", "container.records.multi-error",
           "report only the first records-listing defect",
           r'    return sorted\(errors\)\n',
           '    return sorted(errors)[:1]  # ablation: only the first records-listing defect is reported\n',
           ("container/manifest-record-extra-and-missing",)),
        _m("manifest-unsigned-missing-sigfile", "container.py", "container.manifest.unsigned",
           "report a missing attestation file as a schema error",
           r'raise WeaveError\("E_MANIFEST_UNSIGNED", "container has no manifest attestation file"\)',
           'raise WeaveError("E_MANIFEST_SCHEMA", "container has no manifest attestation file")',
           ("container/manifest-unsigned-missing-sigfile",)),
        _m("declared-missing-public-key", "verifier.py", "verifier.declared.public-key",
           "verify a declaration's self-signature against a placeholder key when body.public_key is absent",
           # S2/F39: the public_key decision now precedes key resolution, so the
           # ablation disables that pre-check and lets the self-signature resolve
           # against a placeholder key.
           r'            decode_public_key_material\(envelope\.body\.get\("public_key"\)\)\n        if envelope\.kind == kinds\.KIND_ROTATED:',
           '            pass  # ablation: public_key pre-check disabled\n        if envelope.kind == kinds.KIND_ROTATED:',
           ("key-lifecycle/declared-missing-public-key",),
           co_mutations=(
               ("verifier.py",
                r'            return \(decode_public_key_material\(body\.get\("public_key"\)\), False\)',
                '            return (decode_public_key_material(body["public_key"]) if "public_key" in body else bytes(32), False)  # co-ablation'),
           )),
        _m("key-class-conflict", "keys.py", "keys.declared.class-conflict",
           "accept a container declaration that reclassifies a trusted key",
           r'if governing_class is not None and governing_class != key_type:',
           'if False:  # ablation: key-class conflict accepted',
           ("key-lifecycle/redeclare-class-conflict",)),
        _m("keyset-window-authority", "verifier.py", "verifier.windows.keyset-authority",
           "allow a backdated in-context declaration to override the keyset window",
           r'        for key_id, window_set in self\.window_sets\.items\(\):\n            windows\.setdefault\(key_id, window_set\)',
           '        for key_id, window_set in self.window_sets.items():\n            windows[key_id] = window_set  # ablation: a context window overrides the keyset window',
           ("key-lifecycle/redeclare-window-attack",),
           # Since S5-FIX2/W (and S5-FIX3/W) a keyset key takes no part in §5.3, so no
           # window set is offered for it: the same rule is enforced where the
           # declarations taking part are taken, and only both removed show it.
           co_mutations=(
               ("verifier.py",
                r'        if facts is None or facts\[0\] in pinned:\n            continue',
                '        if facts is None:  # co-ablation: keyset keys take part in the window choice\n            continue'),
           )),
        _m("keyset-revocations", "verifier.py", "verifier.context.keyset-revocations",
           "ignore revocations supplied by the local keyset",
           r'if rung\.verdict == "valid" and rung\.key_revocation is not None:',
           'if rung.verdict == "valid" and rung.key_revocation is not None and rung.loaded.source != "keyset":  # ablation: keyset revocations ignored',
           ("key-lifecycle/keyset-revocation",)),
        _m("revocations-all-effective", "keys.py", "keys.revocations.all",
           "consider only one revocation record instead of every effective revocation",
           r'        revocations = list\(self\.revocations\.get\(key_id, \(\)\)\)',
           '        revocations = list(self.revocations.get(key_id, ()))[-1:]  # ablation: only one revocation considered',
           ("key-lifecycle/multi-revocation-order-a", "key-lifecycle/multi-revocation-order-b",
            "key-lifecycle/mixed-revocation-retired-then-compromise",
            "key-lifecycle/mixed-revocation-compromise-then-retired")),
        _m("compromise-earliest", "keys.py", "keys.compromise.earliest",
           "use the latest instead of the earliest key-compromise revocation for the rescue bound",
           r'        effective_at_us = compromises\[0\]\.effective_at_ms \* 1000',
           '        effective_at_us = compromises[-1].effective_at_ms * 1000  # ablation: latest compromise used',
           ("key-lifecycle/compromise-earliest-revocation-a", "key-lifecycle/compromise-earliest-revocation-b")),
        _m("grant-self-window", "grants.py", "grants.self-window",
           "judge a grant record against its own validity window at its own recorded_at",
           r'if envelope\.actor_type in \("human", "organization"\):\n\s*return grant  # root grant',
           'if envelope.actor_type in ("human", "organization"):\n        _check_window(grant, envelope.recorded_at)  # ablation: grant judged against its own window\n        return grant',
           ("grant/root-valid-from-after-recorded",)),
        _m("grant-revocation-signer", "grants.py", "grants.revocation.signer",
           "accept a grant revocation signed by an unauthorised key",
           r'    if not allowed & verified_signature_keys:',
           '    if False:  # ablation: grant-revocation signer authorisation disabled',
           ("grant/invalid-revocation-ineffective",)),
        _m("grant-chain-depth-endpoint", "grants.py", "grants.chain.depth",
           "accept one more grant-chain link than the inclusive depth bound",
           r'    if links > MAX_CHAIN_DEPTH:\n',
           '    if links > MAX_CHAIN_DEPTH + 1:  # ablation: off-by-one depth bound\n',
           ("grant/chain-depth-9-links",)),
        _m("ts-accuracy-bound", "timestamps.py", "timestamps.accuracy.bound",
           "accept a receipt whose accuracy exceeds MAX_TS_ACCURACY",
           r'if total > MAX_TS_ACCURACY_US:',
           'if False:  # ablation: MAX_TS_ACCURACY bound disabled',
           ("integrity-levels/l2-accuracy-over-limit", "integrity-levels/l2-accuracy-overflow")),
        _m("ts-file-before-renewal", "timestamps.py", "timestamps.archive.file-first",
           "judge renewal-chain structure before the listed TSR file digests",
           r'    # Phase 1: every listed TSR must exist, be within the class limit and hash\n    # to the digest the attestation lists \(§11\.3 file-level checks\), and every',
           '    _abl_chain, _abl_error = _build_renewal_chain(entries)  # ablation: renewal structure judged first\n    if _abl_error is not None:\n        archive.errors.append("E_TS_RENEWAL")\n        archive.results = [\n            TimestampResult(path, str(entries[path].get("digest", "")), STATE_INVALID, None, None, "E_TS_RENEWAL")\n            for path in sorted(entries)\n        ]\n        return archive\n    # Phase 1: every listed TSR must exist, be within the class limit and hash\n    # to the digest the attestation lists (§11.3 file-level checks), and every',
           ("integrity-levels/l2-ts-file-before-renewal",)),
        _m("crypto-before-lifecycle", "verifier.py", "verifier.crypto.order",
           "run lifecycle effects before the cryptographic check",
           r'        try:\n            ed25519\.verify_signature\(material, message, signature\.raw or b""\)',
           '        if from_context:  # ablation: lifecycle effects before the crypto check\n            context.key_state.check_signature_effects(\n                signature.key,\n                envelope.recorded_at,\n                verified_timestamps=context.verified_timestamps,\n                timestamp_evidence_present=context.timestamp_evidence_present,\n            )\n        try:\n            ed25519.verify_signature(material, message, signature.raw or b"")',
           ("sig/invalid-value", "sig/wrong-key-value"),
        ),
        _m("limitations-identifiers", "report.py", "report.limitations.identifiers",
           "emit a free-form sentence in the limitations array",
           r'    return sorted\(set\(values\)\)',
           '    return sorted(set(values)) + ["free-form prose is not an identifier"]  # ablation',
           ("container/l0-minimal", "jcs/depth-limit-32", "grant/root-valid-from-after-recorded")),
        _m("container-input-null", "container.py", "container.report.input-null",
           "report a directory-snapshot input identity when the manifest is missing",
           r'    if "manifest\.json" not in container_input\.files:\n\s*errors\.append\("E_MANIFEST_MISSING"\)',
           '    if "manifest.json" not in container_input.files:\n        errors.append("E_MANIFEST_MISSING")\n        container_input.input_sha256 = "sha256:" + "0" * 64  # ablation: undocumented snapshot identity\n        container_input.input_size = 0',
           ("container/manifest-missing",)),
        _m("envelope-suborder", "envelope.py", "envelope.structure.order",
           "check top-level closedness before the required members (reverses §14.5 sub-order)",
           r'    for member in REQUIRED_MEMBERS:\n        if member not in record:\n            raise WeaveError\("E_ENV_MISSING_FIELD", "missing required member %r" % member\)\n    for member in record:\n        if member not in ENVELOPE_MEMBERS:\n            raise WeaveError\("E_ENV_UNKNOWN_FIELD", "unknown top-level member %r" % member\)',
           '    for member in record:  # ablation: closedness before the required-member checks\n        if member not in ENVELOPE_MEMBERS:\n            raise WeaveError("E_ENV_UNKNOWN_FIELD", "unknown top-level member %r" % member)\n    for member in REQUIRED_MEMBERS:\n        if member not in record:\n            raise WeaveError("E_ENV_MISSING_FIELD", "missing required member %r" % member)',
           ("stage/multi-defect-envelope",)),
        _m("env-sensitivity-code", "envelope.py", "envelope.labels.sensitivity-code",
           "report a wrong labels.sensitivity value with the labels code",
           r'raise WeaveError\(\n            "E_ENV_SENSITIVITY", "labels\.sensitivity is not one of the closed values"\n        \)',
           'raise WeaveError(\n            "E_ENV_LABELS", "labels.sensitivity is not one of the closed values"\n        )',
           ("labels/sensitivity-wrong-type",)),
        _m("env-sig-key-code", "envelope.py", "envelope.sigs.key-type-code",
           "report a non-string sigs[].key with the key-id code",
           # S2/F67: member JSON types are now judged for all three members first.
           r'raise WeaveError\(\n                    "E_ENV_SIGS", "signature entry member %r is not a string" % member\n                \)',
           'raise WeaveError(\n                    "E_ENV_SIG_KEY" if member == "key" else "E_ENV_SIGS", "ablation" \n                )',
           ("sig/key-not-string",)),
        _m("env-actor-grant-code", "envelope.py", "envelope.actor.grant-code",
           "report a malformed actor.grant reference with the actor code",
           r'raise WeaveError\(\n                    "E_ENV_REFS", "actor\.grant is not a valid reference"\n                \) from error',
           'raise WeaveError(\n                    "E_ENV_ACTOR", "actor.grant is not a valid reference"\n                ) from error',
           ("actor/grant-malformed-reference",)),
        _m("refs-invalid-target", "refs.py", "refs.resolve.invalid-target",
           "resolve an individually invalid target as missing instead of unverifiable",
           r'return Resolution\(UNVERIFIABLE, candidate\)',
           'return Resolution(MISSING, candidate)  # ablation: invalid target reported missing',
           ("ref/invalid-target",),
           occurrences=2, replace_all=True,
           # S5-FIX3: the mutant breaks the monotonicity of the passes (assertion).
           together=_S5F3_GUARDS_OFF),
        _m("blocking-condition-terminal", "verifier.py", "verifier.blocking.terminal",
           "make the undeclared-signing-key blocking condition non-terminal",
           r'    if unknown_key:\n        raise WeaveError\("E_KEY_UNKNOWN", "signing key is not declared in the context"\)',
           '    if unknown_key:\n        view.errors.append("E_KEY_UNKNOWN")  # ablation: blocking condition downgraded',
           ("sig/unknown-key-terminal",),
           # S5-FIX3: the mutant breaks the monotonicity of the passes (assertion).
           together=_S5F3_GUARDS_OFF),
        _m("no-human-signature-notice", "verifier.py", "verifier.notice.no-human-signature",
           "report N_NO_HUMAN_SIGNATURE on a record that a blocking condition made unverifiable",
           r'    except WeaveError as error:\n        view\.errors\.append\(error\.code\)',
           '    except WeaveError as error:\n        if getattr(view.envelope, "stage", None) == "accepted":\n            view.notices.append("N_NO_HUMAN_SIGNATURE")  # ablation: notice precedence broken\n        view.errors.append(error.code)',
           ("sig/unknown-alg",)),

        # ------------------------------------------------------- S1-FIX1 T2/T3/T9/T10/T12/T13/T14/T15/T16
        _m("grant-record-depth", "grants.py", "grants.chain.depth-record",
           "count a grant record's own link in its parent-chain depth (T8)",
           r'validate_grant_chain\(parent, context, envelope\.recorded_at, depth=0, seen=frozenset\(\{digest\}\)\)',
           'validate_grant_chain(parent, context, envelope.recorded_at, depth=1, seen=frozenset({digest}))  # ablation: own link counted',
           ("grant/chain-depth-9-links",)),
        _m("manifest-tofu-limitation", "container.py", "container.limitations.manifest-tofu",
           "omit the TOFU limitation for a manifest signed with context-declaration material",
           r'        manifest_context_trusted = any\(',
           '        manifest_context_trusted = False; _unused_sources = any(  # ablation: manifest TOFU not tracked',
           ("container/manifest-context-trusted-tofu",)),
        _m("limitation-chain-claim", "container.py", "container.limitations.chain-claim",
           "omit L_CHAIN_CLAIM_UNVERIFIED for a claimed L1/L2 level",
           r'    if container\.get\("level_claimed"\) in \("L1", "L2"\):',
           '    if False:  # ablation: chain-claim limitation disabled',
           ("integrity-levels/l2-without-trust-limitations",)),
        _m("limitation-tsa-trust", "container.py", "container.limitations.tsa-trust",
           "omit L_TSA_TRUST_UNVERIFIED for a present-unverified receipt (U7)",
           r'    if any\(\n        entry\.get\("state"\) == STATE_PRESENT_UNVERIFIED\n        for entry in container\.get\("timestamps"\) or \(\)\n    \):',
           '    if False:  # ablation: TSA-trust limitation disabled',
           ("integrity-levels/l2-without-trust-limitations",)),
        _m("limitation-tsa-trust-invalid-receipt", "container.py", "container.limitations.tsa-trust-invalid",
           "report L_TSA_TRUST_UNVERIFIED for a receipt rejected by a structural/CMS check (U7)",
           r'    if any\(\n        entry\.get\("state"\) == STATE_PRESENT_UNVERIFIED\n        for entry in container\.get\("timestamps"\) or \(\)\n    \):',
           '    if container.get("timestamps"):  # ablation: any receipt triggers the limitation',
           ("integrity-levels/l2-invalid-receipt-no-tsa-limitation",)),
        _m("limitation-previous-sig", "container.py", "container.limitations.previous-signature",
           "keep reporting an unverified previous signature after the supplied previous was re-verified (V3)",
           r'    if not previous_signature_verified and \(\n        previous_manifest_declared or container\.get\("previous_manifest_digest"\) is not None\n    \):',
           '    if previous_manifest_declared or container.get("previous_manifest_digest") is not None:  # ablation: suppression disabled',
           ("container/previous-zip-valid", "container/previous-ignores-record-corruption"),
        ),
        _m("limitation-readable-notice", "container.py", "container.notices.readable",
           "omit N_READABLE_PRESENT for an enumerated readable/ entry",
           r'    if container_input\.readable_present:\n        notices\.append\("N_READABLE_PRESENT"\)',
           '    if False:  # ablation: readable notice disabled\n        notices.append("N_READABLE_PRESENT")',
           ("container/readable-ignored", "container/readable-present-after-manifest-failure")),
        _m("limitation-labels-claims", "container.py", "container.limitations.labels",
           "omit L_LABELS_ARE_CLAIMS when a record carries labels",
           r'    if labels_seen:\n        limitations\.append\(LIMITATION_LABELS_ARE_CLAIMS\)',
           '    if False:  # ablation: labels limitation disabled\n        limitations.append(LIMITATION_LABELS_ARE_CLAIMS)',
           ("labels/labels-claims-limitation",),
           co_mutations=(
               ("report.py",
                r'    if has_labels:\n        result\.append\(LIMITATION_LABELS_ARE_CLAIMS\)',
                '    if False:  # co-ablation: record-level labels limitation disabled\n        result.append(LIMITATION_LABELS_ARE_CLAIMS)'),
           )),
        _m("limitation-erased-placeholder", "container.py", "container.limitations.erased",
           "omit L_ERASED_PLACEHOLDER for a container that contains a placeholder",
           r'    if placeholder_seen:\n        limitations\.append\(LIMITATION_ERASED_PLACEHOLDER\)',
           '    if False:  # ablation: erased-placeholder limitation disabled\n        limitations.append(LIMITATION_ERASED_PLACEHOLDER)',
           ("erasure/valid-container", "digest/record-erased-placeholder"),
           co_mutations=(
               ("report.py",
                r'    if placeholder:\n        result\.append\(LIMITATION_ERASED_PLACEHOLDER\)',
                '    if False:  # co-ablation: record-level erased limitation disabled\n        result.append(LIMITATION_ERASED_PLACEHOLDER)'),
           )),
        _m("limitation-unknown-kind", "report.py", "report.limitations.unknown-kind",
           "omit L_UNKNOWN_KIND_OPAQUE for a valid unregistered-kind record",
           r'    if not kind_known and verdict == "valid":',
           '    if False:  # ablation: unknown-kind limitation disabled',
           ("stage/unknown-kind-opaque",)),
        _m("limitation-label-propagation", "report.py", "report.limitations.label-propagation",
           "omit L_LABEL_PROPAGATION_UNCHECKED when a derivation reference did not resolve",
           r'    if "N_LABEL_PROPAGATION_UNCHECKED" in notice_set:',
           '    if False:  # ablation: label-propagation limitation disabled',
           ("labels/propagation-unchecked",)),
        _m("rotated-material-first", "verifier.py", "verifier.rotated.material-first",
           "defer rotated key-material validation until after the signature pass (T13)",
           r'            check_rotated_material\(envelope\.body\)',
           '            pass  # ablation: rotated material checked only in kind semantics',
           ("key-lifecycle/rotation-old-public-key-malformed",)),
        _m("canonical-utf16-order", "canonical.py", "canonical.member-order",
           "sort object members by Unicode code point instead of UTF-16 code units (T14)",
           r'    return name\.encode\("utf-16-be", "surrogatepass"\)',
           '    return name  # ablation: code-point member order',
           ("jcs/supplementary-plane-member-order",)),
        _m("container-directory-total", "container.py", "container.size.directory-total",
           "disable the MAX_CONTAINER_UNCOMPRESSED_BYTES total cap for directory containers (T15)",
           r'            if total > MAX_CONTAINER_UNCOMPRESSED_BYTES:',
           '            if False:  # ablation: directory total cap disabled',
           occurrences=2, replace_all=True,
           equivalent_reason="T15 has no committed vector: a directory container above 1 GiB "
           "cannot be committed as a fixture. The cap is pinned by the unit test and gate 5 "
           "(the task book explicitly keeps the multi-GB resource check out of the vectors)."),
        _m("keyset-conflict-detection", "verifier.py", "verifier.keyset.conflict",
           "accept conflicting keyset declarations of one key id (T4 usage error)",
           r'    _check_keyset_declaration_conflicts\(loaded\)',
           '    pass  # ablation: keyset declaration conflicts accepted',
           equivalent_reason="a usage error (exit 2, no report) cannot be expressed in the "
           "vector expectation schema; the check is pinned by the unit test "
           "test_keyset_conflicting_declarations_is_usage_error"),
        _m("zip-local-uncompressed", "zipread.py", "container.zip.local-uncompressed",
           "accept a local header whose uncompressed size contradicts the central directory",
           r'            if local_uncompressed != entry\.uncompressed_size:',
           '            if False:  # ablation: local uncompressed-size comparison disabled',
           ("container/zip-local-central-uncompressed-size-mismatch",)),
        _m("zip-local-crc", "zipread.py", "container.zip.local-crc",
           "accept a local header whose CRC contradicts the central directory",
           r'            if crc != entry\.crc:',
           '            if False:  # ablation: local CRC comparison disabled',
           ("container/zip-local-central-crc-mismatch",
            "container/readable-local-central-crc-mismatch")),
        _m("zip-local-method", "zipread.py", "container.zip.local-method",
           "accept a local header whose method contradicts the central directory",
           r'        if method != entry\.method:',
           '        if False:  # ablation: local method comparison disabled',
           ("container/zip-local-central-method-mismatch",)),
        _m("zip-local-name", "zipread.py", "container.zip.local-name",
           "accept a local header whose filename contradicts the central directory",
           r'        if raw_name != entry\.raw_name:',
           '        if False:  # ablation: local filename comparison disabled',
           ("container/zip-local-central-name-mismatch",)),
        _m("zip-coverage-contiguity", "zipread.py", "container.zip.coverage-contiguity",
           "accept gaps or overlaps between zip entries",
           r'        if entry\.local_offset != expected:',
           '        if False:  # ablation: entry contiguity disabled',
           ("container/zip-gap-between-entries", "container/zip-entry-data-overlap")),
        _m("zip-coverage-final", "zipread.py", "container.zip.coverage-final",
           "accept a central directory that does not immediately follow the last entry",
           r'    if expected != boundary:',
           '    if False:  # ablation: final byte-coverage check disabled',
           ("container/zip-gap-before-central-directory",)),
        _m("zip-eocd-count", "zipread.py", "container.zip.eocd-count",
           "ignore the declared EOCD/ZIP64 entry count and parse by directory size",
           r'    for _ in range\(count\):',
           '    while position < end:  # ablation: declared entry count ignored',
           ("container/zip-eocd-count-plus-three", "container/zip-eocd-count-minus-one",
            "container/zip64-eocd-count-mismatch")),
        _m("zip64-locator-offset", "zipread.py", "container.zip.zip64-locator",
           "ignore the ZIP64 locator's EOCD offset and assume the record is adjacent",
           r'    zip64_eocd_offset = struct\.unpack_from\("<Q", locator, 8\)\[0\]',
           '    zip64_eocd_offset = locator_offset - _ZIP64_EOCD_MIN_SIZE  # ablation: locator offset ignored',
           ("container/zip64-locator-corrupt-offset",)),
        _m("zip-readable-duplicate", "container.py", "container.zip.readable-duplicate",
           "accept duplicate zip entry names under readable/",
           # S2/F49: entry checks run for every entry before decompression; the
           # duplicate-name rule lives in that pre-check and (unreachably) in the
           # read loop, so both are disabled together.
           r'                    or entry\.name in precheck_names',
           '                    or False  # ablation: duplicate-name check disabled',
           ("container/readable-duplicate-name",),
           co_mutations=(
               ("container.py",
                r'                if name in seen_names:',
                '                if False:  # co-ablation: duplicate-name check disabled'),
           )),
        _m("oversized-record-shape", "container.py", "container.report.oversized-record",
           "let an oversized record file fall through the records-listing checks (T16)",
           r'    if oversized_records:',
           '    if False:  # ablation: oversized-record stage error disabled',
           ("container/oversize-record-file",)),
        _m("ts-accuracy-millis-range", "timestamps.py", "timestamps.accuracy.millis-range",
           "accept accuracy.milliseconds outside 1-999",
           r'    if millis is not None and not 1 <= millis <= 999:',
           '    if False:  # ablation: millisecond range check disabled',
           ("integrity-levels/l2-accuracy-millis-out-of-range",)),
        _m("ts-accuracy-micros-range", "timestamps.py", "timestamps.accuracy.micros-range",
           "accept accuracy.microseconds outside 1-999 (including an explicit 0)",
           r'    if micros is not None and not 1 <= micros <= 999:',
           '    if False:  # ablation: microsecond range check disabled',
           ("integrity-levels/l2-accuracy-micros-zero-explicit",)),
        _m("ts-accuracy-unusable", "timestamps.py", "timestamps.accuracy.unusable",
           "treat an over-limit accuracy as a format error instead of unusable evidence",
           r'    if total > MAX_TS_ACCURACY_US:\n        return None',
           '    if total > MAX_TS_ACCURACY_US:\n        raise WeaveError("E_TS_SCHEMA", "ablation: over-limit accuracy as format error")',
           ("integrity-levels/l2-accuracy-over-limit", "integrity-levels/l2-accuracy-overflow")),
        _m("ts-accuracy-order", "timestamps.py", "timestamps.accuracy.order",
           "check the accuracy limit before the CMS/certificate checks",
           r'        signer_info, signer_certificate_der = _verify_cms\(\n',
           '        _early_accuracy = _accuracy_to_us(tst_info)\n        if _early_accuracy is None:  # ablation: accuracy checked before the CMS\n            return TimestampResult(\n                path, listed_digest, STATE_PRESENT_UNVERIFIED, gen_time, gen_time_ms,\n                "E_TS_UNTRUSTED", gen_time_us, 0, unusable=True,\n            )\n        signer_info, signer_certificate_der = _verify_cms(\n',
           ("integrity-levels/l2-accuracy-over-limit-tampered-cms",)),
        _m("ts-rescue-truncation", "keys.py", "keys.compromise.ms-truncation",
           "use microsecond genTime in the rescue comparison instead of truncated milliseconds",
           r'        return self\.gen_time_ms \* 1000 \+ self\.accuracy_us',
           '        return self.gen_time_us + self.accuracy_us  # ablation: microsecond rescue comparison',
           ("integrity-levels/l2-submillisecond-rescue",)),

        # ------------------------------------------------- S1-FIX2 (U1/U2/U3/U4/U6/U8/U9/U12)
        _m("previous-non-container-mapping", "container.py", "container.previous.supplied-link",
           "ignore a supplied previous container entirely (semantic weakening, V7/L1)",
           r'    if supplied_error is not None:\n        raise supplied_error\n    if previous_container is not None and supplied_digest != manifest\.previous_manifest_digest:',
           '    if False:  # ablation: the supplied previous link is ignored\n        raise supplied_error\n    if False and supplied_digest != manifest.previous_manifest_digest:',
           ("container/previous-non-zip-file", "container/previous-zip-invalid", "container/previous-zip-valid"),
        ),
        _m("previous-map-to-chain", "container.py", "container.previous.error-mapping",
           "let a previous-container failure keep its container-level code instead of E_MANIFEST_CHAIN",
           r'    except WeaveError as error:\n        if error\.code == "E_MANIFEST_CHAIN":\n            raise\n        raise WeaveError\(\n            "E_MANIFEST_CHAIN", "--previous container is not a usable chain link"\n        \) from error',
           '    except WeaveError:\n        raise  # ablation: previous failures keep their container-level codes',
           ("container/previous-zip-invalid", "container/previous-zip-deflate-corrupt"),
        ),
        _m("zip-entry-count-limit", "zipread.py", "container.zip.entry-limit",
           "disable only the zip entry-count limit (V7/L7, split from the declared-total check)",
           r'    if max_entries is not None and directory\.count > max_entries:',
           '    if False:  # ablation: zip entry-count limit disabled',
           (),
           equivalent_reason="V7/L2: no committed 200,001-entry fixture (about 16 MiB); the count limit is pinned by the in-memory unit test test_zip_entry_count_limit_in_memory and by gate 5, and is deliberately independent of the declared-total mutation",
        ),
        _m("zip-declared-total-limit", "zipread.py", "container.zip.declared-total",
           "disable only the zip declared uncompressed-total limit (V7/L7)",
           r'    if \(\n        max_declared_total is not None\n        and directory\.declared_total > max_declared_total\n    \):',
           '    if False:  # ablation: declared uncompressed-total limit disabled',
           ("container/zip-declared-total-over-limit",),
        ),
        _m("zip-readable-excluded", "zipread.py", "container.zip.readable-excluded",
           "count readable/ entries in the declared uncompressed total (U2)",
           r'        if not is_directory and \(count_readable or not _is_readable_entry\(name\)\):',
           '        if not is_directory:  # ablation: readable/ counted in the total',
           ("container/readable-declared-size-excluded",)),
        _m("class-governance-valid-only", "verifier.py", "class.governance.valid-only",
           "determine the governing class from semantically valid declarations only (U4)",
           r'            declaration = _structural_declaration_class\(view\)',
           '            declaration = (\n                _structural_declaration_class(view) if view.verdict == "valid" else None\n            )',
           ("key-lifecycle/nonmonotonic-closure-class-conflict",),
           # S5-FIX3: the mutant breaks the monotonicity of the passes (assertion).
           together=_S5F3_GUARDS_OFF),
        _m("class-governance-keyset-authority", "verifier.py", "class.governance.keyset",
           "ignore the keyset's class authority (U4 rule 1a)",
           r'            keyset_declarations = \[\n                declaration for declaration in declarations if declaration\[3\] == "keyset"\n            \]',
           '            keyset_declarations = []  # ablation: keyset class authority ignored',
           ("key-lifecycle/redeclare-class-conflict",
            "key-lifecycle/redeclare-class-conflict-control")),
        _m("rotated-material-tofu", "verifier.py", "verifier.tofu.rotated",
           "do not treat rotated old/new key material as context-trusted (U6)",
           r'                _record_source\(self\._material_source, rotation\.new_key, source\)\n                if rotation\.old_public_key is not None:\n                    _record_source\(self\._material_source, rotation\.old_key, source\)',
           '                pass  # ablation: rotated material not registered as context-trusted',
           ("key-lifecycle/rotated-material-tofu",)),
        _m("listing-oversize-json-size", "container.py", "container.listing.oversize",
           "drop E_JSON_SIZE from the records-listing multi-error set (U8)",
           r'        listing_errors = sorted\(\n            set\(listing_errors\)\n            \| \{container_input\.oversized\[path\] for path in oversized_records\}\n        \)',
           '        pass  # ablation: oversize record files do not join the listing errors',
           ("container/oversize-record-file",
            "container/oversize-record-with-missing",
            "container/oversize-record-with-extra")),
        _m("zip-eocd-disk-number", "zipread.py", "container.zip.eocd-disk",
           "accept a non-zero EOCD disk number (U9)",
           r'    if this_disk != 0 or central_directory_disk != 0:',
           '    if False:  # ablation: EOCD disk numbers ignored',
           ("container/zip-disk-number-nonzero",)),
        _m("zip64-locator-total-disks", "zipread.py", "container.zip.locator-disks",
           "accept a ZIP64 locator that is not single-volume (U9)",
           r'    if total_disks != 1:',
           '    if False:  # ablation: locator total-disks ignored',
           ("container/zip64-locator-total-disks",)),
        _m("zip64-eocd-disk-numbers", "zipread.py", "container.zip.zip64-eocd-disks",
           "accept a ZIP64 EOCD with non-zero disk numbers (U9)",
           r'    if disk != 0 or cd_disk != 0:',
           '    if False:  # ablation: ZIP64 EOCD disk numbers ignored',
           equivalent_reason="no committed vector isolates the ZIP64 EOCD disk fields; the "
           "check is pinned by the in-memory unit test "
           "test_zip64_eocd_disk_numbers_are_single_volume"),
        _m("zip-descriptor-local-nonzero", "zipread.py", "container.zip.descriptor-local",
           "accept non-zero local CRC/sizes when the data-descriptor flag is set (U12 L1)",
           r'            if \(crc, local_compressed, local_uncompressed\) != \(0, 0, 0\):',
           '            if False:  # ablation: data-descriptor local-header rule disabled',
           ("container/zip-data-descriptor-nonzero-local-header",)),
        _m("zip-eocd-per-disk-count", "zipread.py", "container.zip.eocd-per-disk-count",
           "accept an EOCD whose per-disk and total entry counts differ (U12 L4)",
           r'        if count_disk != count_total:',
           '        if False:  # ablation: EOCD per-disk count comparison disabled',
           ("container/zip-eocd-per-disk-count",)),
        _m("zip64-sentinel", "zipread.py", "container.zip.zip64-sentinel",
           "accept ZIP64 sentinel values without a ZIP64 locator/record (U12 L5)",
           r'        if needs_zip64:\n            raise ZipStructureError\("ZIP64 sentinel without a ZIP64 locator"\)',
           '        if False:  # ablation: ZIP64 sentinel rule disabled\n            raise ZipStructureError("ZIP64 sentinel without a ZIP64 locator")',
           ("container/zip64-sentinel-without-zip64",),
           equivalent_reason="the committed fixture also violates the central-directory "
           "size/count consistency rules, so removing the sentinel rule alone still yields "
           "E_CONTAINER_ZIP; the specific rule is pinned by the unit test "
           "test_zip64_sentinel_rule_is_enforced_specifically"),
        _m("zip-slash-name-with-data", "zipread.py", "container.zip.slash-name-data",
           "accept a directory-style zip entry that carries data (U12 L6; rule 4, every entry, W2)",
           r'    if entry\.is_directory and \(entry\.uncompressed_size or entry\.compressed_size\):',
           '    if False:  # ablation: slash-name-with-data rule disabled',
           ("container/zip-slash-name-with-data",
            "container/previous-zip-rule4-directory-with-data")),
        _m("zip-encrypted-entry", "zipread.py", "container.zip.encrypted",
           "accept an encrypted entry that is never decompressed (rule 4, every entry, W2)",
           r'    if entry\.flags & FLAG_ENCRYPTED:\n        raise ZipStructureError\("encrypted entries are not supported"\)\n(    if settled and entry\.flags & FLAG_STRONG_ENCRYPTION:\n        raise ZipStructureError\("strongly encrypted entries are not supported"\)\n    if entry\.method not in \(METHOD_STORED, METHOD_DEFLATED\):\n        raise ZipStructureError\("unsupported compression method"\)\n    if entry\.is_directory)',
           '    if False:  # ablation: encrypted entries accepted unless decompressed\n        raise ZipStructureError("encrypted entries are not supported")\n\\1',
           ("container/previous-zip-rule4-encrypted",)),
        # ------------------------------------------------- S1-FIX3 (V1/V2/V3/V5/V6/V7)
        _m("previous-identity-signature", "container.py", "container.previous.signature",
           "skip the supplied previous manifest signature verification (V3)",
           r'            signer_keys = _verify_manifest_signatures\(\n                attestation\.signatures, digest, link_context\.candidates\n            \)',
           '            signer_keys = tuple(  # ablation: previous manifest signature not verified\n                entry.key for entry in attestation.signatures if entry.is_ed25519\n            )',
           ("container/previous-signature-invalid",)),
        _m("previous-attestation-digest", "container.py", "container.previous.attestation-digest",
           "skip the previous attestation digest equality check (V3)",
           r'        if attestation\.digest != digest:',
           '        if False:  # ablation: previous attestation digest not compared',
           ("container/previous-attestation-digest-mismatch",)),
        _m("previous-regular-file", "container.py", "container.previous.regular-member",
           "accept a symlinked or non-regular previous member (V3)",
           r'    if stat\.S_ISLNK\(member_stat\.st_mode\) or not stat\.S_ISREG\(member_stat\.st_mode\):',
           '    if False:  # ablation: previous members need not be regular files',
           ("container/previous-attestation-symlink",)),
        _m("previous-exactly-one-member", "container.py", "container.previous.single-member",
           "accept duplicate previous zip members (V3)",
           r'    if len\(matches\) != 1:',
           '    if len(matches) == 0:  # ablation: duplicate previous members accepted',
           ("container/previous-ignores-duplicate-manifest",)),
        _m("previous-ignores-other-members", "container.py", "container.previous.other-members",
           "validate every member of the supplied previous zip instead of the two read members (V3)",
           r'        manifest_entry = _exactly_one_previous_member\(',
           '        for _candidate in archive.entries:  # ablation: all previous members are checked\n'
           '            if not _is_safe_relative_path(_candidate.name):\n'
           '                raise WeaveError("E_MANIFEST_CHAIN", "ablation: other previous members are checked")\n'
           '        manifest_entry = _exactly_one_previous_member(',
           ("container/previous-ignores-evil-path",)),
        _m("previous-content-limitation", "container.py", "container.limitations.previous-content",
           "omit L_PREVIOUS_CONTENT_UNVERIFIED for a verified supplied previous (V3)",
           r'    finish_flags\["previous_content_unverified"\] = True',
           '    pass  # ablation: previous-content limitation not emitted',
           ("container/previous-zip-valid", "container/previous-ignores-record-corruption")),
        _m("ts-strict-der-scan", "timestamps.py", "timestamps.der.strict-scan",
           "disable the strict-DER scan of the whole receipt (V2/M3)",
           r'    _validate_strict_der\(tsr_bytes\)',
           '    pass  # ablation: strict DER scan disabled',
           ("integrity-levels/l2-ts-der-nonminimal-length",)),
        _m("ts-econtent-strict-der", "timestamps.py", "timestamps.der.econtent",
           "disable the strict-DER scan of the TSTInfo eContent (V2/M3)",
           r'        _validate_strict_der\(raw_content\)',
           '        pass  # ablation: eContent strict DER scan disabled',
           ("integrity-levels/l2-ts-der-tstinfo-opaque-unsorted",)),
        _m("ts-signed-data-version", "timestamps.py", "timestamps.der.signed-data-version",
           "accept a SignedData version other than 3 (V2/M3)",
           r'    if signed_data_version != "v3":',
           '    if False:  # ablation: SignedData version not checked',
           ("integrity-levels/l2-ts-der-version-invalid",)),
        _m("ts-signer-info-version", "timestamps.py", "timestamps.der.signer-info-version",
           "accept a signerInfo version outside {1, 3} (V2/M3)",
           r'        if signer_info_version not in \("v1", "v3"\):',
           '        if False:  # ablation: signerInfo version not checked',
           ("integrity-levels/l2-ts-signer-info-version-and-imprint",),
           co_mutations=(
               # X7: the RFC 5652 §5.3 version/sid coupling also rejects every
               # version outside {1, 3} (the expected version is always 1 or 3).
               ("timestamps.py",
                r'        if signer_info_version != expected_version:\n',
                '        if False:  # co-ablation: version/sid coupling not checked\n'),
           )),
        _m("class-governance-public-key", "verifier.py", "class.governance.public-key",
           "let a declaration with an invalid public_key govern the class (V5/M2)",
           r'                    try:\n                        keys_module\.decode_public_key_material\(body\.get\("public_key"\)\)\n                    except WeaveError:\n                        structurally_ok = False',
           '                    pass  # ablation: public_key encoding is not structural',
           ("key-lifecycle/bad-public-key-does-not-govern",)),
        _m("keyset-public-key-usage", "verifier.py", "verifier.keyset.public-key",
           "silently ignore a structurally invalid keyset declaration (V5)",
           r'            _check_keyset_material_structure\(envelope\.kind, envelope\.body\)',
           '            pass  # ablation: invalid keyset key material silently ignored',
           (),
           equivalent_reason="a keyset usage error (exit 2) cannot be expressed in the vector "
           "expectation schema; pinned by the unit test test_keyset_bad_public_key_is_usage_error"),
        _m("zip-version-needed", "zipread.py", "container.zip.version-needed",
           "accept a central-directory version-needed above 63 (V6)",
           r'    if entry\.version_needed > 63:',
           '    if False:  # ablation: version-needed not checked',
           ("container/zip-version-needed-too-high",)),
        _m("zip-entry-disk-start", "zipread.py", "container.zip.entry-disk-start",
           "accept a central-directory entry with a non-zero disk start (V6)",
           r'    if entry\.disk_number_start != 0:',
           '    if False:  # ablation: entry disk number not checked',
           ("container/zip-entry-disk-start-nonzero",)),
        _m("record-count-after-manifest", "container.py", "container.report.record-count",
           "reset record_count to 0 after the manifest structure stage (V7/L5)",
           r'            "record_count": len\(manifest\.records\),',
           '            "record_count": 0,  # ablation: record_count reset after manifest structure',
           ("container/manifest-record-extra-and-missing",)),
        _m("dir-entry-count-manifest", "container.py", "container.size.directory-count",
           "exclude the already-read manifest.json from the directory entry count (V7/L6)",
           r'            if relative_path == "manifest.json" and manifest_preloaded:\n                # L6/§13: the entry count covers all files, including the\n                # already-read manifest.json.\n                count \+= 1\n                if count > MAX_CONTAINER_ENTRIES:\n                    error = error or "E_CONTAINER_SIZE"\n                    break\n                continue',
           '            if relative_path == "manifest.json" and manifest_preloaded:\n                continue  # ablation: manifest.json not counted',
           (),
           equivalent_reason="the entry count differs by one only at the 200,000 boundary; pinned by "
           "the boundary unit test test_directory_entry_count_includes_manifest"),
        _m("zip-limits-order", "zipread.py", "container.zip.limits-order",
           "run the remaining zip structural rules before the §13 limits (V7/L7, W7)",
           r'    # Phase 3: the §13 limits, before every remaining structural rule \(V7/W7\)\.\n',
           '    # ablation: every remaining structural rule runs before the limits\n'
           '    if comment_length != 0:\n        raise ZipStructureError("a non-empty archive comment is not accepted")\n'
           '    if end_record.deferred:\n        raise ZipStructureError(end_record.deferred[0])\n'
           '    for _entry in directory.entries:\n        _check_entry_rules(_entry)\n'
           '    _validate_byte_coverage(\n        _validate_local_headers(handle, directory.entries, end_record.cd_offset),\n        end_record,\n    )\n',
           ("container/zip-over-limit-and-structure-violation",
            "container/zip-over-limit-and-version-needed",
            "container/zip-over-limit-and-disk-start",
            "container/zip-over-limit-and-method",
            "container/zip-over-limit-and-comment",
            "container/zip-over-limit-and-directory-with-data")),

        # ------------------------------------------------- S1-FIX4 (W1-W9, W10/L6)
        _m("previous-target-context", "container.py", "container.previous.target-context",
           "verify the supplied previous signature with keyset material only (W1)",
           r'        candidates, sources = _candidate_manifest_keys\(\n            \[record for record in container_records if id\(record\) not in invalid_rotations\],\n',
           '        candidates, sources = _candidate_manifest_keys(  # ablation: keyset only\n            [],\n',
           ("container/previous-device-key-target-context",
            "container/previous-rotated-old-key-links")),
        _m("previous-trust-closure", "container.py", "container.previous.trust",
           "accept a previous signing key that is not trusted in the target closure (W1)",
           r'            if key not in link_context\.trusted:',
           '            if False:  # ablation: previous signing key need not be trusted',
           ("container/previous-key-not-trusted-in-target",
            "container/previous-rotation-material-untrusted")),
        _m("previous-rotated-old-trust", "container.py", "container.previous.rotated-old",
           "do not trust the old key of a rotation whose new key is declared (W1)",
           r'            trusted=declared \| rotated_old,',
           '            trusted=declared,  # ablation: rotated-away keys never trusted',
           ("container/previous-rotated-old-key-links",)),
        _m("previous-key-state", "container.py", "container.previous.key-state",
           "skip the §9.4 key-state rules at the previous created_at (W1)",
           r'                link_context\.key_state\.check_signature_effects\(\n                    key,\n                    previous_manifest\.created_at,',
           '                (lambda *_a, **_k: None)(  # ablation: previous key state not checked\n                    key,\n                    previous_manifest.created_at,',
           ("container/previous-signing-key-retired-before-previous",
            "container/previous-signing-key-compromised-at-previous",
            "container/previous-signing-key-compromised-before-previous")),
        _m("previous-tofu", "container.py", "container.limitations.previous-tofu",
           "do not count the previous signature for the TOFU predicate (W1/§14.9)",
           r'            finish_flags\["previous_context_trusted"\] = True',
           '            pass  # ablation: previous signature never TOFU',
           ("container/previous-rotation-material-untrusted",
            "container/previous-signing-key-retired-after-previous")),
        _m("previous-supplied-first", "container.py", "container.previous.order",
           "evaluate the supplied previous only after the embedded checks pass (W5)",
           r'    if digest != manifest\.previous_manifest_digest:\n        raise WeaveError\(\n            "E_MANIFEST_CHAIN", "embedded previous manifest digest does not match"\n        \)',
           '    if digest != manifest.previous_manifest_digest:\n'
           '        finish_flags.pop("previous_signature_verified", None)  # ablation\n'
           '        finish_flags.pop("previous_content_unverified", None)  # ablation\n'
           '        raise WeaveError(\n            "E_MANIFEST_CHAIN", "embedded previous manifest digest does not match"\n        )',
           ("container/previous-embedded-mismatch-supplied-verified",)),
        _m("stage-8-stops", "container.py", "container.pipeline.stage-8",
           "keep running the later stages after an invalid cross-record error (W5)",
           r'        if _stops\(container_errors_from_state\):\n            return _finish_after_records\(\)',
           '        pass  # ablation: step (8) does not stop the pipeline',
           ("container/cross-record-failure-stops-pipeline",)),
        _m("stage-9-stops", "container.py", "container.pipeline.stage-9",
           "keep running the later stages after an invalid blob error (W5)",
           r'        _check_blobs\(manifest, container_input\)\n    except WeaveError as error:\n        errors\.append\(error\.code\)\n        if _stops\(\[error\.code\]\):\n            return _finish_after_records\(\)',
           '        _check_blobs(manifest, container_input)\n    except WeaveError as error:\n        errors.append(error.code)  # ablation: step (9) does not stop the pipeline',
           ("container/previous-not-read-after-blob-failure",
            "container/previous-bad-signature-after-blob-failure",
            "container/timestamps-not-run-after-blob-failure")),
        _m("stage-10-stops", "container.py", "container.pipeline.stage-10",
           "report the timestamp stage after an invalid previous-chain error (W5)",
           r'            finish_flags,\n        \)\n    except WeaveError as error:\n        errors\.append\(error\.code\)\n        if _stops\(\[error\.code\]\):\n            return _finish_after_records\(\)',
           '            finish_flags,\n        )\n    except WeaveError as error:\n        errors.append(error.code)  # ablation: step (10) does not stop the pipeline',
           ("container/previous-signing-key-compromised-at-previous",
            "container/previous-signing-key-compromised-before-previous")),
        _m("ts-der-reencode-response", "timestamps.py", "timestamps.der.reencode",
           "skip the DER re-encoding comparison of the whole TimeStampResp (W3, check 1c)",
           r'    walk = _require_der_reencoding\(der_schema\.TIME_STAMP_RESP, tsr_bytes, "TimeStampResp"\)',
           '    try:  # ablation: TimeStampResp re-encoding not compared\n'
           '        walk = der_schema.reencode(der_schema.TIME_STAMP_RESP, tsr_bytes)[1]\n'
           '    except der_schema.DerViolation:\n'
           '        walk = der_schema.WalkContext()',
           ("integrity-levels/l2-ts-der-setof-certificates-unsorted",
            "integrity-levels/l2-ts-der-setof-crls-unsorted",
            "integrity-levels/l2-ts-der-setof-signed-attrs-unsorted",
            "integrity-levels/l2-ts-der-setof-unsigned-attrs-unsorted")),
        _m("ts-der-reencode-setof-sort", "der_schema.py", "timestamps.der.reencode-setof",
           "re-encode a SET OF in input order instead of DER order (W3, check 1c)",
           r'        if self\.is_set:\n',
           '        if False:  # ablation: SET OF not sorted by the re-encoding\n',
           ("integrity-levels/l2-ts-der-setof-certificates-unsorted",
            "integrity-levels/l2-ts-der-setof-unsigned-attrs-unsorted")),
        _m("ts-der-reencode-tstinfo", "timestamps.py", "timestamps.der.reencode-tstinfo",
           "skip the DER re-encoding comparison of the TSTInfo (W3, check 2)",
           r'    _require_der_reencoding\(der_schema\.TST_INFO, raw_content, "TSTInfo"\)',
           '    pass  # ablation: TSTInfo re-encoding not compared',
           ("integrity-levels/l2-ts-der-default-encoded",
            "integrity-levels/l2-ts-der-implicit-integer-nonminimal")),
        _m("ts-der-set-order-scan", "timestamps.py", "timestamps.der.set-order-scan",
           "do not check universal SET order in the universal-rule scan (W3, check 1a)",
           r'            if frame\[3\] is not None and component < frame\[3\]:',
           '            if False:  # ablation: SET order not scanned',
           ("integrity-levels/l2-ts-der-setof-opaque-unsorted",
            "integrity-levels/l2-ts-der-tstinfo-opaque-unsorted")),
        _m("ts-certificates-decode", "timestamps.py", "timestamps.der.certificates",
           "do not decode the carried certificates in check 1 (W3/W6, check 1e; S2/F62: the RFC 5280 version rules)",
           r'        der_schema\.check_certificate_version\(facts\)\n',
           '        pass  # ablation: the signer certificate is not decoded in check 1\n',
           ("integrity-levels/l2-ts-certificate-undecodable",)),
        _m("ts-extension-value-der", "timestamps.py", "timestamps.der.extension-values",
           "do not scan certificate extension values (W3, check 1e)",
           r'        _validate_strict_der\(extension_value\)\n',
           '        pass  # ablation: extension values not scanned\n',
           ("integrity-levels/l2-ts-der-extension-value-nonminimal",)),
        _m("ts-key-type-check10", "timestamps.py", "timestamps.cms.key-type",
           "report an algorithm/key-type mismatch as E_TS_CERT instead of check 10 (W6)",
           r'                raise WeaveError\("E_TS_CMS", "signature algorithm does not match the key"\)\n            _check_rsa_key_bounds\(public_key\)',
           '                raise WeaveError("E_TS_CERT", "ablation: key-type mismatch as check 6")\n            _check_rsa_key_bounds(public_key)',
           ("integrity-levels/l2-ts-signature-key-type-mismatch",)),
        _m("zip-prefix-phase-1", "zipread.py", "container.zip.prefix-phase",
           "judge bytes before the first local header after the §13 limits (W7 phase 1)",
           r'    _check_prefix\(handle, size, eocd_offset, end_record\)\n',
           '    pass  # ablation: the leading-byte rule is not part of phase 1\n',
           ("container/zip-over-limit-and-prefix",),
           co_mutations=(
               # The container reader's signature probe also refuses a file that
               # does not start with a zip signature; both are phase 1.
               ("container.py",
                r'    return head in \(',
                '    return True or head in (  # co-ablation: signature probe disabled'),
           )),
        _m("tsa-trust-usage-error", "container.py", "container.operator.tsa-trust",
           "treat a malformed --tsa-trust file as an empty anchor set (W4)",
           r'        timestamps_module\.parse_trust_anchors\(tsa_trust\)\n',
           '        pass  # ablation: anchors not validated up front\n',
           (),
           equivalent_reason="a usage error (exit 2, no report) cannot be expressed in the vector "
           "expectation schema, and the later parse still raises the same usage error, so this "
           "site is redundant for valid anchors; the operator-input rule is pinned by the unit "
           "tests test_tsa_trust_malformed_is_usage_error and test_tsa_trust_invalid_version_is_usage_error"),
        _m("keyset-non-regular-entry", "verifier.py", "verifier.keyset.non-regular",
           "silently skip a keyset *.json entry that is not a regular file (W10/L6)",
           r'        except UsageError as error:\n            raise UsageError\(\n                "--keys %s: entry %s is not a regular file" % \(path, entry\.name\)\n            \) from error\n',
           '        except UsageError:\n            continue  # ablation: non-regular keyset entries skipped\n',
           (),
           equivalent_reason="a keyset usage error (exit 2) cannot be expressed in the vector "
           "expectation schema; pinned by the unit tests test_keyset_non_regular_json_entry_is_usage_error "
           "and test_keyset_fifo_entry_is_usage_error_without_blocking"),

        # ------------------------------------------------- S1-FIX5 (X1-X3)
        _m("der-default-omitted", "der_schema.py", "timestamps.der.default",
           "accept a component that encodes its DEFAULT value (X1, check 1c)",
           r'                raise DerViolation\("component %s encodes its DEFAULT value" % field\.name\)',
           '                pass  # ablation: DEFAULT values may be encoded',
           ("integrity-levels/l2-ts-der-default-encoded",
            "integrity-levels/l2-ts-der-ess-hash-algorithm-default-encoded")),
        _m("der-default-ess-library-value", "der_schema.py", "timestamps.der.default-table",
           "take the ESSCertIDv2 DEFAULT as {sha256, NULL} (a parsing library's value) (X1)",
           r'    "ESSCertIDv2\.hashAlgorithm": bytes\.fromhex\("300b0609608648016503040201"\),',
           '    "ESSCertIDv2.hashAlgorithm": bytes.fromhex("300d06096086480165030402010500"),  # ablation',
           ("integrity-levels/l2-ts-der-ess-hash-algorithm-sha256-null",
            "integrity-levels/l2-ts-der-ess-hash-algorithm-default-encoded")),
        _m("der-open-type-decoded", "der_schema.py", "timestamps.der.open-type",
           "hand an open-type value to a type decoder that knows universal tags only (X1)",
           r'        _tag_class, _constructed, _number, _start, content_end = _read_header\(\n            data, position, end\n        \)\n',
           '        _tag_class, _constructed, _number, _start, content_end = _read_header(\n            data, position, end\n        )\n'
           '        if _tag_class != 0:  # ablation: open types decoded by a universal-only decoder\n'
           '            raise DerViolation("unknown element class")\n',
           ("integrity-levels/l2-ts-der-unsigned-attr-context-tag-value",
            "integrity-levels/l2-ts-der-unsigned-attr-application-200-value")),
        _m("der-time-object-round-trip", "der_schema.py", "timestamps.der.time-raw",
           "rebuild GeneralizedTime through a microsecond time object (X1)",
           r'                raise DerViolation\("GeneralizedTime is not in its DER form"\)\n            return raw\n',
           '                raise DerViolation("GeneralizedTime is not in its DER form")\n'
           '            return re.sub(rb"(\\.[0-9]{6})[0-9]+Z$", rb"\\\\1Z", raw)  # ablation: microseconds\n',
           ("integrity-levels/l2-ts-der-gentime-seven-fraction-digits",)),
        _m("der-time-form", "der_schema.py", "timestamps.der.time-form",
           "accept a GeneralizedTime that is not in its DER form (X1, 1c; co-site 1a)",
           r'            if not _GENERALIZED_TIME_DER\.fullmatch\(raw\):\n',
           '            if False:  # ablation: GeneralizedTime form not checked by 1c\n',
           ("integrity-levels/l2-ts-der-gentime-fraction-trailing-zero",),
           co_mutations=(
               ("timestamps.py",
                r'            if not pattern\.fullmatch\(text\):\n',
                '            if False:  # co-ablation: time form not checked by 1a\n'),
           )),
        _m("der-high-tag-first-octet", "timestamps.py", "timestamps.der.high-tag",
           "accept 0x80 as the first subsequent octet of a high tag number (X1, 1a; co-site 1c)",
           r'            if count == 1 and byte == 0x80:\n',
           '            if False:  # ablation: non-minimal high tag number accepted by 1a\n',
           ("integrity-levels/l2-ts-der-high-tag-number-nonminimal",),
           co_mutations=(
               ("der_schema.py",
                r'            if first_subsequent and octet == 0x80:\n',
                '            if False:  # co-ablation: non-minimal high tag number accepted by 1c\n'),
           )),
        _m("der-high-tag-inner-zero", "timestamps.py", "timestamps.der.high-tag-inner",
           "reject a 0x80 group after the first subsequent octet (the pre-X1 1a rule)",
           r'            if count == 1 and byte == 0x80:\n',
           '            if (count == 1 and byte == 0x80) or (count > 1 and data[position - 2] == 0x80):  # ablation\n',
           ("integrity-levels/l2-ts-der-high-tag-number-inner-zero-group",)),
        _m("previous-compromise-created-at", "container.py", "container.previous.compromise",
           "judge a key-compromise revocation on the previous link by \u00a79.4 case 3 (X2)",
           r'                    compromise_at_recorded_time=rules\.version_1_0\(\),\n',
           '                    # ablation: compromise breaks every link\n',
           ("container/previous-signing-key-compromised-after-previous",)),
        _m("previous-compromise-boundary", "keys.py", "container.previous.compromise-boundary",
           "let a link whose created_at equals the compromise time stand (X2)",
           r'            if timestamp_sort_key\(recorded_at\) >= timestamp_sort_key\(\n                compromises\[0\]\.effective_at\n            \):',
           '            if timestamp_sort_key(recorded_at) > timestamp_sort_key(  # ablation: > instead of >=\n                compromises[0].effective_at\n            ):',
           ("container/previous-signing-key-compromised-at-previous",)),
        _m("previous-invalid-rotation-material", "container.py", "container.previous.rotation-material",
           "let an invalid rotation record supply key material for the previous link (X5)",
           r'            \[record for record in container_records if id\(record\) not in invalid_rotations\],\n',
           '            container_records,  # ablation: invalid rotations supply material\n',
           ("container/previous-invalid-rotation-supplies-no-material",)),
        _m("der-signer-digest-params", "der_schema.py", "timestamps.der.signer-digest-params",
           "accept any well-framed parameters of the signer digestAlgorithm (X6)",
           r'        if rule == "absent-or-null" and parameters not in \(b"", _NULL_ENCODING\):\n',
           '        if False:  # ablation: SHA-2 parameters form not checked\n',
           ("integrity-levels/l2-ts-signer-digest-params-other",)),
        _m("der-signer-digest-params-null-only", "der_schema.py", "timestamps.der.signer-digest-absent",
           "require NULL SHA-2 parameters, rejecting the absent form RFC 5754 permits (X6)",
           r'        if rule == "absent-or-null" and parameters not in \(b"", _NULL_ENCODING\):\n',
           '        if rule == "absent-or-null" and parameters != _NULL_ENCODING:  # ablation\n',
           ("integrity-levels/l2-ts-signer-digest-params-absent",)),
        _m("der-signer-rsa-params", "der_schema.py", "timestamps.der.signer-rsa-params",
           "accept RSA PKCS#1 v1.5 parameters other than NULL (X6)",
           r'        if rule == "null" and parameters != _NULL_ENCODING:\n',
           '        if False:  # ablation: RSA parameters form not checked\n',
           ("integrity-levels/l2-ts-signer-rsa-params-absent",
            "integrity-levels/l2-ts-signer-rsa-params-other")),
        _m("der-signer-ecdsa-params", "der_schema.py", "timestamps.der.signer-ecdsa-params",
           "accept present ECDSA parameters (X6)",
           r'        if rule == "absent" and parameters:\n',
           '        if False:  # ablation: ECDSA parameters form not checked\n',
           ("integrity-levels/l2-ts-signer-ecdsa-params-null",
            "integrity-levels/l2-ts-signer-ecdsa-params-other")),
        # ------------------------------------------------- S1-FIX5 X7
        _m("der-time-anchor-1a", "timestamps.py", "timestamps.der.time-anchor",
           "match the 1a time forms with a $ anchor that admits a trailing line feed (X7/H1)",
           r'            if not pattern\.fullmatch\(text\):\n',
           '            if not pattern.match(text):  # ablation: $ admits a trailing \\n\n',
           ("integrity-levels/l2-ts-der-unsigned-attr-utctime-trailing-newline",
            "integrity-levels/l2-ts-der-unsigned-attr-gentime-trailing-newline")),
        _m("der-time-anchor-1c", "der_schema.py", "timestamps.der.time-anchor-1c",
           "match the 1c GeneralizedTime form with a $ anchor (X7/H1; co-site 1a)",
           r'            if not _GENERALIZED_TIME_DER\.fullmatch\(raw\):\n',
           '            if not _GENERALIZED_TIME_DER.match(raw):  # ablation: $ admits \\n\n',
           ("integrity-levels/l2-ts-der-gentime-trailing-newline",),
           co_mutations=(
               ("timestamps.py",
                r'            if not pattern\.fullmatch\(text\):\n',
                '            if not pattern.match(text):  # co-ablation\n'),
           )),
        _m("der-signer-sha2-rsa-absent", "der_schema.py", "timestamps.der.signer-sha2-rsa",
           "require NULL parameters for sha256WithRSAEncryption (the corrected X6 row, X7/M1)",
           r'    _oid_content\("1\.2\.840\.113549\.1\.1\.11"\): "absent-or-null",',
           '    _oid_content("1.2.840.113549.1.1.11"): "null",  # ablation',
           ("integrity-levels/l2-ts-signer-sha256-rsa-params-absent",)),
        _m("signer-info-count", "timestamps.py", "timestamps.der.signer-info-count",
           "accept more than one SignerInfo (X7/M2)",
           r'    if len\(walk\.signer_identifiers\) != 1:\n',
           '    if False:  # ablation: SignerInfo count not checked\n',
           ("integrity-levels/l2-ts-signer-info-count-two",)),
        _m("signer-info-version-sid", "timestamps.py", "timestamps.der.signer-info-version-sid",
           "accept a SignerInfo version that does not match its sid form (X7, RFC 5652 §5.3)",
           r'        if signer_info_version != expected_version:\n',
           '        if False:  # ablation: version/sid coupling not checked\n',
           ("integrity-levels/l2-ts-signer-info-version-3-with-issuer-serial",)),
        _m("non-signer-certificates-decoded", "timestamps.py", "timestamps.der.non-signer-open",
           "decode every carried certificate as X.509, not only the signer's (X7/M3)",
           r'    signer_certificate_der = locate\(walk\)\n',
           '    for _component in walk.certificates:  # ablation: every certificate decoded\n'
           '        _load_der_certificate(_component)\n'
           '    signer_certificate_der = locate(walk)\n',
           ("integrity-levels/l2-ts-non-signer-certificate-params-octet-string",
            "integrity-levels/l2-ts-non-signer-certificate-undecodable")),
        _m("signer-certificate-walk", "timestamps.py", "timestamps.der.signer-certificate-walk",
           "skip the 1b/1c walk of the signer certificate (X7/M3)",
           r'    certificate_walk = _require_der_reencoding\(der_schema\.CERTIFICATE, certificate_der, label\)\n',
           '    certificate_walk = der_schema.WalkContext()  # ablation: no typed walk\n',
           ("integrity-levels/l2-ts-der-extension-value-nonminimal",)),
        _m("operator-path-kind", "operator_input.py", "operator.path-kind",
           "open operator paths without examining their kind first (X3)",
           r'    if stat\.S_ISREG\(status\.st_mode\):\n        kind = FILE\n    elif stat\.S_ISDIR\(status\.st_mode\):\n        kind = DIRECTORY\n    else:\n',
           '    if not stat.S_ISDIR(status.st_mode):  # ablation: every non-directory counts as a file\n        kind = FILE\n    elif stat.S_ISDIR(status.st_mode):\n        kind = DIRECTORY\n    else:\n',
           (),
           equivalent_reason="a usage error (exit 2, no report) cannot be expressed in the vector "
           "expectation schema; pinned by the unit tests test_tsa_trust_fifo_is_usage_error_without_blocking, "
           "test_previous_fifo_is_usage_error_without_blocking, test_device_file_is_usage_error and "
           "test_socket_is_usage_error"),
        _m("tsa-trust-read-bound", "operator_input.py", "operator.read-bound",
           "read a --tsa-trust file without a bound (X3)",
           r'    if len\(data\) > limit:\n',
           '    if False:  # ablation: no read bound\n',
           (),
           equivalent_reason="a usage error (exit 2, no report) cannot be expressed in the vector "
           "expectation schema; pinned by the unit test test_tsa_trust_above_the_read_bound_is_usage_error"),
    )


_build_catalogue()


def _lit(
    mid: str,
    module: str,
    check: str,
    description: str,
    old: str,
    new: str,
    pinned_by: tuple[str, ...] = (),
    **kwargs: object,
) -> Mutation:
    """A mutation given as literal source text (S2, S2-FIX1): ``old`` -> ``new``."""
    return _m(
        mid, module, check, description, re.escape(old), new.replace("\\", "\\\\"),
        pinned_by, **kwargs,  # type: ignore[arg-type]
    )


_KL = "key-lifecycle/"
_IL = "integrity-levels/"


def _build_s2_catalogue() -> None:
    """S2 (#8), S2-FIX1 (#18) and S2-FIX2 (#22) corrections (decisions of 2026-11-15).

    The S2 ablations were first run from an out-of-tree script (review A low-2); they
    are catalogue entries now, so the CI ablation gate keeps them pinned.
    """
    _add(
        # ------------------------------------------------------------------ S2 (#8)
        _lit("s2-a1-own-signature-effects", "verifier.py", "s2.a1.own-effects",
             "S2/F38/F61-1: leave the §9.4 effects off every body-supplied signature of a "
             "declaration or rotation (the security defect)",
             "        if from_context or own_effects or signature.key != subject_key:\n",
             "        if from_context:\n",
             tuple(_KL + name for name in (
                 "declaration-compromised-receipt-trailing-byte",
                 "declaration-compromised-receipt-signature-tampered",
                 "declaration-compromised-receipt-imprint-mismatch",
                 "declaration-compromised-receipt-no-anchor",
                 "declaration-compromised-receipt-unusable-accuracy",
                 "declaration-compromised-receipt-after-compromise",
                 "declaration-compromised-l0", "declaration-before-own-valid-from",
                 "declaration-cosigner-retired", "rotation-old-key-retired"))),
        _lit("s2-a1-admission", "verifier.py", "s2.a1.admission",
             "S2/F38: never admit the facts of a declaration or rotation that fails only "
             "through §9.4 (state from the reported verdict only)",
             '    if probe.verdict == "valid":\n        view.admitted_declaration',
             '    if False:\n        view.admitted_declaration',
             (_KL + "declaration-before-own-valid-from",
              _KL + "rotation-new-key-compromised-note-by-new-key")),
        _lit("s2-f52-unverified-state", "verifier.py", "s2.f52.sig-state",
             "S2/F52: report a signature whose key state fails §9.4 as valid",
             '                states.append({"key": signature.key, "state": "unverified"})\n'
             '                if record_verdict([error.code]) == "invalid":',
             '                states.append({"key": signature.key, "state": "valid"})\n'
             '                if record_verdict([error.code]) == "invalid":',
             (_KL + "declaration-compromised-l0", _KL + "declaration-compromised-receipt-no-anchor")),
        # S2/F51/F61-2/F67 (the candidate key-state schema guard) is not an ablation
        # entry: removing it makes the verifier crash on the guarded inputs, and a
        # crash is a catalogue error (V2d). Those inputs are replayed by
        # tools/crash_fuzz.py from tools/crash_corpus/ (s2-00000 to s2-00007), which
        # fails on a traceback.
        _lit("s2-f40-file-identity", "container.py", "s2.f40.identity",
             "S2/F40: stop reporting the archive identity of a file target that is not a zip",
             "    try:\n        if path.is_file():\n            with path.open(\"rb\") as handle:",
             "    try:\n        if False:\n            with path.open(\"rb\") as handle:",
             ("container/zip-prefix-input-identity",)),
        _lit("s2-f42-tofu-after-equation", "verifier.py", "s2.f42.tofu",
             "S2/F42: decide TOFU only after a passing equation",
             "        if (\n            _signature_context_trusted(",
             "        if (\n            False and _signature_context_trusted(",
             (_KL + "tofu-on-failed-equation",)),
        _lit("s2-f44-raw-identity", "verifier.py", "s2.f44.identity",
             "S2/F44: a structurally failed record has no identity",
             "        if self.envelope is not None or self.placeholder is not None:\n            return None",
             "        if True:\n            return None",
             ("container/reference-to-structurally-invalid-target",),
             # S5-FIX3: the mutant breaks the monotonicity of the passes (assertion).
             together=_S5F3_GUARDS_OFF),
        _lit("s2-f45-agent-presence", "envelope.py", "s2.f45.agent-presence",
             "S2/F45/F67: decide the agent-only actor members in the grammar phase",
             '    if value["type"] == "agent" and not kinds.is_key_lifecycle(kind):',
             "    if False:",
             ("actor/agent-missing-idempotency-before-on-behalf-grammar",
              "actor/agent-missing-grant-before-on-behalf-type",
              "actor/agent-missing-on-behalf-before-key-type")),
        _lit("s2-f67-sigs-member-types", "envelope.py", "s2.f67.sigs-types",
             "S2/F67: judge a sigs member's grammar before its JSON type",
             "            if not isinstance(entry[member], str):\n                raise WeaveError(",
             "            if False:\n                raise WeaveError(",
             ("sig/ed25519-value-wrong-json-type", "sig/ed25519-value-wrong-type-before-key-grammar")),
        _lit("s2-f46-step4-step5", "verifier.py", "s2.f46.step5",
             "S2/F46: give the dedicated signer code even with no verified signature at all",
             '    if view.verified_keys:\n        return WeaveError(code, "no valid signature by the required signer")',
             '    if True:\n        return WeaveError(code, "no valid signature by the required signer")',
             (_KL + "declared-only-unknown-algorithm-entries",)),
        _lit("s2-f49-entry-precheck", "container.py", "s2.f49.zip-order",
             "S2/F49: decompress members before every entry is checked",
             "            if entry_error is not None:\n                return ContainerInput(",
             "            if False:\n                return ContainerInput(",
             ("container/zip-entry-check-before-crc",)),
        _lit("s2-f39-public-key-first", "verifier.py", "s2.f39.public-key",
             "S2/F39/F50: decide a malformed public_key after the signatures",
             '            decode_public_key_material(envelope.body.get("public_key"))\n'
             "        if envelope.kind == kinds.KIND_ROTATED:",
             "            pass\n        if envelope.kind == kinds.KIND_ROTATED:",
             (_KL + "declared-public-key-before-body-key",)),
        _lit("s2-f54-unlisted-tsr", "timestamps.py", "s2.f54.unlisted-tsr",
             "S2/F54: ignore an unlisted .tsr",
             "    if any(path not in entries for path in present):", "    if False:",
             ("container/unlisted-receipt-file-l0", _IL + "l2-unlisted-receipt-file")),
        _lit("s2-f55-unlisted-oversize", "container.py", "s2.f55.extra",
             "S2/F55: report an unlisted oversize records/ file as E_JSON_SIZE only",
             '        if match is None or match.group(1) not in listed_hex:\n'
             '            errors.add("E_MANIFEST_RECORD_EXTRA")',
             '        if False:\n            errors.add("E_MANIFEST_RECORD_EXTRA")',
             ("container/oversize-record-file-misnamed",)),
        _lit("s2-f56-l1-timestamps", "manifest.py", "s2.f56.l1",
             "S2/F56: accept an L1 manifest that lists timestamps",
             '    if manifest.level == "L1" and timestamps_listed:', "    if False:",
             (_IL + "l1-lists-timestamp",)),
        _lit("s2-f60-depth-as-size", "container.py", "s2.f60.depth",
             "S2/F60: report a too-deep records/ file as an unconfirmable digest",
             '            record.size_violation = error.code == "E_JSON_SIZE"',
             "            record.size_violation = False",
             ("container/record-nesting-above-limit",)),
        _lit("s2-f61-3-rotation-key-ids", "keys.py", "s2.f61-3.key-ids",
             "S2/F61-3: skip the rotation key-id grammar before the material rule",
             "        if member not in body or not encoding.is_key_id(body[member]):",
             "        if False:",
             (_KL + "rotation-old-key-malformed", _KL + "rotation-new-key-wrong-type")),
        _lit("s2-f57-universal-tag-zero", "timestamps.py", "s2.f57.tag-zero",
             "S2/F57: accept universal tag number 0",
             "        if tag_number == 0:\n            # S2/F57",
             "        if False:\n            # S2/F57",
             (_IL + "l2-ts-der-universal-tag-zero", _IL + "l2-ts-der-universal-tag-zero-nested")),
        _lit("s2-f57-enumerated", "timestamps.py", "s2.f57.enumerated",
             "S2/F57: judge ENUMERATED without the INTEGER rule",
             "        elif tag_number in (2, 10):", "        elif tag_number in (2,):",
             (_IL + "l2-ts-der-enumerated-nonminimal",)),
        _lit("s2-f66-constructed-only", "timestamps.py", "s2.f66.constructed-only",
             "S2/F66: accept the primitive form of EXTERNAL, EMBEDDED PDV, CHARACTER STRING",
             "_DER_CONSTRUCTED_ONLY_UNIVERSAL = frozenset({8, 11, 29})",
             "_DER_CONSTRUCTED_ONLY_UNIVERSAL = frozenset()",
             (_IL + "l2-ts-der-external-primitive", _IL + "l2-ts-der-embedded-pdv-primitive",
              _IL + "l2-ts-der-character-string-primitive")),
        _lit("s2-f62-version-constraints", "timestamps.py", "s2.f62.version",
             "S2/F62: skip the RFC 5280 version constraints",
             "        der_schema.check_certificate_version(facts)", "        pass",
             (_IL + "l2-ts-signer-cert-v1-with-extensions",
              _IL + "l2-ts-signer-cert-v1-with-issuer-unique-id", _IL + "l2-ts-signer-cert-version-v4")),
        _lit("s2-f48-independent-rules", "container.py", "s2.f48.independent",
             "S2/F48: stop the §10.3 cross-checks at the first failing rule",
             '        if placeholder.digest != reference.digest:\n'
             '            found.add("E_ERASE_DIGEST_MISMATCH")\n            continue',
             '        if placeholder.digest != reference.digest:\n'
             '            found.add("E_ERASE_DIGEST_MISMATCH")\n            return sorted(found)',
             ("erasure/cross-checks-reported-independently",)),
        # ------------------------------------------------------------ S2-FIX1 (#18)
        _lit("fix1-q2-subject-key-only", "verifier.py", "fix1.q2.subject-only",
             "Q2/T1: exempt every body-supplied signature (cosignature, old key) from §9.4 "
             "when admission is decided",
             "        if from_context or own_effects or signature.key != subject_key:\n",
             "        if from_context or own_effects:\n",
             tuple(_KL + name for name in (
                 "rotation-old-key-compromised-backdated-note-by-new-key",
                 "rotation-old-key-retired-note-by-new-key",
                 "declaration-cosigner-retired-note-by-device",
                 "declaration-cosigner-compromised-note-by-device"))),
        _lit("fix1-t2-invalid-first", "verifier.py", "fix1.t2.invalid-first",
             "T2: let an unresolved key's E_KEY_UNKNOWN precede an invalid entry",
             "    if first_invalid is not None:\n        raise first_invalid\n"
             "    if unknown_key:\n",
             "    if unknown_key:\n        raise WeaveError(\"E_KEY_UNKNOWN\", \"x\")\n"
             "    if first_invalid is not None:\n        raise first_invalid\n    if unknown_key:\n",
             (_KL + "signature-key-resolution-before-equation",
              _KL + "signature-revoked-entry-beats-unknown-key")),
        _lit("fix1-t5-keyset-empty-sigs", "verifier.py", "fix1.t5.keyset-sigs",
             "T5: accept a keyset record with sigs absent or empty",
             "            if envelope_module.signing_required(envelope.kind, envelope.stage) and not envelope.sigs:\n",
             "            if False:\n",
             (), equivalent_reason="a usage error (exit 2, no report) cannot be expressed in "
             "the vector expectation schema; pinned by the unit tests "
             "test_keyset_declaration_with_empty_sigs_is_a_usage_error and "
             "test_keyset_declaration_without_sigs_member_is_a_usage_error"),
        _lit("fix1-q1-present-invalid", "verifier.py", "fix1.q1.present-invalid",
             "Q1: report a present but invalid authorising grant with the grant code",
             '        if target is not None and target.verdict == "invalid":\n',
             "        if False:\n",
             ("erasure/actor-agent-grant-present-invalid", "erasure/actor-program-basis-present-invalid")),
        _lit("fix1-q1-not-established", "verifier.py", "fix1.q1.unresolved",
             "Q1: report an absent authorising grant as E_ERASE_ACTOR",
             '        raise WeaveError("E_GRANT_UNRESOLVED", "the authorising grant cannot be established")',
             '        raise WeaveError("E_ERASE_ACTOR", "the authorising grant cannot be established")',
             ("erasure/actor-agent-grant-absent", "erasure/actor-program-basis-absent")),
        _lit("fix1-q1-chain-codes", "verifier.py", "fix1.q1.chain-codes",
             "Q1: wrap the grant-chain codes of an agent erasure into E_ERASE_ACTOR",
             "            if error.code in _GRANT_ESTABLISHMENT_CODES:\n                raise\n",
             "            if False:\n                raise\n",
             ("erasure/actor-agent-grant-expired", "erasure/actor-agent-grant-revoked")),
        _lit("fix1-q1-erase-coverage", "verifier.py", "fix1.q1.coverage",
             "Q1: drop the erase-action coverage of an agent erasure grant",
             '            or "erase" not in grant.actions\n',
             "            or False\n",
             ("erasure/actor-agent-grant-expired-and-lacks-erase",)),
        _lit("fix1-q3-erasure-signer-before-lookup", "verifier.py", "fix1.q3.erasure-order",
             "Q1/Q3: look the erasure basis up before the signer rule",
             "    signer_check()\n    reference = refs.validate_reference(basis)\n"
             "    target_envelope, basis_digest = _erasure_grant_envelope(reference, context)\n",
             "    reference = refs.validate_reference(basis)\n"
             "    target_envelope, basis_digest = _erasure_grant_envelope(reference, context)\n"
             "    signer_check()\n",
             ("erasure/actor-program-signer-rule-before-basis-lookup",)),
        _lit("fix1-q3-step5-deferred", "verifier.py", "fix1.q3.step5",
             "Q3: report the §4.4 step-5 outcome where the signer rule sits",
             "    if view.deferred_signer_error is None:\n        view.deferred_signer_error = error\n"
             "    return None\n",
             "    return error\n",
             ("labels/consent-validity-before-step5-outcome",
              "grant/sub-grant-expands-kinds-step5-outcome-last",
              _KL + "declaration-class-conflict-before-step5-outcome")),
        _lit("fix1-q3-consent-window-first", "verifier.py", "fix1.q3.consent-order",
             "Q3/F69-2: decide the consent signer rule before the consent window",
             "        # S2-FIX1 Q3 (F69-2): the consent window is a rule of the record itself\n",
             '        _require_valid_signer(view, context, envelope.actor_key, "E_ACTOR_KEY_TYPE_MISMATCH")\n'
             "        # S2-FIX1 Q3 (F69-2): the consent window is a rule of the record itself\n",
             ("labels/consent-validity-before-signer-rule",)),
        _lit("fix1-q3-granter-before-chain", "grants.py", "fix1.q3.granter-order",
             "Q3/F55-1: skip the granter signer rule before the delegated chain",
             "    if granter_check is not None:\n        granter_check()\n", "",
             ("grant/sub-grant-granter-signer-before-delegation",)),
        _lit("fix1-q3-no-step9-notice", "verifier.py", "fix1.q3.step9-notice",
             "Q3/F55-3: keep the propagation notice of a record that fails step (9)",
             "    propagation_notices, propagation_undecided = labels.check_label_propagation(\n"
             "        envelope, context\n"
             "    )\n",
             "    propagation_notices, propagation_undecided = labels.check_label_propagation(\n"
             "        envelope, context\n"
             "    )\n"
             "    view.notices.extend(propagation_notices)\n"
             "    propagation_notices = []\n",
             ("labels/consent-kind-mismatch-reports-no-propagation-notice",)),
        _lit("fix1-q4-rsa-modulus", "timestamps.py", "fix1.q4.rsa-modulus",
             "Q4: accept any RSA modulus size the library accepts",
             "    if not _RSA_MIN_MODULUS_BITS <= public_key.key_size <= _RSA_MAX_MODULUS_BITS:\n",
             "    if False:\n",
             (_IL + "l2-ts-check10-rsa-1024",)),
        _lit("fix1-q4-rsa-exponent", "timestamps.py", "fix1.q4.rsa-exponent",
             "Q4: accept any RSA public exponent the library accepts",
             "    if exponent % 2 == 0 or not _RSA_MIN_EXPONENT <= exponent < _RSA_EXPONENT_LIMIT:\n",
             "    if False:\n",
             (_IL + "l2-ts-check10-rsa-exponent-3", _IL + "l2-ts-check10-rsa-exponent-2-pow-256-plus-1")),
        _lit("fix1-q4-ecdsa-der", "timestamps.py", "fix1.q4.ecdsa-der",
             "Q4: hand the ECDSA signature value to the library without the DER check",
             "            _check_ecdsa_signature_encoding(signature, public_key)\n", "",
             (_IL + "l2-ts-check10-ecdsa-r-nonminimal", _IL + "l2-ts-check10-ecdsa-trailing-octet",
              _IL + "l2-ts-check10-ecdsa-s-plus-order"),
             equivalent_reason="the cryptography/OpenSSL ECDSA verification re-encodes the "
             "Ecdsa-Sig-Value and rejects non-DER input and r, s outside [1, n - 1] with the "
             "same E_TS_CMS outcome; the explicit check is pinned by the unit test "
             "test_ecdsa_signature_encoding"),
        _lit("fix1-q5-walk-bounded", "grants.py", "fix1.q5.walk",
             "Q5: stop the grant-chain walk at the depth bound",
             "    while True:\n        if grant.digest in seen:\n",
             "    while True:\n        if links > MAX_CHAIN_DEPTH:\n"
             "            raise WeaveError(\"E_GRANT_UNRESOLVED\", \"ablation\")\n"
             "        if grant.digest in seen:\n",
             # S2-FIX6: step 6 is judged after the walk, so stopping the walk at the bound
             # now turns the step-6 outcomes beyond it into the depth code (no longer an
             # equivalent mutant).
             ("grant/chain-depth-9-root-revoked", "grant/chain-depth-9-expired",
              "grant/chain-depth-10-grant-root-revoked", "grant/chain-depth-10-grant-expired")),
        _lit("fix1-t3-real", "timestamps.py", "fix1.t3.real",
             "T3: judge REAL by its framing only",
             "        elif tag_number == 9:\n            _check_der_real(data, position, content_end)\n",
             "        elif False:\n            _check_der_real(data, position, content_end)\n",
             tuple(_IL + "l2-ts-der-1a-real-" + name for name in (
                 "base-8", "scaling-factor", "even-mantissa", "mantissa-leading-zero",
                 "exponent-nonminimal", "long-exponent-format", "decimal-nr1",
                 "decimal-trailing-zero", "decimal-plus-exponent", "special-reserved")) ),
        _lit("fix1-t3-relative-oid", "timestamps.py", "fix1.t3.relative-oid",
             "T3: judge RELATIVE-OID by its framing only",
             "        elif tag_number == 13:\n", "        elif False:\n",
             (_IL + "l2-ts-der-1a-relative-oid-nonminimal", _IL + "l2-ts-der-1a-relative-oid-truncated",
              _IL + "l2-ts-der-1a-relative-oid-empty")),
        _lit("fix1-t3-utf8-types", "timestamps.py", "fix1.t3.utf8",
             "T3 (retargeted by S2-FIX2 U4): skip the UTF-8 check of UTF8String",
             "_DER_UTF8_UNIVERSAL = frozenset({12})",
             "_DER_UTF8_UNIVERSAL = frozenset()",
             (_IL + "l2-ts-der-1a-utf8-string-not-utf8",)),
        _lit("fix1-t3-primitive-only", "timestamps.py", "fix1.t3.primitive",
             "T3: let ObjectDescriptor and the date/time/IRI types use the constructed form",
             "    {1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,\n"
             "     30, 31, 32, 33, 34, 35, 36}",
             "    {1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30}",
             (_IL + "l2-ts-der-1a-object-descriptor-constructed", _IL + "l2-ts-der-1a-date-time-constructed")),
        _lit("fix1-t3-time-duration", "timestamps.py", "fix1.t3.time",
             "T3: accept TIME and DURATION values",
             "_DER_REJECTED_UNIVERSAL = frozenset({14, 31, 32, 33, 34, 35, 36})",
             "_DER_REJECTED_UNIVERSAL = frozenset({31, 32, 33, 35, 36})",
             (_IL + "l2-ts-der-1a-time-rejected", _IL + "l2-ts-der-1a-duration-rejected")),
        _lit("fix1-t3-string-units", "timestamps.py", "fix1.t3.units",
             "T3: accept partial UniversalString and BMPString code units",
             "        elif tag_number == 28 and length % 4:\n", "        elif False:\n",
             (_IL + "l2-ts-der-1a-universal-string-partial-unit",)),
        _lit("fix1-t3-bmp-units", "timestamps.py", "fix1.t3.units",
             "T3: accept partial BMPString code units",
             "        elif tag_number == 30 and length % 2:\n", "        elif False:\n",
             (_IL + "l2-ts-der-1a-bmp-string-partial-unit",)),
        _lit("fix1-t3-iso2022-escape", "timestamps.py", "fix1.t3.escape",
             "T3: accept an ESC octet in the ISO 2022 register string types",
             "        elif tag_number in _DER_ISO2022_UNIVERSAL and 0x1B in data[position:content_end]:\n",
             "        elif False:\n",
             (_IL + "l2-ts-der-1a-object-descriptor-escape", _IL + "l2-ts-der-1a-general-string-escape")),
        _lit("fix1-t8-readable-file-dir", "container.py", "fix1.t8.readable-file",
             "T8: treat a root regular file named readable as a readable/ entry (directory form)",
             '            if relative_path.startswith("readable/"):\n'
             "                # spec §11.8/§13",
             '            if relative_path == "readable" or relative_path.startswith("readable/"):\n'
             "                # spec §11.8/§13",
             ("container/readable-root-regular-file",)),
        _lit("fix1-t8-readable-file-zip", "container.py", "fix1.t8.readable-file",
             "T8: treat a root file entry named readable as a readable/ entry (zip form)",
             '                if name.startswith("readable/"):\n                    # T6',
             '                if name == "readable" or name.startswith("readable/"):\n                    # T6',
             ("container/readable-root-regular-file-zip",)),
        _lit("fix1-limitations-after-listing", "container.py", "fix1.limitations.stopped",
             "review A low-1: report L_ERASED_PLACEHOLDER and L_LABELS_ARE_CLAIMS when the "
             "records-listing phase stops the container",
             "    listing_errors = _check_records_listing(manifest, listing, container_input)\n",
             "    listing_errors = _check_records_listing(manifest, listing, container_input)\n"
             "    finish_flags[\"placeholder_seen\"] = finish_flags[\"labels_seen\"] = True\n",
             ("container/erased-placeholder-limitation-not-reported-after-listing-failure",
              "container/labels-limitation-not-reported-after-listing-failure")),
        # ------------------------------------------------------------ S2-FIX2 (#22)
        _lit("fix2-u1-basis-chain", "verifier.py", "fix2.u1.basis-chain",
             "U1: do not judge a program/device erasure basis grant's chain at recorded_at",
             "        validate_grant_chain(\n"
             "            basis_grant, context, envelope.recorded_at, depth=0, seen=frozenset()\n"
             "        )\n",
             "        pass\n",
             ("erasure/actor-program-basis-expired", "erasure/actor-program-basis-revoked",
              "erasure/actor-device-basis-expired")),
        _lit("fix2-u1-basis-chain-codes", "verifier.py", "fix2.u1.basis-chain",
             "U1: wrap a basis grant's window/revocation codes into E_ERASE_ACTOR",
             "        if error.code in _GRANT_ESTABLISHMENT_CODES:\n            raise\n",
             "        if False:\n            raise\n",
             ("erasure/actor-program-basis-expired", "erasure/actor-program-basis-revoked",
              "erasure/actor-device-basis-expired")),
        _lit("fix2-u2-first-tier", "grants.py", "fix2.u2.step1",
             "U2/Q6: report a present but invalid parent or cited grant as E_GRANT_UNRESOLVED",
             '    if target is not None and target.verdict == "invalid":\n',
             "    if False:\n",
             ("grant/agent-record-cited-grant-present-invalid", "grant/sub-grant-parent-present-invalid",
              "grant/chain-depth-10-root-present-invalid", "grant/chain-depth-9-root-not-transferable",
              "grant/chain-depth-9-first-link-exceeds")),
        _lit("fix2-u2-second-tier", "grants.py", "fix2.u2.step1",
             "U2/Q6: report every present parent that is not valid as E_GRANT_GRANTER",
             '    if target is not None and target.verdict == "invalid":\n',
             "    if target is not None:\n",
             ("grant/sub-grant-parent-present-unverifiable",)),
        _lit("fix2-u4-no-escape-types", "timestamps.py", "fix2.u4.no-escape",
             "U4: accept ESC in NumericString, PrintableString, IA5String and VisibleString",
             "        elif tag_number in _DER_NO_ESCAPE_UNIVERSAL and 0x1B in data[position:content_end]:\n",
             "        elif False:\n",
             tuple(_IL + "l2-ts-der-1a-%s-string-escape" % name
                   for name in ("printable", "ia5", "visible", "numeric"))),
        _lit("fix2-u4-utf8-escape", "timestamps.py", "fix2.u4.no-escape",
             "U4: accept ESC in a UTF8String",
             "            if 0x1B in data[position:content_end]:\n"
             "                raise _DerViolation(\"an escape sequence in a UTF8String (X.690 §8.23.10)\")\n",
             "",
             (_IL + "l2-ts-der-1a-utf8-string-escape",)),
        _lit("fix2-u4-iso2022-reject-all", "timestamps.py", "fix2.u4.iso2022",
             "U4: reject every ESC octet in the ISO 2022 register types again (S2-FIX1 reading)",
             "            _check_der_iso2022(tag_number, data[position:content_end])\n",
             "            raise _DerViolation(\"ablation\")\n",
             (_IL + "l2-ts-der-1a-teletex-string-designation",
              _IL + "l2-ts-der-1a-general-string-designation-switch")),
        _lit("fix2-u4-iso2022-redundant", "timestamps.py", "fix2.u4.iso2022",
             "U4: accept the designation of an entry already designated",
             "        if (size, entry) in designated.values():\n",
             "        if False:\n",
             (_IL + "l2-ts-der-1a-teletex-string-redundant-designation",
              _IL + "l2-ts-der-1a-object-descriptor-escape", _IL + "l2-ts-der-1a-general-string-escape")),
        _lit("fix2-u4-iso2022-smallest-set", "timestamps.py", "fix2.u4.iso2022",
             "U4: accept a designation into a G set other than the smallest one",
             '        if target.startswith("G") and target != _ISO2022_SMALLEST_G[size]:\n',
             "        if False:\n",
             (_IL + "l2-ts-der-1a-teletex-string-not-smallest-set",)),
        _lit("fix2-u4-iso2022-announcer", "timestamps.py", "fix2.u4.iso2022",
             "U4: accept an ISO 2022 announcer",
             "        if sequence[1] == 0x20:\n",
             "        if False:\n",
             (_IL + "l2-ts-der-1a-graphic-string-announcer",)),
        _lit("fix2-u4-iso2022-incomplete", "timestamps.py", "fix2.u4.iso2022",
             "U4: accept an incomplete escape sequence",
             '            raise _DerViolation("an incomplete ISO 2022 escape sequence")\n',
             "            return\n",
             (_IL + "l2-ts-der-1a-teletex-string-incomplete-escape",)),
        _lit("fix2-u4-dates-rejected", "timestamps.py", "fix2.u4.dates",
             "U4: accept DATE, TIME-OF-DAY, DATE-TIME, OID-IRI and RELATIVE-OID-IRI values",
             "_DER_REJECTED_UNIVERSAL = frozenset({14, 31, 32, 33, 34, 35, 36})",
             "_DER_REJECTED_UNIVERSAL = frozenset({14, 34})",
             tuple(_IL + "l2-ts-der-1a-%s-rejected" % name for name in (
                 "date", "time-of-day", "date-time", "oid-iri", "relative-oid-iri"))),
        _lit("fix2-u5-manifest-first-failing-entry", "container.py", "fix2.u5.manifest-sig",
             "U5: let an undeclared manifest signature key decide at its array position",
             "        if material is None:\n            unknown_key = True\n            continue\n",
             "        if material is None:\n            raise WeaveError(\"E_KEY_UNKNOWN\", \"ablation\")\n",
             ("container/manifest-sig-invalid-beats-unknown-key",)),
        _lit("fix2-u5-manifest-unknown-dropped", "container.py", "fix2.u5.manifest-sig",
             "U5: ignore an undeclared manifest signature key beside a verified entry "
             "(anchor moved to step (5) by S2-FIX2b)",
             "        if manifest_unknown_key:\n"
             "            manifest_unknown_signer_keys = manifest_signature_keys\n",
             "        if False:\n"
             "            manifest_unknown_signer_keys = manifest_signature_keys\n",
             ("container/manifest-sig-unknown-key-beside-valid-entry",)),
        # ---------------------------------------------------- S2-FIX2b (#32)
        _lit("fix2b-manifest-effects-beside-unknown", "container.py", "fix2b.manifest-effects",
             "S2-FIX2b: skip the §9.4 effects of the verified manifest entries when another "
             "entry's key is undeclared (E_KEY_UNKNOWN masks a retired or compromised key)",
             "            manifest_unknown_signer_keys = manifest_signature_keys\n",
             "            manifest_unknown_signer_keys = ()\n",
             ("container/manifest-sig-retired-key-beats-unknown-key",
              "container/manifest-sig-compromised-key-beats-unknown-key")),
        _lit("fix2b-manifest-effects-keep-unknown", "container.py", "fix2b.manifest-effects",
             "S2-FIX2b: report the invalid §9.4 code beside E_KEY_UNKNOWN instead of in its place",
             "            errors.remove(\"E_KEY_UNKNOWN\")\n",
             "            pass\n",
             ("container/manifest-sig-retired-key-beats-unknown-key",
              "container/manifest-sig-compromised-key-beats-unknown-key")),
        _lit("fix2b-manifest-effects-unverifiable", "container.py", "fix2b.manifest-effects",
             "S2-FIX2b: let an unverifiable §9.4 outcome (E_TS_UNTRUSTED) replace E_KEY_UNKNOWN "
             "and stop the pipeline",
             "        if error.effect == \"invalid\":\n            errors.remove(",
             "        if True:\n            errors.remove(",
             ("container/manifest-sig-untrusted-receipt-keeps-unknown-key",)),
        _lit("fix2-u7-member-failure-notice", "container.py", "fix2.u7.readable",
             "U7: drop N_READABLE_PRESENT after a member-level zip failure (S2-FIX1 reading)",
             "            error=structure_error.code,\n            input_sha256=input_sha,\n"
             "            input_size=archive_size,\n            is_zip=True,\n"
             "            readable_present=readable_present,\n",
             "            error=structure_error.code,\n            input_sha256=input_sha,\n"
             "            input_size=archive_size,\n            is_zip=True,\n",
             ("container/readable-reported-after-member-crc-failure",)),
        # ---------------------------------------------------- S2-FIX3 (2026-11-16 #1)
        _lit("fix3-f72-nonsubject-flag", "verifier.py", "fix3.f72.material",
             "F72: let a declaration whose cosignature did not pass still supply its "
             "structural material (cosigner lookup, owner, trust is handed on)",
             "    view.nonsubject_signature_failed = any(\n",
             "    view.nonsubject_signature_failed = False and any(\n",
             (_KL + "declaration-cosigner-retired-trust-not-handed-on",
              _KL + "declaration-cosigner-retired-trust-not-handed-on-twice")),
        _lit("fix3-f72-material-registration", "verifier.py", "fix3.f72.material",
             "F72: register the structural material of a declaration whose cosignature "
             "did not pass",
             "        if view.nonsubject_signature_failed or not view.nonsubject_signatures_passed:\n"
             "            return\n",
             # S5-FIX3/W: a declaration supplies material only once judged (the least
             # fixed point); this keeps that and drops F72 alone.
             "        if not view.nonsubject_signatures_passed and not view.nonsubject_signature_failed:\n"
             "            return\n",
             (_KL + "declaration-cosigner-retired-trust-not-handed-on",
              _KL + "declaration-cosigner-retired-trust-not-handed-on-twice")),
        _lit("fix3-f72-self-trust", "keys.py", "fix3.f72.self-trust",
             "F72: let a declaration keep itself trusted through its own earlier verdict",
             "            if declared_key in trusted and context.trusted_by_another_record(\n"
             "                declared_key, record_digest, source\n            ):\n",
             "            if declared_key in trusted:\n",
             (_KL + "declaration-cosigner-retired-trust-not-handed-on-twice",),
             equivalent_reason="defence in depth: with the F72 material rule every transient "
             "trust the committed vectors can build is withdrawn together with the cosigner's "
             "material, so the record already fails at key resolution (§14.5 step (4)); "
             "pinned by verifiers/python/tests/test_s2_fix3.py::"
             "test_a_declaration_never_keeps_itself_trusted"),
        _lit("fix3-f73-owner-structural", "keys.py", "fix3.f73.owner",
             "F73: resolve an owner through a declaration that fails the structural group",
             "        owner_material = context.owner_declaration(owner)\n",
             "        owner_material = context.declaration_material(owner)\n",
             (_KL + "owner-declaration-sigs-absent",),
             equivalent_reason="S2-FIX5 (decision 2026-11-16 #9) made every declared material "
             "come from a structurally valid declaration, so the owner lookup and the "
             "signature lookup read the same map; the structural rule itself is pinned by "
             "fix5-material-structural"),
        _lit("fix3-f74-missing-new-public-key", "keys.py", "fix3.f74.rotation",
             "F74: let a rotation without new_public_key reach the signature layer",
             "    new_key = body.get(\"new_key\")\n    try:\n",
             "    new_key = body.get(\"new_key\")\n    if \"new_public_key\" not in body:\n"
             "        return b\"\", None\n    try:\n",
             (_KL + "rotation-new-public-key-missing", _KL + "rotation-new-public-key-renamed")),
        _lit("fix3-f75-layout-beside-member", "container.py", "fix3.f75.step1",
             "F75: report only the member read failure, not the layout violation beside it",
             "        errors.extend(container_input.extra_errors)\n",
             "        pass\n",
             ("container/readable-root-regular-file-zip-member-crc",)),
        _lit("fix3-f76-refs-whole-value", "refs.py", "fix3.f76.refs",
             "F76: compare refs entries by rel, origin, id and digest only",
             "        identity = json.dumps(raw_entry, sort_keys=True, ensure_ascii=False)\n",
             "        identity = repr((entry.rel, *entry.ref.subject_key(), entry.ref.digest))\n",
             ("ref/refs-differ-only-in-kind", "ref/refs-differ-only-in-hint-order")),
        _lit("fix3-f77-actor-class", "verifier.py", "fix3.f77.actor",
             "F77: compare actor.type with actor.key's class only through a verified signature",
             "        actor_class is not None\n",
             "        False\n",
             ("actor/agent-with-human-key-unknown-alg-only",)),
        _lit("fix3-f78-target-labels", "vectors_runner.py", "fix3.f78.limitations",
             "F78: count a record target's labels only when its envelope passed",
             "                isinstance(target_view.loaded.value, dict)\n"
             "                and \"labels\" in target_view.loaded.value\n",
             "                target_view.envelope is not None\n"
             "                and target_view.envelope.labels is not None\n",
             ("labels/labels-on-record-failing-envelope",)),
        _lit("fix3-f78-target-placeholder", "vectors_runner.py", "fix3.f78.limitations",
             "F78: count a record target as a placeholder only when it passes §4.5",
             "            placeholder=verifier.erase.looks_like_placeholder(target_view.loaded.value),\n",
             "            placeholder=target_view.placeholder is not None,\n",
             ("erasure/placeholder-malformed-record-target",)),
        _lit("fix3-f79-valid-revocations", "container.py", "fix3.f79.manifest",
             "F79: let every revocation record whose body parses affect the manifest "
             "signature, valid or not",
             "    manifest_key_state = internal.context.key_state\n",
             "    manifest_key_state = internal.context.key_state\n"
             "    for view in internal_record_views:\n"
             "        envelope = view.envelope\n"
             "        if (\n"
             "            view.key_revocation is None\n"
             "            and envelope is not None\n"
             "            and envelope.kind == kinds.KIND_REVOKED\n"
             "        ):\n"
             "            try:\n"
             "                body = envelope.body\n"
             "                manifest_key_state.add_revocation(keys_module.KeyRevocation(\n"
             "                    key_id=body[\"key\"], reason=body[\"reason\"],\n"
             "                    effective_at=body[\"effective_at\"],\n"
             "                    effective_at_ms=keys_module._timestamp_ms(body[\"effective_at\"]),\n"
             "                    recorded_at=envelope.recorded_at,\n"
             "                    record_digest=view.digest or \"\"))\n"
             "            except Exception:\n"
             "                pass\n",
             (_KL + "mutual-revocation-order-a-manifest-after-both",
              "container/manifest-sig-invalid-compromise-revocation-not-counted",
              "container/manifest-sig-invalid-compromise-revocation-keeps-unknown-key")),
        _lit("fix3-f79-step5-before-listing", "container.py", "fix3.f79.manifest",
             "F79: judge the manifest signature's §9.4 effects only when the records "
             "listing passes (after step (7))",
             "    # S2 for the manifest signature: judge it with the manifest timestamp chain.\n"
             "    try:\n",
             "    # S2 for the manifest signature: judge it with the manifest timestamp chain.\n"
             "    if _check_records_listing(manifest, present_listing, container_input):\n"
             "        manifest_signature_keys = ()\n"
             "    try:\n",
             ("container/manifest-sig-compromised-key-before-records-listing",)),
        _lit("fix3-f80-missing-placeholder", "container.py", "fix3.f80.erasure",
             "F80: report no §10.3 code for a valid erasure whose placeholder is missing "
             "or malformed",
             "        if not matching:\n            found.add(\"E_ERASE_DIGEST_MISMATCH\")\n"
             "            continue\n",
             "        if not matching:\n            continue\n",
             ("erasure/placeholder-malformed-only", "erasure/erasure-without-placeholder")),
        _lit("fix3-f81-consent-signer", "verifier.py", "fix3.f81.consent",
             "F81: accept a consent signed by any verified key instead of actor.key",
             "            raise WeaveError(\"E_CONSENT_VALIDITY\", \"consent valid_from is after valid_until\")\n"
             "        _require_valid_signer(view, context, envelope.actor_key, \"E_ACTOR_KEY_TYPE_MISMATCH\")\n",
             "            raise WeaveError(\"E_CONSENT_VALIDITY\", \"consent valid_from is after valid_until\")\n"
             "        if not view.verified_keys:\n"
             "            _require_valid_signer(view, context, envelope.actor_key, \"E_ACTOR_KEY_TYPE_MISMATCH\")\n",
             ("actor/consent-signed-by-other-human-key",)),
        _lit("fix3-f82-attested-erasure", "container.py", "fix3.f82.erasure",
             "F82: evaluate §10.3 rule 1 for valid erasure records only",
             "        if erasure.verdict != \"valid\" and not _attested(erasure):\n",
             "        if erasure.verdict != \"valid\":\n",
             ("erasure/placeholder-other-id-attests-unverifiable-erasure",)),
        _lit("fix3-erasure-structural", "container.py", "fix3.erasure.structural",
             "S2-FIX3: let a placeholder attest a weave.erasure record that fails the "
             "structural group (sigs absent, body schema)",
             "        if not _erasure_record_structural(resolved):\n",
             "        if resolved.envelope.kind != kinds.KIND_ERASURE:\n",
             ("erasure/attested-erasure-sigs-absent", "erasure/attested-erasure-body-schema")),
        # S2-FIX4 (decision 2026-11-16 #4): F83 manifest material, F84 TOFU predicate.
        _lit("fix4-f83-manifest-material", "container.py", "fix4.f83.manifest",
             "F83: verify the manifest signature with material from records that supply "
             "none under §5.3",
             "            withheld=_records_without_material(internal.views),\n",
             "            withheld=frozenset(),\n",
             ("container/manifest-signer-declaration-owner-altered",
              "container/manifest-signer-declaration-key-type-absent",
              "container/manifest-signer-rotation-old-signature-fails")),
        _lit("fix4-f83-previous-material", "container.py", "fix4.f83.previous",
             "F83: verify a supplied previous's signature with material from a declaration "
             "whose other signature did not pass",
             "            withheld=_records_without_material(record_views, rotations=False),\n",
             "            withheld=frozenset(),\n",
             ("container/previous-signer-owner-declaration-body-absent",)),
        _lit("fix4-f83-declaration", "container.py", "fix4.f83.manifest",
             "F83: let a declaration whose other signature did not pass supply manifest "
             "material",
             "        if view.envelope.kind == kinds.KIND_DECLARED and view.nonsubject_signature_failed:\n",
             "        if False:\n",
             ("container/manifest-signer-declaration-owner-altered",
              "container/manifest-signer-declaration-key-type-absent",
              "container/previous-signer-owner-declaration-body-absent")),
        _lit("fix4-f83-rotation", "container.py", "fix4.f83.manifest",
             "F83: let a rotation that is not valid supply manifest material",
             "            rotations\n            and view.envelope.kind == kinds.KIND_ROTATED\n",
             "            False\n            and view.envelope.kind == kinds.KIND_ROTATED\n",
             ("container/manifest-signer-rotation-old-signature-fails",)),
        _lit("fix4-f84-cosignature", "verifier.py", "fix4.f84.tofu",
             "F84: count a key-lifecycle record's cosignature for the TOFU predicate",
             "    if envelope.kind in kinds.KEY_LIFECYCLE_KINDS and key != envelope.actor_key:\n",
             "    if False:\n",
             (_KL + "revocation-context-cosignature-not-tofu",
              _KL + "device-declaration-context-owner-cosignature-not-tofu")),
        _lit("fix4-f84-declaration-actor", "verifier.py", "fix4.f84.tofu",
             "F84: never count a declaration's actor.key signature verified against another "
             "context declaration's material",
             "        if source is not None:\n            return source == \"context\"\n",
             "        if source is not None:\n            return False\n",
             (_KL + "declaration-body-key-absent-actor-tofu",
              _KL + "declaration-body-key-absent-actor-tofu-equation-fails")),
        # S2-FIX5 (decision 2026-11-16 #9): material precondition, grant code order.
        _lit("fix5-material-structural", "verifier.py", "fix5.material",
             "S2-FIX5: let a declaration that fails the §14.1 structural group supply "
             "verification material",
             "        if _structural_declaration_class(view) is None:\n            return\n"
             "        try:\n",
             "        if False:\n            return\n        try:\n",
             (_KL + "owner-declaration-sigs-absent", _KL + "cosigner-declaration-key-type-absent")),
        _lit("fix5-manifest-structural", "container.py", "fix5.material",
             "S2-FIX5: let a declaration that fails the structural group supply manifest "
             "material",
             "                if verifier._structural_declaration_class(verifier.RecordView(loaded=record)) is None:\n",
             "                if False:\n",
             ("container/manifest-signer-declaration-not-structural",)),
        _lit("fix5-grant-revoked-first", "grants.py", "fix5.grant-order",
             "S2-FIX5: report E_GRANT_EXPIRED for a grant that is both revoked and expired",
             "    for link, when in chain:\n"
             "        if context.grant_state.revocation_as_of(link.digest, when) is not None:\n",
             "    for link, when in chain:\n"
             "        _check_window(link, when)\n"
             "        if context.grant_state.revocation_as_of(link.digest, when) is not None:\n",
             ("grant/revoked-and-expired", "erasure/actor-program-basis-revoked-and-expired")),
        # S2-FIX6 (decision 2026-11-16 #13): material scope, rooted material, owner
        # lookup first, grant chain order.
        _lit("fix6-material-other-records", "verifier.py", "fix6.material-scope",
             "S2-FIX6: verify a signature on a non-declaration record against an untrusted "
             "structural declaration's material",
             "    material = context.key_state.public_key(key)\n"
             "    if material is not None:\n"
             "        return (material, True)\n"
             "    return (None, False)\n",
             "    material = context.key_state.public_key(key)\n"
             "    if material is not None:\n"
             "        return (material, True)\n"
             "    declared_material = context.declaration_material(key)\n"
             "    if declared_material is not None:\n"
             "        return (declared_material[0], False)\n"
             "    return (None, False)\n",
             (_KL + "note-by-untrusted-declared-key-forged",)),
        _lit("fix6-material-cosignature-needs-trust", "verifier.py", "fix6.material-scope",
             "S2-FIX6: verify a cosignature on a declaration only against trusted or "
             "semantically valid declarations",
             "        declared_material = context.declaration_material(key)\n"
             "        if declared_material is not None:\n"
             "            return (declared_material[0], False)\n"
             "    if envelope.kind == kinds.KIND_ROTATED:\n",
             "    if envelope.kind == kinds.KIND_ROTATED:\n",
             (_KL + "cosignature-by-untrusted-declared-key-forged",)),
        _lit("fix6-manifest-material-semantic", "container.py", "fix6.material-scope",
             "S2-FIX6: take manifest material only from semantically valid declarations",
             "        if view.envelope.kind == kinds.KIND_DECLARED and view.nonsubject_signature_failed:\n",
             "        if view.envelope.kind == kinds.KIND_DECLARED and (\n"
             "            view.nonsubject_signature_failed\n"
             "            or (view.verdict != \"valid\" and view.admitted_declaration is None)\n"
             "        ):\n",
             ("container/manifest-signer-declaration-class-conflict",)),
        _lit("fix6-material-rooted", "verifier.py", "fix6.material-rooted",
             "S2-FIX6: start the material fixed point from every structural declaration "
             "(greatest fixed point)",
             "        envelope = view.envelope\n"
             "        if envelope is None or envelope.kind != kinds.KIND_DECLARED:\n"
             "            return\n"
             "        if view.nonsubject_signature_failed or not view.nonsubject_signatures_passed:\n",
             "        envelope = view.envelope\n"
             "        if envelope is None and view.verdict is None:\n"
             "            try:\n"
             "                envelope = envelope_module.validate_envelope(view.loaded.value)\n"
             "            except Exception:\n"
             "                return\n"
             "        if envelope is None or envelope.kind != kinds.KIND_DECLARED:\n"
             "            return\n"
             "        if view.nonsubject_signature_failed:\n",
             ("container/manifest-signer-mutual-cosignature-cycle",),
             together=_S5F3_GUARDS_OFF),
        _lit("fix6-owner-cosignature-before-lookup", "keys.py", "fix6.owner-first",
             "S2-FIX6: report the missing owner cosignature before the owner lookup",
             "        owner_material = context.owner_declaration(owner)\n"
             "        if owner_material is None:\n",
             "        if owner not in verified_signature_keys and not signer_rules_deferred:\n"
             "            raise WeaveError(\"E_KEY_DECLARED_NOT_COSIGNED\", \"ablation\")\n"
             "        owner_material = context.owner_declaration(owner)\n"
             "        if owner_material is None:\n",
             (_KL + "owner-unresolved-device-self-signed",
              _KL + "owner-declaration-cosignature-fails-device-owner-cosigned")),
        _lit("fix6-owner-step5-before-lookup", "keys.py", "fix6.owner-first",
             "S2-FIX6: report the §4.4 step 5 outcome before the owner lookup",
             "        if owner_material is None:\n"
             "            # Owner key is not declared anywhere in the context: unverifiable.\n",
             "        if owner_material is None and signer_rules_deferred:\n"
             "            raise WeaveError(\"E_SIG_UNVERIFIABLE\", \"ablation\")\n"
             "        if owner_material is None:\n"
             "            # Owner key is not declared anywhere in the context: unverifiable.\n",
             (_KL + "owner-unresolved-device-unknown-algorithm-only",)),
        _lit("fix6-grant-chain-per-link", "grants.py", "fix6.grant-chain-order",
             "S2-FIX6: judge each link's revocation and window together, link by link",
             "            raise WeaveError(\"E_GRANT_REVOKED\", \"grant is revoked\")\n"
             "    # S5-FIX3/N",
             "            raise WeaveError(\"E_GRANT_REVOKED\", \"grant is revoked\")\n"
             "        _check_window(link, when)\n"
             "    # S5-FIX3/N",
             ("grant/ancestor-revoked-cited-expired",
              "grant/sub-grant-record-ancestor-revoked-cited-expired")),
        _lit("fix6-grant-record-parent-window-first", "grants.py", "fix6.grant-chain-order",
             "S2-FIX6: judge a grant record's parent window with the delegation checks, "
             "before the chain's revocations",
             "            \"E_GRANT_DELEGATION_EXCEEDS\", \"sub-grant ends after the parent grant\"\n"
             "        )\n",
             "            \"E_GRANT_DELEGATION_EXCEEDS\", \"sub-grant ends after the parent grant\"\n"
             "        )\n"
             "    _check_window(parent, child.recorded_at)\n",
             ("grant/sub-grant-record-ancestor-revoked-cited-expired",)),
    )


_C = "container/"
_S3_UNSUPPORTED = (
    "        if not encoding.is_supported_digest(blob[\"digest\"]):\n"
    "            _fail(\"E_MANIFEST_BLOB\", \"manifest.blobs digest is not sha256:<64 lowercase hex>\")\n"
)


def _build_s3_catalogue() -> None:
    """S3 blob codes (decision 2026-11-16 #44): each change of the round turned off."""
    _add(
        _lit("s3-blob-digest-grammar", "manifest.py", "s3.blob-listing-schema",
             "S3: drop the §2.7 digest-string grammar check of manifest.blobs (a malformed "
             "digest falls through to the sha256 form, E_MANIFEST_BLOB)",
             "        if not encoding.is_digest_string(blob[\"digest\"]):\n",
             "        if False:  # ablation: digest-string grammar not checked\n",
             (_C + "blobs-listing-uppercase-hex", _C + "blobs-listing-digest-without-algorithm",
              _C + "blobs-listing-algorithm-name-malformed", _C + "blobs-listing-hex-too-long"),
             exact_pinned=True),
        _lit("s3-blob-unsupported-schema", "manifest.py", "s3.blob-listing-blob",
             "S3: report a well-formed non-sha256 blob digest as E_MANIFEST_SCHEMA",
             _S3_UNSUPPORTED,
             "        if not encoding.is_supported_digest(blob[\"digest\"]):\n"
             "            _fail(\"E_MANIFEST_SCHEMA\", \"ablation\")\n",
             (_C + "blobs-listing-unsupported-algorithm", _C + "blobs-listing-sha256-wrong-length",
              _C + "blobs-listing-unsupported-then-malformed"),
             exact_pinned=True),
        _lit("s3-blob-unsupported-after-entries", "manifest.py", "s3.blob-listing-order",
             "S3: check the sha256 form only after every entry is well-formed (two passes)",
             _S3_UNSUPPORTED
             + "        blobs.append(BlobEntry(digest=blob[\"digest\"], size=size))\n",
             "        blobs.append(BlobEntry(digest=blob[\"digest\"], size=size))\n"
             "    for blob_entry in blobs:\n"
             "        if not encoding.is_supported_digest(blob_entry.digest):\n"
             "            _fail(\"E_MANIFEST_BLOB\", \"ablation\")\n",
             (_C + "blobs-listing-unsupported-then-malformed",),
             exact_pinned=True),
        _lit("s3-blob-order-schema", "manifest.py", "s3.blob-listing-blob",
             "S3: report an out-of-order or repeated blob digest as E_MANIFEST_SCHEMA",
             "                \"E_MANIFEST_BLOB\",\n"
             "                \"manifest.blobs must be sorted by digest ascending with unique "
             "digests\",\n",
             "                \"E_MANIFEST_SCHEMA\",\n"
             "                \"manifest.blobs must be sorted by digest ascending with unique "
             "digests\",\n",
             (_C + "blobs-listing-out-of-order", _C + "blobs-listing-duplicate-digest"),
             exact_pinned=True),
        _lit("s3-blob-misnamed-files-ignored", "container.py", "s3.blob-files",
             "S3: ignore the files in blobs/ that are not blobs/sha256/<64 lowercase hex> "
             "when blobs are listed",
             "    if unstreamed:\n"
             "        raise WeaveError(\"E_MANIFEST_BLOB\", \"blobs/ holds a file that is not a "
             "listed blob\")\n",
             "",
             (_C + "blobs-extra-file-not-a-digest", _C + "blobs-extra-file-not-a-digest-zip",
              _C + "blobs-extra-file-hex-65", _C + "blobs-extra-file-at-blobs-root",
              _C + "blobs-extra-file-uppercase-hex-zip"),
             exact_pinned=True),
        _lit("s3-blob-tree-from-files-only", "container.py", "s3.blob-files",
             "S3: decide that blobs/ is present from streamed blobs and directory entries "
             "only (a zip without listing whose only blobs/ file is misnamed passes)",
             "        or bool(unstreamed)\n",
             "",
             (_C + "blobs-no-listing-extra-file-zip",
              # S3-FIX2: a zero-data blobs/ file with the DOS directory attribute.
              _C + "zip-dos-attribute-blobs-file-unlisted",
              _C + "zip-dos-attribute-blobs-sha256-unlisted"),
             exact_pinned=True),
    )


def _build_s3_fix1_catalogue() -> None:
    """S3-FIX1 (decision 2026-11-17 #5): each Python change of the revision turned off.

    Every entry is ``exact_pinned``: the vectors it turns red are exactly its
    ``pinned_by`` (review A low-2). The H1 changes of the round are reverse-verified
    on the Rust side (cp + touch + cmp), not here.
    """
    _add(
        _lit("s3f-zip-directory-entries-layout", "container.py", "s3f.zip-directory",
             "S3-FIX1/Z1: zip directory entries take part in the layout again (and make "
             "blobs/ present through blobs/ itself), as before the fix",
             "        is_zip=True,\n"
             "        readable_present=readable_present,\n"
             "        oversized_timestamps=oversized_timestamps,\n",
             "        is_zip=True,\n"
             "        readable_present=readable_present,\n"
             "        directory_entries={e.name.rstrip(\"/\") for e in archive.entries"
             " if e.is_directory},\n"
             "        oversized_timestamps=oversized_timestamps,\n",
             (_C + "zip-directory-entry-outside-layout",
              _C + "blobs-directory-entry-unknown-listed-zip",
              _C + "blobs-directory-entry-unknown-unlisted-zip",
              _C + "blobs-directory-entry-sha256-subdirectory-listed-zip",
              _C + "blobs-directory-entry-sha256-subdirectory-unlisted-zip",
              _C + "blobs-directory-entries-empty-listing-zip",
              # S3-FIX2: foo/ without the DOS directory attribute.
              _C + "zip-directory-entry-no-dos-attribute"),
             exact_pinned=True),
        _lit("s3f-zip-directory-entry-blobs-presence", "container.py", "s3f.zip-directory",
             "S3-FIX1/Z1 (review A low-3 X1): a zip directory entry below blobs/ makes blobs/ "
             "present again (the S3 'directory.startswith(\"blobs/\")' reading), the layout "
             "left as fixed",
             "        is_zip=True,\n"
             "        readable_present=readable_present,\n"
             "        oversized_timestamps=oversized_timestamps,\n",
             "        is_zip=True,\n"
             "        readable_present=readable_present,\n"
             "        directory_entries={\"blobs\"} if any(e.is_directory and "
             "e.name.startswith(\"blobs/\") for e in archive.entries) else set(),\n"
             "        oversized_timestamps=oversized_timestamps,\n",
             (_C + "blobs-directory-entry-unknown-unlisted-zip",
              _C + "blobs-directory-entry-sha256-subdirectory-unlisted-zip",
              _C + "blobs-directory-entry-sha256-only-zip",
              _C + "blobs-directory-entries-empty-listing-zip",
              # S3-FIX2: blobs/sha256/ without the DOS directory attribute.
              _C + "blobs-directory-entry-no-dos-attribute-zip"),
             exact_pinned=True),
        _lit("s3f-zip-directory-entry-path-safety", "container.py", "s3f.zip-directory",
             "S3-FIX1/Z2: directory entries skip the path-safety, symbolic-link and "
             "duplicate-name checks again",
             "                checked_name = entry.name[:-1] if entry.is_directory else entry.name\n",
             "                if entry.is_directory:\n"
             "                    continue\n"
             "                checked_name = entry.name\n",
             (_C + "zip-directory-entry-dotdot", _C + "zip-directory-entry-dotdot-nested",
              _C + "zip-directory-entry-absolute",
              # S3-FIX2/N2: ../x/ before readable/a (skipped, so no E_CONTAINER_ENTRY).
              _C + "readable-notice-after-unsafe-directory-zip"),
             exact_pinned=True),
        _lit("s3f-idempotency-actor-key", "container.py", "s3f.cross-record",
             "S3-FIX1/R1: compare actor.key as well when pairing idempotency claims",
             "            envelope.origin.instance,\n"
             "            idempotency_key,\n"
             "        )\n",
             "            envelope.origin.instance,\n"
             "            envelope.actor_key,\n"
             "            idempotency_key,\n"
             "        )\n",
             ("actor/idempotency-duplicate-other-signer",),
             exact_pinned=True),
        _lit("s3f-idempotency-full-envelope", "container.py", "s3f.cross-record",
             "S3-FIX1/R1: only records whose sigs also pass take part in the idempotency notice",
             "        envelope = _structural_envelope(view)\n"
             "        if envelope is None:\n"
             "            continue\n",
             "        envelope = view.envelope\n"
             "        if envelope is None:\n"
             "            continue\n",
             ("actor/idempotency-duplicate-sigs-malformed",),
             exact_pinned=True),
        _lit("s3f-local-only-full-envelope", "container.py", "s3f.cross-record",
             "S3-FIX1/R3: only records whose sigs also pass count for the local-only export rule",
             "        envelope = _structural_envelope(view)\n"
             "        if envelope is not None and envelope.sensitivity == \"local-only\":\n",
             "        envelope = view.envelope\n"
             "        if envelope is not None and envelope.sensitivity == \"local-only\":\n",
             ("labels/local-only-exported-sigs-malformed",),
             exact_pinned=True),
        _lit("s3f-digest-algorithm-name", "encoding.py", "s3f.digest-grammar",
             "S3-FIX1/D1: digest strings accept any non-empty algorithm name (no §2.7 "
             "algorithm-name pattern, no 32-byte bound)",
             "        and grammar.is_algorithm_name(algorithm)\n",
             "        and bool(algorithm)\n",
             (_C + "blobs-listing-algorithm-name-malformed",
              "ref/digest-algorithm-name-malformed",
              "erasure/placeholder-digest-algorithm-name-malformed"),
             exact_pinned=True),
        _lit("s3f-digest-hex-bound", "encoding.py", "s3f.digest-grammar",
             "S3-FIX1/D1: digest strings accept more than 128 hexadecimal digits",
             "DIGEST_HEX_PATTERN = re.compile(r\"[0-9a-f]{1,128}\")\n",
             "DIGEST_HEX_PATTERN = re.compile(r\"[0-9a-f]+\")\n",
             (_C + "blobs-listing-hex-too-long", "ref/digest-hex-too-long",
              "erasure/placeholder-digest-hex-too-long"),
             exact_pinned=True),
        _lit("s3f-blob-count-after-entries", "manifest.py", "s3.blob-listing-order",
             "S3 (review A ablation X3): check the MAX_BLOBS count only after every entry",
             "    if len(blobs_value) > MAX_BLOBS:\n"
             "        _fail(\"E_MANIFEST_SCHEMA\", \"manifest.blobs has too many entries\")\n"
             "    blobs: list[BlobEntry] = []\n"
             "    for blob in blobs_value:\n",
             "    blobs: list[BlobEntry] = []\n"
             "    for blob in [*blobs_value, None]:\n"
             "        if blob is None:\n"
             "            if len(blobs_value) > MAX_BLOBS:\n"
             "                _fail(\"E_MANIFEST_SCHEMA\", \"manifest.blobs has too many entries\")\n"
             "            break\n",
             (_C + "blobs-listing-too-many-first-unsupported",),
             exact_pinned=True),
        _lit("s3f-blob-oversized-not-extra", "container.py", "s3.blob-files",
             "S3 (review A low-3 X2): a blob file above MAX_BLOB_BYTES is not counted as a "
             "file that is not a listed blob",
             "        for path in (*container_input.files, *container_input.oversized)\n"
             "        if path.startswith(\"blobs/\")\n",
             "        for path in (*container_input.files,)\n"
             "        if path.startswith(\"blobs/\")\n",
             (),
             equivalent_reason="MAX_BLOB_BYTES and MAX_CONTAINER_UNCOMPRESSED_BYTES are both "
             "1 GiB (§13): a blob file above MAX_BLOB_BYTES also puts the container over the "
             "container total, which entry enumeration reports first (E_CONTAINER_SIZE, step "
             "(1), both forms), so an oversized blob never reaches the blob step; and no vector "
             "can carry a file above 1 GiB"),
    )


def _build_s3_fix2_catalogue() -> None:
    """S3-FIX2 (decisions 2026-11-18 #2 and #3): only a name ending "/" makes a zip
    directory entry (N1, N1d), and N_READABLE_PRESENT does not depend on the order of
    the central directory (N2).

    Every entry is ``exact_pinned``. The H1 changes of the round (``zip.rs``, the DOS
    directory attribute no longer making a directory entry; ``container.rs``, the
    entry checks no longer stopping at the first failing entry) are reverse-verified
    on the Rust side (cp + touch + cmp); these entries pin the same readings in the
    reference verifier, so the two sides cannot drift apart again unseen.
    """
    _add(
        _lit("s3f2-dos-attribute-makes-directory", "zipread.py", "s3f2.zip-directory",
             "S3-FIX2/N1: the DOS directory attribute makes a zero-data entry a directory "
             "entry again (the H1 reading before the fix: layout, blobs/ presence, "
             "readable/ notice, declared total and previous members all skip it)",
             "        is_directory = raw_name.endswith(b\"/\")\n",
             "        is_directory = raw_name.endswith(b\"/\") or bool(external_attr & 0x10)\n",
             (_C + "previous-zip-dos-attribute-duplicate-member",
              _C + "zip-dos-attribute-blobs-file-unlisted",
              _C + "zip-dos-attribute-blobs-root-file",
              _C + "zip-dos-attribute-blobs-sha256-unlisted",
              _C + "zip-dos-attribute-declared-total-over-limit",
              _C + "zip-dos-attribute-outside-layout",
              _C + "zip-dos-attribute-readable-file",
              _C + "zip-dos-attribute-records-extra"),
             exact_pinned=True),
        _lit("s3f2-directory-needs-dos-attribute", "zipread.py", "s3f2.zip-directory",
             "S3-FIX2/N1: a name ending \"/\" is a directory entry only with the DOS "
             "directory attribute as well",
             "        is_directory = raw_name.endswith(b\"/\")\n",
             "        is_directory = raw_name.endswith(b\"/\") and bool(external_attr & 0x10)\n",
             (_C + "blobs-directory-entry-no-dos-attribute-zip",
              _C + "previous-zip-rule4-directory-with-data",
              _C + "zip-directory-entry-no-dos-attribute",
              _C + "zip-slash-name-with-data"),
             exact_pinned=True),
        _lit("s3f2-dos-attribute-data-uncompressed-only", "zipread.py", "s3f2.zip-directory",
             "S3-FIX2/N1d: the DOS directory attribute rejects only a non-zero uncompressed "
             "size (a deflated empty member passes), as before the fix",
             "    if entry.external_attr & 0x10 and (entry.uncompressed_size or "
             "entry.compressed_size):\n",
             "    if entry.external_attr & 0x10 and entry.uncompressed_size:\n",
             (_C + "zip-dos-attribute-deflated-empty",),
             exact_pinned=True),
        _lit("s3f2-readable-notice-stops-at-first-failure", "container.py",
             "s3f2.readable-notice",
             "S3-FIX2/N2: the zip entry checks stop at the first failing entry, so a "
             "readable/ entry after it is not observed (the H1 reading before the fix)",
             "                    precheck_names.add(entry.name)\n"
             "                    continue\n",
             "                    precheck_names.add(entry.name)\n"
             "                    break\n",
             (_C + "readable-notice-after-unsafe-directory-zip",
              _C + "readable-notice-after-unsafe-file-zip"),
             exact_pinned=True),
        _lit("s3f2-failing-entry-name-forgotten", "container.py", "s3f2.readable-notice",
             "S3-FIX2/N2: the name of an entry that fails its checks is not remembered, so "
             "a later entry of the same name is not a duplicate",
             "                    entry_error = \"E_CONTAINER_ENTRY\"\n"
             "                    precheck_names.add(entry.name)\n"
             "                    continue\n",
             "                    entry_error = \"E_CONTAINER_ENTRY\"\n"
             "                    continue\n",
             (_C + "readable-duplicate-after-symlink-zip",),
             exact_pinned=True),
    )


def _build_s4_catalogue() -> None:
    """S4 (decision 2026-11-18 #4): two older disagreements of the signature layer.

    Every entry is ``exact_pinned``. H1 changed the Python verifier: the first two
    entries restore, one at a time, the two halves of its old reading of "declared
    ``human``" in the N_NO_HUMAN_SIGNATURE condition (a record target's own declaration
    not counted; only trusted declarations counted). H2 changed the Rust verifier
    (``context.rs``, a record evaluated while the admission pass settles is not
    memoised when it read an unsettled answer), reverse-verified on the Rust side
    (cp + touch + cmp); the third entry gives the reference verifier the outcome the
    Rust verifier kept — the revocation's signer taken as without material because its
    declaration's owner is the revoked key — so the two sides cannot drift apart again
    unseen.
    """
    _add(
        _lit("s4-human-notice-own-declaration-ignored", "verifier.py", "s4.human-notice",
             "S4/H1: a record target's own declaration does not make its key declared "
             "human (the Python reading before the fix)",
             "        if key_class is None and own is not None and own[0] == key:\n"
             "            key_class = own[1]\n",
             "",
             (_KL + "declared-human-org-cosigned-own-key-is-human",),
             exact_pinned=True),
        _lit("s4-human-notice-trusted-declarations-only", "verifier.py", "s4.human-notice",
             "S4/H1: only a declaration that entered the key state (trusted) makes a key "
             "declared human (the Python reading before the fix)",
             "        key_class = context.governing_class(key, view.digest or \"\")\n",
             "        key_class = context.key_state.key_type(key)\n",
             (_KL + "declared-org-cosigned-untrusted-human-container",),
             exact_pinned=True),
        _lit("s4-revocation-by-owned-automated-key-unknown", "verifier.py",
             "s4.revocation-signer",
             "S4/H2: an automated key (agent, program, device) whose owner is the revoked "
             "key has no material for a signature on that revocation (the outcome the Rust "
             "verifier kept before the fix)",
             "    material = context.key_state.public_key(key)\n"
             "    if material is not None:\n",
             "    material = context.key_state.public_key(key)\n"
             "    owned = context.key_state.declarations.get(key)\n"
             "    if (envelope.kind == kinds.KIND_REVOKED and owned is not None\n"
             "            and owned.key_type in (\"agent\", \"program\", \"device\")\n"
             "            and owned.owner == body.get(\"key\")):\n"
             "        material = None\n"
             "    if material is not None:\n",
             (_C + "revocation-by-key-owned-by-manifest-key",),
             exact_pinned=True),
    )


#: The S5-FIX1 joint judgement of the keyset and the set in one world (verifier.py).
_S5_JOINT_WORLD = (
    "    return _settle_world(\n"
    "        keyset_views + views,\n"
    "        rungs,\n"
    "        world=world,\n"
    "        verified_timestamps=verified_timestamps,\n"
    "        timestamp_evidence_present=timestamp_evidence_present,\n"
    "        revocations=revocations,\n"
    "        possible_revocations=possible_revocations,\n"
    "        possible_rungs=possible_rungs,\n"
    "    )\n"
)


def _s5_keyset_apart(keyset_revocations: str) -> str:
    """The keyset settled on its own (no receipts, no set declarations), then held fixed.

    S6/X2: without the world's revocations (``"()"``) the keyset holds no possibly valid
    revocation either; with them it holds the world's.
    """
    keyset_possible = "()" if keyset_revocations == "()" else "possible_revocations"
    keyset_rungs = "frozenset()" if keyset_revocations == "()" else "possible_rungs"
    return (
        "    keyset_context = _settle_world(\n"
        "        keyset_views,\n"
        "        rungs,\n"
        "        world=world,\n"
        "        verified_timestamps=(),\n"
        "        timestamp_evidence_present=False,\n"
        "        revocations=%s,\n"
        "        possible_revocations=%s,\n"
        "        possible_rungs=%s,\n"
        "    )\n"
        "    if not views:\n"
        "        return keyset_context\n"
        "    return _settle_world(\n"
        "        keyset_views + views,\n"
        "        rungs | frozenset(id(view) for view in keyset_views),\n"
        "        world=world,\n"
        "        verified_timestamps=verified_timestamps,\n"
        "        timestamp_evidence_present=timestamp_evidence_present,\n"
        "        revocations=revocations,\n"
        "        possible_revocations=possible_revocations,\n"
        "        possible_rungs=possible_rungs,\n"
        "    )\n" % (keyset_revocations, keyset_possible, keyset_rungs)
    )


def _build_s5_catalogue() -> None:
    """S5 (decision 2026-11-18 #20): the revocation layer and the zip symbolic link.

    Every entry is ``exact_pinned``. X1 changed the Python verifier: the first entry
    judges the keyset without the revocations of the ladder world again (the keyset on
    its own, as before), the second takes the manifest keys from the keyset judged on
    its own. X2 changed both verifiers; on the Python side the third entry judges every
    revocation again in the last world, so a later revocation reaches the material an
    earlier one is verified against (four older manifest-signature cases have that shape
    too), and the fourth starts a world of the ladder from the previous world's outcomes,
    which kept a trust cycle alive. X2's other half, X3 and Z changed the Rust verifier
    only (reverse-verified there with cp + touch + cmp); the reference verifier already
    gave the vectors' outcomes.
    """
    _add(
        _lit("s5-keyset-without-world-revocations", "verifier.py", "s5.keyset-revocations",
             "S5/X1: the keyset is judged on its own and without the revocations of the "
             "ladder world, so a container revocation does not reach a keyset declaration "
             "(the Python reading before the fix)",
             _S5_JOINT_WORLD,
             _s5_keyset_apart("()"),
             (_KL + "container-revocation-reaches-keyset-declaration",
              _C + "container-revocation-removes-keyset-manifest-material",
              _KL + "trust-not-handed-on-after-container-revocation",
              _KL + "untrusted-declaration-governs-no-window-after-container-revocation",
              _KL + "mutual-trust-not-kept-from-earlier-world",
              # S5-FIX1/K: the keyset half judged apart also governs keyset windows apart.
              _KL + "keyset-window-kept-against-wider-container-window",
              _KL + "keyset-window-kept-against-narrower-container-window",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-revocation-target-possible-revocation"),
             # v1.0.2 (HW-V102-FIX1): the keyset settled apart is held fixed in the joint
             # world, so its live copy of a record the container erases is valid before the
             # placeholder is judged there; a reference read positively moves from found to
             # erased and the referencing record loses a positive fact. The mutant breaks
             # monotonicity: guards off, so the vectors decide it, not the assertion.
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("s5-manifest-keys-from-keyset-alone", "container.py", "s5.manifest-keys",
             "S5/X1: the manifest signature keys come from the keyset judged on its own "
             "(the Python reading before the fix)",
             "            internal.listing.records,\n"
             "            internal.keyset_views,\n",
             "            internal.listing.records,\n"
             "            keyset_verified,\n",
             (_C + "container-revocation-removes-keyset-manifest-material",),
             exact_pinned=True),
        _lit("s5-revocations-judged-in-last-world", "verifier.py", "s5.revocation-cutoff",
             "S5/X2: every revocation is judged again with all valid revocations in force, "
             "so a later revocation reaches the material of an earlier one's signer (no "
             "cutoff on the key state)",
             "    return worlds.strict, decided\n",
             "    for rung in rungs:\n"
             "        attempt_record(rung, worlds.strict)\n"
             "    return worlds.strict, decided\n",
             (_KL + "revocation-judged-before-later-owner-revocation",
              _KL + "revocation-signer-material-from-earlier-world",
              # Older cases with the same shape: a later revocation takes the material
              # of the key that signed an earlier one. Since S5-FIX1 the manifest
              # signature reads the key state of the last world, which this mutation
              # does not touch, so of the four manifest cases of S5 only the one whose
              # records carry the outcome stays red.
              _KL + "declaration-cosigner-retired-trust-not-handed-on",
              _KL + "declaration-cosigner-retired-trust-not-handed-on-twice",
              _C + "manifest-sig-untrusted-receipt-keeps-unknown-key",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-rung-by-kind-effective-after-recorded",
              _KL + "ladder-rung-by-kind-schema-invalid"),
             exact_pinned=True),
        _lit("s5-worlds-start-warm", "verifier.py", "s5.fresh-world",
             "S5/X2: a world of the ladder starts from the outcomes the previous world "
             "reached instead of from none",
             "    for view in attempted:\n"
             "        _reset_view(view)\n",
             "",
             (_KL + "mutual-trust-not-kept-from-earlier-world",
              _KL + "window-rotation-chain-undecided"),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
    )


def _build_s5_fix1_catalogue() -> None:
    """S5-FIX1 (decision 2026-11-19 #7 (10:20)): the first revision of the S5 round.

    Every entry is ``exact_pinned``. Eight turned one Python change of the revision off
    (seven since S5-FIX2, five since S5-FIX3):
    the keyset judged apart from the set again, and its revocations judged in the world
    of the keyset alone (S5-FIX1/X); the window of a keyset key taken from its keyset
    declaration only while that declaration passes (S5-FIX1/K); the governing windows
    taken from the outcome of the previous pass instead of a window hypothesis, a cycle of
    hypotheses accepted at its last phase instead of leaving its declarations undecided
    (removed with S5-FIX1/W's search in S5-FIX2), an undecided declaration still supplying
    the manifest signature's material, and an undecided declaration judged by its
    cosigners (S5-FIX1/W; these two went with the undecided-declaration mechanism in
    S5-FIX3, whose alternating fixed point leaves no declaration undecided in an
    outcome, only signatures); and the manifest signer's window taken from every structurally
    valid declaration (S5-FIX1/M). One more decides the §9.5 ladder in descending order: with
    the per-signature prior-order filter removed, it is the single-point pin of the T9/U3
    cases (review B low 4). S5-FIX1/R, the Rust side of W and the N_KEY_TOFU source
    changed the Rust verifier only (reverse-verified there with cp + touch + cmp).
    """
    _add(
        _lit("s5fix1-keyset-judged-apart", "verifier.py", "s5fix1.joint-world",
             "S5-FIX1/X: the keyset is judged on its own (with the world's revocations) "
             "and then held fixed, so the set's receipts and declarations do not reach "
             "keyset signatures (the Python reading before the revision)",
             _S5_JOINT_WORLD,
             _s5_keyset_apart("revocations"),
             (_KL + "receipt-rescues-keyset-owner-cosignature",
              _C + "receipt-rescues-keyset-manifest-material"),
             # v1.0.2 (HW-V102-FIX1): as s5-keyset-without-world-revocations, the keyset
             # held fixed from its own world breaks monotonicity on a record erased in the
             # container and live in the keyset; guards off.
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("s5fix1-keyset-rungs-judged-apart", "verifier.py", "s5fix1.joint-world-rungs",
             "S5-FIX1/X: a keyset revocation is judged in the world of the keyset alone, so "
             "a key that only the set declares cannot sign it (the Python reading before the "
             "revision)",
             "        attempt_record(rung, worlds.strict)\n",
             "        attempt_record(\n"
             "            rung,\n"
             "            worlds.strict\n"
             "            if rung.loaded.source != \"keyset\"\n"
             "            else _settle_world(\n"
             "                keyset_views,\n"
             "                rung_ids,\n"
             "                world=\"keyset-apart\",\n"
             "                verified_timestamps=(),\n"
             "                timestamp_evidence_present=False,\n"
             "                revocations=tuple(revocation for _, revocation in decided),\n"
             "            ).strict,\n"
             "        )\n",
             (_KL + "keyset-revocation-signed-by-container-declared-key",),
             exact_pinned=True),
        _lit("s5fix1-ladder-reversed", "verifier.py", "s5fix1.ladder-order",
             "S5/X2, T9/U3 (§9.5): the revocations are decided in descending instead of "
             "ascending (recorded_at, digest) order; the single-point pin of the T9/U3 cases "
             "now that the per-signature prior-order filter is removed",
             "        (view for view in keyset_views + views if _is_key_revocation(view)), "
             "key=_ladder_order\n",
             "        (view for view in keyset_views + views if _is_key_revocation(view)), "
             "key=_ladder_order, reverse=True\n",
             (_KL + "mutual-revocation-order-a",
              _KL + "mutual-revocation-order-b",
              _KL + "self-revocation-after-retirement",
              _KL + "backdated-self-compromise-ineffective",
              _KL + "revocation-signed-by-retired-key",
              _KL + "mutual-revocation-order-a-manifest-after-both",
              _KL + "revocation-judged-before-later-owner-revocation",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-rung-by-kind-effective-after-recorded",
              _KL + "ladder-rung-by-kind-schema-invalid"),
             exact_pinned=True),
        _lit("s5fix1-keyset-window-while-admitted", "verifier.py", "s5fix1.keyset-window",
             "S5-FIX1/K: a keyset declaration pins its key's window only while it passes, "
             "so a container declaration takes the window over once a container "
             "revocation takes the keyset declaration's material",
             "            facts = _structural_declaration_window(view)\n"
             "            if facts is not None:\n"
             "                windows[facts[0]] = facts[2]\n",
             "            facts = _structural_declaration_window(view)\n"
             "            if facts is not None and (\n"
             "                view.verdict == \"valid\" or view.admitted_declaration is not None\n"
             "            ):\n"
             "                windows[facts[0]] = facts[2]\n",
             # Since S5-FIX2/W a key the keyset declares takes no part in the window
             # choice, so the container declaration never reaches the hypothesis: only
             # the wider container window still shows; since S5-FIX3 also
             # key-lifecycle/window-applies-to-rotation-material (measured).
             (_KL + "keyset-window-kept-against-wider-container-window",
              _KL + "window-applies-to-rotation-material"),
             exact_pinned=True),
        _lit("s5fix1-windows-from-previous-pass", "verifier.py", "s5fix1.window-hypothesis",
             "S5-FIX1/W: the governing windows come from the declarations valid in the "
             "previous pass (the Python reading before the revision) instead of the window "
             "hypothesis",
             "        self.key_state.windows = self._governing_windows()\n",
             "        self.key_state.windows = None\n",
             # Since S5-FIX3/W this replaces the §5.3 window sets by each key's material
             # declaration's window, so every case whose windows §5.3 leaves undecided
             # (or decides by rounds) is red again (measured).
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "keyset-window-kept-against-narrower-container-window",
              _KL + "keyset-window-kept-against-wider-container-window",
              _KL + "undecided-declaration-with-trusted-cosigner",
              _KL + "window-applies-to-rotation-material",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-swapped-two-states-notes-undecided",
              _KL + "window-two-consistent-states-fail-closed",
              _KL + "window-undecided-after-retired-revocation",
              _KL + "window-unique-state-by-case-analysis-only",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-revocation-signer-class-undecided"),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("s5fix1-manifest-window-structural", "container.py", "s5fix1.manifest-window",
             "S5-FIX1/M: the manifest signer's window comes from every structurally valid "
             "declaration (the Python reading before the revision)",
             "    manifest_key_state = internal.context.key_state\n",
             # S5-FIX3/W: the manifest signer's window from the declaration whose
             # material the key state holds, not the §5.3 windows.
             "    manifest_key_state = internal.context.key_state\n"
             "    manifest_key_state.windows = None\n",
             (_C + "manifest-signer-from-undecided-declaration",),
             exact_pinned=True),
    )


def _build_s5_fix3_catalogue() -> None:
    """S5-FIX3 (decision 2026-11-21 #3): the alternating fixed point and the negative reads.

    The window choices of S5-FIX2/W (and its catalogue) are gone: §5.3 is now one
    alternating fixed point over the declarations taking part and the records the
    negative reads find valid (S5-FIX3/W, S5-FIX3/N). One entry per step of it (design
    §6.5, W1–W17), each split at its call site, each ``exact_pinned``, each applied
    with :data:`_S5F3_GUARDS_OFF`. W13 and W14 belong to the three-valued ladder, which
    this revision leaves out; W11 and W12 are documented equivalents. The Rust side is
    reverse-verified at the same call sites (cp + touch + cmp).
    """
    g = _S5F3_GUARDS_OFF
    _add(
        _lit("s5fix3-strict-check-lenient", "keys.py", "s5fix3.w1-strict",
             "S5-FIX3/W W1: the strict window check passes a signature inside any window "
             "the key may take, instead of only one inside all of them",
             "            undecided = window.strict and not all(inside)\n",
             "            undecided = False  # ablation: strict check lenient\n",
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "undecided-declaration-with-trusted-cosigner",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-swapped-two-states-notes-undecided",
              _KL + "window-two-consistent-states-fail-closed",
              _KL + "window-undecided-after-retired-revocation",
              _KL + "window-unique-state-by-case-analysis-only",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-revocation-signer-class-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-lenient-check-strict", "keys.py", "s5fix3.w2-lenient",
             "S5-FIX3/W W2: the lenient window check is strict too, so U collapses to L "
             "and the rounds decide too early",
             "            undecided = window.strict and not all(inside)\n",
             "            undecided = not all(inside)  # ablation: lenient check strict\n",
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "undecided-declaration-with-trusted-cosigner",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-swapped-two-states-notes-undecided",
              _KL + "window-two-consistent-states-fail-closed",
              _KL + "window-undecided-after-retired-revocation",
              _KL + "window-unique-state-by-case-analysis-only",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-revocation-signer-class-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-no-window-option-dropped", "verifier.py", "s5fix3.w3-no-window",
             "S5-FIX3/W W3: a key id none of whose declarations is certain may not take "
             "no window",
             "        if not settled:\n            windows.setdefault(None, None)\n",
             "        if not settled:\n            pass  # ablation: no-window option dropped\n",
             (_C + "context-listed-file-with-other-record",
              _C + "context-unlisted-record-supplies-key-material",
              _C + "context-unlisted-record-under-other-digest-name",
              _C + "l0-with-chain",
              _C + "manifest-id-kind-mismatch",
              _C + "manifest-record-extra-and-missing",
              _C + "manifest-signer-declaration-class-conflict",
              _C + "manifest-signer-declared-untrusted",
              _C + "manifest-signer-mutual-cosignature-cycle",
              _C + "previous-key-not-trusted-in-target",
              _C + "previous-signer-owner-declaration-body-absent",
              _C + "record-extra",
              _C + "self-attested-root-untrusted",
              _KL + "admission-settled-again-under-refined-windows",
              _KL + "cosignature-by-untrusted-declared-key-forged",
              _KL + "cosigner-declaration-key-type-absent",
              _KL + "cosigning-component-settled-on-demand",
              _KL + "declaration-cosigner-compromised-note-by-device",
              _KL + "declaration-cosigner-retired",
              _KL + "declaration-cosigner-retired-note-by-device",
              _KL + "declaration-cosigner-retired-trust-not-handed-on",
              _KL + "declaration-cosigner-retired-trust-not-handed-on-twice",
              _KL + "declaration-invalid-cosignature-supplies-no-material",
              _KL + "declaration-undeclared-cosigner-supplies-no-material",
              _KL + "declared-org-cosigned-untrusted-human-container",
              _KL + "keyset-root-not-invalidated",
              _KL + "mutual-trust-not-kept-from-earlier-world",
              _KL + "negative-read-consent-control",
              _KL + "negative-read-kind-claim-control",
              _KL + "nonmonotonic-closure-class-conflict",
              _KL + "note-by-untrusted-declared-key-forged",
              _KL + "owner-declaration-cosignature-fails-device-owner-cosigned",
              _KL + "owner-declaration-sigs-absent",
              _KL + "owner-resolves-device-self-signed",
              _KL + "owner-unresolved-device-self-signed",
              _KL + "owner-unresolved-device-unknown-algorithm-only",
              _KL + "owner-untrusted-device-unknown-algorithm-only",
              _KL + "trust-not-handed-on-after-container-revocation",
              _KL + "untrusted-declaration-governs-no-window-after-container-revocation",
              _KL + "untrusted-owner-cosign",
              _KL + "window-not-from-untrusted-declaration",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "step10-failed-declaration-signs-manifest",
              _KL + "step9-failed-declaration-cosigns",
              _KL + "step9-failed-declaration-signs-manifest"),
             exact_pinned=True, together=g),
        _lit("s5fix3-windows-past-first-certain", "verifier.py", "s5fix3.w4-first-certain",
             "S5-FIX3/W W4: the possible windows go on past a key id's first certain "
             "declaration",
             "            if identity in certain:\n"
             "                settled = True\n"
             "                break\n",
             "            if identity in certain:\n"
             "                settled = True\n",
             (_KL + "cosigning-component-settled-on-demand",
              _KL + "declaration-duplicate-earliest",
              _KL + "window-decided-in-three-rounds",
              _KL + "window-decided-in-two-rounds",
              _KL + "window-from-valid-declaration-compromised-control",
              _KL + "window-from-valid-declaration-undeclared-control",
              _KL + "window-narrow-first-declarations-certain",
              _KL + "equal-time-windows-earlier-digest-names-none",
              _KL + "equal-time-windows-earlier-digest-names-t1",
              _KL + "equal-time-windows-earlier-digest-names-t1-later-t4",
              _KL + "equal-time-windows-earlier-digest-names-t4-later-t1"),
             exact_pinned=True, together=g),
        _lit("s5fix3-final-lenient", "verifier.py", "s5fix3.w5-final",
             "S5-FIX3/W W5: the outcome of a world is the lenient computation of the last "
             "round instead of the strict one",
             "    context, digests = compute(\n"
             "        window_sets=_window_sets(windows, strict=True),\n"
             "        negative=NegativeReads(\n"
             "            strict=True,\n"
             "            certain=certain_valid,\n"
             "            possible=possible_valid,\n"
             "            consent_revocations=possible_consent,\n"
             "            grant_revocations=possible_grant,\n"
             "            rotations=possible_rotations,\n"
             "        ),\n"
             "    )\n",
             "    context, digests = compute(\n"
             "        window_sets=_window_sets(windows, strict=False),\n"
             "        negative=NegativeReads(\n"
             "            strict=False,\n"
             "            certain=certain_valid,\n"
             "            possible=certain_valid,\n"
             "            consent_revocations=certain_consent,\n"
             "            grant_revocations=certain_grant,\n"
             "        ),\n"
             "    )\n",
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "negative-read-consent-cycle-undecided",
              _KL + "negative-read-consent-target-cycle-undecided",
              _KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "negative-read-kind-claim-cycle-undecided",
              # v1.0.1 FIX1: these four carry the records of
              # negative-read-kind-claim-cycle-undecided, so they turn red with it.
              _KL + "negative-read-kind-claim-actor-grant-undecided",
              _KL + "negative-read-kind-claim-basis-undecided",
              _KL + "negative-read-kind-claim-data-subject-undecided",
              _KL + "negative-read-kind-claim-evidence-undecided",
              _KL + "negative-read-propagation-cycle-undecided",
              _KL + "undecided-declaration-with-trusted-cosigner",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-swapped-two-states-notes-undecided",
              _KL + "window-two-consistent-states-fail-closed",
              _KL + "window-undecided-after-retired-revocation",
              _KL + "window-unique-state-by-case-analysis-only",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-revocation-target-possible-revocation"),
             exact_pinned=True, together=g),
        _lit("s5fix3-outside-every-window-undecided", "keys.py", "s5fix3.w6-expired",
             "S5-FIX3/W W6: a signature outside every window the key may take is undecided "
             "instead of E_KEY_EXPIRED",
             "                raise WeaveError(\"E_KEY_EXPIRED\", \"signature made outside every window the key may take\")\n",
             "                raise UndecidedSignature(\"ablation: outside every window\")\n",
             (_C + "manifest-signer-outside-every-window",
              _KL + "admission-settled-again-under-refined-windows",
              _KL + "declaration-before-own-valid-from",
              _KL + "declaration-duplicate-earliest",
              _KL + "key-expired",
              _KL + "rotation-material-from-expired-key-not-memoised",
              _KL + "sign-before-valid-from",
              _KL + "window-decided-in-three-rounds",
              _KL + "window-decided-in-two-rounds",
              _KL + "window-from-valid-declaration-compromised-control",
              _KL + "window-from-valid-declaration-undeclared-control",
              _KL + "window-narrow-first-declarations-certain",
              _KL + "equal-time-windows-earlier-digest-names-t1",
              _KL + "equal-time-windows-earlier-digest-names-t1-later-t4"),
             exact_pinned=True, together=g),
        _lit("s5fix3-undecided-before-revocations", "keys.py", "s5fix3.w7-order",
             "S5-FIX3/W W7: an undecided window is reported before the revocation effects",
             "        self._check_revocation_effects(\n"
             "            key_id,\n"
             "            recorded_at,\n"
             "            verified_timestamps=verified_timestamps,\n"
             "            timestamp_evidence_present=timestamp_evidence_present,\n"
             "            compromise_at_recorded_time=compromise_at_recorded_time,\n"
             "        )\n"
             "        if undecided:\n",
             "        if undecided:\n"
             "            raise UndecidedSignature(\"ablation: undecided before the revocation effects\")\n"
             "        self._check_revocation_effects(\n"
             "            key_id,\n"
             "            recorded_at,\n"
             "            verified_timestamps=verified_timestamps,\n"
             "            timestamp_evidence_present=timestamp_evidence_present,\n"
             "            compromise_at_recorded_time=compromise_at_recorded_time,\n"
             "        )\n"
             "        if undecided:\n",
             (_KL + "window-undecided-after-retired-revocation",),
             exact_pinned=True, together=g),
        _lit("s5fix3-one-round", "verifier.py", "s5fix3.w8-rounds",
             "S5-FIX3/W W8: the rounds stop after the first one",
             "        possible_consent, possible_grant = next_possible_consent, next_possible_grant\n",
             "        possible_consent, possible_grant = next_possible_consent, next_possible_grant\n"
             "        windows = _possible_windows(groups, certain, possible)\n"
             "        break  # ablation: one round\n",
             (_C + "manifest-signer-outside-every-window",
              _KL + "admission-settled-again-under-refined-windows",
              _KL + "window-decided-in-three-rounds"),
             exact_pinned=True, together=g),
        _lit("s5fix3-window-only-for-declared-material", "keys.py", "s5fix3.w9-material",
             "S5-FIX3/W W9: a key's §5.3 windows apply only when a declaration supplies its "
             "material, not to rotation material",
             "        if self.windows is not None:\n            return self.windows.get(key_id)\n",
             "        if self.windows is not None and key_id in self.declarations:\n"
             "            return self.windows.get(key_id)\n",
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "window-applies-to-rotation-material",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-final-windows-from-possible", "verifier.py", "s5fix3.w10-final-windows",
             "S5-FIX3/W W10: the outcome's windows take the declarations of U \\ L as certain",
             "    # The outcome of the world: the strict computation of the last round.\n",
             "    # The outcome of the world: the strict computation of the last round.\n"
             "    windows = _possible_windows(groups, possible, possible)  # ablation\n",
             (_C + "manifest-signer-from-undecided-declaration",
              _KL + "undecided-declaration-with-trusted-cosigner",
              _KL + "window-hypothesis-consistent-state",
              _KL + "window-hypothesis-cycle-fails-closed",
              _KL + "window-oscillation-fails-closed",
              _KL + "window-oscillation-key-without-choice-kept",
              _KL + "window-rotation-chain-undecided",
              _KL + "window-rotation-cosigner-undecided",
              _KL + "window-swapped-two-states-notes-undecided",
              _KL + "window-two-consistent-states-fail-closed",
              _KL + "window-undecided-after-retired-revocation",
              _KL + "window-unique-state-by-case-analysis-only",
              _KL + "window-unique-state-not-reached-from-no-window",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-revocation-signer-class-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-inverted-window-takes-no-part", "verifier.py", "s5fix3.w11-inverted",
             "S5-FIX3/W W11: a declaration with an inverted window takes no part in §5.3",
             "        window = _window_value(view)\n"
             "        raw = None if window is None else facts[2]\n",
             "        window = _window_value(view)\n"
             "        if window is not None and None not in window and window[0] > window[1]:\n"
             "            continue  # ablation: an inverted window takes no part\n"
             "        raw = None if window is None else facts[2]\n",
             (_KL + "window-inverted-declaration-takes-part",),
             together=g,
             equivalent_reason="design P9: a declaration with an inverted window fails §9.1 "
             "rule 5 in every computation, so it is in L never and leaves U after the first "
             "lenient computation; the window it offers in the first round can only make that "
             "round's strict computation undecided where the next is not, and the next "
             "round's L and U are the same with or without it (the START perturbation, which "
             "starts U without every never-valid declaration, changes no outcome on the "
             "vectors and corpora). key-lifecycle/window-inverted-declaration-takes-part "
             "witnesses the reading"),
        _lit("s5fix3-same-window-counted-twice", "verifier.py", "s5fix3.w12-same-window",
             "S5-FIX3/W W12: two declarations naming the same window offer it twice",
             "                windows.setdefault(window, raw)\n",
             "                windows.setdefault((window, identity), raw)  # ablation\n",
             (_KL + "window-duplicate-declarations-one-window",),
             together=g,
             equivalent_reason="design P10: the window check reads the windows a key may take "
             "as a set (inside all, inside any), so a window offered twice decides exactly "
             "what it decides once; key-lifecycle/window-duplicate-declarations-one-window "
             "(review A medium 1) witnesses the reading"),
        _lit("s5fix3-negative-reads-from-previous-pass", "verifier.py", "s5fix3.w15-fixed-reads",
             "S5-FIX3/N W15: the negative reads read the records valid in the pass before "
             "instead of the fixed sets of the computation",
             "            negative=negative,\n",
             "            negative=None,  # ablation: negative reads from the pass before\n",
             (_KL + "negative-read-consent-cycle-undecided",
              _KL + "negative-read-consent-target-cycle-undecided",
              _KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "negative-read-kind-claim-cycle-undecided",
              # v1.0.1 FIX1: these four carry the records of
              # negative-read-kind-claim-cycle-undecided, so they turn red with it.
              _KL + "negative-read-kind-claim-actor-grant-undecided",
              _KL + "negative-read-kind-claim-basis-undecided",
              _KL + "negative-read-kind-claim-data-subject-undecided",
              _KL + "negative-read-kind-claim-evidence-undecided",
              _KL + "negative-read-propagation-cycle-undecided",
              _KL + "positive-read-consent-revocation-target-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided",
              _KL + "positive-read-grant-revocation-target-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-revocation-target-possible-revocation"),
             exact_pinned=True, together=g),
        _lit("s5fix3-propagation-possible-fails", "labels.py", "s5fix3.w16-propagation",
             "S5-FIX3/N W16: label propagation fails a record (E_LABEL_DOWNGRADE) on an "
             "input that is only possibly valid",
             "        if status == CERTAIN:\n"
             "            raise WeaveError(\"E_LABEL_DOWNGRADE\", why)\n",
             "        raise WeaveError(\"E_LABEL_DOWNGRADE\", why)  # ablation\n",
             (_KL + "negative-read-propagation-cycle-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix3-consent-target-possible-fails", "labels.py", "s5fix3.w16-consent-target",
             "S5-FIX3/N W16: the consent reference check fails a record on a cited record "
             "that is only possibly valid",
             "    def fail(code: str, why: str) -> tuple[list[str], bool]:\n"
             "        if status == CERTAIN:\n"
             "            raise WeaveError(code, why)\n"
             "        return [], True\n",
             "    def fail(code: str, why: str) -> tuple[list[str], bool]:\n"
             "        raise WeaveError(code, why)  # ablation\n",
             (_KL + "negative-read-consent-target-cycle-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix3-ref-kind-possible-mismatch", "verifier.py", "s5fix3.w16-ref-kind",
             "S5-FIX3/N W16: a kind claim contradicting a target that is only possibly "
             "valid is E_REF_KIND_MISMATCH",
             "        elif contradiction == POSSIBLE:\n            undecided = True\n",
             "        elif contradiction == POSSIBLE:\n            mismatched = True  # ablation\n",
             (_KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "negative-read-kind-claim-cycle-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-possible-revocation-kind-claim",
              # v1.0.1 FIX1: these four carry the records of
              # negative-read-kind-claim-cycle-undecided, x's refs[] claim included.
              _KL + "negative-read-kind-claim-actor-grant-undecided",
              _KL + "negative-read-kind-claim-basis-undecided",
              _KL + "negative-read-kind-claim-data-subject-undecided",
              _KL + "negative-read-kind-claim-evidence-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-consent-revocation-possible-applies", "verifier.py", "s5fix3.w16-consent-revocation",
             "S5-FIX3/N W16: a consent revocation that is only possibly valid withdraws the "
             "consent (E_CONSENT_REVOKED)",
             "            if self.negative.status(revocation.digest) == CERTAIN:\n"
             "                return revocation\n",
             "            if self.negative.status(revocation.digest) is not None:  # ablation\n"
             "                return revocation\n",
             (_KL + "negative-read-consent-cycle-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-revocation-signer-class-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix3-grant-revocation-possible-revokes", "grants.py", "s5fix3.w16-grant-revocation",
             "S5-FIX3/N W16: a grant revocation that is only possibly valid revokes "
             "(E_GRANT_REVOKED)",
             "                \"E_GRANT_UNRESOLVED\", \"a grant revocation whose validity is undecided applies\"\n",
             "                \"E_GRANT_REVOKED\", \"ablation: an undecided revocation revokes\"\n",
             (_KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "positive-read-grant-revocation-successor-undecided"),
             exact_pinned=True, together=g),
        _lit("s5fix3-failed-declaration-supplies-material", "verifier.py", "s5fix3.material",
             "S5-FIX3/W: a declaration that fails a later check of §14.5 (steps (9) and (10) "
             "included) still supplies the facts it established, so a key gets material from "
             "a declaration that is not valid",
             "                if view.admitted_declaration is not None:\n"
             "                    self.key_state.add_declaration(view.admitted_declaration)\n"
             "                    declaration = view.admitted_declaration\n",
             "                if (view.admitted_declaration or view.key_declaration) is not None:\n"
             "                    declaration = view.admitted_declaration or view.key_declaration\n"
             "                    self.key_state.add_declaration(declaration)\n",
             (_KL + "negative-read-consent-control",
              _KL + "negative-read-consent-cycle-undecided",
              _KL + "negative-read-consent-target-cycle-undecided",
              _KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "negative-read-kind-claim-control",
              _KL + "negative-read-kind-claim-cycle-undecided",
              # v1.0.1 FIX1: these four carry the records of
              # negative-read-kind-claim-cycle-undecided, so they turn red with it.
              _KL + "negative-read-kind-claim-actor-grant-undecided",
              _KL + "negative-read-kind-claim-basis-undecided",
              _KL + "negative-read-kind-claim-data-subject-undecided",
              _KL + "negative-read-kind-claim-evidence-undecided",
              _KL + "negative-read-propagation-cycle-undecided",
              _KL + "step9-failed-declaration-cosigns",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-revocation-target-possible-revocation"),
             exact_pinned=True, together=g),
        _lit("s5fix3-lenient-reads-possible", "verifier.py", "s5fix3.w17-lenient-reads",
             "S5-FIX3/N W17: the lenient computation's negative reads find the records of "
             "Uv valid instead of only those of Lv",
             "            negative=NegativeReads(\n"
             "                strict=False,\n"
             "                certain=certain_valid,\n"
             "                possible=certain_valid,\n"
             "                consent_revocations=certain_consent,\n"
             "                grant_revocations=certain_grant,\n"
             "            ),\n",
             "            negative=NegativeReads(\n"
             "                strict=False,\n"
             "                certain=possible_valid,\n"
             "                possible=possible_valid,\n"
             "                consent_revocations=possible_consent,\n"
             "                grant_revocations=possible_grant,\n"
             "            ),\n",
             (_KL + "negative-read-consent-cycle-undecided",
              _KL + "negative-read-consent-target-cycle-undecided",
              _KL + "negative-read-grant-revocation-cycle-undecided",
              _KL + "negative-read-kind-claim-cycle-undecided",
              # v1.0.1 FIX1: these four carry the records of
              # negative-read-kind-claim-cycle-undecided, so they turn red with it.
              _KL + "negative-read-kind-claim-actor-grant-undecided",
              _KL + "negative-read-kind-claim-basis-undecided",
              _KL + "negative-read-kind-claim-data-subject-undecided",
              _KL + "negative-read-kind-claim-evidence-undecided",
              _KL + "negative-read-propagation-cycle-undecided",
              # S6 (HW-LADDER I): the three-valued ladder vectors this mutation also turns red.
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-revocation-target-possible-revocation"),
             exact_pinned=True, together=g),
    )


def _build_s5_fix4_catalogue() -> None:
    """S5-FIX4 (decision 2026-11-23 #3): positive reads through the fixed reads, the window tie order.

    A check that passes only when another record is valid reads that record in the
    computation itself; a strict computation that does not find it valid reads the
    negation through the fixed reads of S5-FIX3/N (undecided while the record is in Uv).
    One entry per call site, each ``exact_pinned`` and applied with
    :data:`_S5F3_GUARDS_OFF`; and the equal-time order of the declarations a window is
    resolved from (review A medium 4 of S5-FIX3), at the window call site alone. The Rust
    side is reverse-verified at the same call sites.
    """
    g = _S5F3_GUARDS_OFF
    _add(
        _lit("s5fix4-consent-revocation-target-certain", "verifier.py",
             "s5fix4.positive-consent-revocation",
             "S5-FIX4: a consent revocation whose consent grant is only possibly valid fails "
             "for certain (E_CONSENT_REVOKE_REF) instead of being undecided",
             "                and context.target_possibly_valid(resolution)\n"
             "            ):\n"
             "                raise WeaveError(\n"
             "                    \"E_DEPENDENCY_UNDECIDED\",\n",
             "                and False  # ablation: an undecided target fails for certain\n"
             "            ):\n"
             "                raise WeaveError(\n"
             "                    \"E_DEPENDENCY_UNDECIDED\",\n",
             (_KL + "positive-read-consent-revocation-target-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix4-grant-revocation-target-certain", "grants.py",
             "s5fix4.positive-grant-revocation",
             "S5-FIX4: a grant revocation whose grant is only possibly valid fails for certain "
             "(E_GRANT_REVOKE_REF) instead of being unresolved",
             "    return context.target_possibly_valid(resolution)\n",
             "    return False  # ablation: an undecided target fails for certain\n",
             (_KL + "positive-read-grant-revocation-target-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix4-revocation-successor-certain", "grants.py",
             "s5fix4.positive-successor",
             "S5-FIX4: a grant revocation signed by a successor only through a possibly valid "
             "rotation fails for certain (E_GRANT_REVOKE_SIGNER) instead of being unresolved",
             "            and context.possible_rotation_successors(target_grant.actor_key)\n",
             "            and frozenset()  # ablation: possible successors ignored\n",
             (_KL + "positive-read-grant-revocation-successor-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix4-possible-rotations-not-collected", "verifier.py",
             "s5fix4.possible-rotations",
             "S5-FIX4: the possible outcome supplies no rotation facts to the strict "
             "computation, so only the certain successors authorise a revoker",
             "        if rotation is not None:\n"
             "            rotations.append((rotation.old_key, rotation.new_key))\n",
             "        if rotation is not None and False:  # ablation: no possible rotations\n"
             "            rotations.append((rotation.old_key, rotation.new_key))\n",
             (_KL + "positive-read-grant-revocation-successor-undecided",),
             exact_pinned=True, together=g),
        _lit("s5fix4-window-tie-digest-reversed", "verifier.py",
             "s5fix4.window-tie-order",
             "S5-FIX4: at the window resolution call site alone, declarations of one key id "
             "with the same recorded_at are ordered by the reversed record digest (review A "
             "medium 4 of S5-FIX3: no vector pinned this call site)",
             "    order = (facts[2][0], view.loaded.digest or \"\")\n",
             "    order = (facts[2][0], (view.loaded.digest or \"\").translate(str.maketrans(\"0123456789abcdef\", \"fedcba9876543210\")))  # ablation\n",
             (_KL + "equal-time-windows-earlier-digest-names-none",
              _KL + "equal-time-windows-earlier-digest-names-t1",
              _KL + "equal-time-windows-earlier-digest-names-t1-later-t4",
              _KL + "equal-time-windows-earlier-digest-names-t4-later-t1"),
             exact_pinned=True, together=g),
    )


def _build_s6_catalogue() -> None:
    """S6 (decision 2026-11-28 #5): the three-valued ladder, H1 families 1, 2, 4 and the rotation neighbour.

    One entry per call site of the Python changes, each ``exact_pinned``: the
    possibly valid revocations in the signature effects (S6/X2), the possibly
    valid revocation records in Uv, the three-valued signer rule of §9.3, the
    possible revocations of a record target's context, the lenient judgement
    that puts a revocation in P, the lenient computations applying C only (a
    lenient computation that also held P would no longer bound the consistent
    states from above), the cross-class rotation check (S6/F1a), the
    signer-constrained kinds left out of the §5.1 comparison (S6/F1b) and a
    present ``old_public_key`` read as material (S6/N). Two more entries turn
    the vectors of families 2 and 4 red, whose behaviour did not change: an
    inverted keyset window accepted (S6/F2) and the §9.5 rungs placed by the
    context-free checks instead of by kind (S6/F4). The Rust side (family 5
    and the ladder) is reverse-verified at the same call sites.
    """
    g = _S5F3_GUARDS_OFF
    _add(
        _lit("s6-possible-revocations-no-effect", "keys.py", "s6.possible-effects",
             "S6/X2: a possibly valid key revocation takes no part in the signature effects, "
             "so a signature it alone fails is accepted (the two-valued ladder)",
             "        if self.possible_revocations.get(key_id):\n",
             "        if False:  # ablation: possible revocations ignored\n",
             (_KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-target-possible-revocation",
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation"),
             exact_pinned=True, together=g),
        _m("s6-possible-rungs-not-in-uv", "verifier.py", "s6.possible-rungs",
           "S6/X2: a possibly valid revocation record does not join the possible set Uv of "
           "a world, so a negative read of it is certain",
           r"(next_)?possible_valid = (next_)?possible_valid \| possible_rungs",
           r"\1possible_valid = \2possible_valid",
           (_KL + "ladder-possible-revocation-kind-claim",),
           occurrences=2, replace_all=True, exact_pinned=True, together=g),
        _lit("s6-revocation-signer-certain", "verifier.py", "s6.signer-rule",
             "S6/X2: the signer rule of §9.3 fails for certain (E_KEY_REVOKE_SIGNER) when a "
             "signer is human or organization only by a possibly valid declaration",
             "            and _revocation_signer_possible(view, context)\n",
             "            and False  # ablation: the signer rule two-valued\n",
             (_KL + "ladder-revocation-signer-class-undecided",),
             exact_pinned=True, together=g),
        _lit("s6-record-target-no-possible", "verifier.py", "s6.target-possible",
             "S6/X2: a record target that is not a revocation is judged without the "
             "revocations the keyset's ladder leaves possibly valid",
             "        possible_revocations=ladder_context.possible_revocations,\n",
             "        possible_revocations=(),  # ablation\n",
             (_KL + "ladder-record-target-possible-revocation",),
             exact_pinned=True, together=g),
        _lit("s6-no-lenient-judgement", "verifier.py", "s6.lenient-rung",
             "S6/X2: a revocation the strict computation does not find valid is not judged "
             "again in the lenient one, so P stays empty (the two-valued ladder)",
             "    if probe.verdict == \"valid\":\n"
             "        return probe.key_revocation\n",
             "    if False:  # ablation: no possibly valid revocations\n"
             "        return probe.key_revocation\n",
             (_KL + "ladder-possible-revocation-undecides-signatures",
              _KL + "ladder-certain-failure-after-possible-revocation",
              _KL + "ladder-revocation-signer-class-undecided",
              _KL + "ladder-possible-revocation-consent-read",
              _KL + "ladder-possible-revocation-kind-claim",
              _KL + "ladder-no-global-state-fails-closed",
              _KL + "ladder-record-target-possible-revocation",
              _KL + "ladder-revocation-target-possible-revocation",
              _C + "manifest-signer-possible-revocation",
              _C + "previous-link-possible-revocation"),
             exact_pinned=True, together=g),
        _lit("s6-lenient-holds-possible", "verifier.py", "s6.lenient-c-only",
             "S6/X2: the lenient computations apply the possibly valid revocations too, not C "
             "only, so a record they alone would make fail is not in Uv and a negative read "
             "of it is certain",
             "            possible_revocations=possible_revocations if negative.strict else (),\n",
             "            possible_revocations=possible_revocations,  # ablation: lenient holds P too\n",
             (_KL + "ladder-possible-revocation-consent-read",),
             exact_pinned=True, together=g),
        _lit("s6-rotation-cross-class-unchecked", "verifier.py", "s6.f1a",
             "S6/F1a: the governing classes of a rotation's two keys are not compared with "
             "actor.type, so a cross-class rotation is valid",
             "        if view.deferred_signer_error is None:\n"
             "            for key in (view.key_rotation.old_key, view.key_rotation.new_key):\n",
             "        if False:  # ablation: no cross-class check\n"
             "            for key in (view.key_rotation.old_key, view.key_rotation.new_key):\n",
             (_KL + "rotation-cross-class-invalid",),
             exact_pinned=True),
        _lit("s6-signer-constrained-compared", "verifier.py", "s6.f1b",
             "S6/F1b: the additional signers of a signer-constrained kind are compared with "
             "actor.type by §5.1",
             "                and envelope.kind not in kinds.SIGNER_CONSTRAINED_KINDS\n",
             "                and True  # ablation: every kind compared\n",
             (_KL + "signer-constrained-cosigners-not-compared",
              _KL + "signer-constrained-organization-grant-human-cosigner"),
             exact_pinned=True),
        _lit("s6-old-public-key-null-absent", "keys.py", "s6.neighbour",
             "S6/N: a null old_public_key is read as an absent member (the S5 Python reading)",
             "    if \"old_public_key\" in body:\n",
             "    if body.get(\"old_public_key\") is not None:  # ablation\n",
             (_KL + "rotation-old-public-key-null",),
             exact_pinned=True),
        _lit("s6-keyset-inverted-window-accepted", "keys.py", "s6.f2",
             "S6/F2: a declaration whose valid_from is after its valid_until passes its own "
             "checks, so an inverted keyset window governs (E_KEY_EXPIRED)",
             "        if timestamp_sort_key(valid_from) > timestamp_sort_key(valid_until):\n"
             "            raise WeaveError(\"E_KEY_VALIDITY\", \"valid_from is after valid_until\")\n",
             "        if False:  # ablation: inverted windows accepted\n"
             "            raise WeaveError(\"E_KEY_VALIDITY\", \"valid_from is after valid_until\")\n",
             (_KL + "keyset-inverted-window-key-unknown",
              # The inverted windows of container declarations, which the same rule
              # makes invalid (E_KEY_VALIDITY) instead.
              _KL + "declared-validity-inverted",
              _KL + "window-inverted-declaration-takes-part",
              _C + "manifest-signer-outside-every-window"),
             exact_pinned=True),
        _lit("s6-rungs-by-context-free-checks", "verifier.py", "s6.f4",
             "S6/F4: a revocation record is a rung of the §9.5 order only when its "
             "effective_at is a TS literal not after its recorded_at, instead of by its kind",
             "    return isinstance(value, dict) and value.get(\"kind\") == kinds.KIND_REVOKED\n",
             "    if not (isinstance(value, dict) and value.get(\"kind\") == kinds.KIND_REVOKED):\n"
             "        return False\n"
             "    body = value.get(\"body\") if isinstance(value.get(\"body\"), dict) else {}\n"
             "    try:  # ablation: rungs placed by the context-free checks\n"
             "        return timestamp_sort_key(body.get(\"effective_at\")) <= timestamp_sort_key(value.get(\"recorded_at\"))\n"
             "    except (ValueError, TypeError):\n"
             "        return False\n",
             (_KL + "ladder-rung-by-kind-effective-after-recorded",
              _KL + "ladder-rung-by-kind-schema-invalid"),
             exact_pinned=True),
    )


def _build_v101_catalogue() -> None:
    """v1.0.1 (decision 2026-12-09 #13): a kind claim on a reference resolved to ``erased``.

    The entry gives the reference verifier back its 1.0.0 reading: the claim compared
    with the placeholder kind ``weave.erased`` (§6.3, "Exception — references resolved
    to `erased`", says it is not checked). That reading fails the referencing record
    after a pass found it valid, so the guards of the fixed point are off and the
    vectors, not the assertion, decide the mutant. The Rust side (``context.rs``
    ``kind_claim_mismatch``) was reverse-verified by hand once at the same call site;
    its standing coverage is the vectors below in the Rust vector run. Since FIX1 the
    same check also reads the member claims of step (10), so the erased data subject
    of ``erasure/consent-data-subject-kind-claim-to-erased`` turns red as well.
    """
    _add(
        _lit("v101-erased-kind-claim-checked", "refs.py", "v101.erased-kind-claim",
             "v1.0.1: a kind claim on a reference resolved to erased is compared with "
             "weave.erased (the 1.0.0 reading)",
             "    if resolution.state in (MISSING, UNVERIFIABLE, ERASED):\n"
             "        return False\n"
             "    assert resolution.target is not None\n"
             "    target_kind = resolution.target.kind\n",
             "    if resolution.state in (MISSING, UNVERIFIABLE):\n"
             "        return False\n"
             "    assert resolution.target is not None\n"
             "    target_kind = resolution.target.kind\n"
             "    if resolution.state == ERASED:  # ablation: erased claims checked\n"
             "        target_kind = \"weave.erased\"\n",
             ("erasure/consent-data-subject-kind-claim-to-erased",
              "erasure/erased-and-live-in-keyset-claim-original-kind",
              "erasure/erased-and-live-in-keyset-claim-other-kind",
              "erasure/erased-not-in-keyset-claim-other-kind",
              "erasure/ref-kind-claim-to-erased-original-kind",
              "erasure/ref-kind-claim-to-erased-other-kind",
              # v1.0.2: the live record also in the container (E_ERASE_CONTRADICTION);
              # the reference resolves to erased and claims weave.grant.
              "erasure/contradiction-ref-claim-other-kind"),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
    )


def _build_v101_fix1_catalogue() -> None:
    """v1.0.1 FIX1 (decision 2026-12-09 #20): the other kind claims of §6.3.

    Each entry breaks a call site of the fix in the Python reference verifier and is
    pinned exactly by the vectors that state the rule. The Rust verifier is not
    mutated by this catalogue: each of its fixes was reverse-verified by hand once at
    the same call site, and its standing coverage is the same vectors in the Rust
    vector run.
    """
    _member_vectors = {
        "actor-grant": ("grant/actor-grant-kind-claim-mismatch",
                        _KL + "negative-read-kind-claim-actor-grant-undecided"),
        "basis": ("erasure/basis-kind-claim-mismatch",
                  _KL + "negative-read-kind-claim-basis-undecided"),
        "evidence": ("grant/evidence-kind-claim-mismatch",
                     _KL + "negative-read-kind-claim-evidence-undecided"),
        "data-subject": ("container/consent-data-subject-kind-claim-mismatch",
                         _KL + "negative-read-kind-claim-data-subject-undecided"),
    }
    _add(
        # A: labels.consent resolved to erased.
        _lit("v101f-consent-erased-kind-checked", "labels.py", "v101f.consent-erased",
             "v1.0.1 FIX1 (A): a labels.consent reference resolved to erased is "
             "E_REF_KIND_MISMATCH (the 1.0.0 reading)",
             "        # function cannot report the placeholder's kind as a non-consent kind.\n"
             "        return [\"N_CONSENT_UNRESOLVED\"], False\n",
             "        # function cannot report the placeholder's kind as a non-consent kind.\n"
             "        raise WeaveError(\"E_REF_KIND_MISMATCH\", \"ablation: erased consent\")\n",
             ("erasure/consent-to-erased-consent-signed-source",
              "erasure/consent-to-erased-consent-with-revocation",
              "erasure/consent-to-erased-note-unsigned-source",
              # v1.0.2: labels.consent erased in the container and live in the keyset
              # resolves to erased as well (Q34).
              "erasure/erased-and-live-in-keyset-consent-claim-other-kind",
              "erasure/erased-and-live-in-keyset-consent-withdrawn"),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-consent-erased-falls-through", "labels.py", "v101f.consent-erased",
             "v1.0.1 FIX1 (A): no early return for a labels.consent reference resolved "
             "to erased",
             "    if resolution.state == refs.ERASED:\n"
             "        # v1.0.1: a placeholder",
             "    if False:  # ablation: erased consent falls through\n"
             "        # v1.0.1: a placeholder",
             equivalent_reason=(
                 "negative_target answers None for a placeholder, so an erased consent "
                 "reference that falls through reaches the same N_CONSENT_UNRESOLVED "
                 "return; the early return states the rule (decision 2026-12-09 #20 ①: "
                 "return before negative_target) and keeps the target's kind unread")),
        # B: the placeholder's attestation claim, a container check.
        _lit("v101f-attestation-claim-unchecked", "container.py", "v101f.attestation-claim",
             "v1.0.1 FIX1 (B): the kind claim of a placeholder's attestation is not "
             "checked (the 1.0.0 reading)",
             "        if claim is not None and claim != kinds.KIND_ERASURE:\n"
             "            found.add(\"E_REF_KIND_MISMATCH\")\n",
             "        if claim is not None and claim != kinds.KIND_ERASURE:\n"
             "            pass  # ablation: attestation claim unchecked\n",
             ("erasure/attestation-kind-claim-mismatch",),
             exact_pinned=True),
        # mid-2: the call site, each member, and the negative read.
        _lit("v101f-member-claims-unchecked", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): the kind claims of actor.grant, basis, evidence and "
             "data_subject are not checked (the call site of step (10))",
             "    for reference in _claimed_member_references(envelope):\n",
             "    for reference in ():  # ablation: member claims unchecked\n",
             tuple(sorted(vector for pair in _member_vectors.values() for vector in pair)),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-member-claim-actor-grant", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): the actor.grant claim is not checked",
             "        members.append(envelope.actor_grant)\n",
             "        pass  # ablation: actor.grant claim unchecked\n",
             tuple(sorted(_member_vectors["actor-grant"])),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-member-claim-basis", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): the claim of an erasure's basis is not checked",
             "        value = body.get(\"basis\")\n",
             "        value = None  # ablation: basis claim unchecked\n",
             tuple(sorted(_member_vectors["basis"])),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-member-claim-evidence", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): the claim of a grant's evidence is not checked",
             "        value = body.get(\"grant\", {}).get(\"evidence\")\n",
             "        value = None  # ablation: evidence claim unchecked\n",
             tuple(sorted(_member_vectors["evidence"])),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-member-claim-data-subject", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): the claim of a consent's data_subject is not checked",
             "        value = body.get(\"data_subject\")\n",
             "        value = None  # ablation: data_subject claim unchecked\n",
             tuple(sorted(_member_vectors["data-subject"])),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        _lit("v101f-member-claims-direct-compare", "verifier.py", "v101f.member-claims",
             "v1.0.1 FIX1 (mid-2): a member claim compared with the target's kind "
             "directly, not through the negative read kind_claim_contradicts",
             "        member_claim = context.kind_claim_contradicts(reference, context.resolve(reference))\n",
             "        _resolved = context.resolve(reference)  # ablation: direct comparison\n"
             "        member_claim = (\n"
             "            CERTAIN\n"
             "            if _resolved.target is not None\n"
             "            and not _resolved.target.is_placeholder\n"
             "            and _resolved.target.kind != reference.kind\n"
             "            else None\n"
             "        )\n",
             tuple(sorted(pair[1] for pair in _member_vectors.values())),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
        # mid-3: the kind-name grammar (the Python verifier already required the dot).
        _lit("v101f-kind-name-without-dot", "kinds.py", "v101f.kind-name-dot",
             "v1.0.1 FIX1 (mid-3): a '-' counts as the project separator of a kind name "
             "(the 1.0.0 Rust reading)",
             "    if \".\" not in value:\n",
             "    if \".\" not in value and \"-\" not in value:  # ablation: dash separator\n",
             ("erasure/attestation-kind-without-dot", "stage/kind-without-dot"),
             exact_pinned=True),
    )


def _build_v102_catalogue() -> None:
    """v1.0.2 (decisions 2026-12-12 #16 and 2026-12-13 #1).

    The absent-claim guard of the v1.0.1 FIX1 attestation check (B): a placeholder
    whose attestation reference carries no ``kind`` member makes no claim, so there is
    nothing to contradict (§6.1, §6.3). Pinned exactly by its own control vector.

    The resolution order of decision 2026-12-13 #1 (Q34): a reference whose target is
    erased in the container and live in the keyset resolves to ``erased`` (the
    ``weave.erased`` purpose, §10.1, §10.6). Restoring the 1.0.1 order (a valid live
    copy first) trips the §5.3 monotonicity assertion on most of its vectors, so the
    assertions are off for the mutant and the vectors decide it. Pinned exactly by the
    ``erased-and-live-in-keyset-*`` vectors (the two ``-rung-*`` ones among them: a
    rung's keyset copy is valid before the placeholder is judged, so 1.0.1 reported a
    verdict there instead of stopping) and by ``contradiction-ref-claim-other-kind``
    (the live record in the container as well). The controls without the keyset copy
    are not affected by the order; ``erased-not-in-keyset-claim-other-kind`` is pinned
    by ``v101-erased-kind-claim-checked``.

    The Rust verifier is not mutated by this catalogue; each of its changes was
    reverse-verified by hand at the same site, and its standing coverage is the same
    vectors in the Rust vector run.
    """
    _add(
        _lit("v102-attestation-absent-claim-checked", "container.py", "v101f.attestation-claim",
             "v1.0.2: an absent kind claim on a placeholder's attestation is reported as "
             "E_REF_KIND_MISMATCH (the absent-claim guard removed)",
             "        if claim is not None and claim != kinds.KIND_ERASURE:\n",
             "        if claim != kinds.KIND_ERASURE:  # ablation: absent claim checked\n",
             ("erasure/attestation-kind-claim-absent",),
             exact_pinned=True),
        _lit("v102-resolve-live-copy-first", "refs.py", "v102.erased-before-found",
             "v1.0.2: a valid live copy of a record is tried before its erased "
             "placeholder (the 1.0.1 order), so a reference whose target the keyset "
             "carries resolves to found",
             "    for candidate in placeholder_exact:\n"
             "        if candidate.verdict == _TARGET_ERASED:\n"
             "            return Resolution(ERASED, candidate)\n"
             "    for candidate in live_exact:\n"
             "        if candidate.verdict == _TARGET_VALID:\n"
             "            return Resolution(FOUND, candidate)\n",
             "    for candidate in live_exact:  # ablation: live copy first\n"
             "        if candidate.verdict == _TARGET_VALID:\n"
             "            return Resolution(FOUND, candidate)\n"
             "    for candidate in placeholder_exact:\n"
             "        if candidate.verdict == _TARGET_ERASED:\n"
             "            return Resolution(ERASED, candidate)\n",
             tuple("erasure/erased-and-live-in-keyset-" + name for name in (
                 "actor-grant", "claim-original-kind", "claim-other-kind",
                 "claim-weave-erased", "consent-claim-other-kind", "consent-revocation",
                 "consent-withdrawn", "no-claim", "propagation-unchecked",
                 "rung-actor-grant", "rung-claim-weave-erased"))
             + ("erasure/contradiction-ref-claim-other-kind",),
             exact_pinned=True, together=_S5F3_GUARDS_OFF),
    )


_build_s2_catalogue()
_build_s3_catalogue()
_build_s3_fix1_catalogue()
_build_s3_fix2_catalogue()
_build_s4_catalogue()
_build_s5_catalogue()
_build_s5_fix1_catalogue()
_build_s5_fix3_catalogue()
_build_s5_fix4_catalogue()
_build_s6_catalogue()
_build_v101_catalogue()
_build_v101_fix1_catalogue()
_build_v102_catalogue()


def _build_v11_catalogue() -> None:
    """Version 1.1 of the specification text (decisions 2026-12-28 #17, 2026-12-29 #1).

    The rules that version 1.1 changes (§5.3, §9.4, §9.5, §11.5), each put back to its
    version 1.0 form while version 1.1 is in force, and version 1.0 made unavailable.
    Every case that version 1.1 judges differently is in the corpus twice (§14.10): the
    ``-v1-1`` twins notice the first four, the cases pinned to 1.0 notice the last.

    The Rust verifier is not mutated by this catalogue; its standing coverage is the
    same vectors in the Rust vector run.
    """
    _add(
        _lit("v11-receipt-rescues-compromised-key", "container.py", "v11.no-rescue",
             "version 1.1: a receipt rescues a signature by a compromised key (the "
             "version 1.0 rule of §9.4 under version 1.1)",
             "        if not (compromise_rescue and rules.version_1_0()):\n",
             "        if not compromise_rescue:  # ablation: rescue under version 1.1\n",
             ("key-lifecycle/compromise-rescued-by-timestamp-v1-1",
              "key-lifecycle/s01-signature-made-after-receipt-v1-1",
              "key-lifecycle/s01-content-signed-after-receipt-v1-1",
              "key-lifecycle/s01-keyset-declaration-after-compromise-v1-1")),
        _lit("v11-revocations-ordered-by-claimed-time", "verifier.py", "v11.no-order",
             "version 1.1: revocations are ordered by the (recorded_at, digest) they "
             "claim (the version 1.0 ladder of §9.5 under version 1.1)",
             "    strict_order = STRICT_REVOCATIONS.get() or not rules.version_1_0()\n",
             "    strict_order = STRICT_REVOCATIONS.get()  # ablation: the 1.0 ladder\n",
             ("key-lifecycle/s19-backdated-revocation-of-revoker-v1-1",
              "key-lifecycle/s19-backdated-self-retirement-v1-1",
              "key-lifecycle/mutual-revocation-order-a-v1-1",
              "key-lifecycle/mutual-revocation-order-b-v1-1")),
        _lit("v11-previous-compromise-at-claimed-time", "container.py", "v11.previous",
             "version 1.1: a key-compromise revocation breaks the previous link only at "
             "or after the claimed created_at (the version 1.0 rule of §11.5)",
             "                    compromise_at_recorded_time=rules.version_1_0(),\n",
             "                    compromise_at_recorded_time=True,  # ablation: claimed time\n",
             ("container/previous-signed-by-compromised-key-claiming-earlier-time-v1-1",
              "container/previous-signing-key-compromised-after-previous-v1-1"),
             exact_pinned=True),
        _lit("v11-rotation-material-for-classless-key", "verifier.py", "v11.rotation-material",
             "version 1.1: rotation material verifies any signature of a key with no "
             "governing class (the version 1.0 rule of §5.3, S-20)",
             '        and context.governing_class(key, "") is None\n',
             "        and False  # ablation: rotation material for a classless key\n",
             ("key-lifecycle/s20-rotation-between-undeclared-keys-acts-as-human-v1-1",
              "key-lifecycle/s20-agent-rotates-to-key-acting-as-human-v1-1",
              "key-lifecycle/rotated-material-tofu-v1-1")),
        _lit("v11-zip-descriptor-width", "zipread.py", "v11.zip.z1-width",
             "version 1.1: a data descriptor always has sizes of 4 octets (§11.9 Z1)",
             "wide=settled and entry.has_zip64_sizes",
             "wide=False",
             ("container/zip-settled-descriptor-wide-central-sizes-zip64",)),
        _lit("v11-zip-descriptor-local-sentinel", "zipread.py", "v11.zip.z1-local",
             "version 1.1: a ZIP64 sentinel in the local size fields of an entry with a data descriptor (Z1)",
             "            if entry.has_data_descriptor and (compressed_size or uncompressed_size):\n",
             "            if False:  # ablation: sentinel accepted\n",
             ("container/zip-settled-descriptor-local-sizes-zip64-sentinel",)),
        _lit("v11-zip-strong-encryption", "zipread.py", "v11.zip.z2",
             "version 1.1: accept the strong-encryption flag (Z2)",
             "    if settled and entry.flags & FLAG_STRONG_ENCRYPTION:\n",
             "    if False:  # ablation: strong encryption accepted\n",
             ("container/zip-settled-strong-encryption-flag",)),
        _lit("v11-zip-complete-extra", "zipread.py", "v11.zip.z4",
             "version 1.1: do not require complete extra fields (Z4)",
             "def _require_complete_extra(extra: bytes) -> None:\n",
             "def _require_complete_extra(extra: bytes) -> None:\n    return  # ablation: Z4\n",
             ("container/zip-settled-central-extra-overrun",
              "container/zip-settled-local-extra-overrun")),
        _lit("v11-zip64-end-versions", "zipread.py", "v11.zip.z5",
             "version 1.1: test the version fields of the ZIP64 end record (Z5)",
             "    if not settled and ((version_made & 0xFF) > 63 or version_needed > 63):\n",
             "    if (version_made & 0xFF) > 63 or version_needed > 63:  # ablation: Z5\n",
             ("container/zip-settled-zip64-end-version-needed-64",)),
        _lit("v11-zip-gap-after-directory", "zipread.py", "v11.zip.z6",
             "version 1.1: octets between the central directory and the end record (Z6)",
             "    if settled:  # Z6\n",
             "    if False:  # ablation: Z6\n",
             ("container/zip-settled-gap-after-central-directory",
              "container/zip-settled-gap-after-central-directory-zip64")),
        _lit("v11-zip-empty-archive", "zipread.py", "v11.zip.z7",
             "version 1.1: an archive without entries is unreadable (Z7)",
             "    if not (settled and end_record.count_total == 0):  # Z7\n",
             "    if True:  # ablation: Z7\n",
             ("container/zip-settled-empty-archive-zip64",)),
        _lit("v11-zip-deflate-no-octets", "zipread.py", "v11.zip.z9",
             "version 1.1: no octets are taken for an empty deflate stream (Z9)",
             "    if settled and entry.method == METHOD_DEFLATED and entry.compressed_size == 0:  # Z9\n",
             "    if False:  # ablation: Z9\n",
             ("container/zip-settled-deflated-member-without-octets",)),
        _lit("v11-zip-name-code-page", "zipread.py", "v11.zip.names",
             "version 1.1: read an unflagged entry name through CP437",
             '            return raw_name.decode("latin-1")\n',
             '            return raw_name.decode("cp437")  # ablation\n',
             ("container/zip-settled-name-octet-equal-to-flagged-text",
              "container/zip-settled-name-octet-not-a-code-page")),
        _lit("round2-base64url-length", "encoding.py", "round2.base64url",
             "accept a base64url text of length 1 modulo 4 (§2.6)",
             "    if len(value) % 4 == 1:\n",
             "    if False:  # ablation: impossible length accepted\n",
             ("sig/unknown-alg-value-impossible-length",)),
        _lit("round2-idempotency-key", "envelope.py", "round2.idempotency",
             "apply the id grammar to idempotency_key (§4.2 has no rule on edge spaces)",
             "grammar.is_valid_idempotency_key(value[",
             "grammar.is_valid_id(value[",
             ("actor/agent-idempotency-leading-space",)),
        _lit("round2-licence-white-space", "grammar.py", "round2.licence",
             "separate licence tokens by a no-break space (§8.7)",
             'LICENCE_WHITE_SPACE = " \\t\\n\\r"',
             'LICENCE_WHITE_SPACE = " \\t\\n\\r\\xa0"',
             ("labels/licence-no-break-space",)),
        _lit("v11-version-1-0-unavailable", "rules.py", "v11.version-1-0",
             "version 1.0 cannot be applied: every verification uses the rules of 1.1",
             "    return SPEC_VERSION.get() == SPEC_VERSION_1_0\n",
             "    return False  # ablation: version 1.0 unavailable\n",
             ("key-lifecycle/compromise-rescued-by-timestamp",
              "key-lifecycle/s19-backdated-revocation-of-revoker",
              "container/previous-signed-by-compromised-key-claiming-earlier-time")),
    )


_build_v11_catalogue()


# ----------------------------------------------------------------------------- runner


def fail(message: str):
    print("anti_verification: %s" % message, file=sys.stderr)
    raise SystemExit(2)


def pinned_by_problems(selected: list[Mutation], suite: Path) -> list[str]:
    """W10/L2: every ``pinned_by`` is a tuple of vector ids that exist in the suite."""
    index_path = suite / "index.json"
    known: set[str] = set()
    if index_path.is_file():
        index = json.loads(index_path.read_text(encoding="utf-8"))
        rows = index.get("cases", index) if isinstance(index, dict) else index
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                known.add(row["id"])
    problems: list[str] = []
    for item in selected:
        if not isinstance(item.pinned_by, tuple):
            problems.append(
                "%s: pinned_by is a %s, not a tuple of vector ids"
                % (item.id, type(item.pinned_by).__name__)
            )
            continue
        for case_id in item.pinned_by:
            if case_id not in known:
                problems.append("%s: pinned_by names an unknown vector %r" % (item.id, case_id))
        if not item.pinned_by and not item.equivalent_reason:
            problems.append("%s: no pinned_by vector and no documented equivalent reason" % item.id)
    return problems


def check_baseline(suite: Path) -> dict:
    """Gate 2 must be green before ablation means anything.

    The baseline imports the package of this repository (``verifiers/python``),
    the one the mutants are copied from, not whatever copy the interpreter has
    installed (review A low 5 of S6).
    """
    argv = [PYTHON, "-m", "hyphaweave_verify.cli", "--test-hooks", "vectors", str(suite)]
    package_root = REPO / "verifiers" / "python"
    env = mutant_env(package_root)
    imported = Path(imported_file(env)).resolve()
    if package_root.resolve() not in imported.parents:
        fail("baseline imports %s, not the package under %s" % (imported, package_root))
    proc = subprocess.run(argv, capture_output=True, text=True, cwd=str(REPO), env=env)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        fail("baseline vector run produced no JSON (rc=%d): %s" % (proc.returncode, proc.stderr[-800:]))
    if proc.returncode != 0 or report.get("verdict") != "valid":
        fail(
            "baseline vector suite is not green (rc=%d, verdict=%r); gate 3 requires gate 2 first"
            % (proc.returncode, report.get("verdict"))
        )
    return report


def copy_package(destination: Path) -> Path:
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    target = destination / "hyphaweave_verify"
    shutil.copytree(
        PACKAGE_DIR,
        target,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    return target


def apply_patch(
    package_copy: Path,
    module: str,
    anchor: str,
    replacement: str,
    *,
    occurrences: int = 1,
    replace_all: bool = False,
    label: str = "mutation",
) -> Path:
    source_path = package_copy / module
    if not source_path.is_file():
        raise RuntimeError("module %r missing from the package copy" % module)
    text = source_path.read_text(encoding="utf-8")
    matches = list(re.finditer(anchor, text, re.MULTILINE))
    if len(matches) != occurrences:
        raise RuntimeError(
            "stale catalogue: anchor regex for %s matches %d site(s) in %s, expected %d"
            % (label, len(matches), module, occurrences)
        )
    if replace_all:
        mutated = re.sub(anchor, replacement, text, flags=re.MULTILINE)
    else:
        mutated = re.sub(anchor, replacement, text, count=1, flags=re.MULTILINE)
    if mutated == text:
        raise RuntimeError("%s did not change the source" % label)
    source_path.write_text(mutated, encoding="utf-8")
    return source_path


def apply_mutation(mutation: Mutation, package_copy: Path) -> Path:
    path = apply_patch(
        package_copy,
        mutation.module,
        mutation.anchor,
        mutation.replacement,
        occurrences=mutation.occurrences,
        replace_all=mutation.replace_all,
        label="mutation %s" % mutation.id,
    )
    for index, (module, anchor, replacement) in enumerate(mutation.together):
        apply_patch(
            package_copy,
            module,
            anchor,
            replacement,
            label="%s together-patch %d" % (mutation.id, index),
        )
    return path


def mutant_env(mutant_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("WEAVE_VERIFY_SKIP_CHECKS", None)
    env["PYTHONHASHSEED"] = "0"
    previous = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(mutant_dir) if not previous else str(mutant_dir) + os.pathsep + previous
    return env


def imported_file(env: dict[str, str]) -> str:
    proc = subprocess.run(
        [PYTHON, "-c", "import hyphaweave_verify; print(hyphaweave_verify.__file__)"],
        capture_output=True,
        text=True,
        cwd=str(REPO),
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError("mutant package import probe failed: %s" % proc.stderr[-500:])
    return proc.stdout.strip()


#: Wall-clock limit of one mutant's vector run, in seconds (S5-FIX2, review A low 4). An
#: ablation can make a fixed point loop for ever; such a mutant's process group is
#: killed so one mutant never hangs the gate. S5-FIX3 (review A low 1, review B low 6):
#: a timeout is not evidence that the vectors pin the check (a mutant that is only
#: slower would count), so it is reported as ``timeout`` and fails the gate.
MUTATION_TIMEOUT = 1800


def _run_mutant_vectors(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess | None:
    """Run a mutant's vector suite; ``None`` when it outlives :data:`MUTATION_TIMEOUT`."""
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(REPO),
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=MUTATION_TIMEOUT)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        return None
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def run_mutation(mutation: Mutation, suite: Path) -> MutationResult:
    mutant_dir = MUTANT_ROOT / mutation.id
    try:
        package_copy = copy_package(mutant_dir)
        apply_mutation(mutation, package_copy)
        env = mutant_env(mutant_dir)
        resolved = imported_file(env)
        if not str(mutant_dir.resolve()) in resolved:
            raise RuntimeError(
                "mutant package was not imported: __file__=%r expected under %r"
                % (resolved, str(mutant_dir))
            )
        argv = [PYTHON, "-m", "hyphaweave_verify.cli", "--test-hooks", "vectors", str(suite)]
        completed = _run_mutant_vectors(argv, env)
        if completed is None:
            return MutationResult(
                mutation,
                "timeout",
                detail="timeout: no report within %d s (not evidence)" % MUTATION_TIMEOUT,
                imported_file=resolved,
            )
        proc = completed
        report = None
        if proc.stdout.strip():
            try:
                report = json.loads(proc.stdout)
            except json.JSONDecodeError:
                report = None
        mismatched = 0
        mismatch_ids: list[str] = []
        all_mismatch_ids: list[str] = []
        if report is not None:
            for case in report.get("cases") or []:
                if not case.get("ok"):
                    mismatched += 1
                    all_mismatch_ids.append(str(case.get("id")))
                    if len(mismatch_ids) < 5:
                        mismatch_ids.append(str(case.get("id")))
        # V2d: no gate counts a crash as a rejection or a kill. A mutation that
        # aborts without a report, exits outside {0,1,2,3}, or writes a traceback
        # is a catalogue error (gate failure), not a "killed by crash" mutation.
        traceback_on_stderr = "Traceback" in proc.stderr
        if report is None or traceback_on_stderr or proc.returncode not in (0, 1, 2, 3):
            return MutationResult(
                mutation,
                "error",
                detail="mutant crashed/aborted instead of reporting: rc=%d%s"
                % (
                    proc.returncode,
                    " (traceback on stderr)" if traceback_on_stderr else "",
                ),
                imported_file=resolved,
                exit_code=proc.returncode,
            )
        killed = proc.returncode != 0 or report.get("verdict") != "valid"
        if killed and mutation.exact_pinned and set(all_mismatch_ids) != set(mutation.pinned_by):
            # S3-FIX1 (review A low-2): the red vectors must be exactly pinned_by.
            return MutationResult(
                mutation,
                "error",
                detail="red vectors differ from pinned_by: not pinned %s, pinned but green %s"
                % (
                    sorted(set(all_mismatch_ids) - set(mutation.pinned_by)),
                    sorted(set(mutation.pinned_by) - set(all_mismatch_ids)),
                ),
                imported_file=resolved,
                exit_code=proc.returncode,
                report_verdict=(report or {}).get("verdict"),
                mismatched_cases=mismatched,
                mismatched_case_ids=tuple(mismatch_ids),
            )
        if killed:
            detail = "vectors no longer match (rc=%d, %d mismatched case(s))" % (
                proc.returncode,
                mismatched,
            )
            return MutationResult(
                mutation,
                "killed",
                detail=detail,
                imported_file=resolved,
                exit_code=proc.returncode,
                report_verdict=(report or {}).get("verdict"),
                mismatched_cases=mismatched,
                mismatched_case_ids=tuple(mismatch_ids),
                kill_kind="mismatch",
            )
        if mutation.co_mutations:
            combined = _run_combined(mutation, suite)
            if combined is not None:
                return combined
        return MutationResult(
            mutation,
            "survivor",
            detail="all vectors still valid; this check is not pinned by any vector",
            imported_file=resolved,
            exit_code=proc.returncode,
            report_verdict=(report or {}).get("verdict"),
            mismatched_cases=0,
        )
    except RuntimeError as error:
        return MutationResult(mutation, "error", detail=str(error))
    finally:
        # Keep the mutant only on failure/mismatch for debugging; successful runs are
        # cleaned up immediately so a full sweep stays small.
        pass


def _run_combined(mutation: Mutation, suite: Path) -> MutationResult | None:
    """Disable this site plus its co-sites; return a ``redundant`` result when vectors go red."""
    combined_dir = MUTANT_ROOT / (mutation.id + "__combined")
    try:
        package_copy = copy_package(combined_dir)
        apply_mutation(mutation, package_copy)
        for index, (module, anchor, replacement) in enumerate(mutation.co_mutations):
            apply_patch(
                package_copy,
                module,
                anchor,
                replacement,
                label="%s co-site %d" % (mutation.id, index),
            )
        env = mutant_env(combined_dir)
        resolved = imported_file(env)
        argv = [PYTHON, "-m", "hyphaweave_verify.cli", "--test-hooks", "vectors", str(suite)]
        completed = _run_mutant_vectors(argv, env)
        if completed is None:
            return MutationResult(
                mutation,
                "timeout",
                detail="the site and its co-sites disabled together: timeout, no report "
                "within %d s (not evidence)" % MUTATION_TIMEOUT,
                imported_file=resolved,
            )
        proc = completed
        report = None
        if proc.stdout.strip():
            try:
                report = json.loads(proc.stdout)
            except json.JSONDecodeError:
                report = None
        if report is None or "Traceback" in proc.stderr or proc.returncode not in (0, 1, 2, 3):
            # V2d: a crash in the combined mutant is a catalogue error, not a
            # documented-redundant result.
            raise RuntimeError("combined mutant crashed/aborted: rc=%d" % proc.returncode)
        if proc.returncode != 0 or report.get("verdict") != "valid":
            mismatched = 0
            mismatch_ids: list[str] = []
            if report is not None:
                for case in report.get("cases") or []:
                    if not case.get("ok"):
                        mismatched += 1
                        if len(mismatch_ids) < 5:
                            mismatch_ids.append(str(case.get("id")))
            return MutationResult(
                mutation,
                "redundant",
                detail=(
                    "single-site removal is invisible because the same semantic is enforced "
                    "at %d co-site(s); disabling the site AND the co-sites makes the vectors "
                    "red (%d mismatched case(s)), so the semantic is pinned"
                    % (len(mutation.co_mutations), mismatched)
                ),
                imported_file=resolved,
                exit_code=proc.returncode,
                report_verdict=(report or {}).get("verdict"),
                mismatched_cases=mismatched,
                mismatched_case_ids=tuple(mismatch_ids),
            )
        return None
    except RuntimeError:
        return None


def pytest_on_survivor(result: MutationResult) -> str:
    mutant_dir = MUTANT_ROOT / result.mutation.id
    env = mutant_env(mutant_dir)
    proc = subprocess.run(
        [PYTHON, "-m", "pytest", "verifiers/python/tests", "-q"],
        capture_output=True,
        text=True,
        cwd=str(REPO),
        env=env,
    )
    return "no" if proc.returncode == 0 else "yes"


# -------------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    global MUTATION_TIMEOUT
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--list", action="store_true", help="list the mutation catalogue and exit")
    parser.add_argument("--json", metavar="PATH", default=str(REPORT_PATH))
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    parser.add_argument("--only", default="", help="comma separated mutation ids")
    parser.add_argument("--suite", default=str(DEFAULT_SUITE))
    parser.add_argument("--self-test", action="store_true", help="validate anchors without running")
    parser.add_argument("--pytest-survivors", action="store_true", help="run pytest on survivors")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep mutant directories on success")
    parser.add_argument(
        "--timeout",
        type=int,
        default=MUTATION_TIMEOUT,
        help="seconds one mutant's vector run may take before it is killed "
        "(a timeout is not evidence: it fails the gate)",
    )
    args = parser.parse_args(argv)
    MUTATION_TIMEOUT = args.timeout

    if not PACKAGE_DIR.is_dir():
        fail("verifier package not found at %s" % PACKAGE_DIR)
    suite = Path(args.suite)
    if not suite.is_dir():
        fail("vector suite directory not found: %s" % suite)
    selected = [item for item in CATALOGUE if not args.only or item.id in set(args.only.split(","))]
    if not selected:
        fail("no mutations selected (catalogue size %d)" % len(CATALOGUE))

    if args.list:
        for item in selected:
            print("%-38s %-18s %-14s %s" % (item.id, item.module, item.check, item.description))
        return 0

    pin_problems = pinned_by_problems(selected, suite)
    if args.self_test:
        problems: list[str] = list(pin_problems)
        for item in selected:
            path = PACKAGE_DIR / item.module
            if not path.is_file():
                problems.append("%s: module %s missing" % (item.id, item.module))
                continue
            text = path.read_text(encoding="utf-8")
            count = len(re.findall(item.anchor, text, re.MULTILINE))
            if count != item.occurrences:
                problems.append(
                    "%s: anchor occurs %d time(s) in %s, expected %d"
                    % (item.id, count, item.module, item.occurrences)
                )
            for index, (module, anchor, _replacement) in enumerate(item.together):
                other = PACKAGE_DIR / module
                if not other.is_file():
                    problems.append("%s: together-patch %d module %s missing" % (item.id, index, module))
                    continue
                count = len(re.findall(anchor, other.read_text(encoding="utf-8"), re.MULTILINE))
                if count != 1:
                    problems.append(
                        "%s: together-patch %d anchor occurs %d time(s) in %s, expected 1"
                        % (item.id, index, count, module)
                    )
        for problem in problems:
            print("STALE: %s" % problem)
        print(
            "catalogue: %d mutation(s), %d stale anchor or pinned_by problem(s)"
            % (len(selected), len(problems))
        )
        return 0 if not problems else 1
    if pin_problems:
        # W10/L2: a pinned_by entry must be a tuple of real vector ids; a
        # string (a missing comma) or a stale id is a catalogue error.
        for problem in pin_problems:
            print("CATALOGUE ERROR: %s" % problem, file=sys.stderr)
        fail("%d pinned_by problem(s) in the mutation catalogue" % len(pin_problems))

    print("anti_verification: baseline vector run ...")
    baseline = check_baseline(suite)
    summary = baseline.get("summary") or {}
    print(
        "anti_verification: baseline green (%d cases, verdict=%s)"
        % (summary.get("case_count", len(baseline.get("cases") or [])), baseline.get("verdict"))
    )
    MUTANT_ROOT.mkdir(parents=True, exist_ok=True)
    for item in selected:
        if (MUTANT_ROOT / item.id).exists():
            shutil.rmtree(MUTANT_ROOT / item.id)
    results: list[MutationResult] = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {
            pool.submit(run_mutation, item, suite): item for item in selected
        }
        for future in futures:
            result = future.result()
            results.append(result)
            if args.verbose:
                print(
                    "  %-38s %-8s %s"
                    % (result.mutation.id, result.status, result.detail)
                )
    results.sort(key=lambda item: item.mutation.id)
    if args.pytest_survivors:
        for result in results:
            if result.status == "survivor":
                result.pytest_caught = pytest_on_survivor(result)
    survivors = [item for item in results if item.status == "survivor"]
    redundant = [item for item in results if item.status == "redundant"]
    unpinned = [item for item in survivors if not item.mutation.equivalent_reason]
    equivalents = [item for item in survivors if item.mutation.equivalent_reason]
    errors = [item for item in results if item.status == "error"]
    timeouts = [item for item in results if item.status == "timeout"]
    killed = [item for item in results if item.status == "killed"]

    if not args.keep:
        for item in results:
            if item.status == "killed":
                shutil.rmtree(MUTANT_ROOT / item.mutation.id, ignore_errors=True)

    report = {
        "gate": "3a-source-ablation",
        "ok": not unpinned and not errors and not timeouts,
        "catalogue_size": len(selected),
        "killed": len(killed),
        "killed_by_mismatch": len([item for item in killed if item.kill_kind == "mismatch"]),
        "timeouts": len(timeouts),  # S5-FIX3: not evidence, never counted as killed
        "timeout_seconds": MUTATION_TIMEOUT,
        "killed_by_crash": 0,  # V2d: a crash is a catalogue error, never a kill
        "survivors": len(survivors),
        "unpinned_survivors": len(unpinned),
        "documented_redundant": len(redundant),
        "equivalent_mutants": len(equivalents),
        "errors": len(errors),
        "mutations": [
            {
                "id": item.mutation.id,
                "module": item.mutation.module,
                "check": item.mutation.check,
                "description": item.mutation.description,
                "pinned_by": list(item.mutation.pinned_by),
                "review_a_survivor": item.mutation.review_a_survivor,
                "equivalent_reason": item.mutation.equivalent_reason,
                "co_mutations": len(item.mutation.co_mutations),
                "together": len(item.mutation.together),
                "exact_pinned": item.mutation.exact_pinned,
                "status": item.status,
                "detail": item.detail,
                "imported_file": item.imported_file,
                "exit_code": item.exit_code,
                "report_verdict": item.report_verdict,
                "mismatched_cases": item.mismatched_cases,
                "mismatched_case_ids": list(item.mismatched_case_ids),
                "kill_kind": item.kill_kind,
                "pytest_caught": item.pytest_caught,
            }
            for item in results
        ],
    }
    report_path = Path(args.json)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print()
    print(
        "source ablation: %d mutations, %d killed by mismatch (crashes are catalogue errors), "
        "%d timeouts of %d s (not evidence), %d survivors (%d unpinned, %d documented "
        "equivalent), %d documented redundant, %d catalogue errors"
        % (
            len(selected), len(killed), len(timeouts), MUTATION_TIMEOUT,
            len(survivors), len(unpinned), len(equivalents), len(redundant), len(errors),
        )
    )
    for item in timeouts:
        print("  TIMEOUT (not evidence) %s: %s" % (item.mutation.id, item.detail))
    for item in errors:
        print("  CATALOGUE ERROR %s: %s" % (item.mutation.id, item.detail))
    for item in equivalents:
        print("  EQUIVALENT (documented): %s :: %s" % (item.mutation.id, item.mutation.equivalent_reason))
    for item in redundant:
        print("  REDUNDANT (documented): %s :: %s" % (item.mutation.id, item.detail))
    if unpinned:
        print("SURVIVORS (checks not pinned by any vector):")
        for item in unpinned:
            survivor_tag = " [review-a survivor]" if item.mutation.review_a_survivor else ""
            pytest_tag = " pytest_caught=%s" % item.pytest_caught if args.pytest_survivors else ""
            print("  %s%s%s :: %s" % (item.mutation.id, survivor_tag, pytest_tag, item.mutation.description))
        print("RESULT: FAIL")
        return 1
    if errors:
        print("RESULT: FAIL (stale mutation catalogue)")
        return 1
    if timeouts:
        print("RESULT: FAIL (timeouts are not evidence)")
        return 1
    try:
        shown_path = report_path.resolve().relative_to(REPO.resolve())
    except ValueError:
        shown_path = report_path
    print("summary written to %s" % shown_path)
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
