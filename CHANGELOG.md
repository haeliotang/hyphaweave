<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Changelog

All notable changes to this repository are recorded here, newest first.

Links and paths in the sections about version 1 point to where files were at that time; most are now in `archive/v1/`.

## v2.0.0: `weave-record/2` is the only format; version 1 is retired (NOT YET RELEASED)

Decision 2026-12-29 #4. This takes the place of 1.1.0, which was never released.

**Breaking.** Both verifiers accept only `weave-record/2` and refuse version 1 files. There is no conversion: a version 1 container
can be sealed in a version 2 record, or its content signed again. The verifiers of releases 1.0.0 to 1.0.2 accept forgeries
([S-01](security/advisories/S-01-advisory-DRAFT.md), [S-19](security/advisories/S-19-advisory-DRAFT.md),
[S-20](security/advisories/S-20-advisory-DRAFT.md)); do not use them.

This ends the promise of version 1.0 that a verifier never abandons an old version.

### Added

- Version 2.0 of the format: `spec/weave-record-2.md`, `spec/error-codes-2.md`, `schemas/v2/` and 662 test cases. It has signatures of ML-DSA-65 with
  Ed25519, identities with rotation and hash-based recovery, SHA-384, a local trust policy, and timestamps that cover signatures.
- Timestamp authorities may sign with SLH-DSA-SHA2-192s (RFC 9814, RFC 9909), with the new quantum status `hash-based` for evidence, so that new
  evidence need not rest on RSA or ECDSA if ML-DSA fails (specification, Appendix B, item 14). No public authority offers this as far as we know.
  Every listed receipt counts 10 units of verification work.
- `archive/v1/inherited.json`: what the version 1 cases say about the rules that version 2 takes over (516 entries), run by the tests of both
  verifiers.
- A byte-flip gate over all valid version 2 cases, and 105 more single-check removals for the code that both versions shared.

### Changed

- Command line: `record` and `container` with the required `--policy` and the optional `--context`; `--help` and `--version`.
- Text, schemas, test cases and documents of version 1 are in `archive/v1/`; its frozen set is unchanged.

### Removed

- The version 1 code of both verifiers and its tools; commit `9c5e2d8` is the last one that has them. With them went the commands and options
  `vectors`, `--keys`, `--tsa-trust`, `--previous`, `--spec-version`, `--strict-revocations`, `--no-compromise-rescue`, `--json` and
  `--test-hooks`.

The design, the code and the reviews were made by AI agents. There was no independent audit.

## v1.1.0: version 1.1 of the `weave-record/1` text (S-01, S-19, S-20 closed by default), fixes from the second review, draft of version 2 — 2026-12-29 — NEVER RELEASED, replaced by 2.0.0

Decisions 2026-12-28 #17 and 2026-12-29 #1 to #3 (and 2026-12-28 #7 for what was prepared as 1.0.3, which was never
released; this release takes its place). A release of both reference verifiers and of **version 1.1 of the
specification text**. The format identifier `weave-record/1`, the error-code registry (revision 9) and
`report_version` (`"1"`) do not change. Version 1.0 of the text stays defined, both verifiers still apply it
with `--spec-version 1.0`, and the frozen set `vectors/frozen/v1.0/` is unchanged and is the set of version 1.0.

**Verdicts change by default.** Three findings about version 1.0, all rated high, are published with this
release: [S-01](security/advisories/S-01-advisory-DRAFT.md) (a timestamp receipt covers the manifest digest and
not the signatures, so §9.4 can rescue a signature made after a key was compromised),
[S-19](security/advisories/S-19-advisory-DRAFT.md) (§9.5 orders revocations by the time they claim, so a stolen
key can disable the revocation that names it) and [S-20](security/advisories/S-20-advisory-DRAFT.md) (a key that
only a rotation record names can sign as any class, and two undeclared keys with one rotation record pass a
supplied keyset). All three follow from the text of version 1.0. Version 1.1 changes four rules:

- §9.4: no receipt rescues a signature by a key with a valid `key-compromise` revocation (`E_KEY_COMPROMISED`).
- §9.5: every key revocation is judged in the key state without revocations and every valid one takes effect.
- §11.5: such a revocation breaks the link to a `--previous` manifest the key signed, whatever time it claims.
- §5.3: the material a rotation record lists verifies only the new key's signature on that rotation record; a
  key that no declaration names is an undeclared key everywhere else (`E_KEY_UNKNOWN`).

It also settles points of the zip structure that version 1.0 leaves open and that the two verifiers read
differently (§11.9, the rules Z1 to Z7 and Z9 of the version 2 draft): the width of the sizes in a data descriptor,
the strong-encryption flag, disk numbers, incomplete extra fields, the version fields of the ZIP64 end record,
octets between the central directory and the end record, an archive without entries, and the exact form of a
deflate stream. An unflagged entry name is read as one character per octet. Archives from the usual tools are not
affected.

Version 1.1 refuses records that version 1.0 accepts and that may be honest: signatures made before a
compromise, and records signed by a rotated key whose declaration was never published (remedy: publish the
declaration). It also lets revocations take effect that version 1.0 refuses. Read the three advisories before
moving. The findings and the review of this release were made by AI review; that is not an independent audit.
`security/reviews/2026-12-28-second-round.md` lists what that review found, what was fixed and what is open.

### Added

- **Draft `weave-record/2` (0.2, not adopted, not frozen).** Specification, schemas, error codes, 637
  test cases with external known-answer tests, and support in both verifiers behind `--policy`: hybrid
  signatures (ML-DSA-65 with Ed25519, RFC 10073), hash-based recovery (SLH-DSA-SHA2-192s), SHA-384,
  identities with an event log, local algorithm policy, timestamps that cover signatures. See
  `docs/adr/0001-cryptographic-agility-and-weave-record-2.md` and `security/`.
- Cryptographic inventory and secret scan (`tools/crypto_inventory.py`, `tools/check_secrets.py`).
- `--spec-version <1.0|1.1>` on the `record`, `container` and `vectors` commands of both verifiers, default
  `1.1`, and as a token in a vector case's `args`. A report made under version 1.1 has the member
  `"spec_version": "1.1"`; under version 1.0 the member is absent and the report is byte-identical to that of
  1.0.2 apart from `verifier.version`. The library entry points default to version 1.1 as well.
- `--no-compromise-rescue` (container command) and `--strict-revocations` (record and container commands): under
  `--spec-version 1.0` they apply the §9.4 and §9.5 rules of version 1.1 one at a time, and the report names
  them in `strict_options`; under version 1.1 they change nothing and are not named.
- 84 main vectors (974 → 1058). The 41 cases that version 1.1 judges differently keep their expectation and
  carry `--spec-version 1.0` in `args`; each has a twin `<name>-v1-1` with the conclusion of version 1.1. Eight
  attacks are in the corpus as pairs (`key-lifecycle/s01-*`, `s19-*`, `s20-*`,
  `container/previous-signed-by-compromised-key-*`). The others pin the zip rules (`container/zip-settled-*`) and the fixes below.
- `tools/security_demos.py` builds the attacks of S-01, S-19 and S-20 from the public test keys and checks, for
  any version 1 verifier, that each is refused under version 1.1 and accepted under version 1.0. CI runs it on
  both.
- Draft `weave-record/2`, Appendix B, points 10 to 13, from a review, with proposed rules in both verifiers: a
  recovery from a compromise states a cutoff for each key; a grant revocation has a `cause`; the withdrawal of a
  consent that is not at hand is `E_CONSENT_UNDECIDED`; a deactivation signed with the recovery key is final. Point 14
  (timestamp algorithms after a break of ML-DSA) is open.

### Changed

- Under `--spec-version 1.0` no rule changes and no existing vector expectation changes. One behaviour outside
  the vectors changes with the newer `cryptography`: the Python verifier refuses a timestamp
  signer's EC key that declares unused bits, which it accepted before; the Rust verifier still accepts it.
- New runtime dependency of the Python verifier: `pycryptodome` 4.8.0 (SLH-DSA).
- CI: hash-checked Python installs, `--locked` Cargo commands, actions pinned to commits, advisory scans for
  Python and Rust, a Rust 1.88 build, and the slowest gates in jobs of their own.
- `tools/anti_verification.py`: four anchors follow the functions that version 2 now shares; the mutations and
  the vectors that must notice them are the same. CI checks the anchors before the slow run.
- Rust gates of version 1 (`tests/gates.rs`): the byte-flip gate for records has the exemption
  `sig/proposed-empty-sigs` that `vectors/GATE-3-EXCEPTIONS.md` lists, and the ablation gate counts a code as
  killed, and lists it apart, when the verifier stops at an assertion of its fixed point without a verdict;
  each such code must also be pinned by a probe in `tests/probes.rs`, and five are. Both gates failed before.
  CI now runs the three gates in a job of their own.
- `docs/positioning.md` is adopted (version 1.0 of that document, non-normative): its status, milestone,
  licensing, risk and open-question text now matches version 1.0 of the format.

- Both verifier packages are version **1.1.0**, and `verifier.version` in the reports is `1.1.0`; a dependency
  or a test that pins `1.0.2` must move. A consumer that needs the verdicts of 1.0.2 passes `--spec-version 1.0`.
  The frozen set must be run with `--spec-version 1.0`. The example report in specification §14.6 still shows `1.0.0`.

### Fixed

- Rust verifier, erasure (§10.3 rule 1): a `weave.erased` placeholder that named, as its attestation, the
  erasure record of **another** record was reported `erased` when that other record's own placeholder was also
  present. It is `E_ERASE_DIGEST_MISMATCH`, as the Python verifier already said. Both verifiers now also refuse
  a second placeholder that carries the erased digest under another identity. Found by the second review round.
- Python verifier, timestamp receipts: a receipt whose DER was nested deeper than 64 levels was refused
  (`E_TS_SCHEMA`), a limit the specification does not have; the Rust verifier accepted it. The scan no longer
  recurses and has no depth limit.
- Python verifier, base64url (§2.6): a value whose length is 1 modulo 4 (for example the five characters
  `AAAAA` as the `value` of an unknown-algorithm signature) was accepted; no octet string encodes to such a
  length. It is `E_ENV_SIGS` there, as in the Rust verifier.
- Python verifier: a special file or a link below `readable/` in a container directory no longer stops the
  verifier or changes its verdict (§11.8); the file `readable` at the root of a zip counts towards the limits.
- Python verifier: white space between licence tokens is space, tab, line feed and carriage return only (§8.7); a
  no-break space is refused. An `idempotency_key` may begin or end with a space, and a hint may contain U+001C to
  U+001F, as the text and the Rust verifier say.
- Rust verifier: two entries of `refs` are duplicates only if their whole values are equal; it treated an absent
  and an empty `hints` as the same.
- Python verifier: the millisecond value of a revocation's `effective_at` is exact. It was computed through a
  float and was one millisecond too small for about one value in a hundred, which moved the §9.4 bound
  `genTime + accuracy < T` by that millisecond; and a revocation effective in the year 0000 (allowed by §2.8)
  stopped the verifier without a report. No vector changes; the Rust verifier was right.

### Security

- **S-01, S-19 and S-20** (all high; see the advisories and `security/CRYPTO-AUDIT.md`) are closed by the default of
  this release. With `--spec-version 1.0` the verifiers accept the same attacks as 1.0.2.
- `cryptography` 46.0.5 -> 51.0.1 (published advisories; no affected feature is known to be used here).
  From version 49 on it has no wheel for macOS on x86_64.
- Lockfile only (`verifiers/rust/Cargo.lock`): `ecdsa` 0.17.0 -> 0.17.1 (RUSTSEC-2026-0675, P-521 prehash nonce reuse) and `serde` / `serde_core` / `serde_derive` 1.0.229 (yanked) -> 1.0.230. No source change.

## v1.0.2: references to a record both erased and live in the keyset (§10.1, Q34), and the absent attestation claim — 2026-12-13

Decisions 2026-12-12 #16 and 2026-12-13 #1. A fix of both reference verifiers. The
specification text (`weave-record/1` version 1.0, its appendices and kind pages), the
error-code registry, `report_version` (`"1"`) and the frozen set `vectors/frozen/v1.0/` do
not change; the reading the fix follows is recorded as Q34 in `docs/open-questions.md`. No
expectation of the 959 main vectors of 1.0.1 or of the 202 frozen vectors changes.

### Fixed

- **A reference whose target is erased in the container and live in the keyset (§10.1,
  Q34).** The verification context includes the records of the `--keys` keyset ("Other
  keyset records participate in the verification context like container records",
  §14.1), so it can hold both the `weave.erased` placeholder of a record (in the
  container) and the record itself (in the keyset). A reference with that record digest
  then meets both the `found` and the `erased` row of the §6.3 table. Both verifiers
  tried a valid live record first and resolved such a reference to `found`. The
  specification resolves it to `erased`, without condition: the purpose of
  `spec/kinds/weave.erased.md` ("every reference to the erased record resolves to the
  state `erased` instead of `missing` or `found`"; kind pages are normative, §7.7),
  §10.1 ("References to the erased record resolve to `erased` when the placeholder's
  `digest` member equals the reference's digest"), §10.4 item 2 ("all existing
  references still resolve to `erased`") and §10.6 ("references resolve to
  `erased`"). Neither §6.3 nor §14.1 orders the two rows, and the specification has no
  general rule that a special case wins; the kind page's "instead of `found`" is the
  sentence that does. Both resolvers (Python `resolve_reference` in `refs.py`, Rust
  `Ctx::resolve` in `context.rs`) now take a matching placeholder judged `erased`
  before a valid live record. The §5.3 monotonicity assertion ("a pass lost a positive
  fact") is unchanged.
- **Why there was no report.** The placeholder's verdict is structural and settled in
  the first pass of the §5.3 fixed point; the keyset copy can become valid only in a
  later pass. Read `found`-first, such a reference was `erased` in the early passes and
  `found` afterwards, and a check made only against a valid (`found`) target — a `kind`
  claim (§6.3), the input labels of a `derived_from` reference (§8.4), a `labels.consent`
  claim or withdrawal (§8.6) — could then fail a record that an earlier pass had found
  valid. Both verifiers stopped on that: the Python verifier with an internal assertion
  (exit 1, no report), the Rust verifier with a panic (exit 101), both "a pass lost a
  positive fact". This broke §5.3 step 5 ("No pass takes a negative read from the pass
  before"): whether the negative read was made at all depended on the pass before. Read
  `erased`-first, the state of such a reference does not change once the placeholder is
  judged. One exception had a report: when the erased record is a `weave.key.revoked`,
  a rung of the §9.5 ladder held fixed in each computation, its keyset copy is valid
  when the placeholder is judged, so 1.0.1 did not stop: it resolved the reference to
  `found` and reported a verdict (see *For adopters*).
- **The same order when the container also holds the live record.** A container that
  holds a record live next to its own placeholder is invalid (`E_ERASE_CONTRADICTION`,
  §10.3 rule 3), but its records are still judged one by one, and a reference into it
  meets both rows as well. The resolvers apply the same order there. The specification
  has no sentence for a reference into such a container; the vector
  `erasure/contradiction-ref-claim-other-kind` pins current behaviour. On that input
  1.0.1 stopped in the same way (no report).
- **The absent kind claim of a placeholder's `attestation` (decision 2026-12-12 #16).**
  No change of behaviour: the v1.0.1 container check of the attestation claim already
  skipped a reference without a `kind` member (§6.1: the member is optional; §6.3: only
  "a present `kind`" can contradict). No vector pinned that; one does now.
- **Since when.** The Python verifier tried the live record first from its first version
  (3f5dd9f); the Rust verifier from S5-FIX3 (e578e20), which ported the Python
  resolution, and in which both verifiers gained the monotonicity assertions; before
  e578e20 the Rust verifier took the first matching candidate in the order of the
  context, which no released version contains. No vector held a record that is erased in
  the container and live in the keyset (a scan of every case that names a keyset found
  none), so the gate-3 comparison did not see it.

### Vectors

- 15 main vectors (959 → 974, erasure 47 → 62; generated by
  `tools/gen_vectors_extra.py`). No existing case changes. Each of the thirteen
  `erased-*-keyset-*` cases carries its own keyset (`--keys keyset`): the committed
  keyset, plus the erased record where the name says `live-in-keyset`.
  - `erasure/attestation-kind-claim-absent` (valid: no claim, nothing to contradict).
  - `refs[]` kind claims: `erasure/erased-and-live-in-keyset-claim-weave-erased` and
    `-claim-other-kind` (valid, state `erased`; 1.0.1 produced no report), the controls
    `-claim-original-kind` and `-no-claim` (valid, state `erased`; 1.0.1: `found`) and
    `erasure/erased-not-in-keyset-claim-other-kind` (valid, `erased`; unchanged).
  - `erasure/erased-and-live-in-keyset-propagation-unchecked`: a public note derived from
    an erased internal note (valid with `N_LABEL_PROPAGATION_UNCHECKED`; 1.0.1 produced no
    report).
  - `labels.consent`: `erasure/erased-and-live-in-keyset-consent-claim-other-kind` and
    `-consent-withdrawn` (valid with `N_CONSENT_UNRESOLVED`; 1.0.1 produced no report).
  - Positive reads through such a reference: `erasure/erased-and-live-in-keyset-actor-grant`
    (unverifiable, `E_GRANT_UNRESOLVED`; 1.0.1: valid) and
    `erasure/erased-and-live-in-keyset-consent-revocation` (invalid,
    `E_CONSENT_REVOKE_REF`; 1.0.1: valid), with the control
    `erasure/erased-not-in-keyset-actor-grant` (unverifiable, `E_GRANT_UNRESOLVED`;
    unchanged).
  - The erased record a `weave.key.revoked`, a rung of the §9.5 ladder:
    `erasure/erased-and-live-in-keyset-rung-claim-weave-erased` (valid, state `erased`;
    1.0.1: invalid `E_REF_KIND_MISMATCH`) and
    `erasure/erased-and-live-in-keyset-rung-actor-grant` (an `actor.grant` naming the
    revocation: unverifiable `E_GRANT_UNRESOLVED`; 1.0.1: invalid `E_GRANT_GRANTER`).
  - The live record in the container too: `erasure/contradiction-ref-claim-other-kind`
    (invalid `E_ERASE_CONTRADICTION` as before, the referencing note valid with state
    `erased`; pins current behaviour, see *Fixed*; 1.0.1 produced no report). It uses the
    shared keyset (`--keys @keyset`).
- **Ablation catalogue** (`tools/anti_verification.py`, 434 mutations), `exact_pinned`
  entries: `v102-attestation-absent-claim-checked` (the absent-claim guard removed: the
  absent-claim vector); `v102-resolve-live-copy-first` (the 1.0.1 order restored in
  `refs.py`, with the fixed-point guards off: exactly the eleven
  `erasure/erased-and-live-in-keyset-*` vectors, the two `-rung-*` ones included, and
  `erasure/contradiction-ref-claim-other-kind`). `v101-erased-kind-claim-checked` now
  also pins
  `erasure/erased-and-live-in-keyset-claim-original-kind`, `-claim-other-kind`,
  `erasure/erased-not-in-keyset-claim-other-kind` and
  `erasure/contradiction-ref-claim-other-kind` (claims other than `weave.erased` on an
  `erased` reference). `v101f-consent-erased-kind-checked` now also pins
  `erasure/erased-and-live-in-keyset-consent-claim-other-kind` and `-consent-withdrawn`
  (a `labels.consent` reference resolved to `erased`). `s5-keyset-without-world-revocations`
  and `s5fix1-keyset-judged-apart` now run with the fixed-point guards off: the keyset
  judged apart and held fixed has its live copy valid before the container's placeholder
  is judged, so on `erasure/erased-and-live-in-keyset-actor-grant` and
  `-consent-revocation` a referencing record lost a positive fact and the mutant stopped
  on the assertion with no report; their pinned sets are unchanged. The catalogue
  mutates the Python verifier only. The Rust change and the existing absent-claim guard
  were reverse-verified by hand at the same sites; the standing coverage of the Rust
  side is the vectors above in the Rust vector run.

### For adopters

The direction of each change, for an input whose context holds a record both as a
placeholder and live (in the keyset, or also in the container, `E_ERASE_CONTRADICTION`;
no other input changes):

- **No report → a report.** Inputs on which 1.0.1 stopped ("a pass lost a positive fact")
  now have a verdict: a record whose `kind` claim, `derived_from` input labels or
  `labels.consent` reference was checked against the live copy is now judged against
  the placeholder, so the claim is not checked, the propagation is unchecked
  (`N_LABEL_PROPAGATION_UNCHECKED`) and the consent unresolved (`N_CONSENT_UNRESOLVED`).
- **Same verdict, different report.** Where 1.0.1 reported such a reference as `found`
  and nothing else read the target, the reference is now `erased`; a `derived_from`
  reference of that kind adds `N_LABEL_PROPAGATION_UNCHECKED`, a `labels.consent`
  reference `N_CONSENT_UNRESOLVED` (neither notice changes a verdict by itself).
- **Different verdict.** A check that needs a valid target no longer finds one:
  - a record authorised through such a grant (`actor.grant`, §5.4) loses that
    authorisation: valid → `unverifiable` `E_GRANT_UNRESOLVED`, as when the keyset does
    not carry the grant (pinned); an erasure whose `basis` names such a grant (§10.2)
    loses it in the same way (not pinned);
  - a `weave.consent.revoked` whose `revokes` names such a record: valid → `invalid`
    `E_CONSENT_REVOKE_REF` (pinned); a grant revocation, `E_GRANT_REVOKE_REF`, by the
    same rule (not pinned);
  - conversely, a check that failed only against the live copy (a contradicting `kind`
    claim, `E_REF_KIND_MISMATCH`; a label downgrade, `E_LABEL_DOWNGRADE`; a withdrawn
    consent, `E_CONSENT_REVOKED`) is no longer made, so where 1.0.1 reported such a
    failure instead of stopping, the record is judged without it. This happens when the
    erased record is a `weave.key.revoked` carried by the keyset: a contradicting `kind`
    claim, invalid `E_REF_KIND_MISMATCH` → valid
    (`erasure/erased-and-live-in-keyset-rung-claim-weave-erased`), and an `actor.grant`
    naming the revocation, invalid `E_GRANT_GRANTER` → `unverifiable`
    `E_GRANT_UNRESOLVED` (`erasure/erased-and-live-in-keyset-rung-actor-grant`); the
    label downgrade and the withdrawn consent are not pinned on such an input.
  None of the 959 main vectors of 1.0.1 and none of the 202 frozen vectors flips: both
  verifiers pass all of them with unchanged expectations.
- Both verifier packages are version **1.0.2**, and `verifier.version` in the reports is
  `1.0.2`; a dependency or a test that pins `1.0.1` must move. The example report in
  specification §14.6 still shows `1.0.0`, as the specification text does not change.
- The main corpus grows from 959 to 974 cases (erasure 47 → 62); a test that pins a count
  of main vectors must be updated.

## v1.0.1: kind claims on references (§6.3) and kind names without a dot (§7.1) — 2026-12-09

Decisions 2026-12-09 #13 and #20 (revision FIX1). A fix of both reference verifiers. The
specification text (`weave-record/1` version 1.0, its appendices and kind pages), the
error-code registry, `report_version` (`"1"`) and the frozen set `vectors/frozen/v1.0/` do
not change; one rule below (the placeholder's `attestation` claim) is placed where the
specification does not say and is decided by principle. No expectation of the 939 main
vectors of 1.0.0 or of the 202 frozen vectors changes.

### Fixed

- **A `kind` claim on a reference resolved to `erased` (§6.3).** Both verifiers compared
  such a claim with the placeholder's kind `weave.erased`, so a `refs[]` entry that named
  the erased record's original kind — as the specification recommends — made the
  referencing record `invalid` with `E_REF_KIND_MISMATCH`. The specification says the
  opposite: §6.3 "Exception — references resolved to `erased`", the `E_REF_KIND_MISMATCH`
  row of `spec/error-codes.md` ("A reference resolved to `erased` is not kind-checked"),
  rule 7 of `spec/kinds/weave.erased.md` and Q32 in `docs/open-questions.md`; no text of
  the specification, its appendices or this changelog supported the verifiers. The
  check `kind_claim_mismatch` (Python `refs.py`, Rust `context.rs`) now finds no
  contradiction for a reference in state `erased`, whatever kind the claim names; a claim
  on a live target is checked as before.
- **A `labels.consent` reference resolved to `erased` (§8.6).** Both verifiers reported
  `E_REF_KIND_MISMATCH` for it whatever it claimed. The basis is the same registry row
  ("A reference resolved to `erased` is not kind-checked") and §5.3 step 5, by which the
  consent checks are made only when the target is valid; the enumeration in §6.3
  ("This covers `refs[]` entries and the `weave.erasure.body.erased` reference") lists
  examples and does not exclude `labels.consent`. Neither the cited consent nor its
  withdrawal can be established, so the record now carries `N_CONSENT_UNRESOLVED` and its
  verdict does not change (§8.6: an unresolvable consent reference "does not by itself
  change the record verdict"). No new code. A `weave.consent.revoked` whose `revokes`
  resolves to `erased` is still `E_CONSENT_REVOKE_REF` (and a grant revocation
  `E_GRANT_REVOKE_REF`), as the specification words it.
- **The kind claim of a placeholder's `attestation` reference — decided by principle.**
  §6.3 checks "references to live records — including the placeholder's `attestation`
  reference, which targets a live `weave.erasure` record" for kind contradiction, but no
  text says where the error is reported, and a placeholder's verdict is `erased`, never
  `invalid` for this (`spec/kinds/weave.erased.md`, Appendix D). Neither verifier
  checked the claim. Both now report a claim other than `weave.erasure` on an attestation
  that resolves to its erasure record as the container error `E_REF_KIND_MISMATCH`, at the
  container stage of the other §10.3 erasure rules (§14.5 container step), after the
  record verdicts are settled: a structural comparison that reads no record's validity.
  The placeholder stays `erased` and the erasure record valid. The writing library makes
  the same check when it builds a container and refuses such a placeholder.
- **The kind claims of the other reference members (§6.3).** "A present `kind` that
  contradicts the resolved target's kind is `E_REF_KIND_MISMATCH`" is said of every
  reference object, but the verifiers checked only `refs[]`, `labels.consent` and the
  revocations' `revokes`. They now check, at record step (10) and in the same way as a
  `refs[]` claim, the claims on `actor.grant` (§4.2), on the `basis` of a `weave.erasure`,
  on the `evidence` of a `weave.grant` and on the `data_subject` of a
  `weave.consent.granted`: a claim that contradicts a valid target is
  `E_REF_KIND_MISMATCH`; a target only possibly valid makes it `E_DEPENDENCY_UNDECIDED`
  (S5-FIX3/N); a target resolved to `erased` is not checked. Their other rules do not
  change: §5.4 and §10.2 read the grant's kind, not the claim, and `evidence` (§5.5.1: "audit
  evidence; not machine-checked for authorisation"; §5.6; the kind page's "not
  machine-checked" is read the same way, since the reference object's structure is
  checked already) and `data_subject` are otherwise not interpreted.
- **Kind names without a dot (§7.1).** "A kind without a dot is syntactically invalid (a
  kind name must have a project segment)". The Rust verifier accepted a `-` as the
  project separator, so `example-note` was a kind name to it wherever a kind name is
  read (an envelope `kind`, a reference's `kind` claim, an entry of a grant's `kinds`, a
  manifest entry's `kind`); the Python verifier required the dot. The Rust
  `is_kind_name` now requires it as well.
- **Since when.** The Python verifier compared the `refs[]` claim with `weave.erased`, and
  reported a `labels.consent` reference resolved to `erased` as `E_REF_KIND_MISMATCH`,
  from its first version (3f5dd9f). The Rust verifier checked kind claims on `found`
  targets only and read an `erased` consent reference as `N_CONSENT_UNRESOLVED` until
  S5-FIX3 (e578e20), which ported the Python functions and with them both readings. The
  other members' claims were never checked by either verifier. The kind-name grammar
  diverged from the first Rust version (bd1b6be, the H1 skeleton), which took any
  separator as the project separator, while the Python verifier required the dot from
  3f5dd9f. No vector had any of these inputs, so the gate-3 comparison did not see them.
- **What 1.0.0 reported.** On an input in which the referencing record is already valid
  in the first pass of the fixed point (typically a signed record), both 1.0.0 verifiers
  reported it `invalid` with `E_REF_KIND_MISMATCH`, for a `refs[]` claim and for a
  `labels.consent` reference alike. When it becomes valid only later (for instance a
  record with no signature, of an unregistered kind, inside a sealed container), it was
  valid while the placeholder was not yet judged and the check failed it afterwards, so
  neither 1.0.0 verifier produced a report: the Python verifier stopped on an internal
  assertion (exit 1, no report) and the Rust verifier panicked (exit 101), both with "a
  pass lost a positive fact". 1.0.1 reports such a record valid.

### Vectors

- 20 main vectors (939 → 959; generated, the erasure, grant, key-lifecycle and container
  ones by `tools/gen_vectors_extra.py`, the stage one by `tools/gen_vectors.py`). No
  existing case changes.
  - `refs[]` claims on `erased`: `erasure/ref-kind-claim-to-erased-original-kind`,
    `erasure/ref-kind-claim-to-erased-other-kind` and `erasure/ref-kind-claim-weave-erased`
    (valid, the claim not checked), the control
    `erasure/ref-kind-claim-to-live-record-mismatch` (invalid, `E_REF_KIND_MISMATCH`) and
    `erasure/derived-from-erased-propagation-unchecked` (valid,
    `N_LABEL_PROPAGATION_UNCHECKED`: an erased input is not read for label propagation).
  - `labels.consent` on `erased`: `erasure/consent-to-erased-consent-signed-source` and
    `erasure/consent-to-erased-note-unsigned-source` (valid with `N_CONSENT_UNRESOLVED`),
    and `erasure/consent-to-erased-consent-with-revocation` (the revocation invalid
    `E_CONSENT_REVOKE_REF`, the citing note valid with `N_CONSENT_UNRESOLVED`).
  - The attestation claim: `erasure/attestation-kind-claim-mismatch` (container error
    `E_REF_KIND_MISMATCH`, placeholder `erased`).
  - The other members: `grant/actor-grant-kind-claim-mismatch`,
    `erasure/basis-kind-claim-mismatch`, `grant/evidence-kind-claim-mismatch` and
    `container/consent-data-subject-kind-claim-mismatch` (invalid,
    `E_REF_KIND_MISMATCH`); `key-lifecycle/negative-read-kind-claim-actor-grant-undecided`,
    `-basis-undecided`, `-evidence-undecided` and `-data-subject-undecided` (the claim's
    target only possibly valid: `E_DEPENDENCY_UNDECIDED`); and
    `erasure/consent-data-subject-kind-claim-to-erased` (valid: not checked on `erased`).
  - Kind names without a dot: `stage/kind-without-dot` (envelope kind `example-note`,
    `E_ENV_KIND_SYNTAX`) and `erasure/attestation-kind-without-dot` (an attestation claiming
    `weave-erasure`: the placeholder malformed, `E_KIND_BODY_SCHEMA`, and the erasure
    without placeholder, `E_ERASE_DIGEST_MISMATCH`).
- **Ablation catalogue** (`tools/anti_verification.py`, 432 mutations), `exact_pinned`
  entries: `v101-erased-kind-claim-checked` gives `refs.py` back the 1.0.0
  comparison (with the fixed-point guards off) and must turn exactly
  `erasure/ref-kind-claim-to-erased-original-kind`, `-other-kind` and
  `erasure/consent-data-subject-kind-claim-to-erased` red (the claim `weave.erased`
  passed in 1.0.0 too); `v101f-consent-erased-kind-checked` (the three consent vectors);
  `v101f-attestation-claim-unchecked` (the attestation vector);
  `v101f-member-claims-unchecked` (the call site: the eight member vectors) and one
  entry per member, `v101f-member-claim-actor-grant`, `-basis`, `-evidence` and
  `-data-subject` (its two vectors each); `v101f-member-claims-direct-compare` (the
  claim compared with the target's kind instead of the negative read: the four
  `-undecided` vectors); and `v101f-kind-name-without-dot` (the two kind-name vectors).
  `s5fix3-ref-kind-possible-mismatch` now pins the four `-undecided` vectors as well
  (they hold the `refs[]` claim it breaks). `v101f-consent-erased-falls-through` is a documented equivalent mutant: without the
  early return an erased consent reference reaches the same `N_CONSENT_UNRESOLVED`. The
  catalogue mutates the Python verifier only. Each fix was reverse-verified by hand once
  on the Rust verifier as well, at its call site; the standing coverage of the Rust side
  is the vectors above in the Rust vector run.

### For adopters

- Judged less strictly than 1.0.0: a reference resolved to `erased` with a `kind` claim
  other than `weave.erased` (in `refs[]`) or with or without a claim (`labels.consent`). 1.0.0
  reported the referencing record `invalid` with `E_REF_KIND_MISMATCH`, or produced no
  report (above); 1.0.1 reports it valid unless another check fails (`labels.consent`:
  with `N_CONSENT_UNRESOLVED`).
- Judged more strictly than 1.0.0 (an input that was valid becomes invalid):
  - a placeholder whose `attestation` claims a kind other than `weave.erasure`: the
    container is now invalid (`E_REF_KIND_MISMATCH`, container error; the placeholder
    stays `erased`);
  - a record whose `actor.grant`, erasure `basis`, grant `evidence` or consent
    `data_subject` claims a kind its valid target does not have: the record is now
    `invalid` (`E_REF_KIND_MISMATCH`), or `unverifiable` (`E_DEPENDENCY_UNDECIDED`) when
    the target is only possibly valid, and through such a grant, a record whose
    authorisation rests on it (§5.4, §10.2);
  - Rust verifier only: a kind name with a `-` and no dot (an envelope `kind`, the
    `kind` claim of a reference, an entry of a grant's `kinds`, a manifest entry's
    `kind`) is now rejected as malformed (for an envelope `kind`, `E_ENV_KIND_SYNTAX`),
    as the Python verifier already did.
  None of the 939 main vectors of 1.0.0 and none of the 202 frozen vectors flips: both
  verifiers pass all of them with unchanged expectations. The writing library never
  writes a placeholder whose `attestation` names a kind other than `weave.erasure`, and
  refuses a container that has one.
- Both verifier packages are version **1.0.1**, and `verifier.version` in the reports is
  `1.0.1`; a dependency or a test that pins `1.0.0` must move. The example report in
  specification §14.6 still shows `1.0.0`, as the specification text does not change.
- The main corpus grows from 939 to 959 cases (stage 18 → 19, erasure 35 → 47, grant
  74 → 76, key-lifecycle 204 → 208, container 223 → 224); a test that pins a count of
  main vectors must be updated.

## v1.0.0: `weave-record/1` version 1.0 — 2026-12-06

Decisions 2026-12-05 #2 (version 1.0 is declared after the J1 and J2 acceptance round
trips; not published on PyPI), 2026-12-06 #1 (the seven PROVISIONAL items settled as
recommended, the rulings open to reversal ratified, the container context settled, the
candidate frozen set made final) and 2026-12-06 #2 (the plan of this round). The V1 round
adds no error code and is folded into registry revision 9 (§0.3); `report_version` stays
`"1"`. No expectation of the 897 existing main vectors or of the 202 frozen vectors
changes; 37 main vectors change only their informative `notes` (the words that invited a
reversal are gone), and 42 main vectors are added (939 main vectors).

### Status

- `weave-record/1` is at **version 1.0 (stable)**: J1 passed on 2026-11-25 and J2 on
  2026-12-05, and the reference Python verifier and the independent Rust verifier report
  byte-identical results on every vector (the gate-3 allow list stays empty).
- The candidate regression set `vectors/frozen/v0.1-candidate/` is renamed
  `vectors/frozen/v1.0/` and is **frozen** (V1/F): its 202 cases are byte-identical to the
  candidate; only the `FROZEN.md` header (status, formal freeze date 2026-12-06) and its
  line in `SHA256SUMS` change.
- Both verifier packages are version **1.0.0** (the Python classifier is
  "Production/Stable"); the container report of the Python verifier now takes its
  `verifier.version` from the package version. Both are installed from this repository.

### Wire-visible changes and settled rules (Appendix A.2, V1/P)

- **P6, renewal chain (§11.3, §12.2, §12.4, §14.6).** The `renews` links alone define the
  chain order; the receipt number strictly increases along the chain, compared as an
  integer of any size (`E_TS_RENEWAL` otherwise); a repeated `path` or `digest` and a
  `renews` value outside the path grammar are `E_MANIFEST_SCHEMA`. The report lists
  `container.timestamps[]` in chain order when the file checks and check 14 pass, and in
  array order otherwise. The Rust verifier now verifies and reports in chain order (it
  used the array order, which differs as soon as receipt numbers have different numbers
  of digits); the reference verifier now rejects a repeated `digest` anywhere in the array
  and compares receipt numbers without converting them to integers. 16 integrity-level
  vectors are added.
- **P4 (§5.5.4, §6.4).** A rotation successor that may revoke a grant is any key reachable
  through 1 to 8 valid explicit rotations; exploration order, cycles and the claimed times
  of the rotations do not change the set. **P5 (§5.5.2)** the chain-code precedence,
  **P9 (§5.5.2)** the exact `scope` comparison and **P12 (§5.5, §5.5.2)** the actor classes
  of delegated granters are normative as written; the text of §5.5 and the `weave.grant`
  kind page that said otherwise is corrected. 18 grant vectors are added. **P7 (§11.4,
  §14.6, §14.8)** the `vectors` target layout stays implementation-defined, and a run that
  meets a case it cannot run, or an empty suite, never exits `0`; both verifiers stop with
  exit `2`. **P11 (§14.10, Appendix E)** the example markers are an editorial tooling
  convention.
- **V1/H, the context of a container (§0.2).** The container's records of the
  verification context are the files `records/<64 lowercase hex>.json` within
  `MAX_RECORD_BYTES` that parse as a JSON object in the canonical file form, listed or not;
  both verifiers already behaved so. 7 container vectors pin it.
- **Ratification (V1/R).** Every ruling marked decided by principle, open to reversal or
  one the founder could overturn is ratified as written; the markers that invited a
  reversal are removed from the specification, the registry and `docs/open-questions.md`.

### Verifiers and tooling

- Reference verifier: a JSON number of more than 16 digits is now `E_JSON_NUMBER_RANGE`
  before any integer conversion (a numeral of more than 4 300 digits used to end the run
  with a traceback); `jcs/integer-beyond-4300-digits` pins it. The `vectors` target checks
  each `expected.json` before it runs the case (`vectors/README.md`, "Runner checks"),
  including that the `errors` member of a `records` entry is an array of strings (such a
  member used to end the run with a traceback).
- Rust verifier: the renewal chain in chain order (`ChainEvidence.order`), the digest and
  `renews` grammar checks of §11.3, and the `vectors` target refuses an empty suite, an
  `args` member that is not an array, an empty required string and a `records` entry
  whose `errors` member is not an array of strings.
- `tools/check_schemas.py` checks that the `timestamps` digests are unique;
  `tools/check_frozen.py` requires `Status: FROZEN`; `tools/byte_flip_gate.py` and the
  Python smoke test fail when the frozen set is missing instead of skipping it;
  `tools/gen_vectors_extra.py --freeze` refuses to write into a frozen directory; five
  source ablations cover the new checks.

### For adopters

- A dependency that pins version `0.1.0` of either verifier package must move to `1.0.0`,
  and a test that compares `verifier.version` sees `1.0.0`.
- The main corpus grows from 897 to 939 cases (container targets from 685 to 726); a test
  that pins a count of main vectors must be updated.
- A copy of the frozen set should follow the new path `vectors/frozen/v1.0/`.

## B6: curve25519-dalek 4.1.3 to 5.1.0 — 2026-12-02 — DRAFT, UNRELEASED

Decision 2026-11-30 #6 (RUSTSEC-2026-0620 gets its own upgrade slice; no advisory ignore is
added). The Rust verifier's `curve25519-dalek` moves from 4.1.3 to 5.1.0 (features `alloc` and
`precomputed-tables` and `default-features = false` unchanged; `Cargo.lock` updated for this
package only, which drops `fiat-crypto` 0.2.9 and moves dalek to `cpufeatures` 0.3.1 and
`fiat-crypto` 0.3.0). No source change was needed. This repository's stable build was not
affected by the advisory (see the investigation in the H1-FIX1 report: the vulnerable AVX-512
backend needs a nightly toolchain and an avx512ifma/avx512vl CPU); the upgrade is for the gate
(`cargo deny check` and `cargo audit` are clean again) and for downstream users. Verdicts are
unchanged: the exit codes, reports and stderr of the 4.1.3 and 5.1.0 release binaries are
byte-identical on the 897 main vectors, the 202 frozen vectors and 4 000 containers of the S5
review corpora (5 101 runs).

## S6: the three-valued ladder and the H1 families — 2026-11-28 — DRAFT, UNRELEASED

Decision 2026-11-28 #5 (**decided**: the founder took the recommendation on each of its
eight points; what the points leave open is **decided by principle**; the founder can
overturn each). The registry stays at revision 9 (§0.3). No main or frozen vector changes
its expectation: 872 of 872 main vectors and 202 of 202 frozen vectors pass as before, and
25 vectors are added (897 main vectors): 21 with the round and 4 with its revision after
the two reviews of S6 (S6-FIX2, below).

### Wire-visible changes

- **S6/X2, the three-valued ladder (§5.3, §9.3, §9.5, §11.3, §11.5).** A key revocation
  that §5.3 leaves undecided in its world (not valid in the strict computation, valid in
  the lenient one) is *possibly valid*. It no longer revokes nothing: the signatures that
  pass the certainly valid revocations and fail with it in force as well are undecided,
  `unverified` with `E_KEY_UNKNOWN`, reported where an undecided window is (point ①); the
  revocation record is in Uv in every later round, so the reads of it are undecided. The
  signer class of a key revocation (§9.3) becomes three-valued: a signer that is human or
  organization only by a declaration in Uv makes the revocation `E_DEPENDENCY_UNDECIDED`
  instead of `E_KEY_REVOKE_SIGNER` (②). A record whose signature is undecided is reported
  there even where a later check fails for certain (③). A manifest signature entry in that
  position is `E_KEY_UNKNOWN` (§11.3); a supplied previous manifest's entry breaks the link
  (`E_MANIFEST_CHAIN`, §11.5, by principle, as for an undecided window). A record target
  holds the keyset's possibly valid revocations. With this, §5.3's guarantee holds across
  the ladder, not per world: the S5-FIX4/T relaxation is gone. Of the 4 500 containers of
  the six S5 corpora, 32 change their outcome (figures of the prototype the design ran;
  midway through this round the reference verifier gave the same outcomes as that prototype
  on 4 476 of those containers, the other 24 being usage errors of the run, exit 2): every
  changed record either loses an acceptance or a rejection that some consistent state of
  the ladder contradicted (27 records), is or stays `unverifiable` where every consistent
  state agrees (21 records, the price of not enumerating states, stated
  in §5.3), or lies in a container whose ladder has no consistent state at all and is or
  stays `unverifiable` there (35 records); 13 records of each of these two classes were
  `unverifiable` before and change only their code.
- **S6/F1a (§9.2 rule 4).** A cross-class rotation is `E_ACTOR_KEY_TYPE_MISMATCH`: the
  governing class of `old_key` or `new_key` against `actor.type`, after the two signer
  checks (④, the H1 reading).
- **S6/F1b (§5.1).** The additional signers of the seven signer-constrained kinds, grants,
  consent records and erasures included, are not compared with `actor.type` (⑤, the H1
  reading).
- **S6/F5 (§9.1, §9.2).** A declaration's or rotation's `actor.key` other than its body key
  is `E_ENV_ACTOR_KEY`, the first kind rule of step (7); for a declaration the presence of
  `body.owner` comes before the key-id derivation (⑦, the order of the Python verifier).
- **S6/N (§9.2 rule 2).** A present `old_public_key` that is `null` or not a string is
  `E_KEY_ROTATION_KEYS`, before the signatures (⑧, the H1 reading).
- **S6/F2 (§9.4) and S6/F4 (§9.5)**, stated without a change: a keyset declaration with an
  inverted window supplies no material (`E_KEY_UNKNOWN`, not `E_KEY_EXPIRED`, by principle),
  and every `weave.key.revoked` record is a rung of the §9.5 order by its kind, whatever its
  validity (⑥).
- Registry rows of `E_KEY_UNKNOWN`, `E_DEPENDENCY_UNDECIDED`, `E_KEY_REVOKE_SIGNER`,
  `E_ENV_ACTOR_KEY`, `E_KEY_ROTATION_KEYS` and `E_ACTOR_KEY_TYPE_MISMATCH`, the key and
  consent kind pages, and Appendix A (rows S6/X2, S6/F1a, S6/F1b, S6/F2, S6/F4, S6/F5,
  S6/N, S6/T; the rows that said the ladder stays two-valued say where S6 replaces them).

### H1 and the reference verifier

- Both verifiers: the three-valued ladder, at the same call sites (the possibly valid
  revocations in the signature effects, their records in Uv, the lenient judgement of a
  rung, the §9.3 signer class, a record target's context). The probe line of a world
  names its possibly valid revocations (`L world=… C=[…] P=[…]`, the `P` part omitted when
  empty, so every probe line of the 872 vectors is unchanged), and `X undecided-rung`
  names each rung that joins P.
- Reference verifier (Python): families 1a, 1b and the `old_public_key` neighbour.
- H1: family 5 (code and order).
- The anti-verification catalogue has one `exact_pinned` entry per Python call site of the
  round, the lenient computations applying C only included (S6-FIX2), and two that turn
  the vectors of families 2 and 4 red; the H1 call sites are reverse-verified the same way
  outside this repository. The family 4 entry places the rungs by the context-free checks
  (`effective_at` a TS literal not after `recorded_at`), which turns both family 4 vectors
  red; placing them by structural validity alone, which the design named, would turn only
  `ladder-rung-by-kind-schema-invalid` red and is not in the catalogue.

### Vectors

- 21 new main vectors, none in the frozen set: `key-lifecycle/ladder-possible-revocation-undecides-signatures`,
  `ladder-certain-failure-after-possible-revocation`, `ladder-revocation-signer-class-undecided`,
  `ladder-possible-revocation-consent-read`, `ladder-possible-revocation-kind-claim`,
  `ladder-no-global-state-fails-closed`, `ladder-record-target-possible-revocation`,
  `ladder-revocation-target-possible-revocation`, `rotation-cross-class-invalid`,
  `signer-constrained-cosigners-not-compared`, `keyset-inverted-window-key-unknown`,
  `ladder-rung-by-kind-effective-after-recorded`, `ladder-rung-by-kind-schema-invalid`,
  `declaration-actor-key-differs-from-body-key`, `declaration-actor-key-before-owner`,
  `declaration-actor-key-before-key-id`, `declaration-owner-before-key-id`,
  `rotation-actor-key-differs-from-old-key`, `rotation-old-public-key-null`,
  and, with S6-FIX2, `rotation-actor-key-before-same-key`,
  `declaration-actor-type-before-owner`,
  `signer-constrained-organization-grant-human-cosigner`, `rotation-old-public-key-number`;
  `container/manifest-signer-possible-revocation`, `container/previous-link-possible-revocation`.
  The two rules review A of S5-FIX4 could not write as vectors (the cross-class rotation and
  the scope of the §5.1 comparison) now are.
- The schema self-check (`tools/check_schemas.py`, `schemas/README.md` limitation 5) leaves
  the S6/F5 equality of `actor.key` with `body.key` / `body.old_key` to the verifier: it is
  a kind rule of step (7) whose code is borrowed from the `E_ENV_` family, so a vector
  expecting `E_ENV_ACTOR_KEY` for it is not required to be rejected by the schema layer but
  to be accepted by it (the record is structurally valid), and the kinds and members of
  this narrow exception must be the ones the registry row of `E_ENV_ACTOR_KEY` names
  (S6-FIX2; the first revision had judged the equality as a supplementary structural
  predicate, against the layer §9.1 gives it).

### S6-FIX2: the revision after the two reviews of S6

- Provenance: the decision is 2026-11-28 #5 (it was written #1, the number the decision
  log first gave it); points ①, ② and ⑥ are **decided**, not decided by principle, in
  §5.3, §9.3, §9.5, the key revocation kind page and the vector notes.
- §9.4 (S6/F2): a keyset declaration failing its own checks supplies no material, governs
  no window and establishes no trust (S5-FIX3/W), the reason the vector notes and the
  design give; the sentence no longer reads as if the window were still the declaration's.
- Four vectors: the family 5 order on the rotation side (`actor.key` before rule 1 when
  `old_key == new_key`) and the place of `E_ACTOR_KEY_TYPE_MISMATCH` in a declaration
  (before the presence of `body.owner`), which no vector pinned; the J2a shape of family
  1 (b) (an organization's grant cosigned by a human key); a number as `old_public_key`.
- H1: the narrowing checks of the §9.5 rounds (each round only narrows the windows and the
  negative reads; a pass loses no positive fact) are `assert!`, checked in release builds
  as the reference verifier's `assert` is; the union of the possibly valid rungs into Uv
  in round 0 is kept by them (review A low 1).
- Reference verifier: two comments still described the two-valued ladder.
- `tools/anti_verification.py`: the baseline imports the package of the repository it
  runs from, as the mutants do, and an entry pins the lenient computations applying C
  only (vector `key-lifecycle/ladder-possible-revocation-consent-read`).

## S5-FIX6: wording of the fourth revision of the S5 round — 2026-11-25 — DRAFT, UNRELEASED

Decision 2026-11-25 #1 (**decided by principle**; the founder can overturn it). The narrow
reviews of S5-FIX4 found no behaviour to change and asked for wording only; S5-FIX5 changed
the gate tools outside this repository and no file in it. No outcome, vector input,
expectation member other than `notes`, frozen file or verifier changes; the registry stays
at revision 9 (decision 2026-11-25 #9 allowed the notes, below).

### Wording

- §8.6 and §5.5.4 now say what §5.3 step 5 says: a `revokes` target, or the rotation that
  makes a grant revocation's signer an authorised successor, that §5.3 leaves undecided
  gives `E_DEPENDENCY_UNDECIDED` or `E_GRANT_UNRESOLVED` (unverifiable), not
  `E_CONSENT_REVOKE_REF`, `E_GRANT_REVOKE_REF` or `E_GRANT_REVOKE_SIGNER`; the registry rows
  of those three codes point to S5-FIX4/P (review B medium 1).
- §5.3 step 5 and the S5-FIX4/P row list a grant revocation target that is not an
  authorising grant (`action` other than `grant`) among the certain failures (review B low
  4), and state that the two `revokes` checks give `unverifiable` for a target in Uv whose
  strict verdict is `invalid`, where a parent grant, a cited authorisation or an erasure's
  authorising grant gives a certain code; this is more conservative only and stays as both
  verifiers implement it (review A low 2).
- §14.5 names the undecided-read outcome of §5.3 step 5 among the outcomes reported before
  a deferred §4.4 step 5 result (review B low 5).
- Appendix A: the S5-FIX3/W row gives the whole old expectation of
  `window-unique-state-not-reached-from-no-window` (decl-f1-0 and decl-f2-0 `valid`,
  decl-f1-1 `invalid`; review B low 6) and, as this changelog's S5-FIX3 entry, says a
  declaration failing steps (9) or (10) supplies no material for the signatures on records
  of another kind or on rotations (review B low 3); the S5-FIX4/H row and the S5-FIX4 entry
  below say that the kept `--keys` computation only aligns the probe lines (review B low 1).
- The S5-FIX3 entry below marks its "a certain failure of the same step is reported first"
  as replaced by S5-FIX4/O (review B low 2).
- `vectors/README.md` counts the 872 vectors of S5-FIX4 (review B medium 3), and so does
  `README.zh-CN.md`, which still said 843.

### Vector notes (decision 2026-11-25 #9)

- Notes only, regenerated by `tools/gen_vectors_extra.py` (string literals only); every other
  member of each `expected.json` is unchanged. The three `positive-read-*` vectors give the
  source §5.3 gives, S5-FIX4/P decided by principle (decision 2026-11-23 #3 ①, applying
  2026-11-21 #3 ②), instead of "the reading decided", and the successor one says no
  decision names that case (review B medium 2). The S5-FIX3/W notes whose conclusion is the
  undecided code `E_KEY_UNKNOWN` say "decided, its code by principle", as the S5-FIX3/N notes
  do, and `window-applies-to-rotation-material` "decided, the H1 fix by principle" (review B
  low 7); `window-hypothesis-cycle-fails-closed` no longer calls S5-FIX3/W itself "decided by
  principle". `window-unique-state-by-case-analysis-only` no longer claims a hardness result
  (review B low 8).

## S5-FIX4: the fourth revision of the S5 round — 2026-11-23 — DRAFT, UNRELEASED

Decision 2026-11-23 #3 (**decided by principle**; the founder can overturn each part). The
narrow reviews of S5-FIX3 found that a check that passes only when another record is valid
failed for certain while that record was undecided, so the outcome was narrower than a
consistent state allows on that record and wider than one on the records it fails; that
H1 had changed outside S5-FIX3's rulings; and that appendix A and this changelog said a
declaration failing steps (9) or (10) supplies no material, against §5.3 and both
verifiers. The `format` identifier is unchanged and the registry stays at revision 9 (no new
code). No conclusion of the frozen candidate set changes; no main-vector expectation
changes.

### Wire-visible changes

- **Positive reads through the fixed reads (§5.3 step 5; S5-FIX4/P, completing
  S5-FIX3/N).** The `revokes` target of a consent revocation and of a grant revocation, and
  the rotation through which a grant revocation's signer is an authorised successor of the
  granter, are read in the computation itself; when the strict computation does not find
  that record valid but it is in the possible set (a rotation: it supplies its facts in the
  lenient computation), the revocation is `unverifiable`: `E_DEPENDENCY_UNDECIDED` for a
  consent revocation, `E_GRANT_UNRESOLVED` for a grant revocation, instead of
  `E_CONSENT_REVOKE_REF`, `E_GRANT_REVOKE_REF` or `E_GRANT_REVOKE_SIGNER`. A target that is
  not the required kind, or that the kind claim contradicts, still fails for certain.
  **Both verifiers changed**, at the same three call sites. The inventory of every check
  that passes only when another record is valid, and why the others need no change, is in
  §5.3 step 5 and appendix A (S5-FIX4/P).
- **Order of an undecided read (§5.3 step 5; S5-FIX4/O).** Stated as both verifiers
  implement it; S5-FIX3's "every check that fails for certain is made first" contradicted
  the grant-chain order. No outcome changes.

### H1 (no wire change; decision 2026-11-23 #3 ②)

- The H1 changes of S5-FIX3 outside its rulings are reverted to H1's e63ef40 behaviour:
  the `actor.key` / body key comparison of a declaration and a rotation
  (`E_ENV_ACTOR_KEY`; a declaration is `E_ENV_ACTOR` again, at check (6)); the split of the
  kind body check into a schema check (6) and the kind's context-free rules (7) (the rules
  are checked at (6) again; `kinds.rs` is e63ef40's); a `null` or non-string
  `old_public_key` (`E_KEY_ROTATION_KEYS` again, before the signatures); the container
  context (an unlisted record file of `records/` takes part only when it parses); the
  cross-class rotation of §9.2 rule 4 (`E_ACTOR_KEY_TYPE_MISMATCH` again, with the
  governing class of S5-FIX3 M2); and the §5.1 class comparison of a signing key other than
  `actor.key`, which applies again to the kinds without signer rules of their own only.
  These stay divergences between H1 and the reference verifier that a later round settles
  (families 2, 4 and 5 of decision 2026-11-20 #1 ③ and their neighbours). With every one
  of them reverted, both verifiers still agree on all 872 vectors (report bytes identical,
  frozen set included), so none of them was needed for an S5-FIX3 vector.
- Kept, only so that the step-by-step probe lines of the two verifiers match, not for any
  report: H1 computes the outcome of the `--keys` records by themselves before the target,
  as the reference verifier does, and discards it (the structural checks of the keyset were
  already made at e63ef40). No report depends on it (gate 3 byte-identical with and without
  it); without it the `HYPHAWEAVE_PROBE` lines of the two verifiers differ on 711 of the 862
  vectors of S5-FIX3 and on every container of the review corpus `specials` (53 of 53),
  because the reference verifier's keyset-alone computation has no counterpart (measured
  at S5-FIX4). Keeping it for probe alignment is accepted by principle (decision
  2026-11-25 #1 ③; wording corrected by S5-FIX6, review B low 1 of S5-FIX4).

### Wording (S5-FIX4/T)

- Appendix A's S5-FIX3/W row and the S5-FIX3 entry below say what a declaration failing
  steps (9) or (10) still supplies, as §5.3 "Material for a signature check" does (review
  A medium 3, review B medium 2); the row lists all seven vectors whose expectation
  S5-FIX3 changed, each "decision 2026-11-21 #3 ①, open to reversal" (review B medium 1).
- The provenance of S5-FIX3 is split: ① and ② decided, ③ and ④ decided by principle
  (review B low 1), in §5.3, appendix A, the registry, this changelog and the notes of the
  S5-FIX3 vectors.
- The §5.3 guarantee is stated per world of the §9.5 ladder, which stays two-valued, in
  §5.3, §9.5 and appendix A (review A low 1, review B low 3); the complexity remark no
  longer claims an unproven hardness result (review B low 7); §11.3 names the undecided
  window as a cause of `E_KEY_UNKNOWN` (review B low 6); §0.3 says why the third revision
  of S5 opened registry revision 9 (review B low 5); the S5-FIX2/W row gives the choice
  count 2^14 of `window-many-keys-decided-without-limit` (review B low 4).

### Vectors, tests and gates

- **Vectors** (862 → 872), all new, no expectation changed: the positive reads
  (`positive-read-consent-revocation-target-undecided`,
  `positive-read-grant-revocation-target-undecided` — review A's minimal repros m1, m2 —
  and `positive-read-grant-revocation-successor-undecided`); a declaration failing step
  (9) or (10) that still supplies material (`step9-failed-declaration-signs-manifest`,
  `step10-failed-declaration-signs-manifest`, `step9-failed-declaration-cosigns`, review A
  mat910); and the equal-time order of the declarations a window is resolved from
  (`equal-time-windows-earlier-digest-names-none`, `-names-t1`, `-names-t1-later-t4`,
  `-names-t4-later-t1`, review A tiewin: reversing the digest order at the window call
  site alone was killed by no vector, review A medium 4).
- **Ablation catalogue**: five S5-FIX4 entries, one per call site (the three positive reads,
  the possible rotations, the window tie order), `exact_pinned`; the new vectors are also
  killed by eleven exact-pinned S5-FIX1 and S5-FIX3 entries, whose pinned sets are measured
  and extended (none lost a vector).

## S5-FIX3: the third revision of the S5 round — 2026-11-21 — DRAFT, UNRELEASED

Decision 2026-11-21 #3 (the alternating fixed point S5-FIX3/W and the negative reads
S5-FIX3/N are **decided**, ① and ② of the decision; their codes and the H1 corrections, ③
and ④, are **decided by principle**; the founder can overturn each). The narrow reviews of S5-FIX2 found that trying window choices
did not give what decision 2026-11-20 #19 ③ asks: the conclusion depended on the choice
limit, intersecting declarations across consistent states widened what restricting
declarations decide, the "settles / oscillates" tiers existed only because H1's inner
computation was not monotone, and H1's outcome depended on the order inside its admission
work queue. The `format` identifier is unchanged. The registry moves to revision 9 (one new
code). No conclusion of the frozen candidate set changes; seven main-vector expectations
change (below).

### Wire-visible changes

- **Governing windows by an alternating fixed point (§5.3; S5-FIX3/W, replacing
  S5-FIX2/W).** A certain set L and a possible set U of the declarations taking part start
  at none and all; the windows a key id may take are those of its declarations in U up to
  its first one in L, plus no window when none is in L; a computation with every window
  check strict (inside every window the key may take) gives the next L and one with every
  window check lenient (inside one) the next U, until nothing changes; the outcome is the
  last strict computation. A signature outside every window its key may take is
  `E_KEY_EXPIRED`; one inside some but not all is `unverified` `E_KEY_UNKNOWN`, after the
  revocation effects (an undecided manifest or previous-manifest entry likewise, and the
  record pipeline runs). No choice is enumerated, so `WINDOW_CHOICE_LIMIT`, the oscillation
  tiers and their fallbacks are gone, and no declaration is reported `E_KEY_UNTRUSTED` for
  being undecided. **Both verifiers changed**, step for step (the same seven functions, the
  same probe lines).
- **Negative reads join the fixed point (§5.3 step 5; S5-FIX3/N).** A consent revocation, a
  grant revocation, and the checks a reference makes only when its target is valid (kind
  claim, label propagation, the cited consent) read two fixed record sets instead of the
  pass before: the strict computation reads the possible ones, the lenient computation the
  certain ones. A record that only an undecided record fails is `unverifiable`
  `E_DEPENDENCY_UNDECIDED` (new code) or, for a grant revocation, `E_GRANT_UNRESOLVED`; a
  certain failure of the same step is reported first (replaced by the order of §5.3 step 5,
  S5-FIX4/O). §6.4 no longer lets any terminating
  strategy decide such cycles: matching the vectors is necessary, not sufficient.
- **H1 family 1 fixed (S5-FIX1/R tail).** A signature verified against a rotation's
  material is checked against its key id's windows (M1), and the class read where it can
  fail a record is the governing class, never the rotation's `actor.type` (M2). A
  declaration that fails steps (9) or (10) is not semantically valid in H1 either: it
  governs no window, establishes no trust and supplies no material for the signatures on
  records of another kind or on rotations, while it still supplies the material of §5.3 "Material for a signature
  check" (a cosignature, the manifest signatures, an owner), as in the reference verifier
  (this sentence said "supplies no material"; corrected by S5-FIX4). H1 also reported a
  declared `actor.key` that differs from `body.key` as `E_ENV_ACTOR_KEY`, as the reference
  verifier does; S5-FIX4 reverts that and the other H1 changes outside the rulings.
- **Wording.** §9.4 states the undecided window check; §9.4's compromise case points keyset
  records to S5-FIX1/X (review B low 2); §9.3 and appendix A give the provenance of the
  `retired` / `other` half of S5-FIX1/R as an extension of decision ⑤ by principle (review
  B low 3). The §9.5 ladder is unchanged: it stays two-valued in this revision.

### Fix (no wire change)

- The Python Ed25519 memo is keyed by the SHA-256 digest of the message instead of the
  message, so it keeps no record or manifest content and is bounded in bytes (review B
  low 5).
- The Python verifier orders the declarations that govern a key's class by the loaded
  record digest, as it already did for the windows (and as the Rust verifier does): a
  record not yet judged in a pass has no digest of its own, so the order of two
  declarations sharing a `recorded_at` depended on which one the pass had reached. In the
  shipped Jacobi pass every record is reset at once and the records load in digest order,
  so no conclusion changes; the §6.4 Gauss–Seidel perturbation exposed it (a pass lost a
  positive fact on two vectors).

### Vectors, tests and gates

- **Vectors** (843 → 862). Changed expectations (decision 2026-11-21 #3, can be
  overturned), exactly the seven of the design: `window-hypothesis-consistent-state`,
  `window-unique-state-not-reached-from-no-window`, `window-two-consistent-states-fail-closed`,
  `undecided-declaration-with-trusted-cosigner`, `window-oscillation-fails-closed`,
  `window-oscillation-key-without-choice-kept`, and `window-choice-limit-fails-closed`,
  renamed `window-many-keys-decided-without-limit` (now `valid`, as at e63ef40).
  Notes only: `window-hypothesis-cycle-fails-closed`,
  `compromise-revocation-by-rotation-material-key`,
  `rotation-material-from-expired-key-not-memoised` (review B low 4).
  New: the negative-read cases (`negative-read-consent-cycle-undecided`, `-consent-control`,
  `-kind-claim-cycle-undecided`, `-kind-claim-control`, and one per remaining call site:
  `-propagation-`, `-consent-target-`, `-grant-revocation-cycle-undecided`); the minimal
  repros of the S5-FIX2 reviews (`window-swapped-two-states-notes-undecided`,
  `window-unique-state-by-case-analysis-only`, `window-inverted-declaration-takes-part`,
  `window-rotation-cosigner-undecided`, `window-rotation-chain-undecided`,
  `container/manifest-signer-outside-every-window`, `window-decided-in-three-rounds`,
  `window-decided-in-two-rounds`); and one case per step the ablation needs
  (`window-narrow-first-declarations-certain`, `window-undecided-after-retired-revocation`,
  `window-applies-to-rotation-material`, `window-duplicate-declarations-one-window`, review
  A medium 1).
- **Ablation catalogue**: the S5-FIX2 entries and two S5-FIX1 entries (an undecided
  declaration judged by its cosigners, and supplying manifest material) go with the
  mechanism they ablated; twenty S5-FIX3 entries, one per step of the fixed point, split at
  call sites, all `exact_pinned` except two documented equivalents (an inverted window, a
  window named twice); sixteen older entries are re-anchored to the new code, and the
  pinned sets of four S5 / S5-FIX1 entries follow the new rule (measured, `exact_pinned`). A
  mutant's run that outlives `--timeout` is no longer counted as killed: a timeout is not
  evidence and fails the gate (review A low 1, review B low 6). Entries may name
  `together` patches, applied with the mutation, that turn the fixed-point assertions off
  and end a computation at any repeated state, so the vectors decide the mutant.
- **Record of S5-FIX2** (review B medium 1, low 1): two S5-FIX2 commits (7647bea, 0f21a1e)
  failed the full ablation gate (one unpinned survivor, `keyset-window-authority`, fixed in
  36c7792); and that round's catalogue had eight S5-FIX2 entries, not seven, one of them
  pinned by two cases, not 58.

## S5-FIX2: the second revision of the S5 round — 2026-11-20 — DRAFT, UNRELEASED

Decision 2026-11-20 #10 (the founder can overturn it; ruling S5-FIX2/W is **decided by
principle** and applies decision 2026-11-19 #7 (10:20) ① as written). The narrow reviews of
S5-FIX1 found that its window search did not do what the decision asked: H1's fixed point
under a fixed hypothesis oscillated on a rotation-corpus input and stopped in whichever
phase the round count reached, and where two states were consistent the search took the
one reached from the empty hypothesis, the widest. The `format` identifier is unchanged; no
error code is added; the registry stays at revision 8. No conclusion of the frozen
candidate set changes and no expectation of a main vector changes (the notes of the
fourteen S5-FIX1 cases change; see below).

### Wire-visible changes

- **Every window choice is tried (§5.3; S5-FIX2/W, replacing S5-FIX1/W).** A window choice
  gives every key id the keyset does not declare either no window or a window that one of
  its structurally valid context declarations names (declarations naming the same window,
  or none, are one choice). Under a choice the world is computed pass by pass from no
  outcome until an outcome repeats; it *settles* when the repeat is the outcome of the pass
  just before, and a longer cycle is an oscillation that confirms nothing, whatever phase
  the passes stop in. A choice is consistent when the world settles under it and the first
  semantically valid declaration of each key id names the chosen window. Exactly one
  consistent choice gives the result, wherever a computation would start; several leave
  the declarations they disagree on undecided; none leaves undecided the declarations
  valid in some but not all settled outcomes (else the declarations of every key id with
  more than one option, else every declaration taking part, else every declaration). At most `WINDOW_CHOICE_LIMIT` = 4096 choices are tried in a world; a
  larger space leaves every declaration taking part undecided. Undecided declarations are
  treated as in S5-FIX1 (no material, no window, no trust; `unverifiable`
  `E_KEY_UNTRUSTED` unless an earlier check fails). **Both verifiers changed.** On the
  two inputs of the reviews: H1's oscillation (`window-oscillation-fails-closed`) now fails
  closed as the Python verifier already did, and the two-state case
  (`window-two-consistent-states-fail-closed`), `valid` under S5-FIX1 in both verifiers, is
  `invalid` `E_KEY_EXPIRED` again, as at e63ef40.
- **Wording, no change of outcome.** §5.3: the two general sentences on declarations that
  are not semantically valid now except a keyset declaration (S5-FIX1/K). §9.2 rule 5: the
  members of a rotation are explicit key *material*, not declarations (they publish no
  class). §9.3: S5-FIX1/R covers both signer rules (`key-compromise`, and the `retired` /
  `other` signers other than the revoked key: H1's change in S5-FIX1 reached both), and it
  is a ruling by principle, stricter than the §4.4 governing-class reading (S4/H1), not a
  text that already decided it; it moves from the preamble of appendix A into the table.
  §9.4: a receipt over the container's manifest does not cover a keyset record, so for a
  keyset record it extends case 1 by principle (S5-FIX1/X), now said in case 1 and in the
  appendix. Decision references read "2026-11-19 #7 (10:20)" (decision 2026-11-20 #2
  renumbered that day's duplicates).

### Fix (no wire change)

- The Python verifier memoises the outcome of an Ed25519 verification by public key,
  message and signature (H1 already memoises its equations): trying every window choice
  checks the same signatures many times, and the pure-Python point decoding made the
  largest corpus containers take half a minute.

### Vectors, tests and gates

- **Vectors**: 5 new main cases (838 → 843): `key-lifecycle/window-oscillation-fails-closed`
  (review A high 1, minimised from rot_5153 r00146 of review A's rotation generator),
  `key-lifecycle/window-oscillation-key-without-choice-kept` (the same records with a
  manifest signed by a key with one option: a first draft of this revision left every
  declaration taking part undecided there and diverged on r00146's manifest signature),
  `key-lifecycle/window-two-consistent-states-fail-closed` (review A high 2),
  `key-lifecycle/window-unique-state-not-reached-from-no-window` (review B medium 1,
  minimised from scc_13 s00233) and `key-lifecycle/window-choice-limit-fails-closed`
  (2^14 choices). No expectation
  changes; the notes of the fourteen S5-FIX1 cases now cite "2026-11-19 #7 (10:20)", and
  the five window cases say how S5-FIX2/W reaches the same outcome.
- **Ablation catalogue**: `s5fix1-cycle-kept-at-last-phase` is removed with the search it
  ablated; seven S5-FIX2 entries turn off the parts of the new rule in the Python verifier
  (five `exact_pinned`; one pinned by 58 cases; two — an oscillation taken as settled, and
  the last fallback widened to a key id with one option — documented as without a Python
  witness, since no known input makes the Python passes oscillate and only an oscillating
  choice reaches that fallback: H1's passes do oscillate, and both call sites are
  reverse-verified in H1); the pinned sets of three S5-FIX1 entries follow the new rule.
  `keyset-window-authority` (S1) names a co-site: since a keyset key takes no part in the
  window choice, the rule that a context declaration never overrides the keyset window is
  enforced where the choice groups are built as well, and only both sites removed show
  it (documented redundant). Every mutant now runs under a time limit
  (`--timeout`, 1800 s by default) and one that outlives it is killed and counted as
  killed by timeout (review A low 4): two S5-FIX1 ablations once made the Python verifier
  loop and hung the gate.
- **Defensive code on the Rust side**, corrected (reviews A low 2 and 5, B low 1): the S4
  guards R2 and R3 are reached (in 14 rotation-corpus containers), the S5 guard L3
  on the vectors and the corpora, but removing any of them changes no vector and no corpus
  outcome; the release-build fail-closed branch of the §9.5 key-state read is never
  reached. The S5-FIX1 entry said the corpora never reached R2 and R3, and the code comment
  did not name L3.

## S5-FIX1: the first revision of the S5 round — 2026-11-19 — DRAFT, UNRELEASED

Decision 2026-11-19 #7 (10:20) (the founder can overturn every item; rulings S5-FIX1/W,
S5-FIX1/K, S5-FIX1/X and, since S5-FIX2, S5-FIX1/R are **decided by principle**). The two reviews of S5 found that the S5
changes left new disagreements between the reference verifiers on inputs its vectors did
not cover — records moved into the keyset, keys with rotation material only — and that
H1's window/trust loop was not a fixed-point computation: its outcome depended on the
parity of an iteration bound. The `format` identifier is unchanged; no error code is
added; the registry stays at revision 8. No conclusion of the frozen candidate set
changes and no expectation of an existing main vector changes.

### Wire-visible changes

- **Governing windows and semantic validity are decided by a defined computation (§5.3;
  S5-FIX1/W).** Only a semantically valid declaration governs a window, and a signature
  outside its key's window fails §9.4, so the two depend on each other. A window
  hypothesis H (context declarations taken as semantically valid for the windows only)
  fixes the windows; everything else is the least fixed point under them. From the empty
  hypothesis, each outcome's semantically valid context declarations are the next
  hypothesis, until one repeats: a hypothesis its outcome confirms is the result; a cycle
  leaves the declarations whose validity differs across it undecided — no material (for
  the manifest signature and the previous link too), no window, no trust, reported
  `unverifiable` `E_KEY_UNTRUSTED` — and the computation starts again. No iteration bound
  decides an outcome. **Both verifiers changed.** H1 refined its
  closure from the equation closure downwards and kept the last phase at a bound of
  `2n+3` (a three-record context came out self-contradictory, and `2n+4` gave another
  answer); the Python verifier iterated the whole record set and stopped at a pass bound.
- **A keyset key keeps its keyset window (§5.3 S1, §9.4; S5-FIX1/K).** When a container
  revocation takes the material of a keyset declaration (S5/X1), a container declaration of
  the same key may supply the material, but the window stays the keyset declaration's. The
  S5 sentence of §9.4 said such a declaration "governs no window"; it now says the
  opposite, as §5.3 does. **Python changed** (it let the container declaration govern).
- **A keyset record is judged in the whole verification context (§9.4; S5-FIX1/X).** The
  container's declarations supply material for keyset signatures, and a trusted receipt
  over the container's manifest rescues them under §9.4 exactly as it rescues a container
  record's. **Python changed**: S5 had judged the keyset half of each world on its own,
  without the container's declarations and receipts; the keyset and the container are now
  judged together.
- **Rotation material names no class for §9.3 (S5-FIX1/R).** A `key-compromise`
  revocation whose only valid signatures are by keys with rotation material alone is
  `E_KEY_REVOKE_SIGNER`. **Rust changed**: H1 took the rotation's `actor.type` for the
  key's class; S5 made such revocations reachable, and H1 then accepted them.
- **The manifest signature's window (§5.3, §11.3; S5-FIX1/M).** The Python verifier judged
  the manifest signature and the previous link with a key state whose windows came from
  every structurally valid declaration; both now use the key state of the last world, so
  only semantically valid declarations govern (the rule of S5/X3). **Python changed.**
- **`N_KEY_TOFU` follows the material (§14.9).** When a keyset declaration supplies no
  material and a context declaration does, the key is accepted through the context; H1
  looked only at whether the keyset declared the key id. **Rust changed.**

### Fix (both verifiers, no wire change)

- H1's §9.4 key-state read no longer relies on a `debug_assert` that the §9.5 ladder is
  settled: it settles the ladder or, should that ever be impossible, fails closed in every
  build (review B low 3).
- The Python per-signature prior-revocation filter, dead since S5/X2 judges every
  revocation in the world of the revocations before it, is removed. The T9/U3 cases
  (`mutual-revocation-order-a`/`-b` and the others) were pinned by no single ablation once
  the ladder took the filter's place (review B low 4); a new single-point ablation, the
  ladder decided in descending order, pins them.
- H1's admission of a strongly connected component of cosigning declarations no longer
  forces a member to "not admitted" when another member was left provisional: the rule
  "only unsettled members kept each other out, none is grounded" does not follow while a
  member's answer is still open, so every unsettled member is left for on-demand
  computation. With the trust closure grown from empty (S5-FIX1/W) a declaration whose
  cosigner's material came through a rotation record was forced out this way (rot_3
  `r00056` of review A's rotation generator); the Python verifier already admitted it.
- Both verifiers leave the declarations the window search has already left undecided out
  of the next hypothesis by construction (they establish no trust, so they are never
  semantically valid). Without this the search ended only because every check reported
  them correctly: under the ablation `keyset-root-gate-always-true` (every human or
  organization declaration a root) an undecided declaration came back valid, the cycle
  produced no new undecided declaration and the Python verifier looped on the new
  window-hypothesis vectors. No outcome changes.

### Vectors, tests and gates

- **Vectors**: 14 new main cases (824 → 838). No existing expectation changes; the note of
  `key-lifecycle/revocation-signer-material-from-earlier-world` (S5, `probe245`) now says
  that in H1 it is pinned jointly by the §9.5 ladder and the rule that a provisional
  answer is not memoised: only turning off both makes it red.
  - `key-lifecycle/window-hypothesis-consistent-state`,
    `key-lifecycle/window-hypothesis-cycle-fails-closed`,
    `key-lifecycle/undecided-declaration-with-trusted-cosigner` and
    `container/manifest-signer-from-undecided-declaration` (S5-FIX1/W);
  - `key-lifecycle/keyset-window-kept-against-wider-container-window` and
    `key-lifecycle/keyset-window-kept-against-narrower-container-window` (S5-FIX1/K);
  - `key-lifecycle/receipt-rescues-keyset-owner-cosignature`,
    `container/receipt-rescues-keyset-manifest-material` and
    `key-lifecycle/keyset-revocation-signed-by-container-declared-key` (S5-FIX1/X);
  - `key-lifecycle/compromise-revocation-by-rotation-material-key` (S5-FIX1/R);
  - `container/manifest-window-from-semantically-valid-declaration` (S5-FIX1/M);
  - `key-lifecycle/cosigning-component-settled-on-demand` (the H1 component fix above);
  - `key-lifecycle/rotation-material-from-expired-key-not-memoised` (review A's witness of
    the S5/X2 rule that a cycle guard's provisional answer is not memoised; red on S5's H1
    without that rule, pinned by the window search since this revision) and
    `key-lifecycle/admission-settled-again-under-refined-windows` (the S5/X3 settling of
    admissions under the windows of the refined closure, which had no witness).
- **Ablation catalogue**: nine `exact_pinned` S5-FIX1 entries — eight turn a Python change
  of the revision off (the keyset judged apart, its revocations judged apart, the keyset
  window pinned only while admitted, windows from the previous pass, a cycle kept at its
  last phase, an undecided declaration's material for the manifest, an undecided
  declaration judged by its cosigners, the manifest window from every structurally valid
  declaration), and one decides the ladder in descending order (the T9/U3 pin above). The S5/X1 entry now restores the S5 split world without
  revocations; the S5/X2 entry's pinned set follows the manifest key state of the last
  world (three S5 manifest cases leave it, the trust hand-on cases and `probe245` join it);
  the two dead prior-order entries are removed; the anchors of `keyset-window-authority`,
  `fix3-f79-valid-revocations` and `record-self-attested-root-notice` follow the changed
  Python lines.
- **Defensive code on the Rust side**: the S4 SCC guards R2 and R3 have no witness — since
  S5/X2 no admission computation evaluates a revocation record, and no generated corpus
  (directed, rotation, keyset-split) reaches them (corrected in S5-FIX2: the rotation
  corpora reach them, with no outcome depending on them); they stay as defensive code, documented
  at their call sites. The S5 guard that keeps a cycle guard's provisional answer out of
  the memo lost its witness in this revision: every round of the window search clears the
  memos and settles again, so `rotation-material-from-expired-key-not-memoised` is now
  pinned by the window search, not by that guard alone (its note says so); the guard stays
  as defensive code.

## S5: the revocation layer and the zip symbolic link — 2026-11-18 — DRAFT, UNRELEASED

Decision 2026-11-18 #20 (the founder can overturn every item; rulings S5/X2 and S5/Z are
**decided by principle**). The directed differential of the S4 round left two older
families of disagreement between the reference verifiers in the revocation layer (X1,
X2), and the narrow review of S3-FIX2 one in the reading of a zip symbolic link (Z). This
round settles them, and a third family (X3) that the X1 fix exposed. The `format`
identifier is unchanged; no error code is added; the registry stays at revision 8. No
conclusion of the frozen candidate set changes and no existing main vector changes.

### Wire-visible changes (specification and the Python verifier)

- **A container revocation reaches the signatures of keyset declarations (§9.4, §5.3;
  S5/X1).** The Python verifier judged the `--keys` keyset on its own, so a keyset
  declaration whose owner cosignature was made by a key that a container revocation
  retired before the cosignature still supplied material, governed a window and
  established trust. §9.4 collects every valid revocation of the verification context and
  §5.3 makes such a declaration supply nothing, so the text already decided it; §9.4 now
  says so in one sentence. **Python changed**: the keyset is judged again in every key
  state of the §9.5 ladder (below), and the manifest signature and the previous link read
  the keyset judged that way.
- **The key state at a revocation's cutoff is the whole key state (§9.5; S5/X2).** §9.5
  judges a revocation "against the key state produced by prior valid revocations"; which
  declarations supply material, govern a window and establish trust follows from §9.4 too,
  so §9.5 now says that this is also decided with the earlier revocations only: the
  revocations of the context are decided one at a time in ascending `(recorded_at, record
  digest)` order, each against the key state that holds exactly the valid revocations
  before it, and every other record and the manifest signatures against the key state
  that holds all of them. A revocation record target is judged against the keyset's
  earlier revocations. **Both verifiers changed.** The Python verifier judged every
  record, revocations included, in one fixed point with every valid revocation in force,
  so a later revocation could remove the material an earlier one is verified against;
  each world of the ladder now starts from no outcomes, so a world's outcome does not
  depend on the outcomes an earlier world reached. H1 computed admissions without the
  cutoff and memoised reports that read a cycle guard's provisional answer
  (`probe245 rev1-keynew-only`: H1 `E_KEY_UNKNOWN`, Python valid); it now decides the
  revocations on the same ladder before any admission, and a report that read a
  provisional answer for a computation further up is not memoised. Ruling S5/X2.
- **A zip entry whose Unix mode is a symbolic link is one, whatever host made it
  (§11.9; S5/Z).** H1 required the "version made by" host byte to be Unix (3) as well; an
  entry with mode `0xA000` from an MS-DOS host passed as a regular file in H1 and was
  `E_CONTAINER_ENTRY` in Python. **Rust changed.** Ruling S5/Z.

### Fix (Rust verifier)

- **Trust and windows only from declarations that pass §9.4 (§5.3, §9.1 rule 4; S5/X3).**
  H1 built its trust closure on the signature equations alone, so a declaration whose
  trusting cosignature fails §9.4 (for example after a container revocation, now that the
  keyset is judged with it) still made another declaration of its key "already trusted",
  and an untrusted declaration still governed its key's window. H1 now builds the closure
  again, from the keyset roots, over the declarations §5.3 admits in each world of the
  ladder, takes the governing window from that closure, and settles the admissions again
  under those windows until the closure stops changing. §5.3 already says it
  ("Declarations that are not themselves semantically valid never govern the window or
  establish trust"); the reference verifier already did it for record signatures, but not
  for the manifest signature, whose key state took the window from every structurally
  valid declaration (corrected in S5-FIX1, above). Embedders of an earlier H1 may
  have seen a valid declaration where the answer is `E_KEY_UNTRUSTED`, or `E_KEY_EXPIRED`
  from a window no declaration governs.

### Vectors, tests and gates

- **Vectors**: 9 new main cases (815 → 824). No existing case changes.
  - `key-lifecycle/container-revocation-reaches-keyset-declaration` and
    `container/container-revocation-removes-keyset-manifest-material` (S5/X1);
  - `key-lifecycle/revocation-judged-before-later-owner-revocation`,
    `key-lifecycle/revocation-signer-material-from-earlier-world` (`probe245
    rev1-keynew-only`) and `key-lifecycle/mutual-trust-not-kept-from-earlier-world`
    (S5/X2);
  - `key-lifecycle/trust-not-handed-on-after-container-revocation` and
    `key-lifecycle/untrusted-declaration-governs-no-window-after-container-revocation`
    (S5/X3);
  - `container/symlink-mode-dos-host-readable-entry` and
    `container/symlink-mode-dos-host-records-entry` (S5/Z).
- **Ablation catalogue**: four `exact_pinned` S5 entries in `tools/anti_verification.py`
  turn the Python changes off: the keyset judged without the revocations of the world,
  the manifest keys taken from the keyset judged on its own, every revocation judged again
  with all revocations in force (four older manifest-signature cases have the same shape
  and are pinned by it as well), and a world that starts from the previous world's
  outcomes. The anchor of the older `keyset-revocations` entry follows the changed Python
  line. The H1 changes are reverse-verified on the Rust side (cp + touch + cmp).
- **Wording**: the §4.4 S4 paragraph cites §9.2 rule 4 for "a rotation does not give the
  new key a class", and the S3-FIX2 entry below says which of its five ablation entries
  do what.

## S4: two disagreements in the signature layer — 2026-11-18 — DRAFT, UNRELEASED

Decision 2026-11-18 #4 (the founder can overturn every item; the ruling is **decided by
principle**). The differential fuzz of the S3-FIX2 round (`sigs` class) found two mutants on
which the reference verifiers concluded differently; both disagreements are older than the
S3 round. This round settles them. The `format` identifier is unchanged; no error code is
added; the registry stays at revision 8. No conclusion of the frozen candidate set changes
and no existing main vector changes.

### Fix (Rust verifier)

- **A revocation's outcome no longer depends on the order in which H1 computes the key
  state (§9.4, S2-FIX3/F79; §5.3; S4/H2).** A container whose manifest is signed by
  `human-1` and whose record is a `retired` revocation of `human-1` signed by `agent-1`
  (whose keyset declaration `human-1` cosigns as its owner) was `unverifiable`
  `E_KEY_UNKNOWN` with `N_KEY_UNDECLARED` in H1, and `invalid` `E_KEY_REVOKE_SIGNER` in
  Python. The manifest check started H1's admission pass; settling `agent-1`'s declaration
  checked `human-1`'s cosignature under §9.4, which evaluated the revocation, whose
  signer's admission was that same unsettled declaration; the revocation's report was kept
  from that moment. As a record target, or with `program-1` as the signer, the same
  revocation was already `E_KEY_REVOKE_SIGNER`. H1 now evaluates such a record again once
  it is needed outside the pass. The text needs no change: §9.4 already says that the
  internal computation order does not govern, and §5.3 that material is the least fixed
  point. Embedders of an earlier H1 may have seen `E_KEY_UNKNOWN` (unverifiable) where the
  answer is invalid.

### Wire-visible changes (specification and the Python verifier)

- **"Declared `human`" in the `N_NO_HUMAN_SIGNATURE` condition is the governing class
  (§4.4, §5.3, registry; S4/H1).** The notice is reported for an `accepted`, valid record
  without a valid signature by a key declared `human`. §4.4 now says which declarations
  count: the key's governing class, taken from the structurally valid declarations of the
  verification context **including the record being verified** (the definition of a
  declared key in §4.4 step 5), trusted or not; rotation material is not a declaration.
  **Python changed:** it read the class of the declarations that entered its key state, so
  it reported the notice on a record target that declares its own key `human` and is
  cosigned only by an organization key (the target is not part of its own key state), and
  on a valid declaration cosigned by a key whose only declaration is untrusted. H1 already
  read the governing class. The reading, its "trusted or not" half included, is ruling
  S4/H1 in Appendix A and can be overturned.

### Vectors, tests and gates

- **Vectors**: 3 new main cases (812 → 815). No existing case changes.
  - `key-lifecycle/declared-human-org-cosigned-own-key-is-human` (record target, valid,
    `N_NO_HUMAN_SIGNATURE` absent): a fresh key declared `human`, self-signed and cosigned
    by `org-1` only;
  - `key-lifecycle/declared-org-cosigned-untrusted-human-container` (unverifiable
    `E_KEY_UNTRUSTED` from the untrusted declaration; the organization declaration valid,
    `N_NO_HUMAN_SIGNATURE` absent);
  - `container/revocation-by-key-owned-by-manifest-key` (invalid `E_KEY_REVOKE_SIGNER`;
    the manifest signature stays valid).
- **Ablation catalogue**: three `exact_pinned` S4 entries in `tools/anti_verification.py`:
  a record target's own declaration no longer counts (the first case goes red), only
  declarations in the key state count (the second), and an automated key whose owner is
  the revoked key has no material for a signature on that revocation — the outcome H1 kept
  before the fix (the third). The H1 change is reverse-verified on the Rust side.

## S3-FIX2: second revision of the S3 round — 2026-11-18 — DRAFT, UNRELEASED

Decisions 2026-11-18 #2 and #3 (the founder can overturn every item; the rules are
**decided by principle**). The narrow review of S3-FIX1 found that the Rust verifier took a zero-data zip
entry that carries the DOS directory attribute but whose name does not end with `/` for a
directory entry. S3-FIX1 had made directory entries leave the question whether `blobs/` is
present, so a zip without a blob listing that held such an entry `blobs/sha256` became
`valid` in H1 (high-1); the same reading had always let H1 accept such an entry named `foo`,
`blobs` or `records/x` (medium-1, N1). This revision fixes that reading and, by decision
#3, one more disagreement of the same loop that the review recorded (medium-2, N2). The `format`
identifier is unchanged; no error code is added; the registry stays at revision 8. No
conclusion of the frozen candidate set changes and no existing main vector changes.

### Fix (Rust verifier)

- **Only a final `/` makes a zip directory entry (§11.9 rule 4, S3-FIX2/N1).** H1 judged a
  directory entry by `name ends with "/" or DOS directory attribute`, and so **accepted**
  (verdict `valid`) a zip container that also held a zero-data entry with the attribute
  named `blobs/sha256` or `blobs/x` without a blob listing (`E_MANIFEST_BLOB`), `foo` or
  `blobs` (`E_CONTAINER_ENTRY`), or `records/x` (`E_MANIFEST_RECORD_EXTRA`); it did not report
  `N_READABLE_PRESENT` for such an entry `readable/x`; it left such an entry out of the §13
  declared total (`E_CONTAINER_ZIP` instead of `E_CONTAINER_SIZE` above the limit); and it
  did not count such an entry `manifest.json` as a member of a supplied previous zip (a
  duplicate member, `E_MANIFEST_CHAIN`, was linked). H1 now judges a directory entry by the
  final `/` alone, everywhere; the attribute is read only by the rule-4 check that an entry
  carrying it with data is `E_CONTAINER_ZIP`. Python already read rule 4 this way.
  Embedders of an earlier H1 should treat such archives as their codes say.
- **`N_READABLE_PRESENT` does not depend on the order of the central directory (§11.8,
  S3-FIX2/N2).** H1 stopped the zip entry checks at the first entry that failed them, so
  when an unsafe entry such as `../x` or `../x/` came before `readable/a`, the zip was
  `E_CONTAINER_ENTRY` (as it should be) but the notice was missing. H1 now checks every
  entry, as §11.8 already required ("whatever fails afterwards", read together with "the
  `readable/` entries that passed their own checks") and as Python did; verdicts and error
  codes do not change. It also remembers the name of every entry it has seen, a failing one
  included, so a later entry of the same name is a duplicate (Python already did; without
  this the full loop would have taken a regular `readable/a` after a symbolic link
  `readable/a` for the first of its name and reported the notice).

### Wire-visible changes (specification and the Python verifier)

- **"Carries data" is one test in rule 4 (§11.9, S3-FIX2/N1d).** An entry carries data when
  its compressed or its uncompressed size in the central directory is not zero, for a name
  ending `/` and for the DOS directory attribute alike, so a deflated empty member (two
  compressed bytes, uncompressed size 0) with the attribute is `E_CONTAINER_ZIP`. **Python
  changed:** for the attribute it looked at the uncompressed size only and took such a
  member for a zero-byte file (H1 already rejected it). The decision did not name this item;
  it settles the one remaining reading of the attribute the two verifiers did not share, and
  it can be overturned on its own.
- **Text only:** §11.9 rule 4 says that the attribute does not make a directory entry and
  where that matters (the layout, the presence of `blobs/`, the §13 declared total, the
  members of a supplied previous zip); the W7 phase-3 sentence, the §11.5 sentence on the
  previous zip (which read "a directory entry or a DOS directory-attribute entry carrying
  data") and `spec/error-codes.md` (`E_CONTAINER_ZIP`, `E_CONTAINER_ENTRY`,
  `E_MANIFEST_BLOB`) say the same; §11.8 and the `N_READABLE_PRESENT` row say that the
  notice holds regardless of the entries' order in the central directory; Appendix A lists
  the S3-FIX2 rulings; Q23 in
  `docs/open-questions.md` and `verifiers/rust/ARCHITECTURE.md` are updated.

### Vectors, tests and gates

- **Vectors**: 15 new main cases (797 → 812), all in `container/`. No existing case changes.
  - the attribute (0x10, made by MS-DOS) on a zero-data entry without a final `/`:
    `zip-dos-attribute-blobs-sha256-unlisted`, `-blobs-file-unlisted` (`E_MANIFEST_BLOB`),
    `-outside-layout` (`foo`), `-blobs-root-file` (`blobs`) (`E_CONTAINER_ENTRY`),
    `-records-extra` (`E_MANIFEST_RECORD_EXTRA`), `-readable-file` (valid,
    `N_READABLE_PRESENT`), `-declared-total-over-limit` (`E_CONTAINER_SIZE`), and
    `previous-zip-dos-attribute-duplicate-member` (`E_MANIFEST_CHAIN`);
  - a final `/` without the attribute is a directory entry: `zip-directory-entry-no-dos-attribute`
    (`foo/`, attributes 0) and `blobs-directory-entry-no-dos-attribute-zip` (`blobs/sha256/`,
    a Unix directory mode without the DOS bit), both valid;
  - `zip-dos-attribute-deflated-empty` (`E_CONTAINER_ZIP`, S3-FIX2/N1d);
  - `E_CONTAINER_ENTRY` with `N_READABLE_PRESENT` (S3-FIX2/N2):
    `readable-notice-after-unsafe-file-zip` (`../x` first), `-after-unsafe-directory-zip`
    (`../x/` first) and the control `readable-notice-before-unsafe-file-zip`; and
    `readable-duplicate-after-symlink-zip` (`E_CONTAINER_ENTRY`, the notice absent).
  The S3-FIX1 directory-entry cases all carried the attribute *and* a final `/`, so neither
  of the two mixed shapes was covered (narrow review low-3).
- **Ablation catalogue**: five `exact_pinned` S3-FIX2 entries in `tools/anti_verification.py`.
  Three turn the Python reading off: the attribute makes a directory entry again (the eight
  attribute cases above go red), a final `/` needs the attribute as well (the two cases
  without it, and the older `zip-slash-name-with-data` and
  `previous-zip-rule4-directory-with-data`), and the attribute rejects only a non-zero
  uncompressed size (`zip-dos-attribute-deflated-empty`). The other two turn N2 off in Python:
  the entry checks stop at the first failing entry (the two `readable-notice-after-*` cases
  go red), and a failing entry's name is forgotten (`readable-duplicate-after-symlink-zip`).
  The anchor of the older `zip-dos-directory-data` entry follows the changed Python line.
  Four older `exact_pinned` entries now also turn new cases red, and their `pinned_by`
  grows accordingly: `s3-blob-tree-from-files-only` (the two zero-data `blobs/` files with
  the attribute), `s3f-zip-directory-entries-layout` (`foo/` without it),
  `s3f-zip-directory-entry-blobs-presence` (`blobs/sha256/` without it) and
  `s3f-zip-directory-entry-path-safety` (`../x/` before `readable/a`).

## S3-FIX1: revision of the S3 round — 2026-11-17 — DRAFT, UNRELEASED

Decision 2026-11-17 #5 (the founder can overturn every item; the rules are **decided by
principle**). The two reviews of the S3 round found that the round's own §11.7 sentence on
directories below `blobs/` contradicted §11.9 rule 4, that the Rust verifier skipped the
path-safety check for zip directory entries, and that the differential fuzz still had two
older disagreements between the reference verifiers. This revision settles all of them and
the review's low items. The `format` identifier is unchanged; no error code is added; the
registry stays at revision 8. No conclusion of the frozen candidate set changes and no
existing main vector changes its input, verdict or codes (the notes of three S3 cases are
reworded).

### Security fix (Rust verifier)

- **Zip directory entries now pass the path-safety check (§11.9, S3-FIX1/Z2).** H1 skipped
  zero-data directory entries *before* the path-safety, symbolic-link and duplicate-name
  checks, so it **accepted** a zip container that also held a directory entry such as
  `../x/`, `a/../../x/` or `/abs/` (verdict `valid`), although §11.9 forbids `..` segments
  and absolute paths in every entry. It now reports `E_CONTAINER_ENTRY`, as Python did.
  Embedders of an earlier H1 should treat such archives as invalid.

### Wire-visible changes (specification and both verifiers)

- **Zip directory entries take no part in the layout (§11.1, §11.7, §11.9 rule 4,
  S3-FIX1/Z1).** In the zip form a zero-data directory entry is ignored for the layout and
  for whether `blobs/` is present: `blobs/` is present only through a file entry. A zip
  whose only extra entry is `foo/`, `blobs/sha512/` or `blobs/sha256/sub/` is valid, with or
  without a blob listing, and so is a zip without a listing whose only `blobs/` entry is the
  directory entry `blobs/sha256/`. The S3 sentence that called a directory below `blobs/` a
  layout violation now speaks of a **file** below it. The directory form is unchanged: a real
  directory outside the layout is `E_CONTAINER_ENTRY`, empty or not. **Python changed:** it
  judged such zips `E_CONTAINER_ENTRY` (and, from the S3 round, a zip whose only `blobs/`
  entry was a directory entry `E_MANIFEST_BLOB`). **H1 changed:** without a listing it
  reported `E_MANIFEST_BLOB` for a zip with a directory entry below `blobs/`.
- **`N_IDEMPOTENCY_DUPLICATE` (§5.4, S3-FIX1/R1).** A pair is two records with the same
  `origin` and `actor.idempotency_key`, nothing else (not `actor.key`), and every record
  whose envelope structure passes takes part, whatever its verdict (a record whose `sigs`
  fail included). **Python changed:** it also compared `actor.key`, and it skipped records
  whose `sigs` failed.
- **`E_LABEL_LOCAL_ONLY_EXPORTED` (§8.5, S3-FIX1/R3).** Read over the same records as R1: a
  `local-only` record whose `sigs` fail is still an exported `local-only` record. **Python
  changed:** it skipped such records. This item applies the reading of R1 to the only other
  cross-record rule that read fully parsed envelopes only; the decision did not name it, and
  it can be overturned on its own.
- **§4.4 step 5 waits for the owner's trust (§9.1 rule 3, S3-FIX1/R2).** A declaration of an
  `agent`/`program`/`device` key signed only with unknown algorithms, whose owner resolves
  but is not trusted, is `unverifiable` with `E_KEY_UNTRUSTED`, not with the step-5
  `E_SIG_UNVERIFIABLE`. **H1 changed** (Python already did this).
- **The digest-string grammar everywhere (§2.7, S3-FIX1/D1).** Every reader of a digest
  string applies the whole grammar: the algorithm-name pattern, its 32-byte bound and 1–128
  lowercase hexadecimal digits. The 64 digits of `sha256` are a requirement of the
  algorithm, not of the grammar. **Python changed:** references and erased placeholders used
  a laxer check (any `[a-z0-9-]` algorithm name, any length), so a reference digest
  `sha--256:ab` or one with 129 hex digits was an unsupported algorithm (the reference
  `unverifiable`) instead of `E_ENV_REFS`, and such a placeholder digest was accepted instead
  of `E_KIND_BODY_SCHEMA`; the one strict check now lives in `encoding.is_digest_string`
  (the private copy in `manifest.py` is gone). **H1 changed:** a reference digest `sha256:`
  with another number of digits than 64 resolved like a sha256 digest (`missing` when the
  target is absent); it is now `unverifiable`, like an unsupported algorithm, as in Python.
- **Text only:** §11.7 says why step (3) reports one code while §14.5 lets a failing stage
  report every violation it finds, and that `blobs` is the last member checked; a listed
  `size` above `MAX_BLOB_BYTES` is rule 3 although it can be seen in `manifest.json`; Q23
  (reasoning and locations) and `verifiers/rust/ARCHITECTURE.md` (its step 10 is the spec's
  step (9)) are corrected; Appendix A lists the S3-FIX1 rulings.

### Vectors, tests and gates

- **Vectors**: 20 new main cases (777 → 797). No existing case changes its input, verdict
  or codes; the notes of `container/blobs-unknown-directory`, `-unknown-directory-zip` and
  `blobs-sha256-subdirectory-zip` are reworded: the *file* below `blobs/` is what is
  rejected, and a zero-data zip directory entry on its own is ignored (review B medium-1).
  The new cases:
  - `container/` (11): valid `zip-directory-entry-outside-layout`,
    `blobs-directory-entry-unknown-listed-zip`, `-unknown-unlisted-zip`,
    `-sha256-subdirectory-listed-zip`, `-sha256-subdirectory-unlisted-zip`,
    `-sha256-only-zip`, `blobs-directory-entries-empty-listing-zip`; `E_CONTAINER_ENTRY`
    `zip-directory-entry-dotdot`, `-dotdot-nested`, `-absolute`; `E_MANIFEST_SCHEMA`
    `blobs-listing-too-many-first-unsupported` (the count is checked before any entry);
  - `actor/` (2): `idempotency-duplicate-sigs-malformed` (review A R1),
    `idempotency-duplicate-other-signer` (R1b);
  - `labels/` (1): `local-only-exported-sigs-malformed`;
  - `key-lifecycle/` (1): `owner-untrusted-device-unknown-algorithm-only` (review A R2);
  - `ref/` (3): `digest-algorithm-name-malformed`, `digest-hex-too-long` (`E_ENV_REFS`),
    `digest-sha256-wrong-length` (valid, the reference unverifiable);
  - `erasure/` (2): `placeholder-digest-algorithm-name-malformed`,
    `placeholder-digest-hex-too-long`.
- **Ablation catalogue**: `tools/anti_verification.py` gains `exact_pinned`: for every S3 and
  S3-FIX1 entry the vectors a mutation turns red must be exactly its `pinned_by`, or the
  entry is a catalogue error. Nine S3-FIX1 entries turn the Python changes off one by one
  (directory entries in the layout, in the presence of `blobs/` and in the path check; the
  idempotency key, the idempotency and local-only record sets; the algorithm-name pattern and
  the 128-digit bound; the `MAX_BLOBS` count before the entries); the S3 entry that used the
  old lax `encoding.is_digest_string` is replaced by the two grammar entries. One more entry
  (an oversized blob file not counted as an extra file) is a documented equivalent mutant:
  `MAX_BLOB_BYTES` equals `MAX_CONTAINER_UNCOMPRESSED_BYTES`, so such a file is reported as
  `E_CONTAINER_SIZE` at step (1) first.
- **Schema**: `schemas/ref.json` `$defs.digest` is one pattern with the whole §2.7 grammar
  (it accepted any number of hex digits for another algorithm and rejected `sha256:` with
  another number of digits than 64); `tools/check_schemas.py` failed on the new `ref/`
  vectors without it.
- **REUSE**: the two SPDX lines that `tools/gen_vectors_extra.py` writes into the frozen
  README are wrapped in `REUSE-IgnoreStart` / `REUSE-IgnoreEnd`, so REUSE 6.x passes as well
  as the 5.0.2 that CI pins.

## S3 round: blob error codes — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #44 (the founder asked for this round; its rules are **decided by
principle** and the founder can overturn every item). The two MW2 reviews (Mnemoweave blob
writer) found that the two reference verifiers gave different codes, and sometimes different
verdicts, for blob listings and blob files that no main vector covered, and that §11.2,
§11.7 and §13 contradicted each other on the codes: §11.7 said "at most 10,000 blobs … all
violations … `E_MANIFEST_BLOB`", §13 fixed `MAX_BLOBS` to `E_MANIFEST_SCHEMA` (Q24), and
§11.2 said a malformed `blobs` is `E_MANIFEST_SCHEMA`. The `format` identifier is unchanged;
no error code is added; the registry moves to revision 8. No conclusion of the frozen
candidate set changes and no existing main vector changes.

### Wire-visible changes (specification and both verifiers)

- **One rule for the listing codes (§11.2, §11.7, S3/B1).** A malformed `manifest.blobs` is
  `E_MANIFEST_SCHEMA`: not an array (`null` included), more than `MAX_BLOBS` entries, an
  entry that is not a closed `{digest,size}` object, a digest without the §2.7 digest-string
  grammar (uppercase hex, no `:`, a malformed algorithm name, an empty or over-long
  hexadecimal part), a size that is not a non-negative integer. A well-formed listing that
  names a digest other than `sha256:<64 lowercase hex>` (an unsupported algorithm, which
  §2.7 calls structurally valid, or `sha256` with another number of digits), or whose
  digests are not strictly ascending (a repeated digest included), is `E_MANIFEST_BLOB`.
  Both are decided at the manifest-structure step (`records: []`) in a fixed order: the
  array, the count, each entry in array order (shape, grammar and size, then the sha256
  form), then the order. An empty array means no blobs, like an absent member. **Python
  changed:** it reported `E_MANIFEST_SCHEMA` for an unsupported algorithm, a wrong-length
  sha256 digest, an out-of-order listing and a repeated digest; H1 already reported
  `E_MANIFEST_BLOB` in this order. The Python digest check for blobs now uses the full §2.7
  grammar (algorithm-name grammar, at most 128 hex digits), as H1 does.
- **`MAX_BLOBS` stays `E_MANIFEST_SCHEMA` (§11.7, §13, S3/B2).** The §13 table is fixed by
  Q24; §11.7 no longer claims that every blob violation is `E_MANIFEST_BLOB`. Both verifiers
  already behaved this way.
- **Extra blob files whatever their names (§11.1, §11.7, S3/B3).** Every file directly in
  `blobs/` or `blobs/sha256/` that is not a listed blob is an extra file, `E_MANIFEST_BLOB` at
  the blob step, in both container forms; `blobs/` is present in the zip form when some
  entry name starts with `blobs/`. **Python changed:** it judged a container **valid** when
  `blobs/` held a file whose name is not `blobs/sha256/<64 lowercase hex>` (for example
  `blobs/stray`, `blobs/sha256/not-a-digest`, 65 hex digits, uppercase hex) next to a
  non-empty listing, and in the zip form also without a listing; it now reports
  `E_MANIFEST_BLOB`, as H1 did.
- **Deeper directories in `blobs/` (§11.1, S3/B4).** A file below a directory inside `blobs/`
  other than `blobs/sha256/`, or below a directory inside `blobs/sha256/`, is
  `E_CONTAINER_ENTRY` at entry enumeration in both forms. **H1 changed:** in the zip form
  (and for an in-memory file map) it reported such a file as an extra blob file,
  `E_MANIFEST_BLOB`, although its directory walk already reported `E_CONTAINER_ENTRY`;
  Python already reported `E_CONTAINER_ENTRY`. This is the only H1 change; embedders of an
  older H1 differ from this revision only on such zip containers (invalid either way).
- **Registry.** `E_MANIFEST_SCHEMA` lists the malformed listing, `E_MANIFEST_BLOB` the
  well-formed listing violations and the extra files whatever their names,
  `E_CONTAINER_ENTRY` the deeper directories in `blobs/`.

### Vectors, tests and gates

- **Vectors**: 28 new main cases under `container/` (749 → 777), no existing case changed:
  - `E_MANIFEST_SCHEMA` at the manifest-structure step: `blobs-listing-null`,
    `-entry-unknown-member`, `-size-string`, `-size-negative`, `-uppercase-hex`,
    `-digest-without-algorithm`, `-algorithm-name-malformed`, `-hex-too-long`,
    `-too-many` (10,001 entries), and the order cases `-malformed-then-unsupported`,
    `-malformed-and-out-of-order`;
  - `E_MANIFEST_BLOB` at the manifest-structure step: `blobs-listing-unsupported-algorithm`,
    `-sha256-wrong-length`, `-out-of-order`, `-duplicate-digest`,
    `-unsupported-then-malformed`;
  - the blob step: `blobs-listing-at-limit-files-missing` (exactly 10,000 entries, the
    boundary of `-too-many`), `blobs-listing-empty-array` (valid),
    `blobs-listing-empty-array-with-blob-file`, `blobs-extra-file-not-a-digest` and its zip
    form, `blobs-extra-file-hex-65`, `blobs-extra-file-at-blobs-root`,
    `blobs-extra-file-uppercase-hex-zip`, `blobs-no-listing-extra-file-zip`;
  - `E_CONTAINER_ENTRY`: `blobs-unknown-directory` and its zip form,
    `blobs-sha256-subdirectory-zip`.
- **Ablation catalogue**: seven S3 entries in `tools/anti_verification.py` (the Python
  changes turned off one by one, each killed by the vectors it names).
- **Rust probe**: `blob_tree_paths_are_judged_alike_in_every_input_form` judges seven blob
  paths in the in-memory, zip and directory forms.
- `vectors/README.md`: the counts, and the verdict distribution, which had not been
  updated since 731 cases.

## Rust verifier MSRV 1.88 — 2026-11-16 — DRAFT, UNRELEASED

The Rust verifier declared `rust-version = "1.87"`, but its locked dependency `sha2` 0.11.1
declares `rust-version = "1.88"`, so the crate could not build on 1.87. The declared MSRV is now
1.88 (`verifiers/rust/Cargo.toml`, `verifiers/rust/README.md`). Every other locked registry
dependency declares 1.87 or lower. Found by the Zoeweave Z2 review. No code or vector changes.

## S2 round, revision 6 (S2-FIX6) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #13 (decided by principle; the founder can overturn every item): the
pre-merge reviews of the S2 round. The `format` identifier is unchanged; no error code is
added; the registry stays at revision 7. No conclusion of the frozen candidate set changes.

### Wire-visible changes (specification and Python reference verifier)

- **Where the S2-FIX5 material rule applies (§5.3, §9.4).** S2-FIX5 said a structurally
  valid declaration supplies material "on another record"; it supplies material, without
  trust, only for a cosignature on another declaration (an owner cosignature included),
  for an owner lookup, for the manifest signature and for a supplied previous manifest's
  signature. A signature on any other record needs a trusted or semantically valid
  declaration; otherwise it is `unverified`, `E_KEY_UNKNOWN` with `N_KEY_UNDECLARED`. A
  declaration that is invalid for another reason (for example `E_KEY_CLASS_CONFLICT`)
  still supplies material in those places. The §5.3 semantic-validity sentence now covers
  governing a window, establishing trust and rotation material only, and §9.4 no longer
  says its rule "applies to manifest signatures as well" (it refers to §11.3 instead;
  `docs/open-questions.md` §6 entry 33 is decided by this). The reference verifier already
  behaved this way.
- **Rooted material (§5.3).** A declaration's other signatures are verified only against
  material that does not depend on the declaration itself (the least fixed point): two
  declarations that only cosign each other supply no material. The reference verifier
  already behaved this way.
- **Owner lookup first (§9.1 rule 3, F85).** An owner that cannot be resolved is
  `E_KEY_UNKNOWN` even when no `sigs` entry is by the owner key, before the owner
  cosignature rule (`E_KEY_DECLARED_NOT_COSIGNED`) and before the §4.4 step 5 outcome
  (§14.5). The reference verifier already behaved this way.
- **Grant chain order (§5.5.2 step 6).** The whole chain is judged for revocation before
  any link's window: a link revoked anywhere is `E_GRANT_REVOKED` even when a nearer link
  (the cited grant included) is already outside its window. The reference verifier used to
  judge link by link and reported `E_GRANT_EXPIRED`; it now walks the chain (steps 1–5)
  first and then judges every link's revocation and every link's window.
- **Registry.** `E_GRANT_GRANTER` (registry and `weave.grant.md`) no longer lists a parent
  outside its window or revoked: those are `E_GRANT_EXPIRED` / `E_GRANT_REVOKED`
  (§5.5.2 step 6). `E_GRANT_REVOKED` names the chain-wide order.
- **Provenance.** S2-FIX5 is marked "decided by principle" (decision 2026-11-16 #9 was
  decided by principle, the founder can overturn it), in the specification, this file and
  `docs/open-questions.md`; §9.1 rule 3 also cites S2-FIX5.

### Vectors, tests and gates

- **Vectors**: eighteen new main cases (731 → 749), no existing case changed:
  - material scope: `key-lifecycle/note-by-untrusted-declared-key-forged`,
    `cosignature-by-untrusted-declared-key-forged`,
    `container/manifest-signer-declaration-class-conflict`;
  - rooted material: `container/manifest-signer-mutual-cosignature-cycle`;
  - owner lookup first: `key-lifecycle/owner-unresolved-device-self-signed`,
    `owner-unresolved-device-unknown-algorithm-only`, `owner-resolves-device-self-signed`,
    `owner-resolves-device-unknown-algorithm-only`,
    `owner-declaration-cosignature-fails-device-owner-cosigned`;
  - grant chain order: `grant/ancestor-revoked-cited-expired`,
    `sub-grant-record-ancestor-revoked-cited-expired` and their controls
    `cited-expired-ancestor-not-revoked`, `sub-grant-record-cited-expired-ancestor-not-revoked`;
  - governing window (§5.3 text unchanged; a declaration that is not semantically valid
    governs no window): `key-lifecycle/window-not-from-invalid-declaration-undeclared`,
    `-compromised` and their controls `window-from-valid-declaration-undeclared-control`,
    `-compromised-control`; and `key-lifecycle/window-not-from-untrusted-declaration`
    (§9.1 rule 4: an untrusted declaration governs no window either; F87 of the Rust
    follow-up).
- **Ablation catalogue**: eight S2-FIX6 entries; `grant-parent-revoked`,
  `grant-parent-expired` and `fix5-grant-revoked-first` follow the chain-wide step 6 (the
  first two are now single sites, no longer documented equivalents), and
  `fix1-q5-walk-bounded` is now killed by the depth-9/10 step-6 vectors (no longer an
  equivalent mutant).
- **Rust verifier**: not changed here. Its follow-up binary (`r2/rust-s2`, `b714a70`, which
  already takes no window from a declaration that is not admitted or not trusted) passes
  747 of the 749 main cases; `grant/ancestor-revoked-cited-expired` and
  `grant/sub-grant-record-ancestor-revoked-cited-expired` are its next increment.

## H1-S5 (Rust follow-up of S2-FIX6) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #14: the Rust verifier follows S2-FIX6 (decision 2026-11-16 #13). No
specification, schema, vector, tool or Python change. Both implementations now follow
revision 3 including S2-FIX6: each passes the 749 main and the 202 candidate regression
vectors, and the gate-3 allow list stays empty.

### Changed (Rust verifier and its scripts)

- **Grant chain order** (§5.5.2 step 6): the whole chain is judged for revocation before
  any link's window, so a link revoked anywhere is `E_GRANT_REVOKED` even when a nearer
  link (the cited grant included) is already outside its window; it used to be judged link
  by link (`E_GRANT_EXPIRED`).
- **The rest of S2-FIX6** (material scope, rooted material, owner lookup first, the
  governing window): no change; the Rust verifier already followed it.
- **`scripts/diff_fuzz.py`**: exits 1 when any mutant's conclusions differ.

## H1-S4 (Rust fixes from the H1-S3 reviews) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #13: the Rust verifier fixes the two defects the pre-merge reviews of
H1-S3 found, and one more found while testing them. No specification, schema, vector, tool
or Python change; the S2-FIX6 specification round is not merged here yet.

### Changed (Rust verifier)

- **Governing window** (§5.3, §9.1 rule 4; `docs/h1-findings.md` F86, F87): only a
  declaration valid in the trust closure **and** admitted under §5.3 (every signature other
  than the subject key's passes, §9.4 included) governs a key's validity window, decided
  where material is used. A declaration with an undeclared or compromised cosigner, and an
  untrusted declaration, used to govern it and could make later declarations and records
  `E_KEY_EXPIRED`.
- **Cost of §5.3 admission** (F88): admission is settled once per declaration, over the
  strongly connected components of the cosignature graph (dependencies first, a worklist to
  the least fixed point inside a component), and Ed25519 equations are memoised. A graph in
  which every declaration is cosigned by the two before it took time exponential in its
  length (22 declarations: 26 s), a chain took quadratic time (600 links: 52 s) and one call-
  stack level per link; both now take under a second.

## H1-S3 (Rust follow-up of S2-FIX4 and S2-FIX5) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #10: the Rust verifier follows S2-FIX4 and S2-FIX5 (decisions
2026-11-16 #4 and #9). No specification, schema, vector, tool or Python change. Both
implementations now follow revision 3 including S2-FIX5: each passes the 731 main and the
202 candidate regression vectors, and the gate-3 allow list stays empty.

### Changed (Rust verifier)

- **Material for a signature check** (§5.3, S2-FIX5, in the scope S2-FIX6 states): a
  `weave.key.declared` record supplies material without trust — for a cosignature on
  another declaration (an owner cosignature included), for an owner lookup, for the
  manifest signature and for a supplied previous manifest's signature — only when it
  passes the §14.1 structural group (`sigs` present and well formed, the body schema); a
  declaration without `sigs` or without `key_type` used to supply it there. A signature on
  any other record still needs a trusted declaration (unchanged). An owner resolves (§9.1 rule 3) only through a
  structural declaration whose signatures other than its subject key's all pass, also at
  §4.4 step 5 (`docs/h1-findings.md` F85: an owner declaration cosigned by an undeclared
  key used to resolve, giving `E_KEY_DECLARED_NOT_COSIGNED` instead of `E_KEY_UNKNOWN`).
- **S2-FIX4** (F83, F84) and the S2-FIX5 grant order: no change; the Rust verifier
  already followed them.

## S2 round, revision 5 (S2-FIX5) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #9 (decided by principle; the founder can overturn it): the two
specification ambiguities the S2-FIX4 differential fuzzing left. The `format` identifier is unchanged; no error code is
added; the registry stays at revision 7. No conclusion of the frozen candidate set changes.

### Wire-visible changes (specification and Python reference verifier)

- **Which declarations supply verification material (§5.3).** A declaration supplies the
  material a cosignature on another declaration, the manifest signature or a supplied
  previous manifest's signature by its key is verified against (S2-FIX6 narrowed the
  wording "on another record": other records need a trusted or semantically valid
  declaration) and resolves an owner only when it passes
  the §14.1 structural group and every signature other than its subject key's passes; trust
  is not required (T17/A-L8). A declaration without `sigs` or whose body fails its schema
  (a missing `key_type`) supplies none. The reference verifier used to verify cosignatures
  and the manifest signature against such declarations (it already refused a missing
  `key_type` for cosignatures).
- **A grant both revoked and outside its window (§5.4).** `E_GRANT_REVOKED`, not
  `E_GRANT_EXPIRED`: §5.4 now lists the revocation rule first, as §5.5.2 step 6 and the
  grant kind page do (order only).

### Vectors, tests and gates

- **Vectors**: six new main cases (725 → 731): `key-lifecycle/declaration-key-type-absent-supplies-no-material`,
  `declaration-sigs-absent-supplies-no-material`, `cosigner-declaration-key-type-absent`,
  `container/manifest-signer-declaration-not-structural`, `grant/revoked-and-expired`,
  `erasure/actor-program-basis-revoked-and-expired`. One existing main case changes by the
  ruling: `key-lifecycle/owner-declaration-sigs-absent` (S2-FIX3) — the owner's cosignature
  on the device declaration is now `unverified` with `N_KEY_UNDECLARED` (its conclusion,
  unverifiable `E_KEY_UNKNOWN`, is unchanged).
- **Ablation catalogue**: three S2-FIX5 entries; `fix3-f73-owner-structural` is now a
  documented equivalent (owner and signature lookups read one map).
- **Rust verifier**: not changed here. The Rust follow-up binary (`r2/rust-s2`, `dcaffa2`)
  passes the frozen set and 728 of the 731 main cases; the three others
  (`key-lifecycle/owner-declaration-sigs-absent`, `cosigner-declaration-key-type-absent`,
  `container/manifest-signer-declaration-not-structural`) are its next increment.

## S2 round, revision 4 (S2-FIX4) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #4 (decided by principle — the specification's own text; the founder
can overturn every item): the two differences the Rust follow-up's differential fuzzing
left against S2-FIX3 (`docs/h1-findings.md` F83, F84 on the Rust branch). The `format`
identifier is unchanged; no error code is added; the registry stays at revision 7. No
conclusion of the frozen candidate set changes.

### Wire-visible changes (specification and Python reference verifier)

- **No manifest material from a declaration that supplies none (F83, §5.3, §11.3).** A
  declaration with another signature that does not pass, and a `weave.key.rotated` record
  that is not semantically valid, supply no material for the manifest signature or a
  supplied previous container's manifest signature either: such an entry is judged as an
  undeclared key's (`E_KEY_UNKNOWN`), its equation is not evaluated, and it adds no
  `L_KEY_TRUST_TOFU`. The reference verifier used to take that material at step (5)
  (reporting `E_MANIFEST_SIG_INVALID`, or no code and `L_KEY_TRUST_TOFU`) and for the
  previous-manifest link; it now verifies the record set before the manifest equation.
- **The TOFU predicate on key-lifecycle records (F84, §14.9).** Only the `actor.key`
  signature takes part; it is context-trusted when its material came from a context record
  other than the record itself, even when its equation fails (S2/F42); a cosignature never
  takes part. The reference verifier never counted a declaration's `actor.key` signature
  verified against another context declaration's material (a declaration without
  `body.key`), and counted a context-material cosignature on a revocation.

### Vectors, tests and gates

- **Vectors**: nine new main cases (716 → 725): `container/manifest-signer-declaration-owner-altered`
  and `-key-type-absent` (the two F83 reproductions), `container/manifest-signer-rotation-old-signature-fails`,
  `container/previous-signer-owner-declaration-body-absent` (the second F84 reproduction, an
  F83 shape at the previous-manifest link), `container/manifest-signer-declared-untrusted`
  (A-L8 guard: an untrusted declaration with no other signature still supplies material),
  `key-lifecycle/declaration-body-key-absent-actor-tofu` and `-equation-fails` (the first
  F84 reproduction), `key-lifecycle/revocation-context-cosignature-not-tofu` and
  `device-declaration-context-owner-cosignature-not-tofu`. No existing case changed.
- **Unit tests**: `test_container.py` — the A-L8 test now uses the untrusted-declaration
  vector; its old setup (a declaration whose cosigner has no material) is pinned as
  `E_KEY_UNKNOWN`.
- **Ablation catalogue**: six S2-FIX4 entries; `s2-f42-tofu-after-equation` re-anchored on
  the new predicate function (the same mutation).
- **Rust verifier**: not changed and no follow-up needed. The Rust follow-up binary
  (`r2/rust-s2`, `dcaffa2`) passes all 725 main cases and the frozen set.

## H1-S2 (Rust follow-up of the S2 round) — 2026-11-15 — DRAFT, UNRELEASED

Decision 2026-11-15 #20: the Rust verifier follows the S2 round of revision 3 and its
revisions S2-FIX1, S2-FIX2, S2-FIX2b and S2-FIX3 (decisions 2026-11-15 #8, #18, #22 and
#32, 2026-11-16 #1). No specification, schema, vector or Python change. Both
implementations now follow revision 3 including S2: each passes the 716 main and the 202
candidate regression vectors, and the gate-3 allow list is empty.

### Changed (Rust verifier)

- **Rotation key ids** (§9.2 rule 2, §14.5; S2/F61-3): a `new_key`/`old_key` that is not
  a key id is `E_KIND_BODY_SCHEMA` before the signature layer (`sigs` `[]`).
- **Key-lifecycle trust** (§5.3, §9.4; S2-FIX1/Q2): a declaration whose cosignature fails
  §9.4 supplies no key material and no trust; a rotation whose only §9.4 failure is its
  new-key signature still supplies the new key's material, one whose old-key signature
  fails supplies none.
- **Signature entries** (§4.4 step 2, §14.5; S2-FIX1/T2): invalid first — an invalid entry
  decides before an unresolved key's `E_KEY_UNKNOWN`.
- **Erasure actor** (kind page; S2-FIX1/Q1, S2-FIX2/U1): a present but invalid
  authorising grant is `E_ERASE_ACTOR`; the lookup, the coverage and the chain validity
  follow in that order, for an agent's grant and a program's or device's basis alike.
- **Grant chain step 1** (§5.5.2, §5.4; S2-FIX2/U2, Q6): a parent or cited grant record
  that is present but itself invalid is `E_GRANT_GRANTER`; one that cannot be
  established stays `E_GRANT_UNRESOLVED`.
- **Manifest signature entries** (§11.3; S2-FIX2/U5, S2-FIX2b): an equation failure
  (`E_MANIFEST_SIG_INVALID`) first, then an invalid §9.4 outcome of a declared signing
  key, and only then `E_KEY_UNKNOWN`, which an unverifiable §9.4 outcome does not
  override.
- **Step (7) order** (§4.4 step 5, §14.5; S2-FIX1/Q3): for a signer-constrained kind the
  step-5 outcome is reported after the kind's other rules (delegated-grant chain,
  declaration owner and class, consent-revocation target).
- **§5.4 order** (S2/F69-3): grantee and kind/action before the grant's window and
  revocation.
- **Check 10 bounds** (§12.2; S2-FIX1/Q4): RSA modulus 2,048–8,192 bits, odd
  65,537 ≤ `e` < 2^256, strict-DER `Ecdsa-Sig-Value` with `r`, `s` in [1, n − 1], checked
  explicitly (`E_TS_CMS`).
- **1a by universal tag number** (§12.2; S2-FIX1/T3, S2-FIX2/U4): REAL, RELATIVE-OID;
  TIME, DURATION, DATE, TIME-OF-DAY, DATE-TIME, OID-IRI and RELATIVE-OID-IRI rejected; no
  ESC in NumericString, PrintableString, IA5String, VisibleString and UTF8String; the
  ISO 2022 register types judged by §11.4 and §8.23.5.4 from the Table 3 designations;
  whole UniversalString/BMPString units.
- **`--tsa-trust` anchors** (§14.1, §12.2 1e; S2/F62, F63): an anchor is judged by the
  module walk, the typed primitives' canonical content, the version constraints and 1a on
  every `extnValue`; open types only by framing (a non-UTF-8 subject no longer stops the
  `vectors` run).
- **`N_READABLE_PRESENT`** (§11.8; S2-FIX1/T8, S2-FIX2/U7): withheld only when the
  archive fails in phases 1–4 of the zip check order.
- **Review A low-1** (no vector; tests in `tests/s2_followup.rs`): a 33-level array is
  `E_JSON_SIZE` and a top-level `18446744073709551616` is `E_JSON_NUMBER_RANGE` (the
  top-level shape is judged after the value); a keyset declaration that fails its own
  checks supplies no key material (§14.1), and keyset material is preferred for the TOFU
  predicate.
- **Differential fuzzing** (no vector; tests in `tests/s2_followup.rs`,
  `docs/h1-findings.md` F73–F81): §10.3 applies only with a placeholder present, and a
  structurally failed erasure record is not the attested record (S2/F48 read
  symmetrically); every `format` defect of a placeholder is `E_KIND_BODY_SCHEMA`;
  an unlisted `.tsr` with no listed receipt leaves no timestamp evidence for §9.4; trust
  is not handed on through a declaration that supplies no material (Q2).
- **S2-FIX3** (decision 2026-11-16 #1): a rotation without `new_public_key` is
  `E_KEY_ROTATION_KEYS` before key resolution (F74); the consent signer is `actor.key`
  (F81); §10.3 rule 1 for every valid erasure record and every one a placeholder names, a
  missing or malformed placeholder being `E_ERASE_DIGEST_MISMATCH` (F80); a declaration
  with any other signature that does not pass supplies no material and never keeps itself
  trusted (F72); `L_LABELS_ARE_CLAIMS` from the record as parsed (F78).
- **Gate 3**: `verifiers/rust/scripts/gate3_known_differences.json` is empty again.

## S2 round, revision 3 (S2-FIX3) — 2026-11-16 — DRAFT, UNRELEASED

Decision 2026-11-16 #1 (decided by principle — invalid first, the specification's own
text; the founder can overturn every item): the differences the Rust follow-up's
differential fuzzing found between the two verifiers (`docs/h1-findings.md` F70–F82 on the
Rust branch). The `format` identifier is unchanged; no error code is added; the registry
stays at revision 7. No conclusion of the frozen candidate set changes.

### Wire-visible changes (specification and Python reference verifier)

- **Trust is not handed on through a declaration that supplies no material (F72, §5.3).**
  A declaration with another signature that does not pass (unresolved key, failed
  equation, failed §9.4) supplies no material of any kind — also not for verifying a
  cosignature on another declaration or for resolving an owner — and a declaration never
  keeps itself trusted through its own earlier verdict. The reference verifier used to
  keep such a chain valid (a key cosigned by a key whose own declaration failed Q2).
- **Owner resolution (F73, §9.1).** Only through a declaration that passes the §14.1
  structural group: an owner whose only declaration has no `sigs` is `E_KEY_UNKNOWN`.
- **`refs` duplicates (F76, §6.1).** Whole reference values are compared; entries that
  differ only in `kind` or `hints` are not duplicates (were `E_ENV_REFS`).
- **Actor key class (F77, §5.1).** Compared without a verified signature, before the grant
  coverage: an agent record whose `actor.key` is declared `human` is
  `E_ACTOR_KEY_TYPE_MISMATCH` even with unknown-algorithm signatures only (was
  `E_GRANT_UNRESOLVED`).
- **Manifest signature and revocations (F79, §9.4, §14.5).** Only valid revocations affect
  the manifest signature, and its §9.4 outcome is reported at step (5), before the
  level/chain and records-listing stages.
- **Erasure cross-checks (F80, F82, §10.3).** Only erasure records that pass the structural
  group are erasure records (a placeholder naming one without `sigs` is
  `E_ERASE_ATTESTATION`); rule 1 also applies to an erasure record a placeholder names
  whatever its verdict (`E_ERASE_DIGEST_MISMATCH`). A valid erasure record without a
  well-formed placeholder stays `E_ERASE_DIGEST_MISMATCH` (written down).
- **Container step (1) (F75, §11.9).** A layout violation and a member read failure are
  reported together (`E_CONTAINER_ENTRY` + `E_CONTAINER_ZIP`).
- **Report details (F78, §14.6, §14.9).** `L_LABELS_ARE_CLAIMS` and `L_ERASED_*` follow the
  records as parsed for record targets too (the limitations of ten main and five frozen
  record-target cases change, not their conclusions); entry names compare exactly, so a
  root `Manifest.json` no longer reads as the manifest on a case-insensitive file system.
- **Written down without a behaviour change of the reference verifier:** a rotation without
  `new_public_key` is `E_KEY_ROTATION_KEYS` before key resolution with `sigs` `[]` (F74); the
  consent signer is `actor.key` (F81); "top-level value not an object" is decided after the
  value (F70); an anchor's typed primitives follow 1c (F71).

### Vectors, tests and gates

- **Vectors**: 27 new main cases (689 → 716): `jcs/top-level-*` (3), `ref/refs-differ-only-*`
  (2), `actor/agent-with-human-key-unknown-alg-only`, `actor/consent-signed-by-other-human-key`,
  `labels/labels-on-record-failing-envelope`, `key-lifecycle/declaration-*` (4),
  `owner-declaration-sigs-absent`, `rotation-new-public-key-missing`/`-renamed`,
  `mutual-revocation-order-a-manifest-after-both`, `container/readable-root-regular-file-zip-member-crc`,
  `container/manifest-sig-*` (3), `container/labels-on-record-failing-envelope`, and
  `erasure/*` (6). No existing case changed.
- **Unit tests**: `test_s2_fix3.py` (self-trust, anchor typed primitives, exact entry names,
  record-command limitations).
- **Ablation catalogue**: 16 S2-FIX3 entries (one documented equivalent, pinned by a unit
  test).
- **Rust verifier**: not changed here. The Rust follow-up binary (`r2/rust-s2`, `78e1c24`)
  passes the frozen set and 707 of the 716 main cases; the nine others and the
  record-target limitations of F78 are its next increment.

## S2 round, revision 2 supplement (S2-FIX2b) — 2026-11-15 — DRAFT, UNRELEASED

Decision 2026-11-15 #32 (decided by principle; the founder can overturn it): the §9.4
half of U5. The `format` identifier is unchanged; no error code is added.

- **Manifest signature entries, §9.4 outcome (§11.3).** A verified manifest signature
  entry of a declared key whose §9.4 outcome at the manifest's `created_at` is invalid
  (`E_KEY_REVOKED`, `E_KEY_COMPROMISED`, `E_KEY_EXPIRED`) decides the manifest signature
  even beside an entry whose key is undeclared; before, the undeclared key's
  `E_KEY_UNKNOWN` (unverifiable) masked a retired or compromised manifest signing key. An
  unverifiable §9.4 outcome (`E_TS_UNTRUSTED`) still leaves `E_KEY_UNKNOWN` as the code.
  No conclusion of the frozen candidate set changes (none of its manifest signatures has
  more than one entry).
- **Vectors**: 5 new main cases (684 → 689): `container/manifest-sig-retired-key-beats-unknown-key`,
  `manifest-sig-compromised-key-beats-unknown-key`, their single-entry controls
  `manifest-sig-retired-key-only-entry` and `manifest-sig-compromised-key-only-entry`, and
  `manifest-sig-untrusted-receipt-keeps-unknown-key` (unverifiable §9.4 outcome).
- **Ablation catalogue**: 3 S2-FIX2b entries; the anchor of `fix2-u5-manifest-unknown-dropped`
  moved to step (5).
- **Rust verifier**: not changed and not re-measured on these cases.

## S2 round, revision 2 (S2-FIX2) — 2026-11-15 — DRAFT, UNRELEASED

Decision 2026-11-15 #22: the founder's ruling Q6 and the items of the narrow review of
S2-FIX1 (U1, U3–U7, decided by principle; the founder can overturn them). The
specification stays at revision 3 and the registry at revision 7, which now folds
decisions #8, #18 and #22 (§0.3). The `format` identifier is unchanged; no error code is
added.

### Wire-visible changes (specification and Python reference verifier)

- **Grant chain step 1 in two tiers (Q6).** A parent grant, or a record's cited grant,
  that is present but itself invalid makes the child invalid `E_GRANT_GRANTER`; absent or
  present but not valid for another reason stays `E_GRANT_UNRESOLVED` (unverifiable).
  Together with the S2-FIX1 Q5 walk, an invalid link beyond the depth bound now reaches
  the citing record as invalid. This changes ordinary agent records; no conclusion of the
  frozen candidate set changes.
- **Erasure basis chain (U1).** A program's or device's `body.basis` grant is judged at
  the erasure's `recorded_at` like an agent's `actor.grant`: an expired or revoked basis
  gives `E_GRANT_EXPIRED` / `E_GRANT_REVOKED` (it was `valid`).
- **1a string and date types (U4).** No ESC octet in NumericString, PrintableString,
  IA5String, VisibleString (X.690 §8.23.5.3, Table 3) and UTF8String (§8.23.10). The
  ISO 2022 register types (ObjectDescriptor, Teletex, Videotex, Graphic, General) are
  judged by §11.4 and §8.23.5.4 from the Table 3 defaults instead of rejecting every ESC:
  a necessary designation is valid, a re-designation of an entry in force, a designation
  into a larger G set than needed, an announcer or an incomplete escape sequence is
  `E_TS_SCHEMA`. DATE, TIME-OF-DAY, DATE-TIME, OID-IRI and RELATIVE-OID-IRI are rejected
  with TIME and DURATION (stricter than X.690, decided by principle).
- **Manifest signature entries (U5).** Every entry is judged; an entry of a required key
  that fails the equation is `E_MANIFEST_SIG_INVALID` even beside an undeclared key,
  whatever the order (an undeclared key id that sorts first used to turn a forged
  signature into `E_KEY_UNKNOWN`).
- **`N_READABLE_PRESENT` (U7).** Withheld only when the archive fails in phases 1–4 of
  the zip check order; a member that fails as it is read after the entries were
  enumerated (CRC-32, decompression) keeps the notice.
- **Wording (U6, U3).** §11.5 rule 1 states the X5 verdict rule as stricter than §5.3
  (no change of behaviour); S2-FIX1 is cited as decision 2026-11-15 #18 everywhere (it
  was cited as #13).

### Vectors, tools and tests

- **Vectors**: 31 new main cases and 3 replaced (656 → 684): U1 3, U2 5, U4 16 (and
  `l2-ts-der-1a-date-utf8` / `oid-iri-utf8` replaced by `-date-rejected` /
  `-oid-iri-rejected`), U5 3, U7 1 (and `readable-not-reported-after-zip-structure-failure`
  replaced by `readable-reported-after-member-crc-failure`). Changed expectations:
  `grant/chain-depth-9-root-not-transferable` and `chain-depth-9-first-link-exceeds` (the
  grants above the invalid link and the note are `E_GRANT_GRANTER`). The frozen candidate
  set is unchanged (202 cases).
- **Ablation catalogue**: 16 S2-FIX2 entries in `tools/anti_verification.py`; five
  anchors retargeted to the new code.
- **Tests**: `verifiers/python/tests/test_s2_fix2.py` (ISO 2022 escape sequences).

### Not yet followed by the Rust verifier

The Rust verifier was not changed. Of the S2-FIX2 vectors it fails 20 (U2 5, two of them
the changed S2-FIX1 cases; U4 14; U5 1); it already passes the U1 and U7 cases and the U4 controls. With the 37 earlier
failures it fails 57 of the 684 main vectors, and the anchor-bundle case still stops its
whole `vectors` run with a usage error.

## S2 round, revision 1 (S2-FIX1) — 2026-11-15 — DRAFT, UNRELEASED

Decision 2026-11-15 #18: the founder's rulings Q1–Q5 on the questions the S2 round left
open, and the corrections from the two reviews of the S2 round (T1–T8). The
specification stays at revision 3; the registry stays at revision 7, which carries both
decisions of the S2 round (§0.3). The `format` identifier is unchanged.

### Wire-visible changes (specification and Python reference verifier)

- **Key-lifecycle trust (Q2, T1; security).** Only the signature of the key a record
  states for itself (a declaration's `body.key`, a rotation's `new_key`) is exempt from
  §9.4 when the record's key material and trust are decided (§5.3). A declaration whose
  owner cosignature, or a rotation whose old-key signature, fails §9.4 supplies no
  material and no trust: a signature by the declared or rotated-in key is `unverifiable`
  `E_KEY_UNKNOWN` (it used to be `valid`, which let a stolen, compromised or retired key
  hand trust to a key of the thief's choice with a backdated record and no evidence). This
  corrects an S2 sentence that had written the less conservative reading and contradicted
  X5.
- **Signature entries (T2).** The record's code is chosen invalid-first: an entry that
  fails its equation (or has an invalid §9.4 outcome) decides even when another entry's
  key cannot be resolved; `E_KEY_UNKNOWN` only when no entry is invalid. This corrects the
  S2 rule, which had been labelled "the more conservative reading" but was the wider one.
- **Erasure (Q1).** An authorising grant that is present but itself invalid is
  `E_ERASE_ACTOR`; one that is absent, outside its window, revoked or too deep gives the
  grant codes (unverifiable); a program/device `basis` that cannot be resolved is now
  `E_GRANT_UNRESOLVED` (it was `E_ERASE_ACTOR`).
- **Order inside steps (7) and (9) (Q3).** Record-local rules, then the signer rule, then
  the rules that consult other records; the §4.4 step-5 outcome only after every other
  rule of step (7); a record that fails step (9) carries no
  `N_LABEL_PROPAGATION_UNCHECKED`. The consent window now precedes the consent signer
  rule, and the granter signer rule precedes the delegated-chain checks.
- **Check 10 bounds (Q4).** RSA moduli of 2,048 to 8,192 bits and odd public exponents
  with 65,537 ≤ `e` < 2^256; an ECDSA signature value is strict DER with `r`, `s` in
  [1, `n` − 1]; otherwise `E_TS_CMS`.
- **Grant chains (Q5).** §5.5.2 steps 1–5 are walked beyond the depth bound too, stopped
  only by a cycle.
- **1a (T3).** X.690 for every universal tag number, listed in §12.2: REAL (§8.5, §11.3),
  RELATIVE-OID, ObjectDescriptor and the date/time/IRI types primitive-only, UTF-8 contents
  where X.690 defines them, whole code units for UniversalString and BMPString, no ESC in the
  ISO 2022 register types (§11.4, conservatively), TIME and DURATION rejected. The S2
  sentence that closed the list of 1a rules is withdrawn.
- **Keyset (T5).** A keyset record that must be signed but has `sigs` absent or empty is
  a usage error (exit 2), as §14.1 already said.
- **Containers (T8).** A root regular file named `readable` is `E_CONTAINER_ENTRY`;
  `N_READABLE_PRESENT` is not reported after a zip-structure failure; `L_ERASED_PLACEHOLDER`
  and `L_LABELS_ARE_CLAIMS` are not reported when the records-listing phase stops the
  container. §11.5 W1 rule 2 is kept (`--previous` without a keyset is
  `E_MANIFEST_CHAIN`) and its consequence is written down.
- **Documentation (T4, T7).** F61-3 and F69-3 are labelled as new rules decided by
  principle; §0.3 describes the registry's own numbering; §4.4 step 5 states its relation
  to §14.5 step (4).

### Vectors, tools and tests

- **Vectors**: 82 new main cases (574 → 656), one expectation corrected
  (`key-lifecycle/signature-key-resolution-before-equation`, now `E_SIG_INVALID`). The
  frozen candidate set is unchanged (202 cases).
- **Crash corpus**: two keyset files with `sigs: []` (156 inputs); the replay supports a
  private keyset overlay.
- **Ablation catalogue**: the S2 and S2-FIX1 corrections are entries of
  `tools/anti_verification.py`.
- **Tests**: `verifiers/python/tests/test_s2_fix1.py` (keyset usage error, check-10 bounds
  at their edges).

### Not yet followed by the Rust verifier

The Rust verifier was not changed. It fails 38 main vectors of this round and the S2
round, listed with their rules in the S2-FIX1 report of the Rust follow-up; and it treats a
`--tsa-trust` bundle holding a certificate with a non-UTF-8 subject as a usage error, which
aborts its whole `vectors` run on `integrity-levels/l2-ts-anchor-bundle-subject-utf8-invalid`.

## S2 round of revision 3 — 2026-11-15 — DRAFT, UNRELEASED

Decision 2026-11-15 #8: the specification, the Python reference verifier and the
vectors close the findings of the second implementation (`docs/h1-findings.md`,
F38–F69). Every rule below is decided by principle and recorded in
`docs/open-questions.md` §7; five questions were left to the founder (§7.2, since ruled by
decision 2026-11-15 #18). *Correction (S2-FIX1):* not every rule took the more
conservative reading — the signature-entry rule and the closed 1a list were the wider
readings, and F61-3 and F69-3 were new rules rather than what the text already said; see
the S2-FIX1 section above.

**Version numbering.** The specification stays at revision 3: by the rule now
written in §0.3 (and followed by the S1 rounds), a revision is opened by one
decision's rulings and later decisions that close findings are rounds of it. The
error-code registry numbers its own revisions per decision; this round is registry
revision 7. The `format` identifier is unchanged.

### Wire-visible changes (specification and Python reference verifier)

- **Signatures of key-lifecycle records** (F38, F61-1; security): §9.4 judges every
  signature of a `weave.key.declared` or `weave.key.rotated` record — the
  self-signature and the cosignatures, a rotation's old-key and new-key signatures —
  for that record's verdict. A declaration self-signed by a compromised key is
  rescued only by a verified, trusted, usable receipt; when the receipt fails
  (`E_TS_SCHEMA`, `E_TS_CMS`, `E_TS_IMPRINT`), is untrusted or unusable, the
  declaration is `unverifiable` `E_TS_UNTRUSTED` (it used to be `valid`). A
  declaration recorded before its own `valid_from` is `E_KEY_EXPIRED`; one whose
  cosigner was retired is `E_KEY_REVOKED`. The record still supplies its key's
  material, class and window (§5.3).
- **Signature entries** (§14.5, §4.4 step 2): step (4) resolves every `ed25519`
  entry before any equation, so an unresolvable key anywhere is `E_KEY_UNKNOWN`;
  every entry is judged and reports its own `sigs[].state`; the first failing entry
  decides (the code choice was corrected by S2-FIX1 T2: an invalid entry decides
  before an unresolved key). A signature whose key state fails §9.4 is `unverified`
  (F52).
- **`E_KEY_PUBLIC_KEY` before key resolution** (F39, F50): `sigs` is `[]`, and the
  code wins over any other body defect.
- **§4.4 step 5** (F46): decided by the required signer key (as the frozen vector
  `sig/unknown-alg` already pinned); it applies to the signer-constrained kinds; a
  rotation's explicit key material declares its keys (F69-4).
- **Envelope sub-order** (F45, F67): the agent-only actor members are decided in the
  presence phase; a `sigs` entry member of the wrong JSON type is `E_ENV_SIGS`
  before any member's grammar.
- **Rotation key ids** (F61-3): a malformed or missing `new_key`/`old_key` is
  `E_KIND_BODY_SCHEMA`, decided before the key-material rule and before key
  resolution.
- **References** (F44, F58): a structurally failed record with a well-formed `origin`
  and `id` is present (`unverifiable`); a record whose own `origin` or `id` is
  malformed has no identity (`missing`).
- **TOFU** (F42): a record signature check is context-trusted even if its equation
  fails; a failed manifest equation adds no `L_KEY_TRUST_TOFU`.
- **Erasure** (F48): the §10.3 rules are evaluated independently and reported
  together.
- **Containers**: an unlisted `.tsr` in `signatures/` is `E_TS_FILE` at any level
  (F54); an L1 manifest that lists timestamps is `E_MANIFEST_LEVEL` (F56); an
  unlisted or misnamed oversize `records/` file reports `E_MANIFEST_RECORD_EXTRA` and
  `E_JSON_SIZE` (F55); a `records/` file nested above `MAX_JSON_DEPTH` is `E_JSON_SIZE`
  in the listing phase (F60); a zip's entry checks run for every entry before any
  member is decompressed (F49); a file target that is not a zip still reports the
  archive identity (F40).
- **Timestamps**: 1a rejects universal tag 0, a non-minimal ENUMERATED and the
  primitive form of EXTERNAL, EMBEDDED PDV and CHARACTER STRING (F57, F66); 1e
  judges the signer certificate by the RFC 5280 module and its version constraints,
  open types included, never by a parsing library, and `--tsa-trust` anchors are
  judged by the same rule (F62, F63).
- **Order**: §5.5.2 step 6 covers the whole chain before the depth bound (F68); the
  §5.4 coverage list is the evaluation order (F69-3).
- **Crashes** (F51, F61-2, F67): lifecycle records whose body fails its kind schema
  (a missing `key`, `key_type` or `effective_at`, or a malformed `effective_at`) no
  longer crash the reference verifier.

### Vectors, tools and tests

- **Vectors**: 76 new main cases (498 → 574), among them the A1 rescue forms
  (`key-lifecycle/declaration-compromised-*`), the H1 requests Y1 (identity), Y2
  (`Extension.critical` FALSE, chain-head `renews`), Z1 (root revoked beyond the
  depth bound), P-384 (`integrity-levels/l2-ts-signer-p384-*`, deterministic RFC 6979
  ECDSA) and the three certificate-version shapes. The frozen candidate set is
  unchanged (202 cases).
- **Crash corpus**: the eight record-body crash inputs (F51, F61-2, F67) join
  `tools/crash_corpus/` (154 inputs).
- **`tools/crash_fuzz.py`**: exit code `3` (the test hook, never enabled by the gate)
  is now a failure; the accepted set is `{0, 1, 2}`, as for the Rust gate.
- **Tests**: `--tsa-trust` anchor shapes (F62, F63) in
  `verifiers/python/tests/test_s2.py`.

### Not yet followed by the Rust verifier

The Rust verifier was not changed in this round. It fails the two rotation key-id
vectors (F61-3), and its gate-3 allow list (37 entries) is stale: the S2 Python
corrections made all 37 reports identical. It also has to follow F69-3 (the §5.4 list is
the order: grantee before window; vector added by S2-FIX1). The H1 follow-up adopts the S2
rules.

## H1 small-stack fix — 2026-11-15 — DRAFT, UNRELEASED

### Changed

- **Stack** (R6): the Rust JSON parser and canonical writer and `Value`'s
  `Clone` and `Drop` no longer recurse; open containers live on a heap stack,
  so their stack use does not grow with the nesting depth (in a debug build a
  32-level object document took about 58 KiB in the recursive parser).
- **Tests** (R6): `tests/small_stack.rs` runs the whole verifier on a 128 KiB
  stack instead of 64 KiB. Ed25519 verification through curve25519-dalek's
  AVX2 backend takes about 66 KiB in an x86_64 debug build, more than the
  former 64 KiB, which overflowed on the Linux CI runner without any nesting.
  The JSON layer is checked on its own on a 32 KiB stack, legal object
  nesting is covered as well as array nesting, and a too-deep document is
  shown to be rejected at its first too-deep value.

## H1-FIX2B — 2026-11-15 — DRAFT, UNRELEASED

Supplement to revision 2 (decision 2026-11-15 #6, rulings Z1–Z4), after the
narrow re-check of H1-FIX2.

### Changed

- **Grant chain** (Z1): §5.5.2 step 6 judges the whole chain, including the
  links beyond the step-7 depth bound (only a cycle stops the walk), for a
  cited grant and for a `weave.grant` record's own ancestors alike; step 7 is
  decided afterwards. A revoked or expired root beyond the bound now reports
  `E_GRANT_REVOKED` or `E_GRANT_EXPIRED` instead of `E_GRANT_UNRESOLVED`
  (F68).
- **Bounded reads** (Z2): a misnamed `records/` file of a directory container
  is sized through a read bounded by `MAX_RECORD_BYTES + 1`, not by the
  filesystem-reported size (§13); a zip-form test covers the same case.
- **Gate 3** (Z3): allow-listed field paths keep their array indices
  (`records[3].sigs[0].state`), and arrays of different lengths are compared
  element by element, so a regression in another element of an allow-listed
  array fails the gate.
- **Findings** (Z4): F62 records the three signer-certificate version shapes
  on which the two verifiers diverge; F50's reproduction names both signers.

## H1-FIX2 — 2026-11-15 — DRAFT, UNRELEASED

Revision 2 of the Rust verifier (decision 2026-11-15 #3, rulings Y1–Y10),
after the two re-reviews of H1-FIX1.

### Changed

- **Record identity** (Y1): references, erasure placeholders and the §10.3
  cross-checks are matched by the full `(origin.project, origin.instance, id)`
  identity. A cross-instance reference is now `missing` (§6.3), a placeholder
  of another instance no longer satisfies §10.3 rule 1, and placeholders of two
  instances no longer contradict each other.
- **Strict DER** (Y4): EXTERNAL, EMBEDDED PDV and CHARACTER STRING are
  constructed-only (X.690 §8.18, §8.19, §8.21.1); their primitive form is a
  check-1 violation.
- **Signer certificate version** (Y5): v1 (absent), v2 and v3 per the RFC 5280
  module; extensions require v3 and unique identifiers v2 or v3.
- **Fixes from the H1-FIX2 differential fuzzing**: a misnamed `records/`
  file above `MAX_RECORD_BYTES` now reports `E_JSON_SIZE` with
  `E_MANIFEST_RECORD_EXTRA` (F55); a delegated grant chain is judged for
  validity (§5.5.2 step 6) before its depth bound (step 7) (F68).
- **Crash-fuzz gate** (Y6): `scripts/crash_fuzz.py` never enables the test
  hooks, so only exit codes 0–2 pass; an exit 3 now fails the gate.
- **Gate 3** (Y10): each known-difference entry names the report fields that
  may differ and the comparison script's own reading of `expected.json`
  (`vector_basis`); a further field difference, a listed field that no longer
  differs, a different basis, or a classification inconsistent with the basis
  fails the gate.
- **Tests** (Y1, Y2): `tests/identity.rs` (three identity cases through
  `verify_container`), `tests/l2_probes.rs` (the `Extension.critical`
  DEFAULT row and the chain-head `renews` rule, with a re-signed receipt) and
  `tests/precedence.rs` (F68).
- **Findings** (Y3, Y8, Y9): `docs/h1-findings.md` F57–F69 and the
  reclassification of F42, F44, F47 and F55.

## H1-FIX1 — 2026-11-14 — DRAFT, UNRELEASED

Revision 1 of the Rust verifier (decision 2026-11-11 #2, rulings R1–R7, and the
parts of S1–S16 that fall to Rust). It brings `verifiers/rust/` up to
specification revision 3 and the S1 rounds that followed it (S1-FIX1 to
S1-FIX5, X6, X7). The Rust verifier was still written from the specification
and the vectors only; the Python verifier is run only as a black box.

### Changed

- **Specification revision 3 implemented**: governing key class and keyset
  pins (`E_KEY_CLASS_CONFLICT`), order-independent revocations including keyset
  records, revocation validity, grant own-window and depth rules, JSON and SPDX
  nesting limits, the closed `L_*` limitation identifiers, the §14.6 report
  byte rule and field shapes, the nullable input identity, the container stop
  rules (W5), the `--previous` link verified in the target context, and the
  timestamp check order (W6).
- **RFC 3161 check 1** is a strict DER check written from X.690 and the module
  definitions (`src/der.rs`, `src/timestamp.rs`); the `cms`, `x509-cert`,
  `der`, `spki` and `const-oid` crates are no longer direct dependencies.
  `der`, `spki` and `const-oid` are still used transitively through `rsa` and
  `ecdsa`, in check 10 only (decoding the signer's public key and an ECDSA
  signature value); no check-1 decision depends on them.
- **Zip form**: the archive structure is parsed in the §11.9 order, ZIP64 is
  accepted, prefix/comment/trailing bytes are rejected, members are
  decompressed lazily under a cap and `readable/` is never decompressed.
- **Bounded reads**: directory files through probes bounded by their class
  limit, blobs hashed while streaming, record targets read to at most
  `MAX_RECORD_BYTES + 1` bytes; operator inputs are `lstat`-checked and bounded.
- **Test hook** (R3, S13): `VerifyOptions::skip_checks` exists only with the
  `test-hooks` cargo feature; the CLI reads the hook only behind `--test-hooks`
  and exits 3 when checks were disabled.
- **Dependencies** (R2): `rsa` 0.10, `p256`/`p384` 0.14, MSRV 1.87; `cargo audit`
  and `cargo deny` run without ignored advisories.
- **CI** (R1): `cargo fmt --manifest-path verifiers/rust/Cargo.toml --all
  --check`; a standing Rust crash-fuzz step (`scripts/crash_fuzz.py`).
- **Tests**: survivor probes in the default `cargo test` (R4), a 64 KiB-stack
  nesting test (R6); `scripts/diff_fuzz.py` for differential fuzzing.
- **Findings** (R7): `docs/h1-findings.md` records the status of F1–F17 after
  revision 3, the review items missing from the H1 hand-off and the new
  ambiguities found while implementing revision 3.

## H1 — 2026-11-11 — DRAFT, UNRELEASED

Milestone H1 adds a **second, independent verifier** for `weave-record/1`,
written in Rust from the specification (`spec/`) and the conformance vectors
(`vectors/`) only. **H1 has not been externally reviewed.** The format itself is
still a draft: v0.1 has **not** passed the J1/J2 round-trip acceptance cases, the
regression set remains the candidate `vectors/frozen/v0.1-candidate/`, and no
compatibility promise is made. The H0 sections below describe the earlier H0
hand-off snapshot; in particular, the H0 statement that only one implementation
exists is superseded by this milestone.

### Added

- **Independent Rust verifier** (`verifiers/rust/`): the `hyphaweave-verify`
  0.1.0 library and the `hyphaweave-verify-rs` command line, implementing the
  record envelope, references, labels and consent, key lifecycle and grants,
  erasure, the L0/L1/L2 container format (including the RFC 3161 timestamp
  profile of §12) and the deterministic §14.6 report. The CLI exposes `record`,
  `container` and `vectors` with `--keys`, `--tsa-trust`, `--previous` and
  `--json`; reports are byte-stable and never depend on the clock, locale, time
  zone, environment or filesystem order. The implementation was written from
  the specification and the vectors only; the Python reference verifier is used
  only as a black box by the gate-3 comparison, never read as source.
- **Tests**: unit tests in the modules, integration tests for the external
  vectors (RFC 8032, Wycheproof, RFC 8785-derived canonical JSON), the §14.6
  report bytes and the committed L2 timestamp cases, plus the conformance runner
  over `vectors/` and the candidate regression set.
- **Supply chain** (`verifiers/rust/deny.toml`): a real `cargo deny check`
  policy with a narrow licence allow list (Apache-2.0, MIT, BSD-3-Clause,
  Unicode-3.0, the identifiers the locked tree requires), crates.io as the only
  allowed source, and active bans/advisories checks. Two timing-side-channel
  advisories that concern secret-key operations (RSA private-key operations and
  constant-time big-integer arithmetic on secrets) are ignored with a written
  reason because the verifier only performs public-key signature verification
  and handles no secret key material.
  `REUSE.toml` now covers `verifiers/rust/**`, and
  `verifiers/rust/README.md` documents the build, CLI, library API, crate
  layout, dependency table and tests.
- **CI**: a new `rust` job in `.github/workflows/ci.yml` runs `cargo fmt
  --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, the
  verifier over `vectors` and `vectors/frozen/v0.1-candidate`, `cargo deny
  check`, `cargo audit`, and the gate-3 report-comparison script. The existing
  Python `gates` job is unchanged. This entry does not claim that any CI run
  passed.
- **Gate 3 tooling** (`verifiers/rust/scripts/`): `compare_reports.py` runs both
  implementations over every case with the case's reproduced arguments,
  normalizes only the §14.6 `verifier` identity object and compares the
  remaining report bytes. It runs the Python black box only after the Rust
  verifier passes every vector (the H1 ordering rule), and it fails on any
  difference not explicitly listed in the empty-by-default
  `gate3_known_differences.json`.
- **Findings** (`docs/h1-findings.md`): the specification ambiguities and
  implementation-shape choices that an independent implementation must resolve,
  with the chapter, the possible readings, the chosen reading and reason,
  whether a committed vector pins it, the Python black-box agreement (filled in
  after gate 3) and a proposed wording change. This is the single place for H1
  findings.

### Explicitly not yet true in H1

- **H1 has not been externally reviewed.** Passing the shared vectors is
  necessary but not sufficient evidence that the format is implementable from
  the specification alone; an outside review of the Rust verifier and of the
  findings still has to happen.
- **Gate results are not asserted here.** The Rust gates and the gate-3 report
  comparison are run on the integrated tree; this changelog claims none of them
  passed until their results are recorded in the H1 hand-off.
- **The format is not accepted and not stable.** J1/J2 acceptance and the
  official freeze of the regression set are still pending, exactly as the H0
  sections below state.

## 0.1.0 — 2026-11-10 — DRAFT, UNRELEASED

Milestone H0: the `weave-record/1` v0.1 specification set, JSON Schemas,
conformance vectors and the Python reference verifier. This version is a draft
for review. It is not published, not tagged, and not accepted as a stable
version of the format. The contents below describe the repository after
**revision 1** (decision 2026-11-10 #34).

### Added

- **Specification** (`spec/`): a 2,357-line normative
  `weave-record/1` specification covering the record envelope, references,
  containers and manifests, erasure, grants and authorization, integrity levels
  L0/L1/L2, the five-state reference resolution model, the strict Ed25519
  verification profile, WR-CJ canonical JSON, size limits and
  forward-compatibility rules. Eight registered kind pages (936 lines
  in total, one per `weave.*` kind), a closed error-code and notice
  registry in `spec/error-codes.md` (112 error codes and 14 notices), and a 697-line step-by-step offline verification guide
  for an L0 container using only common tools.
- **Schemas** (`schemas/`): 11 JSON Schema 2020-12 documents — envelope,
  references, manifest, and the eight registered kinds — plus `schemas/README.md`
  and a local offline self-check (72 positive vector inputs validated and 43
  structural-negative assertions checked).
- **Conformance vectors** (`vectors/`): 284 positive and negative cases across 12
  categories (jcs 24, digest 5, sig 43, ref 12, stage 17, actor 26, labels 34,
  erasure 11, grant 27, key-lifecycle 29, container 27, integrity-levels 29),
  including 72 positive cases (40 record, 32 container); deliberately public
  synthetic test keys; a generated index; provenance for the official external
  test data used for cross-checks (RFC 8785 canonicalization with 6 document
  pairs, RFC 8032 Ed25519 with 5 vectors, the Wycheproof Ed25519 suite with 210
  cases, all acceptable cases rejected per Q1); committed RFC 3161 test
  timestamp replies; and a **v0.1 candidate regression set** of 178 cases
  (601 files, 2.4 MB; `vectors/frozen/v0.1-candidate/FROZEN.md`), with a
  SHA-256 manifest over its 600 non-manifest files and a verified case count.
  The candidate set becomes the frozen set only after J1/J2 acceptance.
- **Reference verifier** (`verifiers/python/`): `hyphaweave_verify` 0.1.0, the
  `hyphaweave-verify` command-line tool (`record`, `container`, `vectors`,
  `--keys`, `--tsa-trust`, `--previous`), deterministic JSON reports with
  per-record verdicts and error codes, a pytest test suite (237 passed, 0
  skipped), and full L0 verification plus the L1/L2 structural checks. L2
  RFC 3161 timestamps are verified only against an explicit trust anchor;
  without one the timestamp is reported as `present-unverified` and the
  container as `unverifiable`. Dependency versions are pinned in
  `verifiers/python/constraints.txt`.
- **Tooling** (`tools/`): independent vector generators that do not import the
  verifier (`wcj`, `keyutil`, `recordlib`, `edcraft`, `gen_vectors`,
  `gen_vectors_extra`, `gen_index`, `make_keys`), the schema self-check, the
  external-data cross-check, the true source-ablation gate
  (`anti_verification.py`), the byte-flip gate (`byte_flip_gate.py`), the
  specification-example validator (`check_spec_examples.py`) and the
  candidate-freeze checker (`check_frozen.py`).
- **Repository metadata**: licensing split (Apache-2.0 for code, schemas and
  vectors; CC-BY-4.0 for specification and documentation prose), REUSE
  annotations, the Inceptless CLA v1.0 (finalized upstream during H0, decisions
  #27/#28), README files in English and Chinese, SECURITY, CONTRIBUTING, the
  positioning document, and CI workflow `.github/workflows/ci.yml`.

### Revision 1 (decision 2026-11-10 #34)

Revision 1 responds to two independent reviews. It changes wire-observable
semantics, so it is listed separately from the initial H0 snapshot:

- **Ed25519 profile completed and made deterministic.** Full RFC 8032 §5.1.3
  decoding including the "x = 0 with sign bit 1" decoding failure; point-based
  small-order rejection (`[8]P == identity`); mixed-order public keys are now
  rejected (`E_SIG_MIXED_ORDER_A`); the order of length, `S < L`, `A` decode,
  `A` small-order, `A` mixed-order, `R` decode, `R` small-order and equation
  checks is fixed, with one error code per step.
- **Key declarations require counter-signatures.** `weave.key.declared` gains a
  `body.owner` (required for agent/program/device keys,
  `E_KEY_OWNER_MISSING`); declarations must be self-signed and counter-signed
  (`E_KEY_DECLARED_NOT_COSIGNED`). A first human/organization key may bootstrap
  with a self-signature only and must produce `N_SELF_ATTESTED_ROOT_KEY` (Q33).
- **Grants tightened.** `weave.grant` gains a `revocation` key list; delegated
  sub-grants must be subsets of their parent in kinds, actions, scope and
  validity window; the delegation chain is depth-limited with deterministic
  codes; a revoke record can no longer serve as an authority; revocation
  authority follows the granter's explicitly rotated successors only. All
  stages, including `proposed`, require grant coverage.
- **Compromise revocation now really retracts.** A signature by a key revoked
  for `key-compromise` is valid only when covered by a verified external
  RFC 3161 timestamp whose `genTime` is at or before the revocation's
  `effective_at`; claimed `recorded_at` is no longer evidence. Retired/other
  revocation uses the revocation boundary with equality counting as revoked.
- **RFC 3161 verification profile written into the specification.** Status,
  digest and signature algorithm allow-lists, ESS `signingCertificateV2`,
  certificate-in-token, timeStamping EKU, certificate validity at `genTime`,
  messageDigest, messageImprint, CMS signature, trust-anchor semantics, and the
  renewal chain are mandatory and covered by vectors. L2 is reported as
  "L0 plus `anchor_verified`"; `level_verified` is always `"L0"`.
- **Other semantics aligned with the decisions.** `moved` now means a hint-based
  relocation (digest mismatch is `unverifiable`); consent revocation is enforced
  (`E_CONSENT_REVOKED`); the previous-manifest chain must have the same origin;
  label propagation covers all four derived relations; erasure executors may be
  human, organization, an agent with a grant, or a program/device with a valid
  basis grant; `valid_from` is enforced; same-key-id declarations take the
  earliest valid declaration (no pinning); unknown-algorithm signature entries
  are ignored (Q13) with `E_SIG_UNVERIFIABLE` when no required signature can be
  verified.
- **New codes and notices.** Added `E_SIG_MIXED_ORDER_A`, `E_SIG_UNVERIFIABLE`,
  `E_KEY_OWNER_MISSING`, `E_KEY_DECLARED_NOT_COSIGNED`, `E_CONSENT_REVOKED`,
  `E_TS_RENEWAL`, `N_SELF_ATTESTED_ROOT_KEY`, `N_NO_HUMAN_SIGNATURE`.
  `E_ENV_SIG_ALG` is no longer emitted (retained for old vectors);
  `E_ERASE_ACTOR`, `E_MANIFEST_CHAIN`, `E_KEY_ROTATION_KEYS` and `E_JSON_*`
  definitions were tightened.
- **JCS error precedence written down.** A single left-to-right parse reports
  the first violation by input byte order: `+1`, `01`, `.5`, trailing commas and
  comments are `E_JSON_INVALID`; floats and exponents are
  `E_JSON_NUMBER_NOT_INTEGER`; legal out-of-range integers are
  `E_JSON_NUMBER_RANGE`; `-0` is `E_JSON_NOT_CANONICAL`.
- **Vectors and gates.** The vector set was extended and regenerated, the
  `rel` vocabulary lost `erases`/`revokes`, and freeze candidates changed:
  `vectors/frozen/v0.1` was replaced by `vectors/frozen/v0.1-candidate` (the
  official freeze starts after J1/J2 acceptance, with SHA-256 manifest, case
  count and CI verification). Gate 3 is now true source-level ablation plus a
  byte-flip gate over every positive byte; a specification-example validator
  checks that every complete JSON example in `spec/` is valid. The previous
  claim that every error-code family was covered is withdrawn: coverage is
  measured by the ablation and byte-flip gates instead.
- **Dependencies pinned.** `verifiers/python/constraints.txt` pins the exact
  transitive dependency versions the verifier was tested with; CI installs with
  `-c constraints.txt`.

### Revision 2 (decision 2026-11-10 #42)

Revision 2 is a focused follow-up after the revision-1 re-verification. It
changes the remaining trust-selection and timestamp-comparison behaviour:

- **Trust roots now come only from the locally supplied keyset** (the `--keys`
  directory, the verifier's local trust input under E4). A self-signed
  `human`/`organization` declaration in that keyset is a root; a
  `human`/`organization` declaration in the container or target must chain to
  that trust through a valid counter-signature, otherwise it is `unverifiable`
  with `E_KEY_UNTRUSTED` (and `N_SELF_ATTESTED_ROOT_KEY` when it is only
  self-signed). There is no time-ordered root selection, backdating cannot create
  a root, the keyset is evaluated before the container, and an untrusted container
  declaration must not invalidate other declarations.
- **Grant chains are evaluated at the verified record's claimed `recorded_at`**
  for the whole chain, including ancestors; verifying a grant record itself uses
  that grant's own `recorded_at`.
- **Compromise-revocation rescue is strict and precision-aware:** a signature by
  a compromised key is valid only with a verified external timestamp whose
  `genTime + accuracy` is strictly before the revocation's `effective_at`
  (missing `accuracy` counts as zero).
- **Missing trust information is not forgery:** a timestamp receipt present but
  without a trust anchor is `unverifiable` (`E_TS_UNTRUSTED`), while a signature
  with no timestamp evidence at all is `invalid` (`E_KEY_COMPROMISED`).
- **Wrong-class owner keys** are `invalid` (`E_KEY_OWNER_MISSING`), and the error
  registry gains `E_KEY_UNTRUSTED` (effect `unverifiable`), making the closed
  registry **113 error codes and 14 notices**.
- **Vectors and the candidate regression set were regenerated** after the
  semantic changes and the trust-model update: **294 vector cases**, and a
  **candidate regression set of 179 cases / 617 files / 2.5 MB** across the 12
  categories (verdicts: 71 valid, 1 erased, 100 invalid, 7 unverifiable;
  `vectors/frozen/v0.1-candidate/`). The candidate regression set remains a
  candidate; formal freezing still requires J1/J2 acceptance.
- **Verification for this revision:** `pytest` reports **246 passed, 0 skipped**;
  the conformance vectors pass **294/294** and the candidate set **179/179**. The
  remaining gates also pass on the final tree: true source-mutation ablation
  (109 mutations, 97 killed, 0 unpinned survivors, 11 documented equivalent plus
  1 documented redundant, including both mandated counterexample mutations
  killed), exhaustive byte-flip over the 144 positive cases (201,626 mutants;
  197,480 invalid, 2,730 fail-closed `unverifiable`, 1,416 exempt bytes with
  documented reasons; 0 survivors, 0 crashes), external cross-checks (RFC 8785
  6/6, RFC 8032 5/5, Wycheproof 210/210 with all `acceptable` cases rejected),
  schema/example/REUSE checks, the offline L0 manual verification, and the
  candidate checks (616/616 SHA-256 entries, `check_frozen` PASS, selection rule
  reproducible, deleting a case turns the check red). All gates were run
  locally; this file does not claim that a GitHub Actions run has passed.
- Pre-publication documentation updates: the repository is described as public
  while the format remains a draft (README, README.zh-CN, positioning,
  CONTRIBUTING, SECURITY), and Q33/P1/P2 were resolved in
  `docs/open-questions.md`.

### Revision 3 (decision 2026-11-11 #2)

Revision 3 implements rulings S1–S17 that followed the H1/J1a reviews of the
second independent implementation. (The counts in this subsection describe the
revision-3 hand-off; the S1 rounds below changed several of them, and the
current counts are given there.) It is a wire-visible specification revision:
it closes ambiguities found by two independent implementations, adds resource
limits the earlier text lacked, fixes four reference-verifier defects, and turns
the report's `limitations` field into a closed identifier vocabulary. The Rust
implementation (H1-FIX1) follows in a separate change set after this revision is
merged.

- **Clarified trust and revocation state.** A key's class and validity window are
  governed by the declaration that established its trust; a container/target
  redeclaration cannot override them, a different-class redeclaration is invalid
  with the new `E_KEY_CLASS_CONFLICT`, and a backdated `recorded_at` never wins
  (S1). Key revocations from the whole verification context — keyset included —
  take effect independently of record order; retired/other uses the earliest
  effective time and compromise rescue uses the earliest `T` (S2).
- **Resource limits and bounded reads.** `MAX_JSON_DEPTH` = 32 (value nesting
  depth), `MAX_LICENCE_NESTING` = 16 and `MAX_TS_ACCURACY` = 86,400 s are new;
  violations report `E_JSON_SIZE`, `E_ENV_LICENCE` and `E_TS_SCHEMA`
  respectively, and nesting must never crash a verifier (S3, S11). Directory and
  zip containers are read within per-class limits; ZIP64 must be accepted; zip
  prefix bytes, trailing bytes and archive comments are rejected (S4, S5).
- **Deterministic verdicts and reports.** An empty `sigs` array is structurally
  valid and `E_SIG_REQUIRED` is applied by the §4.4 precedence (S7); an
  unverifiable manifest signature no longer stops record processing (S7); the
  S8 ambiguity rulings are normative (manifest multi-error reporting, missing
  attestation file, missing `body.public_key`, `-0` token order, envelope
  sub-order, nested-object codes, zip details, the keyset structural/semantic
  boundary, report construction details, check-order precedence; fourteen of
  them recorded in `docs/open-questions.md` as decided by principle); a grant
  may be issued for future effect, a grant revocation must itself be valid, and
  depth bounds are inclusive (S9, S10); `input` fields are `null` when their
  identity cannot be determined within the limits (S14).
- **Closed limitation vocabulary.** `limitations` is now a sorted, unique array
  of ten `L_*` identifiers (S12); report construction is pinned byte-for-byte in
  §14.6, including the serializer's `\u007f` escaping.
- **Test-only hook hardened.** `WEAVE_VERIFY_SKIP_CHECKS` is read only with the
  explicit global `--test-hooks` parameter, an unknown token is a usage error,
  and a skipped check makes the CLI exit `3` (S13).
- **Definitions and matcher semantics.** `recorded_at`/`occurred_at` are defined,
  every `rel` has a direction, and a record's salt is fixed across exports
  (S15). The H1 findings F1–F17 are adopted (report identity, dedicated
  nested-object codes, envelope sub-order, unverifiable manifest continuation,
  terminal blocking conditions, undetermined report fields, the keyset boundary,
  input identity, report construction, inert `sigs[].alg` bytes, hook tokens,
  command-surface details, stop rules, matcher semantics).
- **Error registry.** New `E_KEY_CLASS_CONFLICT`; extended conditions for
  `E_JSON_SIZE`, `E_ENV_LICENCE`, `E_TS_SCHEMA`, `E_MANIFEST_UNSIGNED`,
  `E_MANIFEST_CHAIN`, `E_CONTAINER_ZIP`, `E_ENV_SIGS`; the envelope-level
  `E_ENV_MISSING_FIELD`/`E_ENV_UNKNOWN_FIELD` rows are narrowed to the top-level
  envelope; the closed registry is **114 error codes, 14 notices and 10
  limitation identifiers**.
- **Schemas.** The record `sigs` array is structurally 0–16 entries (the
  must-sign rule stays in the specification); the SPDX approximation is
  documented as a character-alphabet check whose grammar and depth are enforced
  by the verifier.
- **Vectors.** The main corpus grows from **294 to 343 cases** (+49) across the
  twelve categories, pinning every new ruling and fixed error code; the
  expectation format gains `expected_input`, `limitations` and `notices_absent`,
  plus exact empty-`records` assertions. The candidate regression set is
  regenerated from the gated state: **190 cases** (179 previous, +23 selected new
  cases, −12 previous representatives displaced by a lexicographically earlier
  case for the same code); every change is listed in
  `vectors/frozen/v0.1-candidate/FROZEN.md` (S17).
- **Reference verifier.** The Python verifier implements the revision:
  authoritative keyset declarations, order-independent revocation state, bounded
  streaming reads, ZIP64, nesting limits, the new report and limitation
  vocabulary, `--test-hooks`/exit 3, and the four differential-fuzz defect fixes.
  The test suite reports **277 passed**.
- **Tooling.** The vector generators gain the new expectation fields; the schema
  self-check learns the new structural predicates; the true-source ablation gate
  grows to **141 mutations (128 killed, 11 documented equivalent, 2 documented
  redundant, 0 unpinned survivors)**; the byte-flip gate documents the
  deliberately unsigned `proposed` positive cases.

### S1 rounds after revision 3 (decisions 2026-11-11 #5, #12, #14, #16, 2026-11-12 #1)

Five review rounds on the revised text and on the Python verifier (S1-FIX1 to
S1-FIX5) followed revision 3 before it was merged. Each is wire-visible; the Rust
implementation on its own branch has not yet followed them (H1-FIX1).

**S1-FIX1 (decision 2026-11-11 #5, T1–T17).**

- A missing or malformed `weave.key.declared` `body.public_key` is
  `E_KEY_PUBLIC_KEY`, before `E_KIND_BODY_SCHEMA` (T1).
- Retired/other and key-compromise revocations act independently, the stricter
  result wins; there is no "compromise overrides retirement" (T2).
- TSA `accuracy`: a millis/micros component outside 1–999 is `E_TS_SCHEMA`; a total
  above `MAX_TS_ACCURACY` or an overflow is *unusable evidence*
  (`present-unverified`, `E_TS_UNTRUSTED`, container unverifiable, never a rescue);
  `genTime` is truncated to milliseconds before the rescue comparison (T3).
- Any keyset declaration governs its key's class and window; conflicting keyset
  declarations are a usage error (exit 2); "earlier" is `(recorded_at, record
  digest)` everywhere (T4). `sigs` is structurally 0–16 entries (T5).
- The zip structure rules of §11.9 (local header versus central directory, data
  descriptors, no gaps or overlaps, EOCD/ZIP64 counts, `readable/` entry safety),
  parsed by the verifier itself (T6); the candidate set only grows (T7).
- A revocation signed by an already-revoked key does not take effect (T9); one
  TOFU predicate for `N_KEY_TOFU` and `L_KEY_TRUST_TOFU`, the manifest signature
  included (T10); `E_KEY_ROTATION_KEYS` precedes `E_SIG_*` (T13); member order is
  UTF-16 code-unit order (T14); the directory form is bounded by
  `MAX_CONTAINER_UNCOMPRESSED_BYTES` too (T15); the oversize-record report shape
  is fixed (T16).

**S1-FIX2 (decision 2026-11-11 #12, U1–U12).**

- `--previous` accepts a zip and its failures are `E_MANIFEST_CHAIN` (U1); the §13
  entry-count and declared-total limits apply to the zip form as
  `E_CONTAINER_SIZE`, `readable/` excluded from the total (U2).
- A self-revocation exempts only its own effect (U3); the governing class is
  decided from structurally valid declarations before and independently of the
  trust closure (U4, U5); rotated key material counts as TOFU (U6).
- `L_TSA_TRUST_UNVERIFIED` only for a `present-unverified` receipt (U7); the
  records-listing stage reports all of its violations together (U8); only
  single-volume archives (U9).

**S1-FIX3 (decision 2026-11-11 #14, V1–V8).**

- Decompression never crashes; target and previous use one member reader (V1).
- Any receipt DER/structure failure is check 1's `E_TS_SCHEMA`, receipts must be
  strict DER, with fixed version values (V2).
- A supplied previous container only links the chain: two members read, the rest
  not verified, new limitation `L_PREVIOUS_CONTENT_UNVERIFIED` (V3).
- `public_key` encoding is structural (V5); central-directory version-needed ≤ 63
  and per-entry disk start 0 (V6); `record_count` keeps the manifest count once
  the manifest structure passed (V7); a permanent crash-fuzz gate (V8).

**S1-FIX4 (decision 2026-11-11 #16, W1–W11).**

- **W1.** A supplied previous container's manifest signature is verified in the
  **target** container's verification context: the key must be a §11.3 required
  key of the target (keyset plus the target's own declared/rotated records, never
  the previous container's), trusted in the target's final trust closure, and
  usable under §9.4 at the previous manifest's `created_at` (a compromise always
  broke the link; S1-FIX5 X2 replaced this). Device-signed exports whose keyset holds only the owner link
  again; a key rotated away links through the target's rotation record.
- **W2.** §11.9 rules 1–4 apply to every entry of a supplied previous zip; only
  name safety, duplicate names, CRC and `readable/` rules are skipped for the
  unread members.
- **W3.** §12.2 check 1 is a real DER check in sub-steps 1a–1e: universal DER rules
  over every TLV (universal SETs in DER order), a full decode, a DER re-encoding
  of the decoded receipt that must equal the input (every SET OF sorted —
  `digestAlgorithms`, `certificates`, `crls`, `signedAttrs`, `unsignedAttrs`,
  `attrValues`, RDNs — and no DEFAULT encoded), the version values, and decoding
  of every carried certificate and its extension values; the TSTInfo gets 1a–1c
  on its own.
- **W4.** `--keys`, `--tsa-trust` and the `--previous` path are operator inputs
  checked before verification; any read or decode failure is a usage error
  (exit 2, the file named on stderr, no report).
- **W5.** A container-level invalid error at the cross-record, blob or
  previous-chain stage stops the pipeline: later stages report no code, notice,
  limitation or timestamp entry. Inside the previous-chain stage the supplied
  previous is verified first, and `L_PREVIOUS_CONTENT_UNVERIFIED` has one
  criterion (the stage ran and the supplied signature verified).
- **W6.** The complete timestamp order: file checks, then the renewal-chain shape,
  then checks 1–13 and 15 per receipt; one code per receipt; an algorithm/key-type
  mismatch is check 10 (`E_TS_CMS`).
- **W7.** The zip check order: locate the EOCD (prefix and trailing bytes) → parse
  the central directory → §13 limits (`E_CONTAINER_SIZE`, stop) → every remaining
  structural rule.
- **W10.** Every `ed25519` entry of an attestation file is judged, the first
  failing entry in array order deciding the code (a supplied previous follows the
  same rule); every top-level keyset entry whose name ends in `.json`, hidden names
  included, is a keyset file, and one that is not a regular file is a usage error
  (exit 2).
- **W8, W9, W11 (gates).** No blanket `.tsr` byte-flip exemption; the V3 core
  checks are pinned by vectors; crash-fuzz skips no-op mutants, prints the seed on
  failure, and its corpus gains the seed-777 PEM.

**S1-FIX5 (decision 2026-11-12 #1, X1–X5).**

- **X1.** §12.2 check 1's DER rules come from X.690 and the ASN.1 module
  definitions only. The DEFAULT components are listed with the encodings of their
  defaults; the ESSCertIDv2 default is `{id-sha256}` without parameters, so an
  explicit `{id-sha256, NULL}` is valid and an explicit `{id-sha256}` is
  `E_TS_SCHEMA`. A value of an open type (an unregistered attribute's value, for
  example) is judged by its TLV framing only, whatever its tag class. `genTime`
  and the other time values are compared as their raw DER form, so seven or more
  fractional digits are valid. The high-tag-number form follows X.690 §8.1.2.4
  (only the first subsequent octet may not be `0x80`).
- **X2.** On the previous link a `key-compromise` revocation is judged like a
  retired one, against the previous `created_at`: `created_at` before the
  compromise time links, at or after it is `E_MANIFEST_CHAIN`.
- **X3.** `--keys`, its entries, `--tsa-trust` and `--previous` are examined with
  `lstat` before opening; a FIFO, device or socket is a usage error (exit 2) and
  never blocks; `--tsa-trust` is read with the bound `MAX_TIMESTAMP_BYTES`.
- **X5.** On the previous link a rotation record that is not valid supplies no
  key material (§11.5 rule 1).
- **X6 (decision 2026-11-12 #2).** The `parameters` of the signer's
  `digestAlgorithm` and `signatureAlgorithm` have a fixed form: SHA-2 absent or
  `NULL`, `rsaEncryption` `NULL`, sha*WithRSAEncryption absent or `NULL` (as
  corrected by X7), ECDSA absent; any other form is `E_TS_SCHEMA`.
- **X7 (decision 2026-11-12 #3).** UTCTime/GeneralizedTime forms are matched
  against the whole content (a trailing line feed is `E_TS_SCHEMA`); every
  whole-string pattern of the verifier uses a full match; the token carries
  exactly one `SignerInfo`, whose version matches its `sid` (RFC 5652 §5.3);
  check 1e decodes the signer certificate only, every
  other carried certificate is an open type.

**Current counts (S1-FIX5 hand-off).** Registry: 114 error codes, 14 notices, 11
limitation identifiers (no code added in S1-FIX1–FIX5 except
`L_PREVIOUS_CONTENT_UNVERIFIED` in S1-FIX3). Vectors: main corpus **498 cases**
(revision 3 hand-off 343; +41 S1-FIX1, +19 S1-FIX2, +18 S1-FIX3, +47 S1-FIX4,
+30 S1-FIX5); candidate regression set **202 cases**. No gate figures are recorded
for the S1 rounds; the only recorded figures are those of the revision-1 snapshot
under "Verifying this snapshot" below.

### Explicitly not yet true in this version

- **The format is not accepted.** `weave-record/1` v0.1 has **not** been
  accepted by the J1/J2 round-trip acceptance cases; that acceptance is what
  would make v0.1 valid. The draft may still change.
- **Only one implementation follows this revision.** On this branch the Python
  reference verifier is the only verifier. A second, independent implementation
  (Rust, H1) exists on a separate branch but has not yet been brought up to
  revision 3 and the S1 rounds, so the format cannot yet claim two conforming
  independent implementations.
- **The regression set is a candidate.** `vectors/frozen/v0.1-candidate/` is not
  frozen. Its conclusions may still change with a new decision; the official
  freeze begins only after J1/J2 acceptance.
- **No transport package.** The planned offline transport component has not
  been extracted or shipped.
- **No project adapters.** Export and import adapters for the projects that will
  use `weave-record/1` live in those projects and are not part of this
  repository.
- **Public, still draft.** The repository is public now, but that does not make
  the format stable: it is a draft and has not passed J1/J2 acceptance. The
  workflow in `.github/workflows/ci.yml` mirrors the local gates; this changelog
  does not claim that a particular GitHub Actions run passed. The verifier has
  not been released to PyPI and is installed from this repository.
- **Some implementation-shape details remain PROVISIONAL.** They are listed in
  `docs/open-questions.md` §3; they do not change the decided behaviours.

### Verifying this snapshot

The gate commands are listed in [CONTRIBUTING.md](CONTRIBUTING.md) and run in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Run them from the
repository root to check this snapshot.

For the revision-1 hand-off snapshot, the gates were run in the build
environment and reported:

- **Gate 1 — pytest:** 237 passed, 0 skipped.
- **Gate 2 — conformance vectors:** all 284 vector cases matched their expected
  verdicts and error codes.
- **Gate 3 — true source ablation:** 107 mutations, 95 killed (90 by a changed
  conclusion, 5 by an internal precondition rather than acceptance), 0 unpinned
  survivors (11 documented equivalent mutations plus 1 documented redundant
  check). Exhaustive byte-flip over the 144 positive cases (including the
  candidate set): 338 files, 193,618 bytes, 193,618 mutants; 186,524 rejected as
  invalid, 5,674 reported `unverifiable` (fail-closed), 1,420 exempt bytes with
  documented reasons; 0 survivors, 0 crashes.
- **Gate 4 — external cross-check:** RFC 8785 6/6 document pairs, RFC 8032 5/5
  signatures, Wycheproof 210/210 outcomes (117 accepted, 93 rejected; all
  `acceptable` cases rejected per Q1).
- **Gate 5 — schema self-check and REUSE lint:** `check_schemas.py` exits 0
  (284 cases, 72 positive inputs, 43 structural assertions); `reuse lint`
  reports the repository compliant.
- **Gate 6 — offline manual verification:** the L0 worked example was verified
  by hand with `sha256sum`, OpenSSL 3.x and a JSON viewer; all checks passed.
- **Gate 7 — candidate regression set:** 178/178 cases matched; the SHA-256
  manifest verifies all 600 other files and the case count is 178; the formal
  freeze condition is J1/J2 acceptance.

These results describe this snapshot only; they are not a promise about later
revisions, and the commands above are the authority.
