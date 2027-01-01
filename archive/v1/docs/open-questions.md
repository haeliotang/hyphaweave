<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Decided questions and formerly provisional choices

> **Status: DRAFT (revision 3).** This file records the questions that the
> `weave-record/1` decision draft v0.1 (with correction v0.1.1) left open and how
> H0 resolved them.
>
> **Q1–Q32 are decided** by Inceptless decision **2026-11-10 #34**; **Q33 is
> decided** by Inceptless decision **2026-11-10 #42**; **Q34 is decided** by
> Inceptless decision **2026-12-13 #1**, as a reading of the 1.0 text. Revision 3 records the
> rulings S1–S17 of Inceptless decision **2026-11-11 #2**: the ambiguity classes
> that S8 left to the reviser are listed, with their readings and rationale, in
> §6 under `decided by principle (Inceptless decision 2026-11-11 #2)`; §6
> entries 15–19 record the five further principle decisions of decision 2026-11-11 #5;
> entries 20–23 record the S1-FIX2/S1-FIX3 principle decisions (decisions 2026-11-11 #12
> and #14). Each
> entry in §1 carries its decision status; its normative form is in
> [`../spec/`](../spec/), and this page only records the question, the decision
> and the reasoning. A small number of *implementation-shape* details were not
> decided by #34, #42 or #2; §3 lists them, and decision 2026-12-06 #1 settled
> them before version 1.0. P1 and P2 were resolved by #42, and P3/P10 by #2, and are
> no longer listed.
>
> Nothing in this file overrides the specification. Where this page and
> [`../spec/weave-record-1.md`](../spec/weave-record-1.md) disagree, the
> specification wins.
>
> Earlier revisions of this file attributed some choices to integration decisions
> that did not exist and presented them as final. Those attributions are gone;
> §4 and §5 list what changed in revisions 2 and 1 respectively.

## 1. Decided questions (Q1–Q34)

Each entry has five parts: the decision status, the question, the decision, the
reasoning, and where the rule lives (specification section, vectors and verifier).
All statuses are `decided (Inceptless decision 2026-11-10 #34)` unless stated
otherwise.

### Q1. Ed25519 verification profile

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Which exact verification rules must every implementation share so
  that two independent verifiers reach identical conclusions? RFC 8032 permits
  cofactored and cofactorless verification, and libraries differ on small-order
  and mixed-order keys.
- **Decision.** PureEdDSA, single message, no context string, no pre-hash, strict
  and cofactorless, with a fixed check order: signature length, `S < L`, full
  RFC 8032 §5.1.3 decoding of `A` (including "x = 0 and sign bit 1 is a decoding
  failure"), `[8]A == identity` → `E_SIG_SMALL_ORDER_A`, `[L]A != identity` →
  `E_SIG_MIXED_ORDER_A` (new), full decoding of `R`, `[8]R == identity` →
  `E_SIG_SMALL_ORDER_R`, then the equation `[S]B = R + [k]A` or `E_SIG_INVALID`.
  Each step has its own error code and the first failing step is reported.
  Identity-key forgeries are rejected. Wycheproof `valid` cases are accepted,
  `invalid` cases rejected, and **all** `acceptable` cases rejected — including
  small-order and mixed-order public keys.
- **Reasoning.** Cross-implementation agreement is the point of the vectors; "when
  unsure, reject" is the conservative reading, and a library-permitted permissive
  variant is exactly where two honest implementations would diverge. Mixed-order
  public keys are rejected because accepting them would need a second, different
  rule to stay consistent across implementations.
- **Where.** `spec/weave-record-1.md` §3; `spec/error-codes.md`;
  `vectors/sig/`, `vectors/external/`; verifier `ed25519.py`.

### Q2. base64url encoding

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Is padding allowed, and how strict is decoding?
- **Decision.** Unpadded base64url (RFC 4648 §5), no `=`, strict decoding:
  reject whitespace, `+` and `/`, and non-zero unused trailing bits. Fixed byte
  lengths per field: 16 bytes salt, 32 bytes public key, 64 bytes signature.
- **Reasoning.** Padding variants and non-zero trailing bits are the classic
  source of "same value, different bytes" disagreement; rejecting them is cheap
  and canonical.
- **Where.** `spec/weave-record-1.md` §2.6; `vectors/jcs/`, `vectors/sig/`;
  verifier `encoding.py`.

### Q3. `salt` encoding, length and obligation

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** What exactly must `salt` be, and when is it required?
- **Decision.** Exactly 16 random bytes, unpadded base64url (22 characters),
  required when `labels.sensitivity` is `personal` or `local-only`, optional
  otherwise, and covered by the record digest like any other member. A verifier
  checks encoding and length, never randomness.
- **Reasoning.** The salt's job is to make an erased record's digest
  non-enumerable; 16 bytes is the smallest conventional choice. Randomness cannot
  be verified offline, and the specification says so.
- **Where.** `spec/weave-record-1.md` §4.1, §8.3; `vectors/labels/`,
  `vectors/erasure/`; verifier `envelope.py`.

### Q4. Unicode normalization

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Are strings normalized (NFC/NFKC) before comparison, signing or
  label checks?
- **Decision.** No normalization anywhere. Strings are compared as Unicode scalar
  values; WR-CJ emits literal UTF-8; a lone surrogate escape is invalid.
- **Reasoning.** Normalization depends on Unicode-versioned tables; applying it
  silently changes the bytes a person signed, and two implementations on
  different Unicode versions would disagree. Byte-level identity is the
  decades-long property.
- **Where.** `spec/weave-record-1.md` §1; `vectors/jcs/`; verifier
  `canonical.py`.

### Q5. Size limits

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The decision draft says nothing about maximum sizes; a format
  without limits invites resource-exhaustion bugs.
- **Decision.** The limits of `spec/weave-record-1.md` §13 (for example: record
  ≤ 1 MiB, manifest ≤ 4 MiB, ≤ 100,000 records per container, ≤ 200,000 container
  entries, ≤ 1 GiB uncompressed container bytes). Violations are hard errors
  checked before or while reading, never a crash.
- **Reasoning.** Generous but bounded; the exact magnitudes can be revisited once
  J1/J2 produce operational data, because the vectors test the boundary behaviour
  rather than the specific number.
- **Where.** `spec/weave-record-1.md` §13; `spec/error-codes.md`;
  `vectors/jcs/`, `vectors/container/`; verifier `canonical.py`, `container.py`.

### Q6. Timestamp grammar and leap seconds

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** What is the exact syntax of time fields, and how are leap seconds
  represented?
- **Decision.** RFC 3339, UTC only, exactly three fractional digits (milliseconds),
  literal trailing `Z`, seconds `00`–`59`, years 0000–9999. A leap second (`:60`)
  is invalid; the event is attributed to the following second. Times are claims,
  never trusted.
- **Reasoning.** `:60` appears only rarely and no producer in this scope emits it;
  rejecting is safer than an untestable mapping rule. A future decision can add an
  explicit leap-second rule if a round trip ever needs it.
- **Where.** `spec/weave-record-1.md` §2.8; `vectors/actor/`,
  `vectors/container/`; verifier `grammar.py`.

### Q7. `refs[].rel` closed vocabulary

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Which relation words are in the closed vocabulary?
- **Decision.** The eight Inceptless relations (`derived_from`, `handed_off_to`,
  `receipt_of`, `executed_as`, `assessed_by`, `compensated_by`, `migrated_from`,
  `reshaped_from`) plus `supersedes` and `correction_of`. `erases` and `revokes`
  are **not** in the vocabulary: revocation and erasure are expressed through
  body references, and no rule uses those two relation words.
- **Reasoning.** Minimal, auditable and every word is used by a rule or by the
  stage vocabulary. Additions require a written proposal.
- **Where.** `spec/weave-record-1.md` §6.2; `schemas/envelope.json`;
  `vectors/ref/`; verifier `refs.py`.

### Q8. Manifest field set and manifest signature placement

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The decisions mandate a manifest digest, a previous-manifest
  digest and a manifest signature, but not the exact JSON shape.
- **Decision.** `manifest.json` is pure data (`format`, `manifest_version`,
  `origin`, `created_at`, `level`, `records`, `previous_manifest`, optional
  `chain` and `blobs`) and never contains its own digest. The digest and
  signatures live in `signatures/manifest.sig.json`; the manifest digest uses its
  own domain prefix (`weave-record/1/manifest-digest\n`); the exact bytes of the
  previous container's `manifest.json` are embedded at `previous/manifest.json`.
  This is explicitly a reading of D1 ("the manifest must carry a manifest
  digest"): the digest is carried next to the manifest, not inside it.
- **Reasoning.** Keeps the digest constructive from plain file bytes with no
  self-reference, which is what makes the offline L0 procedure possible with
  `sha256sum` alone.
- **Where.** `spec/weave-record-1.md` §2.4, §11; `schemas/manifest.json`;
  `vectors/container/`, `vectors/integrity-levels/`; verifier `manifest.py`.

### Q9. L1 chain head and honest integrity reporting

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** L1 requires the internal hash-chain head and each record's chain
  position, but an exporter cannot export the internal chain preimages (they use
  each project's own framing). Can an offline verifier claim L1 or L2?
- **Decision.** The verifier checks structural completeness of the claim (head
  present, every record has a unique `chain_index`, L2 has a timestamp chain) but
  reports `chain.status = "unverified"`, `level_verified = "L0"` always, and
  notice `N_CHAIN_CLAIM_UNVERIFIED`. L2 is reported as "L0 plus a verified
  external anchor" through the separate `anchor_verified` field; the verifier must
  never claim the internal chain was verified.
- **Reasoning.** Honest labelling: v0.1 cannot re-verify a project's internal
  chain offline. Exporting chain links is possible in a later additive milestone.
- **Where.** `spec/weave-record-1.md` §11.4, §12; `vectors/integrity-levels/`;
  verifier `manifest.py`, `container.py`.

### Q10. Grant revocation and delegation

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The H0 kind list names exactly eight `weave.*` kinds and has no
  separate `weave.grant.revoked`; how is revocation modelled, how is delegation
  constrained, and who may revoke?
- **Decision.** Revocation is a `weave.grant` record with `action: "revoke"`.
  A grant (`action: "grant"`) carries an optional `revocation` array of 1–8 unique
  key ids that lists which keys may revoke it; when absent, the granter's
  `actor.key` **and** its rotation successors found by explicitly walking
  `weave.key.rotated` records (depth ≤ 8) may revoke. No arbitrary declared
  human/organization key may revoke someone else's grant. A delegated sub-grant
  must be a subset of its parent: kinds, actions and scope must not grow, its
  validity window must lie inside the parent's, the parent must be transferable,
  must cover kind `weave.grant` and action `grant`, and the parent's
  `grant.grantee.key` must equal the sub-granter's `actor.key`. The delegation
  chain depth is at most 8; a cycle or an unresolvable parent makes the dependent
  record `unverifiable`.
- **Reasoning.** The eight-kind list stays closed and additive evolution remains
  possible; the subset rule closes the privilege-escalation path where a grantee
  could widen its own actions.
- **Where.** `spec/weave-record-1.md` §5.5; `spec/kinds/weave.grant.md`;
  `schemas/kinds/weave.grant.json`; `vectors/grant/`; verifier `grants.py`.

### Q11. Verdict semantics for authorization failures

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** When an agent's authorization is missing, expired, revoked or too
  narrow, is the record `invalid` or `unverifiable`?
- **Decision.** Envelope-level absence of `actor.grant` is `invalid`
  (`E_ENV_ACTOR_GRANT_MISSING`). Grantee, kind or action mismatch is `invalid`
  (the agent exceeded its explicit authority). An authorization that cannot be
  checked or no longer holds at the claimed `recorded_at` is `unverifiable`
  (`E_GRANT_UNRESOLVED`, `E_GRANT_REVOKED`, `E_GRANT_EXPIRED`). The revocation
  boundary is `recorded_at >= effective_at` → revoked; records with
  `recorded_at < effective_at` are unaffected. Every stage requires grant
  coverage, including `proposed`; a not-yet-valid grant is `E_GRANT_EXPIRED`.
- **Reasoning.** "I cannot tell" is not the same as "definitely wrong"; reporting
  `unverifiable` still refuses `valid`, so it cannot smuggle unauthorized records
  through.
- **Where.** `spec/weave-record-1.md` §5.4, §9.6; `vectors/stage/`,
  `vectors/grant/`; verifier `grants.py`.

### Q12. Key trust (TOFU), pinning and duplicate declarations

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** How does an offline verifier obtain public keys, what does it do
  with an undeclared key, and which declaration wins if the same key id is
  declared more than once?
- **Decision.** Trust on first use: a valid `weave.key.declared` record in the
  container or a supplied keyset provides the key; no CA, no network. **H0 does
  not implement pinning**; a local trust store is an implementation concern
  outside the H0 verifier. An undeclared key makes the affected signature
  `unverifiable` (`E_KEY_UNKNOWN` + `N_KEY_UNDECLARED`). When the same key id
  appears in multiple declarations, the **earliest valid declaration by claimed
  `recorded_at`** wins; equal `recorded_at` breaks the tie by the
  lexicographically smallest record digest.
- **Reasoning.** Fits the offline, CA-less design; the earliest-declaration rule
  is deterministic without needing a mutable trust database.
- **Where.** `spec/weave-record-1.md` §5.3, §9.5; all signature vectors;
  verifier `keys.py`.

### Q13. Unknown algorithms

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Algorithm names are the agility interface. What happens before an
  implementation supports a newer digest or signature algorithm?
- **Decision.** For references, an unknown digest algorithm is structurally
  valid and resolves to `unverifiable` (not a record error); a manifest record
  entry with an unknown digest algorithm is `invalid` (`E_MANIFEST_RECORDS`)
  because the manifest's own integrity depends on it. For signatures, entries
  with an unknown `alg` are **ignored** (`sigs[].state = "ignored"`); a record
  that requires per-record signing is satisfied by at least one known-algorithm
  signature by a required key, and is `unverifiable` (`E_SIG_UNVERIFIABLE`) when
  its signatures exist but no verifiable required signature does.
- **Reasoning.** Algorithm agility must not turn a future mixed-signature record
  into an invalid document for older verifiers. This mirrors the digest rule and
  keeps forward compatibility.
- **Where.** `spec/weave-record-1.md` §2.7, §4.3, §6.3; `schemas/envelope.json`;
  `vectors/ref/`, `vectors/sig/`; verifier `refs.py`, `envelope.py`.

### Q14. SPDX license expression checking

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** How much SPDX validation is required offline?
- **Decision.** Syntax only (identifiers `[A-Za-z0-9.+-]+`, `AND`/`OR`/`WITH`,
  parentheses, optional `+` suffix). License-list membership is not checked.
- **Reasoning.** Offline verification cannot consult the SPDX list, and a
  version-pinned verifier must not reject a valid future identifier.
- **Where.** `spec/weave-record-1.md` §8.7; `vectors/labels/`; verifier
  `labels.py`.

### Q15. `weave.erased` is not an envelope

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The erasure rule gives the replacement shape explicitly, and it
  has no `stage`/`actor`/`sigs`. Is it an envelope record or a special document?
- **Decision.** A special document with exactly the decided six-member shape. Its
  own record digest is computed like any record (there are no signatures to
  remove); its `digest` member carries the **original** record digest. The verdict
  for such a file is `erased`, and integrity rests on the attestation record, the
  original digest and the container's manifest/chain position.
- **Reasoning.** The substitution shape is the decided erasure design; adding
  envelope fields would change what a reference to the erased record means.
- **Where.** `spec/weave-record-1.md` §4.5, §10; `spec/kinds/weave.erased.md`;
  `schemas/kinds/weave.erased.json`; `vectors/erasure/`; verifier `erase.py`.

### Q16. Label propagation across derived relations and absent sensitivity

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Which relations propagate sensitivity, and does an absent
  `sensitivity` count as `public` or as unknown?
- **Decision.** Strictest-value propagation applies along every derived relation:
  `derived_from`, `reshaped_from`, `migrated_from` and `correction_of`. An absent
  `labels.sensitivity` on a record with a resolved derived input ranked above
  `public` is `E_LABEL_DOWNGRADE`; absence cannot prove "not lower". If all
  resolved inputs are public (or there are none), absence is allowed.
- **Reasoning.** Conservative: the alternative would let a careless exporter drop
  personal data by omitting a field. Covering every derived relation closes the
  bypass where a different derivative word escapes the check.
- **Where.** `spec/weave-record-1.md` §8.4; `vectors/labels/`; verifier
  `labels.py`.

### Q17. Idempotency-key duplicates

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The decision draft says records with the same origin and
  idempotency key are the same action. Is a container containing both invalid?
- **Decision.** Notice `N_IDEMPOTENCY_DUPLICATE`, not an error. Identical content
  would already collapse into one digest; two different records claiming the same
  action key is an advisory inconsistency, not proof of tampering.
- **Reasoning.** Dedupe semantics are an importer concern; the verifier reports
  the condition without inventing an invalidity rule.
- **Where.** `spec/weave-record-1.md` §4.1; `vectors/container/`; verifier
  `container.py`.

### Q18. Test-only check-disable hook in the reference verifier

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The H0 gates need to prove that vectors exercise each check
  class. How can the Python reference verifier be manipulated for that without
  affecting normal use?
- **Decision.** `WEAVE_VERIFY_SKIP_CHECKS` (comma-separated error codes) is
  honoured only by the Python reference verifier for conformance testing and is
  echoed in `report.checks_disabled`. It is not part of the format and MUST NOT be
  used to claim verification. Revision 1 additionally uses true source-level
  mutation (copying and editing the verifier) as the primary ablation gate; the
  hook remains for reproducing individual checks.
- **Reasoning.** A report must never be silently degraded, so disabled checks are
  always visible. The hook is test-only; an independent implementation does not
  need it to be conformant.
- **Where.** `spec/weave-record-1.md` §14.7; `verifiers/python/`;
  `tools/anti_verification.py`.

### Q19. `readable/` handling

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The container decision says `readable/` is an optional human view
  that does not participate in the digest. Does a verifier ignore it entirely?
- **Decision.** Yes: ignored, unharshed and never trusted; its presence may
  produce the informational notice `N_READABLE_PRESENT`. An exporter must not put
  anything machine-significant there.
- **Reasoning.** It does not participate in the digest by decision, and hashing
  or parsing it would invent a rule the format does not have.
- **Where.** `spec/weave-record-1.md` §11.8; `vectors/container/`; verifier
  `container.py`.

### Q20. Key validity windows

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The decisions define declared, rotated and revoked keys but say
  nothing about a declared key's validity window.
- **Decision.** Optional `valid_from` and `valid_until` on
  `weave.key.declared`. A signature whose claimed `recorded_at` is after
  `valid_until` **or** before `valid_from` is `E_KEY_EXPIRED` (invalid).
- **Reasoning.** Conservative reading of claimed validity windows; both bounds
  are checked so a key cannot be used before its declared start either.
- **Where.** `spec/weave-record-1.md` §9.4; `spec/kinds/weave.key.declared.md`;
  `vectors/key-lifecycle/`; verifier `keys.py`.

### Q21. `signatures/manifest.sig.json` `timestamps` member

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Must the attestation file always carry a `timestamps` array, or
  may it be absent for L0/L1?
- **Decision.** Required member; it MAY be an empty array for L0/L1 and MUST be
  non-empty for L2. Each entry carries `path`, `digest` and `renews`; the array is
  sorted by path and forms one renewal chain.
- **Reasoning.** Closed-object treatment avoids a hidden "absent versus empty"
  distinction in a signed file.
- **Where.** `spec/weave-record-1.md` §11.3, §12; `schemas/manifest.json`;
  `vectors/integrity-levels/`; verifier `timestamps.py`.

### Q22. `manifest.records[]` metadata versus record content

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Are the manifest's per-record `id`/`kind` hints, or claims that
  must match the record bytes?
- **Decision.** They MUST equal the listed record's actual `id` and `kind`; a
  mismatch is `E_MANIFEST_RECORDS` (invalid).
- **Reasoning.** The manifest is signed evidence; metadata that contradicts the
  record it lists is an inconsistency, not a hint.
- **Where.** `spec/weave-record-1.md` §11.2, §11.6; `vectors/container/`;
  verifier `container.py`.

### Q23. Blob digest algorithms and errors

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Which algorithms may `manifest.blobs` use, and which code covers
  problems?
- **Decision.** Only `sha256` (the path is `blobs/sha256/<hex>`); an unsupported
  algorithm, a size mismatch or a set mismatch is `E_MANIFEST_BLOB` (invalid).
- **Refined (S3 round, Inceptless decision 2026-11-16 #44, decided by principle).**
  A malformed `manifest.blobs` (not an array, more than `MAX_BLOBS` entries, an entry
  that is not a closed `{digest,size}` object, a digest without the §2.7 grammar, a
  size that is not a non-negative integer) is `E_MANIFEST_SCHEMA` (§11.2, §13, Q24);
  a well-formed digest other than `sha256:<64 lowercase hex>`, digests out of order or
  repeated, and every disagreement with the files are `E_MANIFEST_BLOB`; any file in
  `blobs/` or `blobs/sha256/` that is not a listed blob is extra, whatever its name;
  a file below a deeper directory is `E_CONTAINER_ENTRY`. The order of the checks is
  in §11.7.
- **Refined (FIX1 of the S3 round, Inceptless decision 2026-11-17 #5, decided by
  principle).** In the zip form a zero-data directory entry is ignored for the layout
  and for whether `blobs/` is present (§11.9 rule 4): `blobs/` is present when a file
  entry lies in it, and a zip whose only extra entry is `blobs/sha512/` or
  `blobs/sha256/sub/` is not a layout violation. The directory form is unchanged: a
  real directory outside the layout is `E_CONTAINER_ENTRY`, empty or not.
- **Refined (FIX2 of the S3 round, Inceptless decision 2026-11-18 #2, decided by
  principle).** Only a name ending `/` makes a zip directory entry: a zero-data
  `blobs/sha256` that carries the DOS directory attribute is a file, so without a
  listing it is `E_MANIFEST_BLOB` (the Rust verifier had called it a directory entry
  and the zip valid). The attribute matters only to `E_CONTAINER_ZIP` for an entry that
  carries data.
- **Reasoning.** Blobs are content-addressed attachments; H0 needs no agility
  there. Each violation has exactly one code, chosen by what is needed to see it: the
  listing alone (`E_MANIFEST_SCHEMA` when it is malformed, `E_MANIFEST_BLOB` when it is
  well-formed but breaks §11.7), the files (`E_MANIFEST_BLOB`) or the layout
  (`E_CONTAINER_ENTRY`), so every negative vector has one deterministic code.
- **Where.** `spec/weave-record-1.md` §11.1, §11.2, §11.7, §11.9; `spec/error-codes.md`;
  `vectors/container/`; verifiers `manifest.py` and `container.py` (Python),
  `container.rs` (H1).

### Q24. Error-code mapping for size limits

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The decisions mention size limits but not which code fires.
- **Decision.** The closed registry fixes one mapping: single-file JSON limit →
  `E_JSON_SIZE`; container aggregate → `E_CONTAINER_SIZE`; record count →
  `E_MANIFEST_RECORDS`; blob limits → `E_MANIFEST_BLOB`/`E_MANIFEST_SCHEMA`;
  oversized zip streams → `E_CONTAINER_SIZE`.
- **Reasoning.** Deterministic negative vectors need exactly one code per defect.
- **Where.** `spec/error-codes.md`; `vectors/jcs/`, `vectors/container/`;
  verifier `canonical.py`, `container.py`.

### Q25. Error-code split for zip violations

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** One `E_CONTAINER_*` code for every zip problem, or a split?
- **Decision.** Split by nature: path escapes, duplicate entry names, symlinks,
  unsupported entry types and unknown files in `signatures/`/`previous/` →
  `E_CONTAINER_ENTRY`; corrupt archive, unsupported compression or encryption →
  `E_CONTAINER_ZIP`; content layout problems → `E_MANIFEST_*`.
- **Reasoning.** A nested vector refused for the wrong reason is a test failure;
  the split makes the cause explicit.
- **Where.** `spec/error-codes.md`; `vectors/container/`; verifier
  `container.py`.

### Q26. Evaluation model for cross-record dependencies and cycles

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Records reference each other (key declarations, grants, consents,
  erasure attestations, label propagation). How must a verifier evaluate them
  deterministically without loops?
- **Decision.** Deterministic dependency-ordered evaluation with memoisation. A
  cycle that prevents deciding a condition makes the dependent unit
  `unverifiable` with `N_REF_UNVERIFIABLE`; it is never `valid` and never a crash.
  A dedicated cycle vector pins the first error code that a cycle produces.
- **Reasoning.** The format must terminate deterministically on adversarial
  input; H0 containers are small, so memoised traversal is sufficient.
- **Where.** `spec/weave-record-1.md` §6.4, §14.5; `vectors/ref/`; verifier
  `refs.py`, `verifier.py`.

### Q27. Report `input` for directory containers and the `vectors` report shape

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** A directory has no single content digest. What identifies the
  input in a deterministic report, and how are per-case results shaped?
- **Decision.** For a directory container, `input.sha256` is the manifest digest
  and `input.size` is the manifest byte size (the manifest is the container's only
  content-addressed identity); for a zip, the hash and size of the archive. The
  `vectors` target report shape is implementation-defined but deterministic and
  path-free; revision 1 uses `{"case_count", "matched", "mismatched"}` for its
  summary and does not reuse record-verdict counts.
- **Reasoning.** The identity must be derivable from the bytes actually received.
  H1 independence concerns record and container verification, not the test-runner
  report shape.
- **Where.** `spec/weave-record-1.md` §14.6; verifier `report.py`, `cli.py`.

### Q28. Agent-only envelope members on key-lifecycle records

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** `actor.type == "agent"` normally requires `model`,
  `on_behalf_of`, `grant` and `idempotency_key`. But `weave.key.declared`
  requires `actor.type == body.key_type`, so an agent-class key declaring itself
  could never satisfy both.
- **Decision.** The four agent-only members are not required on
  `weave.key.declared`, `weave.key.rotated` and `weave.key.revoked`: those records
  describe keys and are not delegated actions. Delegated `weave.grant` records and
  all other agent records keep the full obligations.
- **Reasoning.** A self-declared agent key is the only way TOFU can bootstrap an
  agent identity offline; the exception is limited to the three key-lifecycle
  kinds.
- **Where.** `spec/weave-record-1.md` §4.2, §5.1; `schemas/envelope.json`;
  verifier `envelope.py`.

### Q29. `labels` present without `sensitivity`

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** Is `labels.sensitivity` required whenever the `labels` object
  exists?
- **Decision.** No. `labels` may carry only `licence` and/or `consent`; a missing
  `sensitivity` is not a structural error. When it matters — a derived record
  whose resolved input ranks above `public` — absence is `E_LABEL_DOWNGRADE`
  (Q16). `E_ENV_LABELS` covers structural problems only.
- **Reasoning.** The decisions do not require the field, and licence-only or
  consent-only labels are meaningful.
- **Where.** `spec/weave-record-1.md` §8.1; `schemas/envelope.json`;
  `vectors/labels/`; verifier `envelope.py`.

### Q30. Signer-class scope for the special kinds

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** The generic rule "a human key only signs human acts" would forbid
  counter-signatures that some kinds explicitly require (both keys on a rotation,
  an owner co-signature on a declared key).
- **Decision.** For the seven signer-constrained kinds (`weave.key.*`,
  `weave.grant`, `weave.consent.*`, `weave.erasure`), the kind page's explicit
  signer requirements are authoritative for additional signatures.
  `E_ACTOR_HUMAN_KEY` applies only outside the three key-lifecycle kinds, to
  records whose `actor.type` is not `human`/`organization`; `actor.key` must still
  match its declared class (`E_ACTOR_KEY_TYPE_MISMATCH`).
- **Reasoning.** Otherwise an owner-approved agent key or a human-signed
  compromise revocation would be unconstructible.
- **Where.** `spec/weave-record-1.md` §5.1–§5.2 and the kind pages; verifier
  `keys.py`.

### Q31. Required-signature error precedence

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** For the seven kinds with explicit signer rules, a non-empty `sigs`
  array may satisfy the generic "at least one signature by `actor.key`" rule yet
  lack the required signer. Which code wins?
- **Decision.** The kind-specific code wins: `E_KEY_DECLARED_NOT_SELF_SIGNED`,
  `E_KEY_DECLARED_NOT_COSIGNED`, `E_KEY_ROTATION_SIGS`, `E_KEY_REVOKE_SIGNER`,
  `E_GRANT_GRANTER`, `E_GRANT_REVOKE_SIGNER`, `E_ACTOR_KEY_TYPE_MISMATCH`,
  `E_ERASE_ACTOR`. `E_SIG_REQUIRED` is reserved for an absent or empty `sigs`
  array where signing is required, and for ordinary kinds with non-empty `sigs`
  but no valid `actor.key` signature. `E_SIG_UNVERIFIABLE` (Q13) is reported when
  signatures exist but none is verifiable for a required signer.
- **Reasoning.** One primary code per defect, and the most specific diagnosis wins.
- **Where.** `spec/weave-record-1.md` §4.4, §14.5; `spec/error-codes.md`;
  `vectors/key-lifecycle/`, `vectors/grant/`; verifier `envelope.py`, `kinds.py`.

### Q32. Erased references, erasure signers and the two erasure error codes

- **Status:** `decided (Inceptless decision 2026-11-10 #34)`.
- **Question.** When a reference resolves to a `weave.erased` placeholder, may its
  `kind` claim contradict anything? Which code covers which erasure
  inconsistency? Who may execute an erasure?
- **Decision.** A reference resolved to `erased` is not kind-checked: the
  placeholder does not carry the original kind, so the claim cannot be checked.
  `E_ERASE_DIGEST_MISMATCH` covers an erasure record whose `erased` reference
  disagrees with the placeholder (or a placeholder whose `digest` contradicts the
  attestation); `E_ERASE_ATTESTATION` covers only a placeholder `attestation`
  reference that does not resolve to the matching erasure record. Erasure executors
  may be `human` or `organization` directly; `agent` needs an `actor.grant`
  covering kind `weave.erasure` and action `erase`; `program`/`device` need a
  `body.basis` reference to a valid grant covering `actor.key` with action
  `erase`. Otherwise `E_ERASE_ACTOR`.
- **Reasoning.** Avoids misreporting legitimate erased references and keeps
  negative vectors deterministic; the signer rules keep the decision-draft
  commitment that human keys sign human acts while allowing automated
  retention-expired erasure with an explicit grant.
- **Where.** `spec/weave-record-1.md` §6.3, §10; `spec/kinds/weave.erasure.md`;
  `vectors/erasure/`; verifier `refs.py`, `erase.py`.

### Q33. Root of trust and key bootstrap

- **Status:** `decided (Inceptless decision 2026-11-10 #42)`.
- **Question.** Every key declaration must be self-signed and counter-signed by
  its owner or the previous key. The first `human`/`organization` key has neither
  an owner nor a previous key, yet a verification context needs a starting point
  for trust. How is that root established without trusting attacker-controlled
  data?
- **Decision.** Roots come **only from the locally supplied keyset** (the
  `--keys` directory) — the verifier's own local trust input under E4. A keyset
  `weave.key.declared` record whose `key_type` is `human` or `organization` and
  which is self-signed and passes its own declaration checks is a root: it enters
  the trusted set, needs no counter-signature, and produces **no**
  `N_SELF_ATTESTED_ROOT_KEY`. Declarations in the container or target must chain
  to that local trust: either the same key id is already trusted from the keyset,
  or at least one valid counter-signature was made by a trusted
  `human`/`organization` key. A declaration that cannot chain is **unverifiable
  `E_KEY_UNTRUSTED`**; when its verified signatures are only its own, the verifier
  also reports `N_SELF_ATTESTED_ROOT_KEY`. The keyset is evaluated **before** the
  container/target declarations and its roots seed the trusted set; container
  declarations may extend the set by iteration to a fixed point. There is **no
  time-ordered root selection**: a claimed `recorded_at` cannot create a root, so
  backdating a self-signed container declaration does not make it trusted.
  An untrusted container declaration must not invalidate other declarations and
  must never demote a keyset root; Q12's earliest-declaration rule remains a
  declaration-resolution rule, not root selection. Without `--keys`, the trusted
  set is empty: container/target `human`/`organization` declarations are
  unverifiable with the notice, and agent/program/device declarations whose owner
  is not trusted are unverifiable `E_KEY_UNTRUSTED`.
- **Reasoning.** An attacker controls the claimed time inside a container, so a
  time-based root selection can be backdated. The locally supplied keyset is what
  the verifier was explicitly given, is evaluated offline, and lets two honest
  implementations compute the same trust set. Missing local trust is
  `unverifiable`, not `invalid`, because the information rather than the record is
  lacking — and it must never silently upgrade other records.
- **Where.** `spec/weave-record-1.md` §5.3, §9.1; `spec/error-codes.md`
  (`E_KEY_UNTRUSTED`); `spec/kinds/weave.key.declared.md`;
  `vectors/key-lifecycle/`; verifier `keys.py`.

### Q34. A reference whose target is both erased and live in the context

- **Status:** `decided (Inceptless decision 2026-12-13 #1)`. A reading of existing
  text, not a new rule: the specification (`weave-record/1` version 1.0) does not
  change.
- **Question.** The verification context can hold, under one `origin`, `id` and
  record digest, both a `weave.erased` placeholder (in the container) and the live
  record it replaces (in the `--keys` keyset, whose records "participate in the
  verification context like container records", §14.1). A reference with that
  digest then meets the §6.3 `found` row ("a record with the same `origin` and `id`
  and a matching `digest` is present and itself valid") and the `erased` row ("a
  `weave.erased` placeholder with that `origin` and `id` exists whose `digest` member
  equals the reference digest") at once, while §6.3 says the result is exactly one
  state. Which state is it?
- **Decision.** `erased`. The erasure text says so without condition:
  - `spec/kinds/weave.erased.md`, Purpose (a normative kind page, §7.7): "every
    reference to the erased record resolves to the state `erased` instead of
    `missing` or `found`";
  - §10.1: "References to the erased record resolve to `erased` when the
    placeholder's `digest` member equals the reference's digest";
  - §10.4 item 2: the original digest retained in the placeholder is there "so
    all existing references still resolve to `erased`";
  - §10.6: the specification promises that "references resolve to `erased`".

  The specification has no general rule that a special case wins over the §6.3
  table, and §6.3 and §14.1 do not order the `found` and `erased` rows either.
  The sentence that orders them is the kind page's: a reference to the erased
  record resolves to `erased` "instead of" `found`. Since §10.3 rule 3 forbids the
  live record in the same container as its placeholder, in a conforming input the
  live copy that "instead of `found`" can set aside is one in the keyset, so the
  reading holds when the keyset carries the original record: none of the four
  sentences excepts it. It holds whatever the kind of the erased record, including
  a `weave.key.revoked` (vector `erasure/erased-and-live-in-keyset-rung-claim-weave-erased`).
  A reference that matches only a live record, or only a placeholder whose verdict
  is not `erased`, resolves as before. For a container that breaks rule 3 (the live
  record and its placeholder both in it, `E_ERASE_CONTRADICTION`) the specification
  has no sentence on how a reference into it resolves; the verifiers apply the same
  order and vector `erasure/contradiction-ref-claim-other-kind` pins that current
  behaviour.
- **Reasoning.** Besides following the text, the reading keeps resolution monotone
  in the §5.3 least fixed point, which says "No pass takes a negative read from the
  pass before" (§5.3 step 5). A placeholder's verdict is structural and settled in
  the first pass, but the live original in the keyset may become valid only in a
  later pass. Read `found`-first, the reference moved from `erased` to `found` across
  passes, so whether a negative read was made at all — a kind claim (§6.3), label
  propagation (§8.4), a cited consent and its withdrawal (§8.6) — depended on the
  pass before, and such a read took back a verdict an earlier pass had granted.
  Verifiers 1.0.0 and 1.0.1 tried `found` first: the Rust verifier panicked ("a pass
  lost a positive fact") and the Python verifier stopped with an assertion error,
  with no report. Read `erased`-first, the state of such a reference never leaves
  `erased` once the placeholder is judged. One case did not stop: when the erased
  record is a `weave.key.revoked`, a rung of the §9.5 ladder that is held fixed in
  each computation, the keyset copy is valid when the placeholder is judged, so
  1.0.1 did not stop: it resolved the reference to `found` and reported a verdict
  (for example `invalid` `E_REF_KIND_MISMATCH` for a claim `weave.erased`); 1.0.2
  judges the same input as `erased` (`valid`). Within a 1.0.2 computation such a
  reference can still be `found` in the first pass and `erased` afterwards; a
  positive read takes a fact only from a `weave.grant` or `weave.consent.granted`
  target, so that move only removes failures.
- **Where.** `spec/kinds/weave.erased.md`; `spec/weave-record-1.md` §5.3, §6.3,
  §8.6, §9.5, §10.1, §10.3, §10.4, §10.6, §14.1; `vectors/erasure/` (the
  `erased-and-live-in-keyset-*` vectors and
  `contradiction-ref-claim-other-kind`); verifier `refs.py`
  (`resolve_reference`), Rust `context.rs` (`Ctx::resolve`).

## 2. Founder decisions still pending (outside the H0 specification)

These are outside the format rules Q1–Q34. H0 does not settle them. Publication
timing was originally listed here and is now resolved: the repository is public.

1. **Offline transport extraction**: when and under which license the transport
   component is extracted from its source project. It is not part of H0 and is
   deferred until after J1.
2. **Human keys in Inceptless**: the human-key foundation is the precondition for
   the agent rules to be meaningful with real keys. Revision 1 reports `accepted`
   records without a declared-human signature via `N_NO_HUMAN_SIGNATURE`, but a
   notice is not a substitute for real human keys.
3. **Governance after publication**: today changes are founder-approved and
   recorded in the decision log (K4); an interim written charter may be needed
   once external contributors arrive.
4. **Formal v0.1 freeze**: the candidate regression set becomes a frozen set only
   after J1 and J2 acceptance. *Resolved: J1 and J2 passed (2026-11-25 and
   2026-12-05), and decision 2026-12-06 #1 ④ made the candidate set the formal
   frozen set `vectors/frozen/v1.0/` for version 1.0; its conclusions no longer
   change.*

Already resolved and therefore not open questions: publication timing (the
repository is public now), the CLA v1.0 review and signing channel (decisions
2026-11-10 #27/#28, see `CLA.md` and `CONTRIBUTING.md`), and the licensing split
(decision K2 plus 2026-11-10 #20, see `LICENSING.md`).

## 3. Implementation-shape choices settled before version 1.0

Decision **2026-11-10 #42** resolved P1 and P2. Root selection no longer uses
claimed time, so there is no deterministic root ordering to choose and no
root tie-break; those entries were removed from the specification's Appendix A
and are not listed below. Decision **2026-11-11 #2** resolved P3 (delegation-chain
depth, now fixed by S10) and P10 (`N_NO_HUMAN_SIGNATURE` precedence, now fixed by
F6/S8⑭), and narrowed P7. The remaining implementation-shape choices, with the
specification's identifiers **P4–P7, P9, P11, P12**, were **settled by decision
2026-12-06 #1 ①** before version 1.0; none remains PROVISIONAL. The specification's
Appendix A.2 records each outcome and its normative location, and the specification
text is authoritative; the summaries below only record what was settled.

- **P4 — Revocation-authority rotation successors.** Normative: a key that may revoke
  a grant as the granter's successor is one reachable from the granter's key through
  1 to 8 valid `weave.key.rotated` records that name the successor explicitly; the
  order of exploration, cycles in the key-id graph and the claimed times of the
  rotations do not change that set (specification §5.5.4, §6.4).
- **P5 — Grant-chain error-code precedence.** Normative: the delegation steps are
  applied link by link from the cited grant towards the root, then the revocation and
  window step over the whole chain, then the last step (specification §5.5.2).
  `E_GRANT_GRANTEE_MISMATCH` is not a delegation-chain step code: it reports a record
  whose `actor.key` differs from the grantee of the grant it references.
- **P6 — Timestamp renewal-chain representation.** Normative: the `renews` links
  alone define the chain order, and the receipt number strictly increases along it;
  the array is sorted by `path`; a repeated `path` or `digest` and a malformed
  `renews` are `E_MANIFEST_SCHEMA`; the imprint formula is unchanged
  (specification §11.3, §12.2, §12.4).
- **P7 — `vectors`-target report layout.** Implementation-defined and outside the
  compatibility promise: the per-case result array layout and the representation of
  the `input` identity; `summary` and `mismatched == 0` are normative, and a run
  that meets a case it cannot run, or an empty suite, never exits with code `0`
  (specification §14.6, §14.8, §14.10).
- **P9 — Scope subset comparison.** Normative: set inclusion over exact sequences of
  Unicode scalar values, with no normalization or case folding; the order of the
  strings is not significant (specification §5.5.2).
- **P11 — Specification-example classification markers.** An editorial tooling
  convention of this repository, outside the format and the compatibility promise
  (specification §14.10, Appendix E).
- **P12 — Delegated-granter actor classes.** Normative: only an `agent` grant record
  can be a delegated sub-grant; a `program` or `device` grant record is
  `unverifiable` with `E_GRANT_UNRESOLVED` (specification §4.2, §5.4, §5.5, §5.5.2).

Q27's report-shape part is updated by revision 3: the `vectors` target's
`summary` is normative and conformance is `mismatched == 0`, while the per-case
layout and the `vectors` input identity are explicitly implementation-defined
(F5/S8⑬); the directory-container `input` rule is refined by S14 and decisions
§4.7 (`null` when the manifest identity cannot be read within the limits).

One further candidate implementation shape was resolved by decision #34 rather
than left provisional: structural errors of the special `weave.erased` shape are
reported with `E_KIND_BODY_SCHEMA`, while
`E_ENV_MISSING_FIELD`/`E_ENV_UNKNOWN_FIELD` apply only to normal envelopes.

### 3.1 Candidates for a 1.x revision (decision 2026-12-05 #2 ⑤)

A review of an adopting project's grant-revocation support found three points that
the specification does not settle. Decision 2026-12-05 #2 ⑤ leaves them to a 1.x
revision; version 1.0 does not change them, and each entry below describes what the
current text says about it.

1. **Several revocations of the same grant.** Specification §5.5.4 neither limits a grant to one
   revocation nor says which of several valid revocations takes effect. Candidate
   readings: the earliest `effective_at` governs, or at most one revocation per
   grant.
2. **Personal data in `revoke.reason`.** `reason` is free text (a string or
   `null`), and a revocation record stays in every later cumulative export. Candidate:
   a note in specification §5.5.4 that `reason` should not carry personal data and should be a
   code, or a registered code set.
3. **A revocation earlier than its grant.** A revocation's `recorded_at` and
   `effective_at` may precede the target grant's `recorded_at`, or even its
   `valid_from`; the current text does not address this and such a revocation is
   valid. Candidate: state whether it is allowed.

## 4. What changed in revision 2 of this file

Revision 2 implements Inceptless decision **2026-11-10 #42** (focused
re-verification):

- Q33 was rewritten as `decided (Inceptless decision 2026-11-10 #42)`: trust
  roots come only from the locally supplied keyset; a container/target
  `human`/`organization` declaration that cannot chain to that local trust is
  `unverifiable E_KEY_UNTRUSTED` (with `N_SELF_ATTESTED_ROOT_KEY` when only
  self-signed); there is no time-ordered root selection; backdating cannot create
  a root; the keyset is evaluated before the container/target declarations; and an
  untrusted container declaration must not invalidate other declarations.
- P1 (deterministic root ordering) and P2 (root tie-break) were resolved by
  decision #42 and removed from the PROVISIONAL list; the remaining identifiers
  keep their numbering P3–P12.
- P8 now states the strict `genTime + accuracy < effective_at` comparison for the
  compromise-revocation rescue.
- The pre-publication status text was updated separately: the repository is
  public, while the format remains a draft.

## 5. What changed in revision 1 of this file

- Q1–Q33 are now marked `decided (Inceptless decision 2026-11-10 #34)`. The
  previous revision presented several of them as PROVISIONAL choices and cited
  decisions that did not exist; those references were removed.
- Q7 vocabulary changed: `erases` and `revokes` removed; `supersedes` and
  `correction_of` kept.
- Q10 gained the `revocation` field, the default granter-plus-rotation-successor
  revocation authority, and the subset rules for delegated grants.
- Q12 now says H0 does not implement pinning and specifies the earliest-declaration
  rule.
- Q13 now covers unknown-algorithm **signatures** as well as digest algorithms.
- Q16 now propagates along all four derived relations.
- Q20 now covers `valid_from` as well as `valid_until`.
- Q33 (root-key bootstrap) was added.
- The CLA status was corrected: CLA v1.0 is in force (decisions 2026-11-10
  #27/#28); the old "DRAFT / not in force" text and its typo were removed.
- The frozen regression set is now a **candidate** set
  (`vectors/frozen/v0.1-candidate/`); the official freeze begins after J1/J2
  acceptance.
- §3 was added for the implementation-shape choices that decision #34 did not
  decide.

## 6. What changed in revision 3 of this file

Revision 3 implements Inceptless decision **2026-11-11 #2** and the H1/J1a review
dispositions. Ruling S8 fixed four ambiguity classes outright (manifest multi-error
reporting, missing attestation file, missing `body.public_key`, `-0` versus a later
float) and left the rest to the reviser with the instruction to take the more
conservative reading, pin it in the specification and record it here. Every entry in this
section carries the status `decided by principle (Inceptless decision 2026-11-11 #2)`; each
gives the two readings, the chosen one and why it is the conservative or the deterministic
one. **The entry numbers 1–14 below are the numbers used by the specification's
`[S8①]`–`[S8⑭]` labels**; entries 15–19 record five further principle decisions added
in revision 1 of the S1-FIX1 round (T11), entry 20 records the S1-FIX2 (`decision
2026-11-11 #12`) deterministic-order trade-off (U12/L8), and entries 21–23 record the
S1-FIX3 (`decision 2026-11-11 #14`) principle decisions V3, V2 and V7/L5, and entries
24–29 record the S1-FIX4 (`decision 2026-11-11 #16`) principle decisions W1, W5, W6,
W10/L5, W10/L6 and W3. The S1-FIX5 round (`decision 2026-11-12 #1`) rewrote entries 24,
26 and 29 and added entries 30–31 (principle decisions X1 and X3) and 32–33 (two
questions left open for a later round); decisions 2026-11-12 #2 and #3 (X6, X7)
amended entry 30 and added entry 34.

1. **Several independent manifest defects (S8①).** Reading A: the one-error rule of
   the old §14.5 applies to the whole container, so one code. Reading B: the one-error
   rule is per record (and per container stage), and the §11.6 records-listing phase
   reports every inconsistency it detects. **Chosen B** — the input is invalid either
   way, but reporting the complete set hides no defect and matches the replacement stop
   rule; the container carries all detected codes in `container.errors` with
   `records: []`. More conservative: the receiver sees every problem rather than
   whichever check happened to run first.
2. **Missing `signatures/manifest.sig.json` (S8②).** Readings: `E_MANIFEST_SCHEMA`
   (the file is part of the layout) or `E_MANIFEST_UNSIGNED` (no signature evidence).
   **Chosen `E_MANIFEST_UNSIGNED`**: the registry assigns "no signatures" to that code
   and the manifest is unsigned either way; naming the missing signature is the single
   informative reading.
3. **`weave.key.declared` without `body.public_key` (S8③).** Readings:
   `E_KEY_UNKNOWN` (the key cannot be established) or `E_KEY_PUBLIC_KEY` (the body is
   structurally wrong). **Chosen invalid `E_KEY_PUBLIC_KEY`**: a structure error
   precedes the trust judgement, and invalid is more conservative than unverifiable.
4. **`-0` versus a later float (S8④).** Readings: classify canonical-form deviations
   only after the parse, or classify `-0` at its number token. **Chosen**: number
   classes are examined in input byte order, so `-0` is classified at its token as
   `E_JSON_NOT_CANONICAL`; `{"a":-0,"b":1.5}` yields `E_JSON_NOT_CANONICAL` and the
   reverse order yields `E_JSON_NUMBER_NOT_INTEGER`. The general canonical byte
   comparison still runs after a syntactically valid parse. More deterministic: one
   input, one code, without a cross-class ordering promise implementations would have
   to guess.
5. **Envelope sub-order (F3).** Readings: required-member presence first, or
   closedness first. **Chosen** presence → closedness → per-member grammar in table
   order, repeated inside every closed nested object. **Deterministic** (not a
   conservative-vs-permissive axis): it makes "one error per record" deterministic; the
   alternative lets two conforming verifiers report different codes for one record.
6. **Nested closed-object codes (F2).** Readings: the envelope-level codes cover every
   closed object, or the object's owning section names the code. **Chosen** the owning
   section's dedicated code; `E_ENV_MISSING_FIELD`/`E_ENV_UNKNOWN_FIELD` are top-level
   only. **Deterministic**: the more specific owning-section code is the only reading that
   matches the explicit §4.5 and §11.2 statements that the envelope codes do not apply to
   those objects.
7. **Reference to an individually invalid record.** Readings: `found` because origin,
   id and digest match, or `unverifiable`. **Chosen `unverifiable`**
   (`N_REF_UNVERIFIABLE`), as §6.3 already states: a record that is not itself valid is
   not evidence a reference can rely on. No text change was needed; the vector was
   added.
8. **Zip edge details (S5/S4/S8⑧).** Readings: tolerate a zip prefix, archive comment
   or trailing bytes (common in self-extracting archives), or reject. **Chosen**
   reject (`E_CONTAINER_ZIP`), with ZIP64 accepted and `readable/` never decompressed
   or CRC-checked. More conservative: the container framing is part of the bytes the
   verifier examined; accepting unexamined bytes weakens "the received bytes are the
   evidence".
9. **Keyset structural/semantic boundary (F10, S8⑨).** Readings: any keyset error is a
   usage error (exit 2), or only structural failures are. **Chosen**: canonical form,
   envelope structure, `sigs` presence/format and registered-kind body schema are usage
   errors; kind-semantic, lifecycle, actor, authorisation and cryptographic failures
   establish no trust and are not usage errors. More conservative: a malformed keyset
   input fails closed as a usage error, while a merely untrusted record is ignored
   instead of silently upgrading trust. The silently ignored keyset record is invisible to
   the operator in the report; that is accepted because the alternative (a report warning)
   would need a notice code and the file establishes nothing either way.
10. **Report construction details (F12, S8⑩).** Readings: leave them
    implementation-defined (byte comparisons then cannot be meaningful) or pin them.
    **Chosen** pin them normatively in §14.6: `N_KEY_TOFU` placement, unknown-kind
    notice only on a valid record, `sigs[].state`, partial `refs[]`,
    `timestamps[].gen_time`, broken-renewal states, container defaults for undetermined
    values, and the serializer micro-decisions (including `\u007f` escaping).
    **Deterministic**: the report becomes reproducible and no implementation must copy
    another implementation's output to conform.
11. **Check-order precedence (S8⑪).** **Chosen** the §14.5 stage order: cryptographic
    checks before lifecycle/semantic ones, and `E_TS_FILE` before `E_TS_RENEWAL`.
    **Deterministic**: a single code per defect; the order is the logical one (a signature
    can only be attributed to a key once it verifies), so no implementation needs another
    implementation's behaviour to reach it.
12. **`verifier` identity (F1, S8⑫).** **Chosen**: informational, excluded from
    cross-implementation comparison; conformance is defined by §14.10. Avoids claiming
    byte identity that cannot exist and fixes no false shared name.
13. **`vectors` report layout (F5, S8⑬).** **Chosen**: `summary` is normative and
    per-case layout and `vectors` input identity are implementation-defined,
    deterministic and path-free. **Deterministic**: no implementer has to copy an
    unobservable shape, and conformance is `mismatched == 0`.
14. **`N_NO_HUMAN_SIGNATURE` precedence (F6, S8⑭).** Readings: the notice also appears
    on the unverifiable signature branches, or only on a valid accepted record.
    **Chosen** only on a `valid` accepted record: reporting a human-signature
    conclusion on a record whose signatures could not be checked would state something
    the verifier did not establish.

Entries 15–19 record five further principle decisions added by revision 1 of the S1-FIX1
round (T11); they carry the status
`decided by principle (Inceptless decision 2026-11-11 #5; T11)`.

15. **`stage` value semantics (§4.1.1).** Readings: the five stage words are opaque closed
    values whose meaning is left to projects, or they have fixed envelope meanings. **Chosen**
    fixed meanings: `proposed` = the actor asserts the claim without having adopted it (not
    "awaiting receiver approval"), `accepted` = the actor adopts it as its current position,
    and similarly `rejected`/`withdrawn`/`superseded`. Reason: a closed vocabulary with no
    meaning cannot support the signer/authorisation rules that key off `accepted`, and the
    alternative lets two implementations disagree on what a `proposed` record asserts. The
    negative clarification ("not awaiting approval") prevents a receiver from reading the
    stage as a workflow state the format does not define.
16. **Registration does not retroactively abandon records (§7.6).** Readings: registering a
    kind re-judges all older records of that kind against the new body rules, or the frozen
    set pins old conclusions and a registration must accept previously exportable bodies.
    **Chosen** the second: a kind page must accept the body shapes its project exported while
    the kind was opaque, and a registration that cannot do so is a breaking change under
    §0.3. Reason: §7.5's additive evolution exists precisely so a verifier never abandons
    older records (K3); the frozen regression set makes the commitment checkable.
17. **Manifest signing key need not be `manifest.origin.instance` (§11.3).** Readings: the
    manifest signature must be by the key named in the manifest origin (publisher binding),
    or the signature only proves which declared key signed the manifest bytes. **Chosen** the
    second, as a documented limitation (T17/A-L8): the verifier checks the equation
    against declared material, the report does not claim a publisher binding, and a consumer
    that needs the binding must pin the key id out of band. Reason: H0 has no ruling that
    establishes the binding, and inventing one would reject valid containers produced by
    systems whose manifest signer is a delegated key. The limitation is stated in §15 so the
    gap is not silent.
18. **Oversized `.tsr` is a container-level `E_JSON_SIZE` (§13).** Readings: an oversized
    timestamp receipt file is an invalid receipt (`E_TS_*` inside the timestamp phase) or a
    container-level size-limit failure. **Chosen** container-level `E_JSON_SIZE`, reported by
    the timestamp phase, with the record verdicts kept. Reason: every §13 limit maps to one
    deterministic code (Q24); the size limit is checked before parsing the file, so calling it
    a receipt format error would report a different check than the one that failed, and the
    timestamp phase runs after the record phase so the already-processed records remain
    reportable (T16).
19. **Retention of `N_READABLE_PRESENT` / `N_PREVIOUS_SIG_UNVERIFIED` after an early
    failure (§14.6).** Readings: notices are reported only from completed stages, or a
    notice about a condition the verifier already observed is kept even if a later check
    fails. **Chosen** the second, and the identical if-and-only-if rule for the limitation
    identifiers. Reason: deterministic information-preserving reporting — the condition is a
    fact of the input, not a passed check, so dropping it after a later failure would make
    the report depend on check ordering and hide a condition the verifier did establish.
    When the condition cannot be determined (for example entry enumeration fails before a
    `readable/` entry is observed), it is not reported.

20. **`(recorded_at, record digest)` order for revocation validity (§9.5, U12/L8).**
    Readings: judge whether a revocation record is valid using revocations ordered by
    `effective_at`, or by the record's own `(recorded_at, record digest)`. **Chosen** the
    recorded order: when judging R, only a revocation ordered strictly before R by
    `(recorded_at, record digest)` participates. Reason: mutual revocations need a
    deterministic fixed point, and ordering by `effective_at` gives none (two revocations
    effective in the same instant would each be invalidated by the other). The trade-off is
    explicit: a revocation recorded later but effective earlier cannot invalidate an
    earlier-recorded revocation. Marked `decided by principle (Inceptless decision
    2026-11-11 #12; U12/L8)`; the specification and the verifier implement this order.

21. **A supplied previous container links the chain only (V3).** Readings: parse the
    supplied previous container exactly like a target container (full evidence), or read only
    the manifest and its attestation file and verify the link. **Chosen** the second: the
    chain needs only the manifest digest and its signature, and narrowing the checked
    surface removes the places where two implementations could disagree; the report states
    the narrowing explicitly with `L_PREVIOUS_CONTENT_UNVERIFIED`, and a party that wants
    the previous container verified runs it as a target. Marked `decided by principle
    (Inceptless decision 2026-11-11 #14; V3)`.
22. **TSA receipts must be strict canonical DER (V2).** Readings: accept lenient/BER-ish
    receipt encodings and only fail later checks, or require strict canonical DER at check
    1. **Chosen** strict DER: exactly one `TimeStampResp` with no trailing data, canonical
    minimal length forms, re-encoding equal to the input, and the fixed version values
    (`SignedData.version` = 3, `SignerInfo.version` ∈ {1, 3}, `TSTInfo.version` = 1); any
    DER decoding or structure failure anywhere in receipt processing is `E_TS_SCHEMA`.
    Reason: the attestation digest of a `.tsr` is not covered by the manifest signature, so
    receipts are attacker-supplied input; one strict profile gives a single deterministic
    code and cannot depend on a parser's tolerance. Marked `decided by principle
    (Inceptless decision 2026-11-11 #14; V2)`.
23. **`record_count` keeps the manifest count (V7/L5).** Readings: reset `record_count` to
    0 when a later container stage fails, or keep the manifest's record count once the
    manifest has parsed and its structure checks have passed. **Chosen** keep it: the count
    is a fact established at the manifest stage, resetting it loses information and made
    implementations disagree on report shape for the same input. It stays 0 only for a
    failure before the manifest structure stage. Marked `decided by principle (Inceptless
    decision 2026-11-11 #14; V7/L5)`.
24. **Which keys and which trust link a supplied previous container (W1).** The ruling
    fixed the context (the target's keyset plus target records, never the previous
    container's own declarations), the key material (the §11.3 required-key definition)
    and the time rule (§9.4 at the previous `created_at`). Two details were left to
    principle. *Trust:* reading A — any key that resolves in the target's final key state,
    including key material that only a self-consistent rotation record supplies; reading B —
    a key with a valid declaration in the target context, or the `old_key` of a valid
    rotation whose `new_key` has a valid declaration. **Chosen B**: a rotation record is
    valid without any trust, so under A two fresh keys could rotate into each other and
    link any previous manifest; under B the successor key's own trusted declaration vouches
    for the predecessor, which is exactly the rotated-key case the ruling names.
    *Compromise:* reading A — judge a `key-compromise` revocation like a retired one,
    against the previous `created_at`: `created_at` before the compromise time `T` links,
    `created_at` at or after `T` is `E_MANIFEST_CHAIN`; reading B — apply §9.4 case 3 as
    for a target manifest signature: a compromised key needs timestamp evidence, the
    previous container's receipts are not read, so every such link breaks. S1-FIX4 chose B
    by principle. **The founder decided A** (Inceptless decision 2026-11-12 #1, X2): the
    previous manifest's digest is already pinned by the target's trusted signature
    (`previous_manifest.digest`), so a key reported compromised later cannot be used to
    substitute that history, while B made every honest exporter's chain break permanently
    from the moment one of its device keys was reported compromised. §11.5 rule 3 now states
    one comparison for every revocation reason, and the sentence that let a compromise
    "always" break the link was removed. *Material:* §11.5 rule 1 also states that a
    rotation record that is not valid supplies no key material for the link (as §5.3 says
    for material in general; X5). The trust part remains `decided by principle (Inceptless
    decision 2026-11-11 #16; W1)`; the compromise part is `decided (Inceptless decision
    2026-11-12 #1; X2)`.
25. **Order inside the previous-manifest-chain stage (W5).** Readings: check the embedded
    previous manifest first and read the supplied previous only when the embedded one
    passes (the limitation then depends on unrelated embedded defects), or read and verify
    the supplied previous first whenever the stage runs. **Chosen** the second for the
    limitation and the suppressed `*_PREVIOUS_SIG_UNVERIFIED` pair, so that
    `L_PREVIOUS_CONTENT_UNVERIFIED` has one criterion; the reported code is still the first
    failing check of a fixed order (embedded size, null-versus-present, embedded manifest,
    supplied previous, digest comparison), which keeps the existing codes. Marked
    `decided by principle (Inceptless decision 2026-11-11 #16; W5)`.
26. **Renewal-chain shape before the per-receipt checks (W6).** The previous text said
    checks 1–13 run before check 14 "over the receipts that passed them". Readings: decode
    every receipt first, or decide the chain shape from the `renews` links first.
    **Chosen** the chain shape first: the expected imprint of a renewal receipt (check 4)
    is defined by its place in the chain, so per-receipt checks cannot be completed before
    the chain is known; the chain shape is decided from the attestation array
    alone. A broken chain therefore reports only `E_TS_RENEWAL`. This is a deterministic
    choice, not a more conservative one (both readings make the container invalid). Marked
    `decided by principle (Inceptless decision 2026-11-11 #16; W6)`. *Note (X5):* this
    rewrote the wording "checks 1–13 run before check 14" that S8⑪ (entry 11) and T3 had
    fixed; the behaviour did not change — the vector
    `integrity-levels/l2-renewal-broken-with-schema-receipt` reported only `E_TS_RENEWAL`
    under the earlier text as well, and no existing vector changed. The wording change is
    kept and recorded here for the founder (Inceptless decision 2026-11-12 #1).
27. **Several `ed25519` entries in one attestation file (W10/L5).** §11.3 said the
    signature is unverifiable when "no entry is a verifiable signature by a declared
    required key" and did not say what happens when one entry verifies and another does
    not. Readings: one verifying entry suffices, or every `ed25519` entry must be by a
    required key and verify. **Chosen** every entry: an extra entry by an undeclared key
    keeps the manifest signature `unverifiable` (`E_KEY_UNKNOWN`), a failing entry is
    `E_MANIFEST_SIG_INVALID`, and a supplied previous attestation follows the same rule
    (`E_MANIFEST_CHAIN`). This is the more conservative reading and the one existing
    verifiers already apply. Marked `decided by principle (Inceptless decision 2026-11-11
    #16; W10/L5)`.
28. **Keyset directory entries (W10/L6).** §14.1 said "the top-level `*.json` files".
    Readings: skip hidden names and non-files silently, or treat every top-level name
    ending in `.json` as a keyset file and reject one that is not a regular file.
    **Chosen** the second: a keyset is the operator's trust statement, and a silently
    skipped entry (a dangling link, a directory named `*.json`) would change which roots
    exist without any signal. A hidden name is read like any other. Marked `decided by
    principle (Inceptless decision 2026-11-11 #16; W10/L6)`.
29. **DER of values whose type is unknown, and of OCTET STRING contents (W3).** Readings:
    exempt values of unknown type from DER checking, or apply the universal DER rules to
    them. **Chosen** apply them, and check a universal SET of unknown type as a SET OF
    (every universal SET in the `TimeStampResp`, CMS and X.509 schemas is one; a SET with
    mixed constructed/primitive context tags would be the only false rejection, and none
    is defined there). The content octets of OCTET STRINGs and BIT STRINGs (certificate
    extension values, signature values) are not re-decoded by check 1; the TSTInfo inside
    `eContent` is checked on its own by check 2. Marked `decided by principle (Inceptless
    decision 2026-11-11 #16; W3)`. *Amended by X1 (decision 2026-11-12 #1):* a value of
    an open type is judged by its TLV framing only (1a) and is never handed to a type
    decoder; its tag class does not matter (`80 01 01` and `5f 81 48 01 01` are valid
    values of an unregistered attribute). See entry 30 for the list of open types.
30. **Which types check 1c decodes (X1).** The ruling fixed that 1c's rules come from
    X.690 and the module definitions only, that DEFAULT values are judged against the
    module definitions, that open types are judged by their framing only and that time
    values are compared raw. It did not list which `ANY DEFINED BY` values the profile
    decodes. Readings: decode every attribute, algorithm-parameter and certificate type
    some library knows (signingTime, counterSignature, RSASSA-PSS parameters, attribute
    certificates…), or decode exactly the types the profile reads. **Chosen** the second:
    the decoded attribute types are `id-contentType`, `id-messageDigest` and
    `id-aa-signingCertificateV2`; `AlgorithmIdentifier.parameters` and every other
    `ANY`/`ANY DEFINED BY` value, the non-`certificate` `CertificateChoices`
    alternatives and the `x400Address` name form are open types (§12.2 1c lists them). A
    list fixed by the specification is the only one two independent implementations can
    agree on; "whatever my library knows" is exactly the dependency X1 removed, and every
    extra decoded type is a further source of false rejections (for example the
    RSASSA-PSS-params DEFAULTs). Marked `decided by principle (Inceptless decision
    2026-11-12 #1; X1)`. *Follow-up, decided (Inceptless decision 2026-11-12 #2; X6):*
    treated as an open type, the `parameters` of the signer's `digestAlgorithm` and
    `signatureAlgorithm` were judged by their framing only, so a receipt whose
    `rsaEncryption` parameters were not `NULL` would have been accepted. The more
    conservative reading was taken: those parameters now have the form fixed per
    algorithm (SHA-2 absent or `NULL`, RFC 5754 §2; `rsaEncryption` `NULL`, RFC 3370
    §3.2; ECDSA absent, RFC 5758 §3.2), listed in §12.2 1c; any other form is
    `E_TS_SCHEMA`. No byte-flip exemption is needed for them. *Corrected (Inceptless
    decision 2026-11-12 #3; X7/M1):* X6 first required `NULL` for sha*WithRSAEncryption
    as well, contrary to RFC 4055 §5 and RFC 5754 §3.2 ("MUST accept the parameters being
    absent as well as present"); those rows are now "absent or `NULL`".
34. **Known open type: `SignedData.digestAlgorithms` parameters (recheck5 L1).** The
    parameters of the algorithm identifiers in `SignedData.digestAlgorithms` are outside
    the signature and read by no check; under X1 they are an open type, judged by their
    framing only, and the byte-flip gate exempts them (`tsr-digest-algorithms`). The
    reason given for X6 (outside the signature, changeable by anyone) applies to them as
    well, but they are deliberately **not** fixed: no check reads them, so two
    implementations following the specification cannot disagree on a verdict. Recorded as
    a known open type (Inceptless decision 2026-11-12 #3).
35. **`SignerInfo.version` must match its `sid` (X7, found by the byte-flip gate).** The
    profile accepted version 1 or 3 with either `sid` form. After X7 the gate found that
    flipping version 1 to 3 in a receipt whose `sid` is `issuerAndSerialNumber` left the
    receipt valid: the field is outside the signature and read only as "1 or 3". Readings:
    exempt that octet in the byte-flip gate, or apply RFC 5652 §5.3 ("If the
    SignerIdentifier is issuerAndSerialNumber, then the version MUST be 1 … if
    subjectKeyIdentifier, then the version MUST be 3"). **Chosen** the second, the more
    conservative reading (the precedent of X6, decision 2026-11-12 #2, which preferred a
    fixed form to a byte-flip exemption): a mismatch is `E_TS_SCHEMA` (check 1d). Marked
    `decided by principle (Inceptless decision 2026-11-12 #3; X7)`; the coordinator may
    reverse it.
31. **Symbolic links among operator paths (X3).** The ruling says the kind of each
    operator path is established with `lstat` before opening. Readings: reject every
    symbolic link (`lstat` alone), or resolve a link and judge its target the same way.
    **Chosen** the second: operator paths are routinely links (a keyset directory kept
    elsewhere), the hazard the ruling addresses is the blocking open of a FIFO or a device,
    and a link to one is rejected as well; a dangling link is a usage error, as it already
    was for keyset entries (entry 28). Marked `decided by principle (Inceptless decision
    2026-11-12 #1; X3)`.
32. **Open: the target manifest signature is judged more leniently than the previous one
    (recheck4 L7).** Since W1 the previous manifest's signing key must be trusted in the
    target's closure, while the target manifest signature itself only needs a required key
    and records a TOFU limitation: a self-made rotation between two fresh keys can carry a
    target manifest signature to `valid` with `L_KEY_TRUST_TOFU` only. Whether the target
    signature should meet the same trust bar is **not decided**; it is left for a later
    round (Inceptless decision 2026-11-12 #1).
33. **Open: §9.4 last paragraph versus §11.3 (recheck4 L7).** §9.4 ends by saying that a
    signature by a key whose declaration is untrusted is `E_KEY_UNKNOWN` and that "this
    applies to manifest signatures as well", while §11.3 says that "a declared but
    untrusted signing key … does not make the manifest signature unverifiable". The
    current implementations follow §11.3. Which sentence governs is **not decided**; it is
    left for a later round (Inceptless decision 2026-11-12 #1). **Decided in S2-FIX6**
    (decision 2026-11-16 #13, §7.9 item 1): §11.3 governs; §9.4 no longer says its rule
    applies to manifest signatures and refers to §11.3 and §5.3 instead.

Status updates in this revision:

- **Q27** (report `input` identity) is refined by S14 and T16: a directory container's
  `input` is the §2.4 manifest digest and byte size once the manifest has parsed and its
  structure validated; before that (structurally invalid manifest or a stop before the
  manifest structure stage) it is the raw `manifest.json` bytes' SHA-256 and size; it is
  `null` for both when the manifest is absent, unreadable or above
  `MAX_MANIFEST_BYTES`, and for a standalone record above `MAX_RECORD_BYTES` (the whole
  file is never read). The `vectors` target report shape is implementation-defined
  (F5/S8⑬).
- **P3** (delegation-chain depth) and **P10** (human-signature notice precedence) are
  resolved and removed from §3; **P7** is narrowed to the `vectors`-target layout
  (F5).
- **F4/F12** limitation prose is replaced by the closed identifier list of §14.9;
  reports carry identifiers only.
- **F13** is a property of the byte constructions (the bytes of `sigs[].alg` are not
  covered by the record digest or signature), not an ambiguity; it is recorded as a
  note in specification §4.3.
- **F17** matcher semantics are stated normatively in specification §14.10 and in
  `vectors/README.md` (the vectors area).

### F1–F17 disposition (ruling S16)

All seventeen findings are adopted; none is silently dropped. The normative locations
are in the specification; the table records the disposition and, where a finding needed
no text change, the reason (specification §14.10 and the kind pages carry the detail).

| finding | disposition | normative location |
|---|---|---|
| F1 | adopted: `verifier` is an informational implementation identity, excluded from cross-implementation comparison | spec §0.2, §14.6 |
| F2 | adopted (mandatory): registry rows shrink to envelope-level; closed nested objects use their owning section's code | spec §4, §4.2, registry `E_ENV_MISSING_FIELD`/`E_ENV_UNKNOWN_FIELD` |
| F3 | adopted: envelope sub-order presence → closedness → grammar, repeated inside nested closed objects | spec §4, §14.5 |
| F4 | adopted via S12: `limitations` is a closed identifier list, not prose | spec §14.6, §14.9, registry `L_*` |
| F5 | adopted: `summary` normative, per-case layout and `vectors` input identity implementation-defined; P7 narrowed | spec §14.6, §14.10; this file §3 P7 |
| F6 | adopted: `N_NO_HUMAN_SIGNATURE` only for a valid `accepted` record; P10 resolved | spec §4.4, §14.5, §14.6 |
| F7 | adopted: a §14.4 blocking condition is terminal for the record, like an error | spec §14.4, §14.5 |
| F8 | adopted: timestamp verification may run before the record stage; reporting/stopping order unchanged | spec §14.5 |
| F9 | adopted: scalar/object fields `null`, list fields `[]`, conditional fields omitted | spec §14.6 |
| F10 | adopted: explicit keyset structural/semantic boundary | spec §14.1 |
| F11 | adopted via S14: `input` is `null` when the manifest identity cannot be read within the limits | spec §14.6 |
| F12 | adopted: report-construction details pinned normatively (TOFU placement, unknown-kind notice, `sigs[].state`, partial `refs[]`, `gen_time`, container defaults, broken-renewal states, serializer micro-decisions) | spec §14.6 |
| F13 | no format change: a property of the byte constructions (`sigs[].alg` bytes are outside the record digest and signature); recorded as a note | spec §4.3, Appendix A |
| F14 | superseded by S13: unknown skip-token is a usage error, not silently ignored | spec §14.1, §14.7 |
| F15 | adopted: `vectors --tsa-trust` default anchor; `--previous` accepts a directory or zip; `--keys`/`--previous` not accepted on `vectors` | spec §14.1 |
| F16 | adopted: a container invalid error stops with `records: []`; manifest signature verification is the cryptographic equation only | spec §14.5, §11.3 |
| F17 | adopted: exact matcher semantics stated normatively | spec §14.10 and `vectors/README.md` |

## 7. The S2 round of revision 3 (decision 2026-11-15 #8)

The S2 round closes the findings of the second implementation recorded in
`docs/h1-findings.md` (F38–F69). Every entry below carries the status `decided by
principle (Inceptless decision 2026-11-15 #8)`: it gives the readings, the chosen one and
why it is the more conservative (or, where neither is more conservative, the one the text
supports). Section 7.2 lists the questions the principle does not settle; they stay open
for the founder and the specification text is unchanged for them.

### 7.1 Decided by principle

1. **§9.4 and the signatures of a key-lifecycle record (F38, F61-1).** Reading A: a
   declaration's self-signature only proves possession and, like a grant judged against
   its own window (S9), is exempt from §9.4. Reading B: §9.4 applies to "signatures made by
   that key", every one. **Chosen B** for the record's own verdict: under A a declaration of
   a compromised key, recorded before the compromise, is valid even when the only receipt
   that could rescue it fails (F61-1, a security defect: a record-level `valid` on a stolen
   key). The cosignatures and a rotation's two signatures are judged the same way. The
   judgement does not remove the record's key facts (§5.3): without them every signature by
   the key would fall to `E_KEY_UNKNOWN` (unverifiable) instead of being judged under the
   key's own lifecycle (`E_KEY_COMPROMISED`, invalid), which is the less conservative
   outcome. Vectors `key-lifecycle/declaration-compromised-*`,
   `declaration-before-own-valid-from`, `declaration-cosigner-retired`,
   `rotation-old-key-retired`. *Corrected by S2-FIX1 (decision 2026-11-15 #18, Q2):* the
   S2 text extended the "facts still supplied" half to every signature of the record, which
   let a cosignature or an old-key signature that fails §9.4 still hand material and trust
   to another key (review A high-1, review B medium-1); it also contradicted X5. Only the
   subject key's own signature is exempt now (§5.3); see §7.3.
2. **`sigs[]` when `E_KEY_PUBLIC_KEY` precedes signature verification (F39, F50).**
   Reading A: the malformed `public_key` is found at step (6) as a body defect, after the
   signatures were checked, so `sigs` lists their states. Reading B: T1 places it "before
   any trust judgement", i.e. before step (4). **Chosen B**: the declared key's own material
   is what its self-signature would resolve to, so key resolution cannot run without it;
   no signature check runs and `sigs` is `[]`, and the code wins over every other body
   defect (`body.key` included, F50). Vector `key-lifecycle/declared-public-key-before-body-key`.
3. **TOFU and failed equations (F42).** Records: §14.6 already says "even if that signature
   or the record then fails"; the reference verifier did not count a failed equation and is
   corrected (vector `key-lifecycle/tofu-on-failed-equation`). Manifest and previous
   signatures: §11.5 counts material "that verified the equation". **Chosen**: the literal
   text — a failed manifest equation adds no `L_KEY_TRUST_TOFU`; the container is invalid
   (`E_MANIFEST_SIG_INVALID`) and the failure itself is reported. Both implementations agree.
4. **A structurally invalid reference target (F44).** Tier (a), the target keeps a
   well-formed `origin` and `id`: §6.3 already gives `unverifiable` ("present but … itself
   not valid"). Tier (b), the target's own `origin` or `id` is malformed: reading A, still
   present (`unverifiable`); reading B, it has no identity (`missing`). **Chosen B**: identity
   is the well-formed triple of §4.1/F58; a record without one cannot be "a record with that
   `origin` and `id`". Vectors `container/reference-to-structurally-invalid-target`,
   `container/reference-to-target-with-malformed-origin`.
5. **Presence of the agent-only actor members (F45, F67).** Presence → closedness → grammar
   applies inside `actor`; the agent-only members are required members of an agent actor, so
   their absence is a presence defect reported before any member's grammar. The reference
   verifier checked them member by member and is corrected. Vectors
   `actor/agent-missing-*-before-*`.
6. **§4.4 step 5 for the signer-constrained kinds and the meaning of "declared" (F46,
   F69-4).** §4.4 step 5 says "if any `sigs` entry names a key that is not declared". The
   committed (frozen) vector `sig/unknown-alg` expects `E_SIG_UNVERIFIABLE` for an entry whose
   own key is undeclared while `actor.key` is declared, so the text is reworded to what the
   vectors pin: the required signer key decides. A key named with public material by a
   `weave.key.rotated` record is declared (§9.2 rule 5 calls those members "explicit
   declarations"), the more conservative reading (step 4's invalid dedicated code rather
   than step 5's unverifiable). Vector `key-lifecycle/declared-only-unknown-algorithm-entries`.
7. **Signature entries across steps (4) and (5).** Reading A: each entry is resolved,
   verified and judged before the next, and the first failure stops the layer. Reading B:
   steps (4) and (5) are steps of the record (§14.5) and §4.4 step 2 verifies "every"
   entry. **Chosen B**: every entry is judged and reports its own state. *Correction (S2-FIX1
   T2, decision 2026-11-15 #18):* S2 also wrote that an unresolvable key anywhere makes the
   record `E_KEY_UNKNOWN` even when another entry fails its equation. That was **not** the
   more conservative reading, although S2 labelled it so (review B high-1, review A low-3):
   it lowers an invalid `E_SIG_INVALID` to unverifiable, and §4.4 step 2 says the opposite.
   The code is now chosen invalid-first (§7.3). Vectors
   `key-lifecycle/signature-entries-all-judged`,
   `key-lifecycle/signature-key-resolution-before-equation` (expectation corrected to
   `E_SIG_INVALID`), `key-lifecycle/signature-revoked-entry-beats-unknown-key`.
8. **§10.3 when the erasure record and the placeholder do not pair (F48).** Reading A: the
   first failing rule decides. Reading B: the three rules are independent and the stage
   reports every violation (§14.5). **Chosen B**, the more complete report. A placeholder that
   fails §4.5 is an invalid record, not a placeholder (F69). Vector
   `erasure/cross-checks-reported-independently`.
9. **An unlisted `.tsr` (F54) and timestamps under L1 (F56).** §11.3 is explicit for both;
   the reference verifier ignored them and is corrected. The unlisted file is a file-check
   failure of the timestamp phase whatever the level. Vectors `container/unlisted-receipt-file-l0`,
   `integrity-levels/l2-unlisted-receipt-file`, `integrity-levels/l1-lists-timestamp`.
10. **Unlisted, misnamed or too-deep `records/` files (F55 second part, F60).** Reading A for
    depth: the file cannot be parsed, so its digest cannot be confirmed
    (`E_MANIFEST_RECORD_DIGEST`). Reading B: §1.9 makes depth a size violation "like any size
    violation" (`E_JSON_SIZE`). **Chosen B**, the literal §1.9. An oversize file is subject to
    the limit whether or not it is listed (§11.6 item 5, §13, U8). Vectors
    `container/oversize-record-file-misnamed`, `container/record-nesting-above-limit`.
11. **1a: X.690 in full or the list it names (F57, F66).** Reading A: 1a means X.690 for
    every universal TLV (universal tag 0 never occurs; ENUMERATED is an INTEGER;
    EXTERNAL, EMBEDDED PDV and CHARACTER STRING are constructed-only). Reading B: 1a is the
    list it enumerates. **Chosen A** for those three rules, the more conservative (a receipt
    one implementation accepted is rejected). S2 then declared the list of 1a rules closed,
    leaving the content of REAL and RELATIVE-OID outside 1a. *Withdrawn by S2-FIX1 T3
    (decision 2026-11-15 #18):* closing the list was a relaxation of the registry's "any
    universal DER rule" (review B medium-2); 1a is now X.690 tag by tag (§7.3). Vectors
    `integrity-levels/l2-ts-der-*`, `l2-ts-der-1a-*`.
12. **Rotation key-id grammar (F61-3)** — *a new rule decided by principle, not "what the
    text already said" (label corrected by S2-FIX1 T4; the second verifier already reported
    `E_KIND_BODY_SCHEMA` and differs only in `sigs`).* Reading A: a malformed `new_key`/`old_key` is a
    "contradiction" with its public key, `E_KEY_ROTATION_KEYS`. Reading B: the key ids are
    body-table members, `E_KIND_BODY_SCHEMA`. **Chosen B**, decided in the pre-signature
    structural check (so never the unverifiable `E_KEY_UNKNOWN` that key resolution would give).
    Vectors `key-lifecycle/rotation-old-key-malformed`, `rotation-new-key-wrong-type`.
13. **Certificate versions and "decodes as an X.509 certificate" (F62, F63).** Reading A: a
    parsing library decides. Reading B: the RFC 5280 module and X.690 only (X1). **Chosen B**:
    the 1b/1c walk plus the module's version constraints (extensions need v3, unique
    identifiers v2 or v3; versions above v3 are rejected, the conservative side of RFC
    5280's "SHOULD be prepared to accept any version"); open types stay open. The same rule
    judges `--tsa-trust` anchors (the strict side of the anchor-strictness question). Vectors
    `integrity-levels/l2-ts-signer-cert-*`; anchor shapes in the reference verifier's tests.
14. **§5.5.2 step 6 beyond the depth bound (F68).** Step 6 judges "the cited grant and every
    ancestor"; it covers links beyond the bound and precedes step 7. Vectors
    `grant/chain-depth-9-*`, `grant/chain-depth-10-grant-*`.
15. **§5.4 bullet order (F69-3)** — *a new rule decided by principle; before S2 the text
    did not say the list was an order (label corrected by S2-FIX1 T4).* Reading A: the list
    is not an order. Reading B: it is.
    **Chosen B**: the invalid mismatches (grantee, kind/action) precede the unverifiable
    window and revocation state, so a defect that makes the record invalid is never hidden
    behind an unverifiable outcome. Vector `grant/grantee-mismatch-before-window` (S2-FIX1).
16. **How this round is numbered.** §0.3 now states the rule the history already followed:
    a revision is opened by one decision's rulings and later decisions are rounds of it, so
    the specification stays "revision 3"; the registry counts its own revisions (this round is
    its revision 7). *Corrected by S2-FIX1 T7:* the registry folds later decisions of one
    round into the same registry revision (revision 6 carries 2026-11-12 #1–#3; revision 7
    carries 2026-11-15 #8 and #18; S2-FIX2 adds #22); "one per decision" did not match its history.

### 7.2 Handed to the founder — ruled by decision 2026-11-15 #18

Each was handed to the founder with both readings, their consequences and a
recommendation. **All five are ruled** (decision 2026-11-15 #18): F47 as recommended (Q1);
cosignature and old-key trust: **not** supplied (Q2, the more conservative answer); F69-1,
F69-2, F55 first part as recommended, "invalid first" (Q3); F64 with fixed bounds from
2,048 bits (Q4); F68 open point as recommended, steps 1–5 walked beyond the bound (Q5). The
rulings are in the specification (`[S2-FIX1/Q1]`–`[S2-FIX1/Q5]`) and the list below is kept
for the record. *Correction:* the Q2 text described both implementations as supplying the
material of a rotation whose old-key signature fails §9.4; the second verifier already did
not (review A high-1 item 3), only the cosignature half was shared.

- **F47** — an erasure whose authorising grant is present but invalid: `E_ERASE_ACTOR`
  (invalid, the reference verifier) or the grant codes (unverifiable, the second verifier).
- **Cosignature and old-key trust after §9.4 (from entry 1)** — whether a declaration whose
  owner cosignature, or a rotation whose old-key signature, fails §9.4 still extends trust
  or supplies material.
- **F69-1, F69-2, F55 first part** — where the §4.4 step-5 outcome and the consent signer
  rule sit inside step (7), and the consent checks against label propagation in step (9).
- **F64** — the key-size and signature-encoding bounds of check 10.
- **F68 open point** — whether steps 1–5 of §5.5.2 are walked beyond the depth bound.

### 7.3 S2-FIX1: decided by principle (decision 2026-11-15 #18)

Besides the founder's rulings, decision 2026-11-15 #18 settled the review items of the S2
round. The main session decided T2 by the founder's Q3 principle ("invalid beats
unverifiable").

1. **Signature entries (T2).** Reading A (S2): an unresolved key anywhere makes the record
   `E_KEY_UNKNOWN`. Reading B: an invalid outcome of any entry decides first. **Chosen B**,
   applied to every invalid entry outcome: the first entry, in array order, with a §3.4
   failure or an invalid §9.4 outcome (`E_KEY_REVOKED`, `E_KEY_EXPIRED`,
   `E_KEY_COMPROMISED`) decides; only without one does an unresolved key give
   `E_KEY_UNKNOWN`, and only then an unverifiable §9.4 outcome. Extending the rule to the
   invalid §9.4 outcomes is this round's reading of the same principle (vector
   `key-lifecycle/signature-revoked-entry-beats-unknown-key`).
2. **Q2 for rotations.** The exemption is "the declared key's own signature"; for a
   rotation that is the new key, the key the rotation states for itself (§9.2 rule 5). A
   rotation whose only §9.4 failure is the new key's own signature still supplies the new
   key's material, so the new key's later signatures are judged under its own lifecycle
   (invalid `E_KEY_COMPROMISED`) rather than lowered to `E_KEY_UNKNOWN`, the argument of
   entry 1. Vector `key-lifecycle/rotation-new-key-compromised-note-by-new-key`.
3. **Order inside step (7) (Q3).** "The dedicated code stays where the signer rule sits"
   needed a definition, because the two implementations placed the signer rule differently
   (consent: the reference verifier before the window, the second verifier after it;
   sub-grant: the reference verifier after the delegated chain, the second verifier before
   it). **Chosen**: the kind's record-local rules, then the signer rule, then the rules that
   consult other records; a signer rule whose signers come from another record follows that
   lookup. Placing the signer rule before the cross-record rules follows from "invalid
   first" (those rules can be unverifiable); among the record-local invalid rules the
   principle does not decide, and the order the second verifier already follows was taken.
   When §4.4 step 5 applies, the rules that need a verified signature (trust through a
   cosignature) are not evaluated either. Vectors `labels/consent-validity-*`,
   `grant/sub-grant-granter-signer-before-delegation`, `grant/*-step5-outcome-last`,
   `key-lifecycle/declaration-class-conflict-before-step5-outcome`.
4. **Erasure order (Q1, Q3).** The erasure signer rule precedes the lookup of the
   authorising grant, so a wrong signer (invalid) is never hidden behind an unresolved
   grant (unverifiable). Vector `erasure/actor-program-signer-rule-before-basis-lookup`.
5. **1a table (T3).** REAL and RELATIVE-OID are judged by X.690 §8.5/§11.3 and §8.20.
   Three choices are this round's conservative readings: the REAL long exponent format
   `11` is accepted only for four or more exponent octets ("the fewest octets", §11.3.1,
   read for the whole exponent encoding); §11.4 (escape sequences of the ISO 2022 register
   types) is judged as "no ESC octet", because the register is not part of the profile;
   TIME (14) and DURATION (34) are rejected, because their §11.9 canonical form needs an
   ISO 8601 parser the profile does not define. The repertoire of a restricted string type
   is X.680 value validity, not an X.690 encoding rule, and stays outside 1a; universal tag
   numbers 15 and 37 or more have no DER rule and keep the framing-only treatment of X1.
   Vectors `integrity-levels/l2-ts-der-1a-*`. *Revised by S2-FIX2 U4 (§7.5 item 3).*
6. **`readable` (T8).** A root regular file named `readable` is outside the layout
   (`E_CONTAINER_ENTRY`, the second verifier's answer and the more conservative one).
   Vectors `container/readable-root-regular-file*`.
7. **Notices and limitations of a stopped container (review A low-1).** By §14.5 "later
   checks are not run": `N_READABLE_PRESENT` is not reported after a zip-structure failure
   (`E_CONTAINER_ZIP`, no entry is enumerated), and `L_ERASED_PLACEHOLDER` and
   `L_LABELS_ARE_CLAIMS` are not reported when the records-listing phase stops the
   container (no record is verified). An `E_CONTAINER_ENTRY` from the entry checks keeps the
   notice (the entries were enumerated; T6). Vectors `container/readable-*-failure`,
   `container/*-limitation-not-reported-after-listing-failure`. *The `N_READABLE_PRESENT`
   half is narrowed by S2-FIX2 U7 (§7.5 item 6).*
8. **§11.5 W1 rule 2 without a trust root (T8).** Kept as written: `--previous` with no
   keyset is `E_MANIFEST_CHAIN` (invalid). The specification now states the consequence and
   advises recipients to supply their keyset and only a `--previous` they accepted earlier.

### 7.4 Registered, not changed in S2-FIX1

From the S2 next-batch list (decision 2026-11-15 #18, T8: registered only):

- §11.5: the two tiers of one origin (ledger / receipts) cannot tell a new chain head from
  a silent restart; a series or tier identifier in the manifest is proposed.
- receipts tier: whether a recipient may resolve a `derived_from` event from a container
  of the same origin that it already stored (§9.8 excludes cross-container resolution).
- §11.11 directory-form granularity: whether empty directories must be kept and whether
  `readable/` may be dropped on import.
- report fields: `verifier.version` stays 0.1.0 across revisions; the report does not
  carry the manifest `origin`. *The version part is addressed by version 1.0: both
  verifiers report `verifier.version` 1.0.0 (decision 2026-12-06 #2); `report_version`
  stays 1.*
- §11.3: changing a signature entry's `key` or `alg` gives `unverifiable`, not `invalid`
  (optional; the J1b recipient narrowed it on its side).
- §11.3 manifest signature entries: the entries are judged in array order and the first
  failing entry decides (W10/L5), so an unverifiable entry (an undeclared key) can precede
  an invalid one (`E_MANIFEST_SIG_INVALID`). The T2 principle ("invalid first") was ruled
  for record signature entries only; whether the manifest rule should follow it is noted
  here for a later decision. *Decided by S2-FIX2 U5 (decision 2026-11-15 #22), see §7.5.*

### 7.5 S2-FIX2 (decision 2026-11-15 #22)

A narrow review of S2-FIX1 led to one more founder ruling and six items decided by
principle.

1. **Step 1 of the grant chain in two tiers (Q6, ruled by the founder).** S2-FIX1's Q5 walk
   could not show "invalid first": step 1 required each resolved parent to be a valid
   record, so an invalid ancestor reached every record above it as the unverifiable
   `E_GRANT_UNRESOLVED`. **Ruled**: a parent (or a record's cited grant) that is present but
   itself invalid makes the child invalid `E_GRANT_GRANTER` (step 1 has no invalid code of
   its own; the code of step 2 is used, in the shape of the erasure tiers of Q1); a parent
   that is absent or present but not valid for another reason stays `E_GRANT_UNRESOLVED`.
   This changes ordinary agent records; the frozen candidate set was scanned first and no
   conclusion of it changes. Vectors `grant/agent-record-cited-grant-present-invalid`,
   `grant/sub-grant-parent-*`, `grant/chain-depth-10-root-present-invalid`, and the
   changed `grant/chain-depth-9-root-not-transferable` and
   `grant/chain-depth-9-first-link-exceeds`.
2. **Erasure basis chain (U1).** The program/device half of Q1: the window, revocation and
   chain of a `body.basis` grant are judged at the erasure's `recorded_at` like an agent's
   `actor.grant` (S2-FIX1 judged them for agents only, so an expired or revoked basis was
   valid). Vectors `erasure/actor-program-basis-expired`, `-revoked`,
   `erasure/actor-device-basis-expired`.
3. **1a string and date types (U4).** S2-FIX1's table had the ESC rule the wrong way round:
   it let ESC through in the types X.690 forbids it in (NumericString, PrintableString,
   IA5String, VisibleString by §8.23.5.3 and Table 3; UTF8String by §8.23.10) and rejected
   every ESC in the ISO 2022 register types, where Table 3 allows escape sequences.
   **Decided**: no ESC in the five types; the register types are judged by §11.4 (no
   designation of an entry already designated, designation into the smallest G set) and
   §8.23.5.4 (no announcer) from the Table 3 defaults, while what depends on the register
   entries (§8.23.5.1, whether a sequence is needed) is not judged. DATE, TIME-OF-DAY,
   DATE-TIME, OID-IRI and RELATIVE-OID-IRI are rejected with TIME and DURATION: stricter
   than X.690, a conservative reading decided by principle. Vectors
   `integrity-levels/l2-ts-der-1a-*` (16 new, two replaced).
4. **Manifest signature entries (U5).** The §7.4 item above: decided "invalid first" by the
   T2 principle; an entry of a required key that fails the equation decides
   `E_MANIFEST_SIG_INVALID` whatever the order and even beside an undeclared key. No vector
   of the frozen candidate set has more than one manifest signature entry. Vectors
   `container/manifest-sig-*-unknown-key*`.
5. **§11.5 wording (U6).** Rule 1 said "as in §5.3" for a rule that is stricter than §5.3
   (the link uses the rotation's verdict); the wording now says so. No change of behaviour.
6. **`N_READABLE_PRESENT` after a member-level failure (U7).** S2-FIX1 withheld the notice
   after every `E_CONTAINER_ZIP`, a member CRC failure included, although the entries had
   been enumerated. **Decided**: it is withheld only when the archive fails in phases 1–4 of
   the zip check order; a member that fails as it is read afterwards keeps it. Vectors
   `container/readable-reported-after-member-crc-failure` (replacing
   `readable-not-reported-after-zip-structure-failure`) and
   `container/readable-not-reported-after-central-directory-failure`.
7. **Decision number (U3).** S2-FIX1 is decision 2026-11-15 #18; the references that said
   #13 are corrected.

### 7.6 S2-FIX3 (decision 2026-11-16 #1)

The Rust follow-up of the S2 round (`r2/rust-s2`) found the differences F70–F82 between the
two verifiers by differential fuzzing (`docs/h1-findings.md` on that branch). The main
session ruled them by principle ("invalid first", the specification's own text). No conclusion of the frozen candidate set changes.

1. **F72, trust handed on (§5.3, Q2).** A declaration with another signature that does not
   pass — an unresolved key, a failed equation or a failed §9.4 — supplies no material of
   any kind, also not for verifying a cosignature on another declaration or for resolving an
   owner, so trust is never handed on through it; "already trusted" never comes from the
   declaration being judged. Vectors `key-lifecycle/declaration-cosigner-retired-trust-not-handed-on`,
   `-twice`, `declaration-undeclared-cosigner-supplies-no-material`,
   `declaration-invalid-cosignature-supplies-no-material`.
2. **F73, owner without `sigs`.** An owner resolves only through a declaration that passes
   the §14.1 structural group: `E_KEY_UNKNOWN`, not `E_KEY_UNTRUSTED`. Vector
   `key-lifecycle/owner-declaration-sigs-absent`.
3. **F74, rotation without `new_public_key`.** `E_KEY_ROTATION_KEYS` before key resolution,
   `sigs` `[]` (§9.2 rule 2 requires the member; the ruling's note "as Rust" does not match
   the Rust verifier, which reports the new key's `E_KEY_UNKNOWN` or `E_KIND_BODY_SCHEMA`;
   the code it names, before the signature layer, is the one implemented). Vectors
   `key-lifecycle/rotation-new-public-key-missing`, `-renamed`.
4. **F75, layout and member failure.** Reported together in container step (1). Vector
   `container/readable-root-regular-file-zip-member-crc`.
5. **F76, `refs` duplicates.** Whole reference values are compared (`kind`, `hints`
   included). Vectors `ref/refs-differ-only-in-kind`, `ref/refs-differ-only-in-hint-order`.
6. **F77, actor key class.** Needs no verified signature and precedes the grant coverage.
   Vector `actor/agent-with-human-key-unknown-alg-only`.
7. **F78, report details.** `L_LABELS_ARE_CLAIMS` and `L_ERASED_*` are facts about the
   records as parsed, for record targets and containers alike (the S2 reading of F37,
   extended to record targets so that one rule holds; this changes the limitations of ten
   main and five frozen record-target cases, not their conclusions); entry names compare
   exactly, so `Manifest.json` is not `manifest.json` (the reference verifier read it on a
   case-insensitive file system). Vectors `labels/labels-on-record-failing-envelope`,
   `container/labels-on-record-failing-envelope`, `erasure/placeholder-malformed-record-target`.
8. **F79, manifest signature and revocations.** Only valid revocations count, and the
   manifest signature's §9.4 outcome is reported at step (5), before the level/chain and
   records-listing stages. Vectors `key-lifecycle/mutual-revocation-order-a-manifest-after-both`,
   `container/manifest-sig-invalid-compromise-revocation-*`,
   `container/manifest-sig-compromised-key-before-records-listing`.
9. **F80, F82 and the `sigs`-absent erasure record (§10.3).** Only erasure records that pass
   the structural group are erasure records; rule 1 is evaluated for every valid erasure
   record (a missing or malformed placeholder is `E_ERASE_DIGEST_MISMATCH`, which also
   covers a valid erasure record without any placeholder — the same principle, not
   separately ruled) and for every erasure record a placeholder names, whatever its
   verdict. Vectors `erasure/placeholder-malformed-only`, `erasure/erasure-without-placeholder`,
   `erasure/placeholder-other-id-attests-unverifiable-erasure`,
   `erasure/attested-erasure-sigs-absent`, `erasure/attested-erasure-body-schema`.
10. **F81, consent signer.** The required signer is `actor.key` (the ruling's note "as
    Rust" does not match the Rust verifier, which accepts any verified human key; the code
    it names is the one implemented). Vector `actor/consent-signed-by-other-human-key`.
11. **F70, F71.** Wording only (both verifiers agree): "top-level value not an object" is
    decided after the value (vectors `jcs/top-level-*`); an anchor's typed primitives follow
    1c (unit tests, an anchor failure is a usage error).

### 7.7 S2-FIX4 (decision 2026-11-16 #4)

The Rust follow-up's differential fuzzing against S2-FIX3 left two differences (F83, F84 in
`docs/h1-findings.md` on that branch). The main session ruled F83 by §5.3 and left F84 to
the specification's own text. No conclusion of the frozen
candidate set changes.

1. **F83, manifest material (§5.3, §11.3).** §5.3 already said "no material of any kind",
   but its list named record signatures, cosignatures and owners only, and §11.3 defined a
   required key as one that resolves "through a declaration"; one sentence in §5.3 and one
   clause in §11.3 state that the manifest signature and a supplied previous's signature
   are no exception, and that the same holds for a rotation that is not semantically valid
   (§5.3 already allowed only a valid rotation to supply material). Vectors
   `container/manifest-signer-declaration-owner-altered`, `-key-type-absent`,
   `container/manifest-signer-rotation-old-signature-fails`,
   `container/previous-signer-owner-declaration-body-absent`; guard
   `container/manifest-signer-declared-untrusted`.
2. **F84, TOFU on key-lifecycle records (§14.9).** One sentence: on a key-lifecycle record
   only the `actor.key` signature takes part, and it is context-trusted exactly when its
   material came from a context record other than the record itself. The leaning that a
   signature whose verification fails should produce no trust notice is overruled by the
   text: §14.9 (S2/F42, decision 2026-11-15 #8) says a record signature check "is
   context-trusted as soon as context material is used for it, even when its equation then
   fails", and §14.6 says the same ("even if that signature or the record then fails");
   §14.6 and the registry row of `N_KEY_TOFU` already limited key-lifecycle records to the
   actor-key signature. A signature whose key has no material under §5.3 (F83) has no check
   to count, so the two rules do not meet. Of the two reported shapes, the declaration
   whose `actor.key` signature used another declaration's material is the reference
   verifier's error; the other (an owner declaration without `body`, reported as an owner
   cosignature) was in fact the previous-manifest link taking material F83 withholds, so
   it is fixed by F83. Vectors `key-lifecycle/declaration-body-key-absent-actor-tofu`,
   `-equation-fails`, `key-lifecycle/revocation-context-cosignature-not-tofu`,
   `device-declaration-context-owner-cosignature-not-tofu`. The Rust verifier needs no
   change for either.

### 7.8 S2-FIX5 (decision 2026-11-16 #9)

The differential fuzzing of S2-FIX4 left two specification ambiguities, both **decided by
principle**. Item 1's wording "on another record" was too
wide and is narrowed by S2-FIX6 (§7.9 item 1).

1. **Verification material (§5.3).** §5.3 asked for semantic validity of a declaration that
   supplies material, while §11.3 (T17/A-L8) let a declared but untrusted key verify an
   equation; neither said whether a declaration that fails the §14.1 structural group
   counts. Ruling: a declaration supplies verification material, and resolves an owner,
   only when it passes the structural group and every signature other than its subject
   key's passes; trust is not required — the F73 owner rule applied to all material.
   Vectors `key-lifecycle/declaration-key-type-absent-supplies-no-material`,
   `declaration-sigs-absent-supplies-no-material`, `cosigner-declaration-key-type-absent`,
   `container/manifest-signer-declaration-not-structural`; `key-lifecycle/owner-declaration-sigs-absent`
   changes (the owner cosignature is `unverified`).
2. **A grant both revoked and expired (§5.4).** §5.4 listed the window before the
   revocation, §5.5.2 step 6 and `weave.grant.md` the other way round. Ruling:
   `E_GRANT_REVOKED` (the more specific, stronger fact); §5.4 takes the order of §5.5.2.
   Vectors `grant/revoked-and-expired`, `erasure/actor-program-basis-revoked-and-expired`.

### 7.9 S2-FIX6 (decision 2026-11-16 #13)

The two pre-merge reviews of the S2 round (one run against the implementations, one against
the specification text) left the items below, all **decided by principle**.
No error code is added and no frozen conclusion changes.

1. **Where the S2-FIX5 material rule applies (§5.3, §9.4).** §5.3 asked for semantic
   validity "for the key material a declaration supplies", the S2-FIX5 paragraph let a
   structurally valid declaration supply it "on another record" without trust, and §9.4
   said untrusted declarations do not make a key usable, "this applies to manifest
   signatures as well" (against §11.3). Ruling: the semantic-validity sentence covers
   governing a window, establishing trust and rotation material; the S2-FIX5 rule covers
   exactly a cosignature on another declaration, an owner lookup, the manifest signature
   and a supplied previous manifest's signature; a signature on any other record needs a
   trusted or semantically valid declaration (`E_KEY_UNKNOWN`, `N_KEY_UNDECLARED`); §9.4
   refers to §11.3. Both implementations already behaved this way. Vectors
   `key-lifecycle/note-by-untrusted-declared-key-forged`,
   `cosignature-by-untrusted-declared-key-forged`, and the positive case
   `container/manifest-signer-declaration-class-conflict` (a declaration invalid with
   `E_KEY_CLASS_CONFLICT` still supplies manifest material).
2. **Rooted material (§5.3).** "Supplies material exactly when every other signature
   passes" referred to itself through cosignature cycles; both implementations took the
   least fixed point. Ruling: a declaration's other signatures are verified only against
   material that does not depend on it and was itself obtained this way. Vector
   `container/manifest-signer-mutual-cosignature-cycle` (`E_KEY_UNKNOWN`).
3. **Owner lookup before the owner cosignature (§9.1 rule 3; F85).** With an owner that
   does not resolve and no owner cosignature, the result depended on §14.5's "a signer rule
   whose signers are defined by another record follows the lookup of that record". Ruling:
   the lookup comes first — `E_KEY_UNKNOWN`, not `E_KEY_DECLARED_NOT_COSIGNED`, and not the
   §4.4 step 5 outcome. Vectors `key-lifecycle/owner-unresolved-device-self-signed`,
   `owner-unresolved-device-unknown-algorithm-only`, `owner-resolves-device-self-signed`,
   `owner-resolves-device-unknown-algorithm-only`,
   `owner-declaration-cosignature-fails-device-owner-cosigned`.
4. **Grant chain: revocation before windows across links (§5.5.2 step 6).** S2-FIX5 put
   revocation before the window for one grant; across links the order was unwritten and
   both implementations walked link by link (an expired cited grant hid a revoked root).
   Ruling: the whole chain is judged for revocation first — the same principle as S2-FIX5,
   revocation is the more specific and stronger fact. The Python verifier changed. Vectors
   `grant/ancestor-revoked-cited-expired`, `sub-grant-record-ancestor-revoked-cited-expired`
   and their controls.
5. **Governing window from an invalid declaration (§5.3).** The text already says a
   declaration that is not semantically valid governs no window; a review found that the
   Rust verifier took the window from such a declaration. No text change. Vectors
   `key-lifecycle/window-not-from-invalid-declaration-undeclared`, `-compromised` and their
   controls; and, for an untrusted declaration (§9.1 rule 4: "an untrusted declaration MUST
   NOT make any other declaration invalid"; F87 of the Rust follow-up),
   `key-lifecycle/window-not-from-untrusted-declaration`.
6. **`E_GRANT_GRANTER`** no longer lists a parent outside its window or revoked (registry,
   `weave.grant.md`): §5.5.2 step 6 makes those `E_GRANT_EXPIRED` / `E_GRANT_REVOKED`.

Open item (not changed in this round):

- **Verification time of long declaration chains.** A chain of human declarations, each
  cosigned by the previous key, verifies in polynomial but steep time in both
  implementations: the Python verifier needs about 13 s, 58 s and 115 s for chains of 100,
  200 and 300 declarations, the Rust verifier about 1.7 s, 6.3 s and 55 s for 100, 200 and
  600 (pre-merge review A). Both stay inside the §13 limits (`MAX_RECORDS` 100,000 is far
  away), so it is not a conformance issue, but a container of a few hundred declarations
  takes minutes. To do: a bound on verification time and an algorithm that does not redo
  the record-set fixed point per pass (for example an indexed closure); the Rust
  verifier's exponential case on branching cosignature graphs is handled on its follow-up
  branch, not in this snapshot.
