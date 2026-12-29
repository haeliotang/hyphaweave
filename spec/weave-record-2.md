<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# weave-record/2 — exchange format with post-quantum signatures and recoverable identities

> **Status: version 2.0, adopted by the project owner on 2026-12-29.** It is the only version that the
> verifiers of this repository accept. It is frozen by release 2.0.0; until that release a correction can
> still change it. It was reviewed by AI only: there was no independent cryptographic review or audit.
> Nothing in it is covered by the acceptance evidence of `weave-record/1`, which is retired.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174. "v1" is
`archive/v1/spec/weave-record-1.md`, the retired version 1; "v1 §n" is a normative reference to that section. Codes are defined in
`spec/error-codes-2.md`, shapes in `schemas/v2/`. If a schema and this text differ, this text wins.

## 1. Scope and relation to v1

### 1.1 Purpose

The format has the purpose of v1 §0.1: independent systems export records in a signed container.
Version 2 replaces everything that depended on one classical key: signatures, key ids, digests,
key lifecycle, trust input, timestamps and the report. ADR 0001 states the fixed decisions.

### 1.2 Selecting the version

A verifier of this document refuses every other `format` value. The operator supplies the policy; a
command without `--policy` is a usage error, whatever the input is, and no version is guessed from the
input. `weave-record/1` is retired: its files get no verdict other than `invalid` (`E_ENV_FORMAT`,
`E_MANIFEST_FORMAT`). An implementation that also verifies version 1 MUST do so by a separate command and
MUST NOT try one version after the other.

### 1.3 Incorporated from v1 without change

| topic | v1 text |
|---|---|
| canonical JSON WR-CJ, file form, malformed-JSON precedence and codes | §1.1–§1.9 (names of digested files: §2.2 below) |
| base64url decoding | §2.6, first paragraph (alphabet, strictness; not the lengths or codes) |
| timestamp literal TS | §2.8, the grammar only |
| strict Ed25519 | §3.2, §3.3, and the conditions of §3.4 steps 2–9 (codes: §3.5 below) |
| `stage` values | §4.1.1 |
| `rel` vocabulary and direction | §6.2 |
| kind-name syntax, opacity of unknown kinds | §7.1, §7.3 items 1, 2, 4 |
| sensitivity ranks, licence expressions (whitespace: §4.6), "labels are claims" | §8.2, §8.7, §8.8 |
| erasure scope, withdrawal, exporter duties | §10.4–§10.7 |
| sign before encrypting; importers keep received bytes | §11.10, §11.11 |
| zip reading | §11.9 rules 1–4 and the order of the zip checks, as adapted by §8.2 |
| RFC 3161 parsing and CMS checks | §12.2, as adapted by §9.4 |

Only the rule text is incorporated, not v1's rulings, reports, error precedence, or any statement
about Ed25519-only behaviour. "Unknown algorithms are ignored" (v1 §3.1, §3.6) does **not** apply.

### 1.4 Replaced

v1 §2.1–§2.5, §2.7, §3.1, §3.6, §4 (tables restated here), §5, §9, §11.1–§11.7, §12.1,
§12.3–§12.5, §13 and §14. Appendix D of v1 is not used.

### 1.5 Dropped v1 features

| dropped | instead |
|---|---|
| ignored signature entries of unknown algorithms | an unknown suite is refused (§3.1) |
| `weave.key.declared`, `weave.key.rotated`, `weave.key.revoked` | the identity log (§5) |
| trust by cosignature, trust on first use, material from rotations | local anchors (§6), or introduction by a grant (§7.4) |
| revocation of a key by a third party | only the identity itself limits its keys |
| levels L0/L1/L2, `chain`, `chain_index` | evidence is reported, not claimed; an internal chain position can be an ordinary record of a project kind |
| `manifest_version` | `format` alone carries the version |
| `renews` links between receipts | receipts are ordered by number and each covers all earlier ones |
| `tsa-cert-*.pem` and `readable/` in containers | no unsigned content in a container |
| `--previous` | compare `container.previous_manifest` with the earlier report's `container.manifest_digest` |
| `valid_from` of keys and grants | an object cannot be used before it exists: every use cites its digest |
| `transferable`, the grant action `grant`, the `revocation` key list | `depth`; only the granter revokes |
| grants issued by `program` or `device` | refused |
| reference state `moved`, unknown digest algorithms | refused or `missing` |
| unknown members in the body of a registered kind | bodies of registered kinds are closed; an ignored member could hide a restriction |
| unregistered `weave.*` kinds as opaque | refused; only project kinds are opaque |
| check-skip hook, `vectors` report format, `verifier` report member | none; exit code 3 is reserved and never used |
| `owner` of agent, program and device keys | none: the policy anchor or the grant is the only link to a responsible party; `on_behalf_of` names it for agents |
| `labels.consent` pointing at a revocation | refused (`E_DEP_MISMATCH`); it names the consent that was given |
| `refs` and `labels` on key-lifecycle records | not allowed in `weave.identity` |
| non-ASCII characters in `hints` | refused; a URI is ASCII |

Two rules changed their meaning because claimed times no longer decide (§5.8):

- v1 compares a grant's end, a grant revocation and a consent revocation with the claimed `recorded_at`.
  Here `evaluation_time` and the evidence bound decide, so a record that itself claims a time after the
  withdrawal of consent is `unverifiable`, not `invalid` as in v1 §8.6.
- As in v1 §9.6 a forged revocation revokes nothing, but a revocation signed under the granter's
  accepted log keeps its effect when its signer's key or suite later lapses (§7.3).

## 2. Encodings and digests

### 2.1 Notation

`"…"` in a construction is ASCII, `\n` is one octet 0x0A, `‖` is concatenation, `hex()` is lowercase
hexadecimal, `b64()` is unpadded base64url. Strings are compared octet by octet. Sorting is
ascending by octets of the UTF-8 form and strict (no duplicates) unless stated otherwise. A grammar
matches the whole string, never a part or all but a final LF. TS values are compared as strings, which
is chronological order.

### 2.2 Digests

The only digest of the format is SHA-384, never truncated. A **digest string** is
`sha384:` followed by 96 lowercase hexadecimal characters.

`D(purpose, x) = "sha384:" ‖ hex(SHA-384(prefix(purpose) ‖ x))`

| purpose | prefix | input `x` |
|---|---|---|
| record | `weave-record/2/record\n` | WR-CJ of the record without its top-level member `sigs` |
| manifest | `weave-record/2/manifest\n` | bytes of `manifest.json` without the optional final LF |
| file | `weave-record/2/file\n` | the complete bytes of a file, a final LF included |
| blob | `weave-record/2/blob\n` | the complete bytes of a blob |
| key id | `weave-record/2/key-id\n` | §2.3 |
| evidence | `weave-record/2/evidence\n` | §9.2 |
| seal of a zip | `weave-record/2/seal-zip\n` | §10 |
| seal of a tree | `weave-record/2/seal-tree\n` | §10 |
| policy | `weave-policy/1\n` | WR-CJ of the policy object |

Two values are plain SHA-384 without a prefix because operators compare them with common tools:
the certificate fingerprint of a TSA anchor (§6.1) and the report member `input.digest` (§12). They
are never signed. SHA-512 occurs only inside the composite signature and in hash renewal (§9.2).

The **record digest** identifies the content of a record; the **file digest** identifies the complete
file with its signatures. JSON files that are digested, and `signatures/manifest.sig.json`, use the
canonical file form of v1 §1.8.

### 2.3 Key ids

```
key id = <suite> ":" hex(SHA-384("weave-record/2/key-id\n" ‖ <suite> ‖ "\n" ‖ <public key octets>))
```

`<suite>` is a name of §3.1. The grammar is `^[a-z][a-z0-9-]{0,63}:[0-9a-f]{96}$`; a value with this
grammar whose suite is not registered is `E_SUITE_UNKNOWN`, not a grammar error. Wherever a public
key is carried, its key id MUST be recomputed (`E_KEY_ID`).

**Conflicts.** A key id is never looked up on its own. Public key material is always taken from the
one identity event that a signature cites by digest, and an event lists a key id at most once. Two
different public keys with one key id would be a SHA-384 collision; this lookup rule means that even
then neither key can stand in for the other.

### 2.4 Identity ids

An identity id is `weave-id:` followed by 64 lowercase hexadecimal characters: 256 bits from a
cryptographic random generator, chosen before any key exists. It is not derived from a key, a name
or a digest, and it never changes. Two logs that use the same id are different claims; only the
local anchor (§6) decides which one, if any, is accepted.

## 3. Signature suites

### 3.1 Registry

| suite | algorithm | public key | signature | use | quantum status |
|---|---|---|---|---|---|
| `mldsa65-ed25519-sha512` | `id-MLDSA65-Ed25519-SHA512`, RFC 10073 | 1984 octets | 3373 octets | ordinary keys | `hybrid` |
| `slhdsa-sha2-192s` | pure SLH-DSA-SHA2-192s, FIPS 205 | 48 octets | 16224 octets | recovery keys; ordinary keys of a fallback epoch (§5.5) | `hash-based` |

The registry is closed for this format version. A key or signature of any other suite is refused
with `E_SUITE_UNKNOWN`. A suite is one indivisible algorithm: there is no way to express, verify or
report one component of the composite.

### 3.2 Signed message

Every signature of this format signs the ASCII string

```
M = "weave-record/2/signature\n" ‖ purpose ‖ "\n" ‖ suite ‖ "\n" ‖ identity ‖ "\n" ‖ event ‖ "\n" ‖ key ‖ "\n" ‖ digest
```

without a final LF.

| field | value |
|---|---|
| `purpose` | `record` for an ordinary record, `identity-event` for a `weave.identity` record, `manifest` for a manifest |
| `suite` | the suite name, equal to the prefix of `key` |
| `identity` | the identity id of the signer |
| `event` | the record digest of the identity event that lists the key; for `identity-event` the one character `-` (the event's own digest already covers its predecessor) |
| `key` | the key id |
| `digest` | the record digest or manifest digest |

A signature is therefore bound to one format version, purpose, suite, identity, key state, key and
object. The identity, event and key are also part of the signed content (§4.3).

### 3.3 Composite suite

Exactly RFC 10073 with an empty application context:

```
Prefix = "CompositeAlgorithmSignatures2025"                                  32 octets
Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"                                    30 octets
M'     = Prefix ‖ Label ‖ 0x00 ‖ SHA-512(M)                                 127 octets
public key = ML-DSA-65 public key (1952) ‖ Ed25519 public key (32)
signature  = ML-DSA-65 signature (3309)  ‖ Ed25519 signature (64)
```

1. ML-DSA-65: `ML-DSA.Verify(pk, M', sig, ctx = Label)`, FIPS 204 Algorithm 3 (pure, external). A
   signature whose hint does not decode, or whose `z` is out of range, is not valid. HashML-DSA and
   the empty context MUST NOT be used.
2. Ed25519: verification of `M'` under v1 §3.4 steps 2–9. This is stricter than RFC 10073: small-order
   and mixed-order public keys, small-order `R`, non-canonical encodings and `S ≥ L` are refused,
   and the equation is cofactorless.

Both MUST pass. Both component keys MUST be generated fresh for this composite key. A v1 key, or a
component of another composite key, MUST NOT be reused; a verifier cannot detect all such reuse.

### 3.4 SLH-DSA suite

`slh_verify(M, sig, ctx, pk)`, FIPS 205 Algorithm 24 (pure, external), with parameter set
SLH-DSA-SHA2-192s and the 14-octet context `ctx = "weave-record/2"`. HashSLH-DSA MUST NOT be used.

### 3.5 Checks and codes

For one signature, in this order; the first failure is its code:

| check | code |
|---|---|
| the suite in the key id is registered | `E_SUITE_UNKNOWN` |
| `value` is strict base64url and has exactly the signature length of the suite | `E_SIG_VALUE` |
| ML-DSA-65 component | `E_SIG_MLDSA` |
| Ed25519 component | `E_SIG_ED25519` |
| SLH-DSA signature | `E_SIG_SLHDSA` |

An implementation MUST turn every library exception or refusal in these checks into the code of the
check. Signers SHOULD use the hedged (randomised) variants; a verifier cannot tell them apart.

## 4. Records

### 4.1 Envelope

A normal record is a closed object with these members:

| member | required | rule | code |
|---|---|---|---|
| `format` | yes | `"weave-record/2"` | `E_ENV_FORMAT` |
| `kind` | yes | v1 §7.1 | `E_ENV_KIND_SYNTAX` |
| `origin` | yes | closed `{"project","instance"}`; `project` as v1 §4.1; `instance` an identity id | `E_ENV_ORIGIN` |
| `id` | yes | v1 §4.1 | `E_ENV_ID` |
| `stage` | yes | v1 §4.1.1 | `E_ENV_STAGE` |
| `actor` | yes | §4.2 | `E_ENV_ACTOR` |
| `recorded_at` | yes | TS, claimed | `E_ENV_TIME` |
| `occurred_at` | no | TS, claimed | `E_ENV_TIME` |
| `refs` | no | array of 0–256 distinct closed `{"rel","ref"}`; §4.5 | `E_ENV_REFS` |
| `labels` | no | §4.6 | `E_ENV_LABELS` |
| `salt` | conditional | base64url of 32 octets (43 characters); required when `labels.sensitivity` is `personal` or `local-only` | `E_ENV_SALT` |
| `body` | yes | object | `E_ENV_BODY` |
| `signers` | yes | §4.3 | `E_ENV_SIGNERS` |
| `sigs` | yes | §4.3 | `E_ENV_SIGS` |

The checks run in this order: `format` is present and right; required members in table order
(`E_ENV_MISSING_FIELD`; `salt` is decided at its grammar); no other member (`E_ENV_UNKNOWN_FIELD`); then
each present member in table order. Any defect inside a member, including a wrong JSON type, a missing
or unknown nested member, or a nested reference, has the code of the table row. A `weave.identity`
record MUST NOT have `refs` (`E_ENV_REFS`) or `labels` (`E_ENV_LABELS`). The registered kinds of §4.7,
except `weave.erased`, MUST have `stage == "accepted"` (`E_ENV_STAGE`).

All times in records are claims. They are reported and never decide a verdict (§5.8).

### 4.2 `actor`

| member | required | rule |
|---|---|---|
| `type` | yes | `human`, `organization`, `agent`, `program` or `device` |
| `identity` | yes | identity id |
| `model`, `idempotency_key` | iff `type` is `agent` | v1 §4.2 |
| `on_behalf_of` | iff `type` is `agent` | identity id of the principal at the root of the grant chain |
| `grant` | iff `type` is `agent` | reference (§4.5) to the authorising grant |

Exception: a `weave.identity` record never has the four agent-only members. `idempotency_key` marks two
records with the same `origin` as the same action; a container with such a pair has the notice
`N_IDEMPOTENCY_DUPLICATE` and no other effect.

### 4.3 `signers` and `sigs`

`signers` is part of the signed content: an array of 0–4 closed objects (0–9 in a `weave.identity`
record), sorted by `key`:

`{"event": <digest string or null>, "identity": <identity id>, "key": <key id>}`

- In a `weave.identity` record `event` is `null` and `identity` is `actor.identity` in every entry.
- In every other record `event` is a digest string, no `identity` occurs twice, and if the array is
  not empty one entry has `identity == actor.identity`.
- A `weave.grant` with action `revoke` and a `weave.consent.revoked` record have exactly one signer, their
  actor (tested at R4). Otherwise a missing log or a later compromise of a cosigner would undo the
  revocation (§7.3).

Violations are `E_ENV_SIGNERS`. `sigs` is an array of closed objects `{"key","value"}`, both strings
(`E_ENV_SIGS`). Any number of entries and any string values have the right shape; the following rules
judge them, in this order:

1. `signers` MUST NOT be empty when `stage` is `accepted` (`E_SIG_REQUIRED`);
2. every signer's suite is registered (`E_SUITE_UNKNOWN`);
3. `sigs` has the same length as `signers` and `sigs[i].key == signers[i].key` for every `i`
   (`E_SIG_MISMATCH`);
4. every `value` has the form of §3.5 (`E_SIG_VALUE`).

A removed, added, reordered or exchanged signature is thus visible in the record alone. **Every**
listed signer must verify; there is no "one good signature is enough".

A normal record with no signers is authenticated only by the container that lists it (§8.6). As a
record target it is `unverifiable` (`E_SIG_ABSENT`).

### 4.4 `weave.erased`

The placeholder is the closed object `{"attestation","digest","format","id","kind","origin"}`:
`digest` is the record digest of the erased record, `attestation` a reference (§4.5) to a
`weave.erasure` record. After the `format` check every defect is `E_KIND_BODY_SCHEMA`. It has no
signers; its record digest and file digest are computed as for any record. `E_SIG_ABSENT` does not
apply to it: its authenticity comes from the attestation (§7.7).

### 4.5 References

A reference is a closed object: `origin`, `id`, `digest` (required), `kind`, `hints` (optional, as v1
§6.1, but the characters after the first `:` of a hint are only U+0021–U+007E). It has one of two forms:

| form | `digest` | `origin.instance` |
|---|---|---|
| v2 | digest string of §2.2 | identity id |
| v1 | `sha256:` and 64 lowercase hex, a v1 §2.2 record digest | v1 key id, `ed25519:` and 32 lowercase hex |

The v1 form is allowed only in `refs`. Mixed forms and any other digest algorithm are grammar errors.

Each entry of `refs` gets a state. The target is looked up by digest among the well-formed records
of the context (§4.8):

| state | condition, first match |
|---|---|
| `v1` | the reference has the v1 form; it is not resolved |
| `found` | a record has this digest and its verdict is `valid` |
| `unverifiable` | a record has this digest and another verdict |
| `erased` | a placeholder with the same `origin` and `id` and this value as its member `digest` has the verdict `erased` |
| `unverifiable` | such a placeholder has another verdict |
| `unverifiable` | a record with the same `origin` and `id` and another digest exists, the referring record included |
| `missing` | otherwise |

A placeholder that is itself the target found by digest has the verdict `erased`, which is another verdict
than `valid`: the state is `unverifiable`.

States are information. A target found by digest whose `origin`, `id` or (when claimed) `kind`
differs from the reference makes the referring record invalid (`E_DEP_MISMATCH`).

**Dependencies.** `actor.grant`, `labels.consent` and the references that §7 names are typed: they
expect one kind (and action). Such a reference is resolved by digest:

| result | code |
|---|---|
| no well-formed record of the context has this digest | `E_DEP_MISSING`, unverifiable |
| `origin`, `id`, claimed `kind`, expected kind or expected action differs | `E_DEP_MISMATCH`, invalid |
| the verdict of the target is not `valid` | `E_DEP_NOT_VALID`, unverifiable |

### 4.6 Labels

`labels` is a closed object with optional `sensitivity`, `licence` and `consent` (v1 §8.1), where
`consent` is a reference of the v2 form. The whitespace that may separate licence tokens is exactly
U+0020, U+0009, U+000A and U+000D. The kinds of §4.7 MUST NOT carry `labels.consent`. The salt
is persistent (v1 §8.3, third paragraph) and MUST be random.

- **Propagation.** For every entry of `refs` with `rel` `derived_from`, `reshaped_from`,
  `migrated_from` or `correction_of` whose target is a well-formed normal record of the context: if
  the target's sensitivity rank is greater than 0, the referring record MUST have a sensitivity of
  at least that rank (`E_LABEL_DOWNGRADE`). The verdict of the target does not matter. If there is
  no such target the record has the notice `N_LABEL_UNCHECKED`.
- **Consent.** `labels.consent` is a dependency on a `weave.consent.granted` record, except that a
  missing target is only the notice `N_CONSENT_UNRESOLVED`. Revocation: §7.6.

### 4.7 Kinds

Registered kinds are `weave.identity` (§5), `weave.grant` (§7.1), `weave.consent.granted`,
`weave.consent.revoked` (§7.6), `weave.erasure`, `weave.erased` (§7.7) and `weave.seal` (§10).
Their bodies are closed; a body that breaks its table is `E_KIND_BODY_SCHEMA`. Any other name that
starts with `weave.` is `E_KIND_UNREGISTERED`. Every other kind is opaque: its body is not judged and
the record has the notice `N_KIND_OPAQUE`.

### 4.8 Context and copies

A record file is **well-formed** when it passes steps R1–R5 of §11.4 (a file of `--context`: R1–R4). The
**context** is the set of well-formed record files of the target and of `--context` (§11.1). Other files
take no part in any lookup and never displace a file of the context. The context supplies material
only; nothing becomes trusted by being in it.

The record digest does not cover `sigs`, so files with different signature bytes can have one record
digest. They are **copies** of one record; identical files are one copy. The entry of a target record in
the report is judged on the target's own file. Every lookup by digest (events, logs, dependencies,
revocations, `refs`) uses one copy, the first in this order:

1. copies whose signatures verify, that is every signer passes S1 (for `weave.identity`: the event
   passes I1–I3), before all others; a record without signers belongs here;
2. for a record without signers, the target's own file: only it can be authenticated (§8.6);
3. smaller evidence bound (§9.5), `null` last;
4. smaller file digest.

The verdict of a looked-up record is the verdict of that copy. A damaged copy in a hostile container
therefore cannot hide a good one from `--context`. All copies have the same content, so keys, bodies
and labels never depend on the choice, and evidence for one copy is never used for another.

## 5. Identities

### 5.1 Model

An identity is an id with a **log**: a tree of `weave.identity` records in which each event names its
predecessor by record digest. An event carries the complete key state, so the state at an event is
read from that event alone. Trust starts at one inception digest from outside the log (§5.6).

Every key has exactly one purpose:

| purpose | signs | number per state |
|---|---|---|
| `control` | identity events | exactly 1 |
| `record` | records | any |
| `manifest` | container manifests | any |

*Why three.* Record and manifest keys sit in running software; the control key changes the
identity and can be kept offline, so a stolen online key cannot take the identity over. A manifest
key vouches for whole exports, including unsigned records, which is a different power from making a
record. The purpose is in the key state and in the signed message, so no key can serve two.
A single control key is used instead of a threshold: the independent recovery key is the second
factor, and lists of thresholds would add a combiner of our own.

The **recovery key** is always a `slhdsa-sha2-192s` key. The log commits to it by its key id, which is
a SHA-384 hash; its public key stays unknown until it is used.

### 5.2 `weave.identity` body

All members are required.

| member | rule |
|---|---|
| `type` | `inception`, `rotation`, `recovery` or `deactivation` |
| `class` | one of the values of `actor.type`; the same in every event of a log |
| `seq` | integer 0–1023 |
| `epoch` | integer 0–1023; the number of recovery-key events (§5.3) up to and including this event |
| `prev` | digest string of the preceding event, or `null` |
| `keys` | array of 0–16 closed `{"key","public_key","purpose","valid_until"}`, sorted by `key` |
| `recovery` | key id of the committed recovery key |
| `recovery_key` | closed `{"key","public_key"}`, or `null` |
| `reason` | `planned`, `key-compromise`, `algorithm-failure`, or `null` |
| `cutoffs` | array of 0–256 closed `{"at": TS, "key": key id, "reason": "retired" or "compromised"}`, sorted by `key` |
| `history_cutoff` | TS or `null` |

`public_key` is base64url. `valid_until` is a TS or `null`. The limit of 9 signers (§4.3) also limits how
many new keys one event can introduce.

### 5.3 Rules of a single event

Checked in this order after the body schema:

1. every key id in the body has a registered suite (`E_SUITE_UNKNOWN`);
2. every `public_key` decodes strictly, has the length of its suite, and gives its key id (`E_KEY_ID`);
3. the following, all `E_IDENTITY_EVENT`:
   - `origin.instance == actor.identity` and `actor.type == class`;
   - `recovery`, and `recovery_key.key` when present, have the suite `slhdsa-sha2-192s`, and neither
     occurs in `keys`; they are different from each other in a `recovery` and equal in a `deactivation`;
   - `valid_until` is `null` for the control key;
   - no key of `cutoffs` occurs in `keys`;
   - the members fit the row of the type:

| type | `prev` | `seq`, `epoch` | `keys` | `recovery_key` | `reason` | `cutoffs` | `history_cutoff` |
|---|---|---|---|---|---|---|---|
| `inception` | `null` | 0, 0 | one control key, all composite | `null` | `null` | empty | `null` |
| `rotation` | digest | ≥ 1, any | one control key, all of one suite | `null` | `null` | any | `null` |
| `recovery` | digest | ≥ 1, ≥ 1 | one control key, all of one suite; all SLH-DSA if `reason` is `algorithm-failure` | present | present | any | TS if `algorithm-failure`; `null` if `planned`; either if `key-compromise` |
| `deactivation` | digest | ≥ 1, any; `epoch` ≥ 1 if `recovery_key` is present | empty | `null` or present | `null` | any | `null` |

An event with a `recovery_key` is a **recovery-key event**: a `recovery`, or a **final deactivation**.

### 5.4 Succession and authorisation

Let `p` be the event named by `prev`: a well-formed `weave.identity` record with that digest and the
same `actor.identity`. The **ancestors** of an event are the events reached from it through `prev`,
`p` included; all of them must be in the context (I1), so that a missing one never makes a genuine event
invalid. A key id **occurs** in an event when it is the `key` of an entry of `keys`,
the value of `recovery`, or `recovery_key.key`. **Succession** rules, all `E_IDENTITY_SUCCESSION`:

- `seq == p.seq + 1`; `class == p.class`; `p.type` is not `deactivation`;
- rotation and deactivation: `recovery == p.recovery`; `epoch == p.epoch`, for a final deactivation
  `epoch == p.epoch + 1`;
- rotation: all keys have the suite of `p`'s control key; a key that is also in `p.keys` has an
  identical entry there; every other key of `keys` occurs in no ancestor;
- recovery: `epoch == p.epoch + 1` and `recovery_key.key == p.recovery`; neither `recovery` nor any key
  of `keys` occurs in an ancestor; if the keys are SLH-DSA keys, `reason` is
  `algorithm-failure` or `p`'s control key is an SLH-DSA key;
- every key of `cutoffs` is a `record` or `manifest` key of an ancestor;
- deactivation, and recovery with the reason `key-compromise` and `history_cutoff` `null`: every `record`
  and `manifest` key of `p.keys` has an entry in `cutoffs`.

**Signers.** The set of keys in `signers` MUST be exactly (`E_IDENTITY_AUTH`):

| type | authorisation | proof of possession |
|---|---|---|
| `inception` | the anchor (§5.6), not a signature | every key of `keys` |
| `rotation` | the control key of `p` | every key of `keys` that is not in `p.keys` |
| `recovery` | `recovery_key.key` | every key of `keys` |
| `deactivation` | the control key of `p`; for a final deactivation `recovery_key.key` instead | none |

Public keys come from `p.keys`, `recovery_key` and `keys`. Every signature MUST verify. Neither a
recovery nor its proofs of possession need a signature by any earlier key or by the composite suite
when that suite has failed. The signature by a new key covers the identity, the predecessor and the
whole key state, so it cannot be replayed into another log or position.

A rotation cannot change the recovery commitment. This is essential: otherwise a stolen control key
could replace the recovery key and lock the owner out.

### 5.5 Kinds of change

| situation | event | effect on older signatures |
|---|---|---|
| normal key change | `rotation` | none; a removed key is `retired` (§5.8) |
| a record or manifest key was exposed | `rotation` with a `compromised` cutoff | the key needs evidence before the cutoff |
| the control key was exposed or lost | `recovery`, `key-compromise`, `prev` = the last event the owner accepts | everything after `prev` is superseded; a cutoff is declared for each record and manifest key of `prev` |
| the recovery key must be replaced | `recovery`, `planned` | none |
| the composite suite is broken | `recovery`, `algorithm-failure` | every earlier composite key of the log needs evidence before `history_cutoff` |
| the identity ends | `deactivation`, signed with the recovery key if the owner has it | the last keys need evidence before their cutoffs |

An `algorithm-failure` recovery starts a **fallback epoch**: all its ordinary keys are SLH-DSA keys. A
later recovery from it, for any reason, can again have SLH-DSA keys. It returns to composite keys when
the owner chooses so, which helps only where the policy accepts that suite again. Moving to a future
suite needs a new format version.

A deactivation leaves no key that could declare a cutoff later, so it declares one for each last key.
An `at` far in the future means no effect, but then a key that leaks later still signs acceptably under
the old events. Cutoffs for keys removed earlier can be added. The reason `retired` keeps the owner's
earlier revocations in force (§7.3); after `compromised` those without earlier evidence lose their effect
and no key is left to sign them again.

**Cutoffs after a compromise.** A signature of a retired key counts (§5.8). A recovery from a compromise
that said nothing about the other keys would therefore leave a thief who also has a record key able to sign
records that are `valid`, and the reader would not see that nobody had thought about it. The owner has to
say for each key that ends whether and from when its signatures need evidence, or give one `history_cutoff`
for all. An owner who is sure that only the control key was exposed writes the reason `retired` and an `at`
far in the future; that is then a statement of the owner and not an omission. A recovery without it is
invalid and has no effect, so a writer MUST check a recovery with a verifier before the owner relies on it.

**Two ways to end an identity.** A deactivation signed with the control key ends the identity against
rotations only: a recovery from an event before it undoes it (§5.6). That is needed, because otherwise a
stolen control key could end an identity for good. A **final deactivation** is signed with the committed
recovery key and ranks like a recovery: it supersedes what a thief of the control key added, and a later
recovery of the same epoch, by whoever has a copy of the recovery key, does not undo it but is a conflict
(`E_IDENTITY_FORK`), which a pin on the deactivation decides. The owner SHOULD use it, and MUST destroy the
recovery key after it. An owner without the recovery key can use the first form only and SHOULD tell the
operators to pin it.

**What a recovery undoes.** A recovery supersedes everything the owner signed under events after its
`prev`, revocations and `cutoffs` included. The recovery MUST therefore repeat every cutoff of a superseded
event that is still wanted: a key listed at or before `prev` otherwise signs acceptably again. A
`compromised` cutoff or a `history_cutoff` also ends revocations without earlier evidence (§7.3). The owner MUST
sign again every grant revocation and consent revocation that is still wanted, at once, under the new state. Until then records show `N_REVOCATION_IGNORED`.

After a recovery-key event the used recovery key MUST be destroyed. It is never committed to again (§5.4), and
a second recovery signed with it is a conflict (§5.6), not an update.

A lost recovery key cannot be replaced: rotation cannot do it by design. The owner SHOULD keep more
than one copy, and otherwise move to a new identity while the control key is still good.

### 5.6 Trusted log

**Root.** The root of identity `X` for a signature is, first match: (a) the `inception` of the policy
anchor for `X`; (b) for a signer `X == actor.identity` of a record whose authorising grant
passes step 1 of §7.3 and names `X` as its grantee: that grant's `grantee.inception`; (c) for a
`weave.identity` record of `X`: the inception event reached through `prev`, if a `valid` `weave.grant`
record of the context names `X` and that digest as its `grantee`; (d) none. If (a) exists, (b) and (c)
are never used. Rule (c) only lets a container that carries an agent's log report its events as
consistent; no signature on any other record or manifest is accepted because of it.

**Tree.** `T(X, root)` is the smallest set that contains the well-formed inception event of `X` with
digest `root`, if it passes §5.4, and every event whose predecessor is in the set and that passes
§5.4. Policy, times and other events do not affect membership.

**Path.** Let `H` be the anchor's `head` pin, or none. "`e` leads to `H`" means that `e` is `H` or an
ancestor of `H`. The path is computed as follows.

```
path := [root event]
repeat
    c := last event of path
    A := {c} and all events of T reachable from c without a recovery-key event
    Q := the recovery-key events of T whose prev is in A
    if some q in Q leads to H: Q := {q}
    if |Q| >= 2: CONFLICT
    if |Q| = 1: append the events after c up to and including q.prev, then q; repeat
    N := the events of A whose prev is c
    if some n in N leads to H: N := {n}
    if |N| >= 2: CONFLICT
    if |N| = 1: append n; repeat with the same rules
    if |N| = 0: stop
```

(Appending `n` does not change the outcome of the recovery rule: `Q` was empty for all of `A`.)

The **state of the log** is the first of these that applies:

| condition | code |
|---|---|
| there is no root | `E_IDENTITY_UNTRUSTED` |
| `T` is empty | `E_IDENTITY_LOG` |
| `H` is given and not in `T` | `E_IDENTITY_PIN` |
| CONFLICT, or `H` is not on the path | `E_IDENTITY_FORK` |
| an unsettled event of the path is not accepted by policy (§5.7) | `E_IDENTITY_POLICY` |
| otherwise | resolved; the last event of the path is the **head** |

All five codes are unverifiable and apply to every signature of the identity. An event of `T` that is
not on the path of a resolved log is **superseded**. Such an event itself stays `valid` with the notice
`N_EVENT_SUPERSEDED`, because it is what it claims to be and an honest export of the whole log has to
include it; a signature that cites it is invalid (`E_IDENTITY_SUPERSEDED`). When a pin removed an
alternative, the log is reported with `conflict: true`.

Consequences:

- A recovery or a final deactivation beats every rotation of its epoch, and every deactivation by the
  control key, whatever their number, order or claimed times.
- Two rotations of one state are a fork and never valid until a recovery or a local pin decides.
- Rotations signed with an old control key of a *closed* epoch have no effect at all.
- Two different recovery-key events of one epoch mean that the recovery key was used twice. This holds also for
  an epoch closed long ago, whose recovery public key is known. Only the operator can decide, by a
  pin at or after the right one.
- A pin never makes a rotation win over a recovery. If the only recovery in the inputs is a thief's
  and the owner has no copy of the recovery key, no pin helps: the identity cannot be used with
  inputs that contain that event, and the owner must move to a new identity.
- A recovery that supersedes a pinned event is not followed silently and not ignored: the operator
  must look and move the pin.

### 5.7 Settled events and policy

An event of the path is **settled** when it is the root event, or `H` or an ancestor of `H`, or an
ancestor of a recovery-key event on the path. Settled events are authenticated by the hash chain from a
trusted digest or from a recovery signature, not by the old suite, so the policy state of the old
suite does not matter for them. For every other event of the path the authorising signature (§5.4:
control key or recovery key) MUST pass the two suite tests of §5.8 with the event's own evidence
bound; otherwise the whole log is undecided (`E_IDENTITY_POLICY`).

This is what makes algorithm-failure recovery work: after the composite suite is cut off, the
recovery event confirms the history before it, and forged composite rotations are superseded.

### 5.8 When a signature counts

Claimed times never decide. Three kinds of instant do: the operator's `evaluation_time` and cutoffs
(§6), limits that an identity set on its own keys or grants, and the **evidence bound** `B` of the
signed object, which comes only from trusted timestamps (§9.5). `B` may be null.

`pass(C) := C is null, or evaluation_time < C, or (B is not null and B <= C)`

The **cutoff of a key** `K` is the earliest of: every `at` of an entry for `K` in `cutoffs` of an event
of the path, and every `history_cutoff` of an event of the path that has an event listing `K` among
its ancestors; a `history_cutoff` with the reason `algorithm-failure` applies to composite keys only. The
tests for a signature with key `K` of suite `S` on a resolved log are, in order:

| test | code (all unverifiable) |
|---|---|
| `S` is not `prohibited` | `E_SUITE_PROHIBITED` |
| `pass(cutoff of S)` | `E_SUITE_CUTOFF` |
| `pass(cutoff of K)` | `E_KEY_CUTOFF` |
| `pass(valid_until of K)` | `E_KEY_EXPIRED` |

- A backdated `recorded_at` changes nothing: without evidence a signature beyond a cutoff is
  unverifiable whatever it claims, and with evidence the claim is not needed.
- A key that is in the cited event but not in the head's key state is **retired**. Rotation says
  nothing against a key, so its signatures still count, with the notice `N_KEY_RETIRED`. An owner
  who wants old signatures to need evidence declares a cutoff. This is deliberate: treating every
  rotation as distrust would punish regular rotation.
- `at` is the owner's statement about the owner's own key. An owner can use an early cutoff to
  repudiate signatures; the outcome is unverifiable, not invalid, and the report shows the cutoff.
- A signature cites an event digest, so it was made after that event existed. No lower bound from
  claimed times is needed.

### 5.9 Replay and rollback

An old copy of a log looks complete. A verifier that sees no later event cannot know that one exists.
Therefore every report lists the head it used, and `L_IDENTITY_FRESHNESS` says when that head was not
pinned. An operator SHOULD pin the last head it confirmed through another channel, always after a
recovery, and MUST do so before it gives `slhdsa-sha2-192s` the state `prohibited` or a cutoff;
otherwise a later copy of the used recovery key, or a break of that suite, blocks the identity (§13.4).
A pin makes an older log `E_IDENTITY_PIN`, and events after the pin are still accepted. A pin is only
ever moved by the operator; a verifier MUST NOT write one.

## 6. Local policy

### 6.1 File

`--policy <file>` is required and is the only source of trust. It is one JSON object, closed at every
level, that follows the syntax rules of WR-CJ (v1 §1.2–§1.7, so `-0` is refused) but need not be in
canonical form.

| member | rule |
|---|---|
| `format` | `"weave-policy/1"` |
| `version` | integer ≥ 1, chosen by the operator |
| `evaluation_time` | TS: the instant for which the verdict is asked, normally the current time |
| `suites` | object with exactly the two suite names of §3.1; each value is closed `{"cutoff": TS or null, "state": "approved", "deprecated" or "prohibited"}` |
| `digest_cutoff` | TS or `null`; the end of trust in SHA-384 |
| `anchors` | array of 0–10000 closed `{"head": digest string or null, "identity": identity id, "inception": digest string}`, sorted by `identity` |
| `tsa` | array of 0–256 closed `{"certificate": digest string, "cutoff": TS or null}`, sorted by `certificate`; `certificate` is the plain SHA-384 of the DER encoding of the TSA's leaf certificate |

`cutoff` MUST be `null` unless `state` is `deprecated`. Any defect, an unreadable file, or a file above
1,048,576 bytes is a usage error (exit code 2, no report). There is no default policy, no built-in
anchor and no built-in suite state. A policy inside a container or context is just data.

A verifier uses no clock. `evaluation_time` keeps runs reproducible; an operator that leaves it in the
past would switch cutoffs off, so it is echoed in the report, and a trusted receipt later than it is
`E_TIME_STALE` (§9.5).

### 6.2 Effect of a suite state

| state | `evaluation_time` | evidence bound `B` | signature |
|---|---|---|---|
| `approved` | any | any | counts |
| `deprecated`, no cutoff | any | any | counts, `N_SUITE_DEPRECATED` |
| `deprecated`, cutoff `C` | `< C` | any | counts, `N_SUITE_DEPRECATED` |
| `deprecated`, cutoff `C` | `>= C` | not null and `<= C` | counts, `N_SUITE_DEPRECATED` |
| `deprecated`, cutoff `C` | `>= C` | null or `> C` | `E_SUITE_CUTOFF`, unverifiable |
| `prohibited` | any | any | `E_SUITE_PROHIBITED`, unverifiable |

A signature that does not verify is invalid in every state. A suite state applies to the signatures
that authorise something: records, manifests, and authorising signatures of unsettled events. It
does not apply to proofs of possession; the new key is judged when it is used.

### 6.3 Digest cutoff

When `digest_cutoff` is not null and `evaluation_time >= digest_cutoff`:

- a record target is unverifiable (`E_DIGEST_CUTOFF`);
- a container is unverifiable (`E_DIGEST_CUTOFF`) unless its own set of receipts has a good receipt
  (§9.5) with `hash` `sha512` and an upper bound `<= digest_cutoff`;
- `--context` is a usage error, because its files have no such evidence.

## 7. Authorisation, consent and erasure

### 7.1 `weave.grant` body

`{"action":"grant","grant":{…}}` or `{"action":"revoke","revoke":{…}}`, closed.

| member of `grant` (all required) | rule |
|---|---|
| `grantee` | closed `{"identity","inception"}`: identity id and the digest string of its inception event |
| `kinds` | 1–64 distinct kind names, any order |
| `actions` | 1–6 distinct values of `propose`, `accept`, `reject`, `withdraw`, `supersede`, `erase` |
| `scope` | 1–32 distinct strings of 1–256 scalar values; for audit, compared only in delegation |
| `valid_until` | TS or `null` |
| `depth` | integer 0–7: how many further links may be delegated below this grant |
| `evidence` | v2 reference or `null`; for audit, not resolved |
| `remedy` | string of at most 1024 scalar values, or `null`; for audit |

| member of `revoke` (all required) | rule |
|---|---|
| `grant` | dependency on a `weave.grant` with action `grant` |
| `at` | TS from which the grant no longer authorises |
| `cause` | `ended`, or `compromised`: the granter says that from `at` on the grantee may not have been itself |
| `reason` | string of at most 1024 scalar values, or `null` |

### 7.2 Who may grant and revoke

- `actor.type` MUST be `human`, `organization` or `agent` (`E_GRANT_ISSUER`). A grant by a human or
  organization is a **root grant**. A grant by an agent is **delegated**; its parent is `actor.grant`.
- A revocation is made by the identity that made the grant, as the same type of actor: `actor.identity`
  and `actor.type` equal those of the target. If the type is `agent`, `actor.grant.digest` MUST also
  equal the target's `actor.grant.digest`. Otherwise `E_GRANT_REVOKER`. The type is compared because an
  agent's revocation could otherwise cite the grant that it revokes and depend on itself. An ancestor
  of a grant is revoked by its own granter, which ends the whole chain below it.
- Because identities are stable, a grant and the right to revoke it survive every key change.

### 7.3 Authorisation procedure

The **authorising grant** of a record is `actor.grant` for an agent, and `body.basis` for a
`weave.erasure` by a program or device; no other record has one. For a record `R` with authorising
grant `G`, in this order:

1. `G` is a dependency on a `weave.grant` with action `grant` (§4.5; `R` for a revocation too);
2. `G.grantee.identity == R.actor.identity`, and if the policy has an anchor for that identity, its
   `inception` equals `G.grantee.inception` (`E_GRANT_GRANTEE`);
3. by the kind of `R`:
   - delegated grant: `G.depth >= 1` and `R.depth < G.depth`; `R.kinds`, `R.actions` and `R.scope` are
     subsets of `G`'s; if `G.valid_until` is not null, `R.valid_until` is not null and not later
     (`E_GRANT_EXCEEDS`);
   - revocation: no coverage check;
   - any other record: `G.kinds` contains the kind and `G.actions` contains the action of the stage
     (`proposed` propose, `accepted` accept, `rejected` reject, `withdrawn` withdraw, `superseded`
     supersede); a `weave.erasure` by an agent also needs `erase`; one by a program or device needs
     only `erase` (`E_GRANT_SCOPE`);
4. for an agent, `on_behalf_of` equals the `actor.identity` of the root grant of the chain
   (`E_GRANT_PRINCIPAL`);
5. for every grant `L` of the chain from `G` to the root: `pass(at)` for each revocation of `L` that
   counts (`E_GRANT_REVOKED`), unverifiable;
6. for every grant `L` of that chain: `pass(L.valid_until)` (`E_GRANT_EXPIRED`), unverifiable.

`pass` is the function of §5.8 with the evidence bound of `R`. A chain has at most 8 grants because
`depth` strictly decreases. The chain exists whenever step 1 passes: a valid delegated grant has a
valid parent.

A **revocation of `L`** is a `weave.grant` record of the context with action `revoke` whose
`revoke.grant.digest` is the digest of `L` and that satisfies the revoker rule of §7.2 for `L`. It
**counts** when its verdict is not `invalid`, its signer passes S1 and S2 (§11.4), and its signer
is not disowned. A key is **disowned** when `pass(C)` fails with the evidence bound of the revocation, where
`C` is the cutoff of the key (§5.8) computed without the `cutoffs` entries whose reason is `retired`. The
signer is disowned if its key is, and an **agent** also if a revocation of its own authorising grant
(`actor.grant` of the revocation) counts, has the `cause` `compromised` and an `at` for which `pass(at)` fails
with the evidence bound of the revocation of `L`. A revocation that does not count has no effect except the notice `N_REVOCATION_IGNORED` on `R`. (Test the
definition before the verdict; this keeps the evaluation free of cycles.)

*Why.* Without S1 and S2 anyone could disable a grant with a file that needs no key. A key that its owner
declared compromised no longer speaks for the owner, so a thief's revocation can be undone; the owner
signs a genuine one again (§5.5). An expired or retired key or a lapsed suite does not end a revocation;
otherwise the mere passing of time would re-enable a grant.

An agent's key is not the granter's, so the granter cannot declare a cutoff for it. Without `cause` a thief
of that key could end everything the agent had delegated, at a time the thief chooses, and the granter had
no answer. With the `cause` `ended` the agent's own revocations keep their effect, because treating
them as void could re-enable a grant that an honest agent had ended; only the granter's word `compromised`
does that, and it does not touch a revocation with evidence from before `at`. The granter who gives it
SHOULD look at the agent's delegated grants and revoke again what must stay ended: a granter ends a whole
chain by revoking its own grant.

The time tests mean: when a grant has expired or was revoked, records made under it need a trusted
timestamp from before that instant. Exporters SHOULD timestamp containers with agent records
promptly and carry that evidence into later exports (§9.3).

### 7.4 Introduction of identities

A valid grant is also a statement by its granter that the grantee's log starts at `grantee.inception`.
That is enough for signatures of the grantee on records authorised by this grant and for the verdicts of
the events of that log (§5.6 (c)), and for nothing else: not for manifests, cosignatures, or grants of
another chain. Every human, organization and publisher needs a policy anchor.

### 7.5 Classes

The class of a signer is `class` of the cited event. For a record that is not `weave.identity`:

- the signer with `identity == actor.identity` MUST have the class `actor.type`;
- if `actor.type` is `human` or `organization`, every other signer is `human` or `organization`;
- otherwise every other signer has the class `actor.type`: people and organizations do not sign
  automated records.

Otherwise `E_ACTOR_CLASS`. An `accepted` record without a signer of class `human` has the notice
`N_NO_HUMAN_SIGNATURE`. Consent and seal records: §7.6, §10.

### 7.6 Consent

| kind | body member (all required) | rule |
|---|---|---|
| `weave.consent.granted` | `purpose` | string of 1–1024 scalar values |
| | `scope` | 1–32 strings of 1–256 scalar values |
| | `valid_from`, `valid_until` | TS; TS or `null`; `valid_from <= valid_until` (`E_CONSENT_VALIDITY`) |
| | `data_subject` | v2 reference or `null`; not resolved |
| | `terms` | string of at most 65536 scalar values, or `null` |
| `weave.consent.revoked` | `revokes` | dependency on a `weave.consent.granted` record |
| | `at` | TS from which consent is withdrawn |
| | `reason` | string of at most 1024 scalar values, or `null` |

Both need `actor.type` `human` or `organization` (`E_CONSENT_ACTOR`). Only the identity that gave a
consent withdraws it: `actor.identity` of the revocation equals `actor.identity` of the consent
(`E_CONSENT_REVOKER`). A record with `labels.consent` needs `pass(at)`, with its own evidence bound, for
every `weave.consent.revoked` record of the context that names that consent, satisfies this revoker rule
and counts in the sense of §7.3; otherwise it is unverifiable (`E_CONSENT_REVOKED`). One that does not
count gives `N_REVOCATION_IGNORED`. If the consent itself is not in the context, nobody can say who gave it.
A revocation that names it, counts and has an `at` for which `pass(at)` fails then makes the record
unverifiable with a code of its own (`E_CONSENT_UNDECIDED`), whoever signed it: leaving out the consent does not
hide its revocation, and a stranger's revocation is not reported as a withdrawal. The remedy is to supply
the consent record; the revoker rule then decides. The
consent window is a claim for readers and is not compared with the record, as in v1.

### 7.7 Erasure

`weave.erasure` body, all members required: `erased` (v2 reference to the original record; not
resolved), `reason` (v1 §10.2 vocabulary), `reason_note` (string of at most 1024 scalar values or
`null`), `basis` (v2 reference or `null`), `executed_at` (TS or `null`).

- `basis` MUST NOT be `null` for a program or device (`E_ERASE_BASIS`); it then is the authorising
  grant. For other actors it is audit information and not resolved.
- **Placeholder.** A `weave.erased` record is judged after step R5 as follows: its `attestation` is a
  dependency on a `weave.erasure` record; `body.erased` of that record has the same `origin`, `id` and
  `digest` as the placeholder (`E_ERASE_MISMATCH`); a `kind` in `body.erased` is an
  unchecked claim, because the placeholder does not state the original kind. If all pass its
  verdict is `erased`, in every target form and whether or not the container is authenticated. A
  placeholder whose attestation is absent is unverifiable.
- **Who erased.** `erased` means: attested by the identity in the erasure record, not authorised by the
  origin. The placeholder has the notice `N_ERASE_OTHER_PARTY` when `actor.identity` of the attestation
  (for an agent, `on_behalf_of`) is not `origin.instance` of the placeholder.
- **Container.** Every valid `weave.erasure` record of a container needs a placeholder with the same
  `origin`, `id` and `digest` in that container (`E_ERASE_PLACEHOLDER`). No entry of the manifest's
  `records`, whether or not that record is well-formed, may have a `digest` that is the `digest` of a
  placeholder of the container, and no two placeholders may have the same `digest`
  (`E_ERASE_CONTRADICTION`). Only well-formed placeholders are considered in both rules.

An exporter that erases a record MUST also leave out sealed blobs (§10) that contain it. Digests of the
erased record remain in earlier manifests and evidence sets; the salt protects them.

## 8. Containers

### 8.1 Layout

```
manifest.json
signatures/manifest.sig.json
signatures/timestamp-<n>.tsr
records/<96 hex>.json                      hex part of the record digest
blobs/sha384/<96 hex>                      hex part of the blob digest
previous/manifest.json                     iff previous_manifest is not null
evidence/<k>/manifest.json                 carried evidence, §9.3
evidence/<k>/manifest.sig.json
evidence/<k>/timestamp-<n>.tsr
```

`<n>` and `<k>` are decimal integers from 1 without leading zeros. Only files count: empty directories
are ignored in both forms. Any other file is `E_CONTAINER_ENTRY`. A v1 container is refused by this rule,
because its record files have 64 digits, and not only by the `format` of its manifest.

### 8.2 Reading

The zip form follows v1 §11.9 with these changes: the text on `readable/` and on a previous zip does not
apply (every entry is checked and read), the limits are those of §11.2, and the codes are
`E_CONTAINER_ZIP`, `E_CONTAINER_SIZE` and `E_CONTAINER_ENTRY` as there. The v1 sentence that a layout
violation and a member that fails as it is read are reported together does not apply. The first failing
step decides:

| form | order |
|---|---|
| zip | size of the zip file; v1 phases 1–4 with the rules Z1–Z9 below; paths, symbolic links and duplicate names; layout (§8.1); then every member is decompressed completely and its CRC checked; JSON weight (§11.2) |
| directory | number of entries that are not directories; symbolic links, special files and layout, by name and type only (`E_CONTAINER_ENTRY` for all); then the files are read, and the total is tested; JSON weight (§11.2) |

v1 §11.9 leaves the following points open, or its verifiers differ on them. For version 2 they are
fixed here. "Field" means the value in the header itself, before a ZIP64 value replaces it. A violation is
`E_CONTAINER_ZIP`, except for Z8.

| rule | text |
|---|---|
| Z1 | The sizes in a data descriptor have 8 octets if the compressed or the uncompressed size field of the central record is `0xFFFFFFFF`, otherwise 4. If the four octets after the data are `PK\x07\x08` they are the signature. With a data descriptor the three local fields themselves are 0; a ZIP64 sentinel there is a violation. |
| Z2 | A general-purpose flags word with bit 0 (encryption) or bit 6 (strong encryption) is refused. |
| Z3 | The "disk number start" field is 0. `0xFFFF` is refused, whatever a ZIP64 field says. |
| Z4 | The extra field of every central record (phase 2) and of every local header (phase 4) is a sequence of complete fields that ends exactly at its end: identifier, length, and as many octets as the length says. ZIP64 values are read from the first field `0x0001`. |
| Z5 | The version fields of the ZIP64 end record are not tested. |
| Z6 | The central directory ends exactly where the ZIP64 end record, or without one the end record, begins. No octet lies between them. |
| Z7 | An archive without entries that keeps the structural rules, with or without ZIP64 records, is a readable archive; it then has no manifest (`E_MANIFEST_MISSING`). |
| Z8 | Duplicates are found on the path, which for a directory entry is the name without the final `/` (v1 rule 4). A file and a directory entry with one path, or two directory entries with one path, are `E_CONTAINER_ENTRY`. |
| Z9 | A deflated file member is one complete RFC 1951 stream that ends in its last octet, also when the file is empty; no octets are not a stream. Unused bits after the final block are ignored. The verdict does not depend on a decompression library: at most 286 literal/length and 30 distance codes; every code is complete, except that a literal/length or distance code may consist of one code of one bit, and a distance code may be empty if no distance is used; the end-of-block symbol has a code; no code length is repeated before the first or beyond the last one; symbols 286, 287, 30 and 31 are not used; no distance is greater than the number of octets already produced. |

In the directory form no link is followed, a name that is not valid UTF-8 is outside the layout, and
the total is the sum over all files of the smaller of the file size and the limit of its class plus
one byte. The class limits are the first five rows of §11.2; no file needs to be read further than
that. A file above its class limit that passes this step gets the code of the step that uses it.
Names are compared exactly, also on case-insensitive file systems.

### 8.3 `manifest.json`

Closed object, all members required:

| member | rule |
|---|---|
| `format` | `"weave-record/2"` (`E_MANIFEST_FORMAT`; checked before everything else) |
| `origin` | as §4.1; the publisher |
| `created_at` | TS, claimed |
| `records` | 1–50000 closed `{"digest","file_digest","id","kind"}`, sorted by `digest`: record digest, file digest, and the values in the record |
| `blobs` | 0–10000 closed `{"digest","size"}`, sorted by `digest`: blob digest and length in octets, 0 to 1073741824 |
| `previous_manifest` | `null`, or closed `{"digest","format"}`: `weave-record/2` with a digest string, or `weave-record/1` with a v1 §2.4 manifest digest (`sha256:` and 64 hex) |
| `signers` | 1–4 entries as in §4.3 with a digest string as `event`, sorted by `key`, no `identity` twice |

Any other violation is `E_MANIFEST_SCHEMA`, except: an unregistered suite in `signers` is
`E_SUITE_UNKNOWN`, and `signers` without an entry for `origin.instance` is `E_MANIFEST_SIGNER`; these
two are checked last, in this order.

### 8.4 `signatures/manifest.sig.json`

Closed object, all members required: `format` (`"weave-record/2"`), `digest` (digest string),
`signatures` (array of closed `{"key","value"}`), `timestamps` (array of 0–64 closed
`{"digest": file digest, "hash": "sha384" or "sha512"}`; entry `i`, counted from 0, belongs to
`timestamp-<i+1>.tsr`). A shape violation is `E_ATTESTATION_SCHEMA`; any number of `signatures` and any
string values have the right shape. Then: `digest` equals the manifest digest (`E_MANIFEST_DIGEST`);
`signatures` match `signers` as in §4.3 rules 3 and 4 (`E_SIG_MISMATCH`, `E_SIG_VALUE`).

The timestamp list is not signed; it can be extended later. Removing receipts can only take evidence
away.

### 8.5 Previous manifest

If `previous_manifest` is null, `previous/manifest.json` MUST be absent (`E_PREVIOUS_UNEXPECTED`);
otherwise it MUST exist (`E_PREVIOUS_MISSING`), and all of the following hold (`E_PREVIOUS_LINK`):
it has the canonical file form and is an object within the size limit; its `format` is the named one;
its digest, computed by the rule of that format, is the named one; its `origin.project` is that of the
current manifest; for `weave-record/2` its `origin.instance` is too.

For a v1 predecessor the v1 `origin.instance` is a key id and cannot equal an identity id. The signed
current manifest is the only statement that both are the same publisher; the container has the notice
`N_PREVIOUS_V1`. Signatures of the previous manifest are never checked (`L_PREVIOUS_UNVERIFIED`). The
chain shows later that a container was changed; it does not show that a newer one is missing.

### 8.6 What a container authenticates

The manifest signers are judged like record signers with purpose `manifest`, the cited event's
`manifest` keys, and roots from policy anchors only. The manifest is **authenticated** when every
signature state (§11.5) is `valid`. A normal record without signers in an authenticated container is
vouched for by the publisher, not by its actor: `authentication` is `container`. In a container that is
not authenticated such a record is unverifiable (`E_SIG_ABSENT`).

A container with a record labelled `local-only` is invalid (`E_LABEL_LOCAL_ONLY`), whatever the verdict
of that record, if it is well-formed.

## 9. Evidence and timestamps

### 9.1 Purpose

A receipt of a time-stamping authority proves that certain bytes existed at an instant. In v1 the
receipt covered digests of unsigned content, so a signature could be forged later over content
stamped earlier. Here the stamped value covers every byte, signatures included.

### 9.2 Evidence value

For receipt number `n` with hash `H` (`sha384` or `sha512`), let `h(x)` be the lowercase hex of
`H("weave-record/2/file\n" ‖ x)`. The evidence object is

```
{"files":      <null for sha384; F for sha512>,
 "hash":       "sha384" | "sha512",
 "manifest":   h(all bytes of manifest.json),
 "receipts":   [h(timestamp-1.tsr), …, h(timestamp-<n-1>.tsr)],
 "signatures": <the array "signatures" of the attestation file>}
```

and the message imprint is `H("weave-record/2/evidence\n" ‖ WR-CJ(evidence object))`.

- With `sha384`, the manifest already contains the SHA-384 file digest of every record (signatures
  included), the digest of every blob, and the previous manifest's digest, so `files` is `null`.
- With `sha512`, `F` lists every file of the container except those below `signatures/`: an array of
  closed `{"digest": h(file bytes), "path": <path>}`, sorted by `path`. After the gate only a file below
  `evidence/` can be above the limit of its class (§11.2). `F` is then not computed, no imprint is the
  right one, and every `sha512` receipt fails at the latest at T3 (§9.4).

The **evidence digest** of a container is `D(evidence, …)` for `hash` `sha384` and no receipts. It
identifies the container with its signatures.

**Renewal.** Every receipt covers all earlier receipts of its set. Adding a receipt before the TSA key,
certificate or algorithm of an earlier one loses trust renews that one. Using `sha512` re-hashes all
content and all receipts and is the hash renewal in the sense of RFC 4998. After a `sha512` receipt no
file outside `signatures/` may be added.

### 9.3 Carried evidence

A new container has new bytes, so its own receipts say nothing about earlier times. `evidence/<k>/`
carries the proof from an earlier v2 container: its `manifest.json`, its attestation file (as
`manifest.sig.json`) and its receipts, byte for byte. Records are not repeated.

The set is well-formed when both JSON files exist, are within their limits, are canonical and pass §8.3
and §8.4 (without checking any signature) and all receipts are listed `sha384`; otherwise
`E_EVIDENCE_SET` and this set is left out entirely. Sets are numbered from 1 without gaps to at most 64;
if there is a gap or a number above 64, `E_EVIDENCE_SET` and all carried sets are left out. A set that
is left out has no entries in the report. An attestation file whose trailing `timestamps` entries and
files were removed is still well-formed, so a set can be cut before its first `sha512` receipt.

A carried set can be renewed by adding a further `sha384` receipt to it.

No signature is needed here: the receipt proves that the listed file digests existed, whoever listed
them. A carried set therefore gives only time, never authentication.

### 9.4 Checking a receipt

First, for each set, the files: every listed receipt exists, is at most 1,048,576 bytes and has its
listed file digest, and there is no unlisted one (`E_TS_FILE`). If this fails, every listed receipt of
the set is `invalid` and none is decoded. Then each receipt, first failure decides; v1 references are
to the checks of v1 §12.2:

| step | check | code |
|---|---|---|
| T1 | v1 check 1 with sub-steps 1a–1e, and check 2. Signer algorithm `parameters`: the v1 1c table, plus: with `id-ml-dsa-65` or `id-slh-dsa-sha2-192s`, `parameters` of `signatureAlgorithm` and `digestAlgorithm` are absent | `E_TS_SCHEMA` |
| T2 | `messageImprint.hashAlgorithm` is the listed `hash`, with `parameters` absent or `NULL` | `E_TS_IMPRINT` |
| T3 | `messageImprint.hashedMessage` is the imprint of §9.2 | `E_TS_IMPRINT` |
| T4 | v1 check 7: the certificate named by `sid` is in the token | `E_TS_CMS` |
| T5 | digest algorithm, signature algorithm and signer key are one row of the table below | `E_TS_ALGORITHM` |
| T6 | v1 check 8, on the first `ESSCertIDv2` of ESS `signingCertificateV2`: its certificate hash is SHA-256, SHA-384 or SHA-512, with `parameters` absent or `NULL`, and matches; its `issuerSerial`, if present, names the signer certificate: `serialNumber` is equal, and one of the names in `issuer` is a `directoryName` with the same encoding as the issuer of the certificate | `E_TS_CMS` |
| T7 | v1 check 9 with the `digestAlgorithm` of the signer instead of SHA-256; the signature, for ECDSA in the value form of v1 check 10, verifies over the DER `SET OF` signed attributes | `E_TS_CMS` |
| T8 | `genTime` is a time that exists (`E_TS_SCHEMA`); then v1 checks 11 and 12 | `E_TS_CERT` |
| T9 | the rules of v1 check 13 for the format of `accuracy` | `E_TS_SCHEMA` |

| `algorithm` in the report | `digestAlgorithm` | `signatureAlgorithm` | signer key | quantum |
|---|---|---|---|---|
| `rsa-pkcs1-sha256` | SHA-256 | `sha256WithRSAEncryption` or `rsaEncryption` | RSA | `classical` |
| `rsa-pkcs1-sha384` | SHA-384 | `sha384WithRSAEncryption` or `rsaEncryption` | RSA | `classical` |
| `rsa-pkcs1-sha512` | SHA-512 | `sha512WithRSAEncryption` or `rsaEncryption` | RSA | `classical` |
| `ecdsa-p256-sha256`, `ecdsa-p384-sha256` | SHA-256 | `ecdsa-with-SHA256` | P-256, P-384 | `classical` |
| `ecdsa-p256-sha384`, `ecdsa-p384-sha384` | SHA-384 | `ecdsa-with-SHA384` | P-256, P-384 | `classical` |
| `ml-dsa-65` | SHA-512 | `id-ml-dsa-65`, 2.16.840.1.101.3.4.3.18 | ML-DSA-65 | `lattice` |
| `slh-dsa-sha2-192s` | SHA-512 | `id-slh-dsa-sha2-192s`, 2.16.840.1.101.3.4.3.22 | SLH-DSA-SHA2-192s | `hash-based` |

**Points that v1 leaves open.**

- The signed attributes have exactly one `contentType`, one `messageDigest` and one `signingCertificateV2`
  attribute, each with exactly one value (RFC 5652 §11.1 and §11.2, RFC 5035 §3); otherwise T6 or T7 fails.
- With an `issuerAndSerialNumber`, the signer certificate (v1 1e) is the first component of `certificates`
  whose `issuer` encoding and `serialNumber` are those of the `sid`, even if the rest of the component is
  malformed; T1 then fails. With a `subjectKeyIdentifier` it is the first component that passes v1 1e and has a
  subjectKeyIdentifier extension with the same octets.
- v1 check 12 compares the exact times. `genTime` is used with all its fraction digits, so
  `20491231235959.0001Z` is after a `notAfter` of `491231235959Z`. Only `gen_time` (§9.5) is truncated. A
  validity period that begins before the year 1 is refused.

A receipt whose digest algorithm and signature algorithm use different hashes is refused. Signer keys in `subjectPublicKeyInfo`: RSA has the identifier
`rsaEncryption` with `parameters` `NULL`, a modulus of 2048–8192 bits and an odd exponent 65537 ≤ e <
2^32; ECDSA has `id-ecPublicKey` with the named curve and an uncompressed point on it; ML-DSA-65 has the
identifier of the signature algorithm, no parameters and 1952 octets; SLH-DSA-SHA2-192s has the identifier
of the signature algorithm, no parameters and 48 octets (RFC 9909).

In every row the `subjectPublicKey` BIT STRING has 0 unused bits. RSA is PKCS #1 v1.5 (RFC 8017).
`ml-dsa-65` follows RFC 9882 with signed attributes: pure ML-DSA-65 with the **empty** context over the
complete DER `SET OF` signed attributes; the signature has 3309 octets.
`slh-dsa-sha2-192s` follows RFC 9814 with signed attributes: pure SLH-DSA-SHA2-192s with the **empty**
context, not that of §3.4, over the same octets; the signature has 16224 octets. RSA-PSS, other curves, other
ML-DSA and SLH-DSA parameter sets, HashSLH-DSA and composite signers are refused.

A failure at T1–T9 is a container error (invalid) and the receipt's state is `invalid`.

### 9.5 Good receipts and the evidence bound

For a receipt that passes T1–T9, `gen_time` is `genTime` truncated to milliseconds as a TS, and the
upper bound is `U = gen_time + 1 ms + ceil(accuracy in µs / 1000) ms`. `U` is an exclusive bound: the
stamped bytes existed before `U`.

The receipt is **unusable** if its accuracy is above 86,400 s or overflows, if `U` is after the year
9999, or if no `tsa` entry has the SHA-384 fingerprint of its signer certificate. Otherwise its limit
`L` is the earlier of the entry's `cutoff` and, for `sha384`, `digest_cutoff` (null if both are null).
Judged from the last receipt of the set to the first, it is **good** when `L` is null, or
`evaluation_time < L`, or a good receipt `j` renews it with `U_j <= L`; otherwise it is `expired`. Receipt
`j` **renews** it when `j` is a later receipt of the same set or, for a carried set, a `sha512` receipt
of the container's own set (which covers all files below `evidence/`). The own set is judged first.

The **evidence status** of a good receipt names the weakest assumption that it rests on. For
this purpose the order from the weakest to the strongest is `classical`, `lattice`, `hash-based`. When `L` is
null or `evaluation_time < L`, the evidence status is the receipt's own quantum status. Otherwise it is the
weaker of the receipt's own status and the strongest evidence status of the good receipts `j` that renew it
with `U_j <= L`: a forged classical renewal would be enough to revive a failed `lattice` receipt, and a
`lattice` renewal to revive a `hash-based` one.

- If any receipt that is not unusable has `gen_time > evaluation_time`, the container is unverifiable
  (`E_TIME_STALE`).
- The **evidence bound** `B` of a record file is the smallest `U` of a good receipt in a set that covers
  it. A set covers every record file, of the container or of `--context`, whose file digest is in the
  `records` of the set's manifest; the container's own set also covers the manifest signatures. Without
  such a receipt `B` is null. If several receipts give the smallest `U`, the one in the lowest set (own
  set first) with the lowest number is used in reports.
- An unusable or expired receipt gives no evidence. It does not change the verdict by itself.

The certificate of a TSA is trusted only through its fingerprint. Its issuer, chain and revocation are
not checked; a compromised TSA is handled by its `cutoff`.

## 10. Sealing v1 containers

`weave.seal` is a signed record that states: this exact v1 container existed when this record was
signed. Body, all members required:

| member | rule |
|---|---|
| `sealed_format` | `"weave-record/1"` |
| `form` | `zip` or `tree` |
| `digest` | digest string, below |
| `size` | integer 0 to 2^53−1: length of the zip, or sum of the sizes in the listing |
| `blob` | digest string of the zip as a blob of the same container, or `null`; `null` when `form` is `tree` |

- `zip`: `digest = D(seal of a zip, all bytes of the zip file)`.
- `tree`: `digest = D(seal of a tree, WR-CJ(listing))`, where the listing has one closed
  `{"digest": file digest, "path": <path with "/">, "size": <octets>}` for every regular file except
  those below `readable/`, sorted by `path`. It includes `signatures/`, that is the v1 manifest
  signature and all receipts. A tree with a symbolic link, a special file or a name that is not valid
  UTF-8 cannot be sealed.

`actor.type` is not restricted; an agent needs a grant as always. **Check.** If `blob` is not null and
the seal is a record of the target container: the manifest lists the blob, `size` is its size, and its
bytes give `digest` (`E_SEAL_MISMATCH`). Otherwise, which includes every seal that is a record target or a file of
`--context`, the bytes are not at hand and a valid seal has the notice `N_SEAL_DETACHED`; the reader must
compare the digest with the v1 container.

**Limits.** A seal does not run or replace v1 verification and does not improve a v1 verdict. The v1
container must be verified separately with a v1 verifier; `archive/v1/README.md` says where one is and
which known defects it has. A seal says nothing about the time before it:
a v1 signature that was already forged stays forged, and a v1 receipt still does not cover v1
signatures. Together with a good receipt it proves that all bytes, signatures included, existed before
the bound; a reader who trusts that Ed25519 and the v1 keys were sound at that instant can conclude
that the v1 signatures are not later forgeries. A seal by someone who did not verify the v1 container
first proves existence only.

## 11. Verification

### 11.1 Command and inputs

```
hyphaweave-verify record <file> --policy <file> [--context <dir>]
hyphaweave-verify container <dir|zip> --policy <file> [--context <dir>]
```

`--context` supplies records that are not in the target, for example identity logs. Every file of the
directory whose name ends in `.json` is read, in any order; other files, and subdirectories whatever
their names are, are ignored. Such a file MUST be a regular file, not a symbolic link to one, and pass
R1–R4; otherwise it is a usage error. Several files with one record digest are allowed (§4.8).

The first argument is `record` or `container`. Then come, in any order, exactly one target, `--policy` and its value, and
optionally `--context` and its value, each option at most once. An option and its value are two arguments;
the form `--policy=<file>` does not exist. No other argument may start with `-`, neither the target nor a
value; such a path is written `./-name`. Everything else is a usage error: `--`, every option of v1, and a command
without `--policy`. The only exceptions are the command lines that consist of the single argument `--help` or
`--version`: they print a text and end with exit code 0. A run with a target thus never ends with exit code 0
without a verdict because of an argument that looks like a request for help.

### 11.2 Limits

| limit | value | code |
|---|---|---|
| record file | 1,048,576 bytes | `E_JSON_SIZE` |
| manifest; previous; carried | 33,554,432 bytes | `E_JSON_SIZE`; `E_PREVIOUS_LINK`; `E_EVIDENCE_SET` |
| attestation file; carried | 1,048,576 bytes | `E_JSON_SIZE`; `E_EVIDENCE_SET` |
| receipt | 1,048,576 bytes | `E_TS_FILE` |
| blob | 1,073,741,824 bytes | `E_MANIFEST_SCHEMA` (listed size), `E_BLOB` (file) |
| JSON nesting depth (v1 §1.9) | 32 | `E_JSON_SIZE` |
| licence nesting (v1 §8.7) | 16 | `E_ENV_LABELS` |
| files or archive entries in a container | 200,000 | `E_CONTAINER_SIZE` |
| total of all file sizes (zip: declared) | 1,073,741,824 bytes | `E_CONTAINER_SIZE` |
| JSON weight of a container | 10,000,000 | `E_CONTAINER_SIZE` |
| zip file itself, tested before anything else | 1,140,850,688 bytes | `E_CONTAINER_SIZE` |
| records, blobs, receipts per set, sets | 50,000; 10,000; 64; 64 | §8.3, §8.4, §9.3 |
| signers | 4 per record or manifest, 9 per event | `E_ENV_SIGNERS`, `E_MANIFEST_SCHEMA` |
| events in one log path | 1,024 (by `seq`) | `E_KIND_BODY_SCHEMA` |
| `--context` | 50,000 files, 268,435,456 bytes, JSON weight 10,000,000 | usage error |
| verification work | 200,000 units | `E_WORK_LIMIT` |

**JSON weight** is the number of octets `,` (0x2C), `[` (0x5B) and `{` (0x7B), wherever they stand, in all
files of the container whose name ends in `.json` and that are within the limit of their class, or in all
files of `--context`. Apart from one top-level value per file, it is an upper bound for the number of JSON
values. It is counted before any of the files is parsed, because a parsed value needs far more memory than
its text: without this limit a zip file of some 100 kB can need many gigabytes.

**Verification work** is counted before any signature is checked: 1 unit for every signer entry of the
composite suite and 10 for every `slhdsa-sha2-192s` entry, over the manifest `signers` and all record
files of the target and of `--context` that pass R1–R4, identical files counted once, plus 10 units for
every listed receipt of the own set and of every carried set that is not left out (§9.3). A record
target above the limit is invalid at R5. The limit allows four signers on each of 50,000 records. It bounds
the work and does not make it small: an interpreter-based verifier can need more than half an hour at the
limit, a compiled one up to two minutes (Appendix B, item 4). An operator who needs an answer sooner has to
stop the process; a run that was stopped has no verdict.

### 11.3 Container steps

**Gate.** The steps run in this order and the first violation is the only container error; the
container is invalid and nothing else is evaluated.

| step | check | codes |
|---|---|---|
| G1 | reading and layout, in the order of §8.2 | `E_CONTAINER_ZIP`, `E_CONTAINER_SIZE`, `E_CONTAINER_ENTRY` |
| G2 | `manifest.json` exists and is canonical JSON | `E_MANIFEST_MISSING`, `E_JSON_*` |
| G3 | §8.3 | `E_MANIFEST_FORMAT`, `E_MANIFEST_SCHEMA`, `E_SUITE_UNKNOWN`, `E_MANIFEST_SIGNER` |
| G4 | the attestation file exists, is canonical JSON, §8.4 | `E_ATTESTATION_MISSING`, `E_JSON_*`, `E_ATTESTATION_SCHEMA`, `E_MANIFEST_DIGEST`, `E_SIG_MISMATCH`, `E_SIG_VALUE` |
| G5 | for each listed record in order: the file exists, is within its limit, has its file digest; then no unlisted record file | `E_RECORD_MISSING`, `E_JSON_SIZE`, `E_RECORD_FILE`, `E_RECORD_EXTRA` |
| G6 | every listed blob exists with its size and digest; no unlisted blob | `E_BLOB` |
| G7 | §8.5 | `E_PREVIOUS_UNEXPECTED`, `E_PREVIOUS_MISSING`, `E_PREVIOUS_LINK` |
| G8 | work limit | `E_WORK_LIMIT` |

**Evaluation.** After the gate all of the following are evaluated and all codes are collected:

- receipts and evidence sets (§9): `E_TS_*`, `E_EVIDENCE_SET`, `E_TIME_STALE`;
- the digest cutoff (§6.3);
- the manifest signatures: at most one code. The outcome of each entry is that of its first failing step
  of S1, S2 and S3 (§11.4), and the signature rule is applied once to these outcomes, not step by step;
- the container rules of §7.7 and §8.6;
- every record (§11.4).

### 11.4 Record steps

A record has at most one error: that of the first failing step.

| step | check |
|---|---|
| R1 | JSON and canonical form (v1 §1.8, §1.9), size |
| R2 | envelope members (§4.1); for `weave.erased` §4.4 |
| R3 | signers and sigs, rules 1–4 of §4.3 |
| R4 | kind: `E_KIND_UNREGISTERED`, body schema, then for `weave.identity` §5.3, for a revocation exactly one signer (`E_ENV_SIGNERS`, §4.3) |
| R5 | container: record digest, `id` and `kind` are those of the manifest entry (`E_RECORD_ENTRY`); record target: `E_WORK_LIMIT`, then `E_DIGEST_CUTOFF` |

Then, for a **placeholder**, §7.7. For **`weave.identity`**:

| step | check |
|---|---|
| I1 | `prev` is `null`, or `p` (§5.4) and every further ancestor, back to an event whose `prev` is `null`, is in the context (`E_IDENTITY_LOG`, unverifiable) |
| I2 | succession (`E_IDENTITY_SUCCESSION`), then the signer set (`E_IDENTITY_AUTH`) |
| I3 | all signatures (§3.5) |
| I4 | the state of the log for the root of §5.6 (a), (c) or (d) |
| I5 | the event is in `T` (`E_IDENTITY_LOG`, unverifiable); if it is not on the path, `N_EVENT_SUPERSEDED` |

For every **other record**:

| step | check |
|---|---|
| R6 | S1 for all signers; without signers, `E_SIG_ABSENT` unless §8.6 allows it |
| R7 | `E_GRANT_ISSUER`, `E_CONSENT_ACTOR`, `E_ERASE_BASIS`, as the kind requires; the authorisation procedure (§7.3) if the record has an authorising grant |
| R8 | S2 for all signers |
| R9 | classes (§7.5) |
| R10 | S3 for all signers |
| R11 | kind rules in this order: grant revocation: the dependency `revoke.grant`, then `E_GRANT_REVOKER`; consent: `E_CONSENT_VALIDITY`, or the dependency `revokes`, then `E_CONSENT_REVOKER`; seal: `E_SEAL_MISMATCH` |
| R12 | `refs` mismatches in array order (`E_DEP_MISMATCH`); label propagation; the dependency `labels.consent`; `E_CONSENT_REVOKED` |

Steps for one signer entry (`identity` X, `event` E, `key` K) of a record or manifest:

| step | check |
|---|---|
| S1 | a well-formed record with digest E is in the context (`E_KEY_UNKNOWN`, unverifiable); it is a `weave.identity` record of X whose `keys` contain K with the purpose `record` (for a manifest, `manifest`) (`E_SIGNER_KEY`, invalid); the signature verifies (§3.5) |
| S2 | the log of X resolves (§5.6; the root rule (b) applies to records only); E is on the path (`E_IDENTITY_SUPERSEDED`, invalid; not in `T`: `E_IDENTITY_LOG`, unverifiable) |
| S3 | the tests of §5.8 |

**Signature rule.** Where a step covers several entries (R6, R8, R10, I3), every entry is evaluated. The
code is that of the first entry, in array order, with an invalid outcome; if none is invalid, that of
the first entry with an unverifiable one.

Evaluation always ends: a verdict depends on other verdicts only through dependencies and revocations.
Dependencies are digest references and cannot form a cycle; revocations of a grant depend only on that
grant and on grants above it (§7.2), and revocations of a consent on that consent, because the
registered kinds cannot carry `labels.consent`. The choice of a copy (§4.8) depends on signatures and
receipts only; whether a revocation counts depends on what its own verdict depends on. Logs depend on
facts of events, not on verdicts; the verdicts of `weave.identity` records and the states of `refs` are
computed last. The order of files or records never matters.

### 11.5 Verdicts

A record is `invalid` or `unverifiable` according to the verdict column of its code in the registry,
`erased` for a placeholder without error, otherwise `valid`.

A container is `invalid` if a container error is invalid or a record is invalid; otherwise
`unverifiable` if a container error or a record is unverifiable; otherwise `valid`.

The state of a signature is computed from S1, S2, S3 for its entry alone, whatever other steps of the
record give: the first failing step gives its `error`, and the state is `valid`, `invalid` or
`unverifiable` accordingly. In an identity event, a failure of I1 or I2 is the `error` of every entry;
otherwise the entry's own outcome of I3 comes first and then the common outcome of I4 and I5.

Exit codes: 0 for `valid` or `erased`; 1 for `invalid` or `unverifiable`; 2 for a usage or I/O error,
with a message on standard error and nothing on standard output; 3 is not used.

## 12. Report

Standard output is WR-CJ of one object followed by one LF. Two conforming verifiers produce the same
bytes for the same inputs. The report contains no path, program name, program version or clock value.
All members are always present; a value that is not determined is `null`, a list that is not determined
is `[]`.

### 12.1 Top level

| member | value |
|---|---|
| `report_version` | `"2"` |
| `spec` | `"weave-record/2"` |
| `target` | `record` or `container` |
| `verdict` | §11.5 |
| `policy` | `{"digest": D(policy), "evaluation_time", "version"}` |
| `input` | `{"digest","size"}`: plain SHA-384 as a digest string and length of the record file or zip file; both `null` for a directory, and for a record file or zip file above its limit |
| `container` | §12.2; `null` for a record target |
| `records` | §12.3; one entry for a record target, manifest order for a container, `[]` if the gate failed |
| `identities` | §12.4; `[]` if the gate failed |
| `summary` | `{"erased","invalid","unverifiable","valid"}`: number of entries of `records` by verdict |
| `limitations` | sorted identifiers of the registry, by the conditions there |

### 12.2 `container`

| member | value |
|---|---|
| `errors`, `notices` | sorted codes |
| `origin`, `created_at`, `manifest_digest`, `previous_manifest` | from the manifest, if G3 passed |
| `record_count` | number of listed records if G3 passed, otherwise 0 |
| `evidence_digest` | §9.2, if G4 passed |
| `authenticated` | §8.6; `false` if the gate failed |
| `signatures` | §12.5; `[]` if the gate failed |
| `evidence` | as in §12.3, for the manifest signatures (own set), or `null` |
| `receipts` | `[]` if the gate failed; otherwise own set then carried sets by number, each in receipt order |

A receipt is `{"algorithm","gen_time","hash","index","quantum","set","state"}`: `set` 0 for the own set
or `<k>`, `index` from 1, `hash` as listed, `state` `good`, `expired`, `unusable` or `invalid`.
`algorithm`, `gen_time` and `quantum` are `null` for an `invalid` receipt.

### 12.3 `records[]`

| member | value |
|---|---|
| `digest`, `file_digest`, `id`, `kind` | container: from the manifest entry. Record target: from the file; `file_digest` if within its limit, the others if R1 and R2 passed |
| `origin`, `stage` | if R1 and R2 passed; `stage` is `null` for a placeholder |
| `verdict`, `error` | §11.5; `error` is a code or `null` |
| `notices` | sorted codes; `[]` unless the verdict is `valid` or `erased` |
| `authentication` | `signed`: well-formed, has signers, and every signature state is `valid`; `container`: well-formed, no signers, in an authenticated container; otherwise `none` |
| `quantum` | `signed`: `hybrid` if any signature is composite, otherwise `hash-based`; `container`: the same rule over the manifest signatures; `none`: `none` |
| `evidence` | `{"bound": B as TS, "quantum"}` with the evidence status (§9.5) of the receipt that gives B; `null` if B is null or the record is not well-formed |
| `signatures` | §12.5; `[]` unless well-formed |
| `refs` | `{"rel","state"}` in array order; `[]` unless well-formed |

`authentication` says who stands behind the bytes, not whether the record is acceptable: a `signed`
record can still be invalid because its grant does not cover it.

### 12.4 `identities[]`

One entry for each distinct pair of identity and root over all entries of `signatures` in the report,
sorted by `identity`, then by `root` with `null` first:

| member | value |
|---|---|
| `identity`, `root` | the pair; `root` is a digest string or `null` |
| `source` | `policy`, `grant` or `null` |
| `error` | the code of §5.6 or `null` |
| `head`, `seq`, `epoch` | of the head, if resolved |
| `pinned` | whether the anchor has a `head` pin that is the head |
| `conflict` | whether a pin removed an alternative; `false` if not resolved |

### 12.5 `signatures[]`

In the order of `signers`: `{"cutoff","error","event","identity","key","key_state","quantum","state"}`.
`event` is `null` for an identity event. `quantum` is the status of the suite. For ordinary records and
manifests, if S1 and S2 passed, `key_state` is `current` or `retired` (§5.8) and `cutoff` is the cutoff of
the key or `null`; otherwise, and for identity events, both are `null`.

### 12.6 Quantum status

| value | meaning |
|---|---|
| `hybrid` | forgery needs a break of both ML-DSA-65 and Ed25519 |
| `hash-based` | forgery needs a break of SLH-DSA with SHA-2 (for `evidence` including every renewal it depends on) |
| `lattice` | forgery needs a break of ML-DSA-65 (timestamps only; for `evidence` including every renewal it depends on) |
| `classical` | a large quantum computer can forge it (timestamps only) |
| `none` | nothing authenticates the object |

The status names the assumption; it is not a verdict and not a strength rating. The order in §9.5 only decides
which assumption is named when evidence rests on several.

## 13. Security considerations

### 13.1 Adversary

The adversary controls every byte of the target and of `--context`, chooses all claimed times, can hold
stolen keys, and in the future may break Ed25519, RSA and ECDSA with a quantum computer or find a
weakness in lattice signatures. Trusted are the local policy file and how it was obtained, the
verifier and its libraries, SHA-2, and, for time only, the anchored TSAs until their cutoffs.

### 13.2 Attacks and answers

| attack | answer |
|---|---|
| removing one component or one signer | one suite value; signers are in the signed content (§4.3) |
| offering a weaker or unknown algorithm | closed suites, refused (§3.1); state only from local policy (§6) |
| moving a signature to another purpose, version, identity or state | message fields (§3.2) |
| stolen control key races the owner | rotations fork, which is never valid; recovery wins and cannot be displaced by rotation (§5.4, §5.6). Until a verifier receives the owner's rotation or recovery it accepts the thief's branch, unless pinned |
| recovery after the identity was ended | a final deactivation conflicts with it; a deactivation by the control key alone is undone (§5.5) |
| stolen agent key ends what the agent delegated | the granter revokes with the `cause` `compromised` (§7.3) |
| stolen recovery key | the thief can take the identity over. If the owner also recovers, the conflict is never valid until the operator pins one branch. If the owner has no copy left, the identity is lost for inputs that contain the thief's event (§5.6). There is no stronger cryptographic answer, because a recovery must not depend on other keys |
| reuse of a used recovery key | new commitments must be new. A second recovery of an old epoch conflicts with the genuine one whatever the policy says; a verifier that is shown only the second one and has no pin accepts it. A head pinned at or after the last recovery defeats both |
| old control key | no effect on closed epochs; in the current epoch a fork, answered by a recovery or a pin |
| backdated revocation that disables the owner's revocation | order comes from the hash chain; only the identity limits its own keys (v1 §9.5 is gone) |
| "stamp now, forge later" | the stamped value covers signatures (§9.2) |
| container receipt used for records outside it | a set covers only file digests it lists (§9.5) |
| backdated claims | claims never decide (§5.8) |
| hiding a recovery, revocation or newer log | cannot be detected offline; pins, `L_OFFLINE_CONTEXT`, `L_IDENTITY_FRESHNESS` |
| forged revocation, or one by a stolen key | only the identity that made the grant or consent revokes, under its accepted log; a declared compromise undoes the thief's revocation (§7.3) |
| hiding the log of a revoker | the revocation has no effect but `N_REVOCATION_IGNORED`; whoever can hide the log can also hide the revocation |
| recovery that supersedes a genuine revocation | `N_REVOCATION_IGNORED`; the owner must sign it again (§5.5) |
| damaged copy of a recovery or revocation in a hostile container | lookups use the copy that verifies (§4.8) |
| erasure claimed by a stranger | `N_ERASE_OTHER_PARTY` (§7.7) |
| very expensive input | limits on size, JSON weight and work (§11.2), tested before parsing or cryptography |
| an archive that two readers unpack differently | the structure and compression rules of §8.2 leave no choice |

### 13.3 What is claimed

- A valid `signed` record was signed by keys that the locally trusted logs, as presented, authorise.
- Unforgeability of the composite needs only one of its components to be unforgeable, and SHA-512 to be
  collision resistant (RFC 10073). Against a quantum adversary it rests on ML-DSA-65 alone.
- Recovery rests on SHA-2 only, independently of lattices and elliptic curves.
- A good evidence bound shows existence before an instant, as far as the TSA is honest.

### 13.4 What is not claimed

- **No strong unforgeability.** The composite does not have SUF-CMA security against quantum
  adversaries: from valid signatures of one message another valid one can be made. Signature bytes,
  and therefore file digests and evidence digests, MUST NOT be used as identifiers of a statement,
  for deduplication or for replay protection. The record digest identifies the statement; §4.8 uses
  the file digest only to choose between copies of one statement.
- **No confidentiality.** Nothing is encrypted. Records, public keys, logs and links between them are
  readable by anyone who has the container.
- **No truth, identity proofing or legal effect.** An anchor says which log is meant, not who a person is.
- **No completeness.** A verifier cannot know what was left out.
- **Timestamps are mostly classical.** Whoever breaks a TSA's RSA or ECDSA key can make backdated
  receipts. Set a `cutoff` in time and renew before it; use more than one TSA. The format accepts receipts
  signed with ML-DSA-65 and with SLH-DSA-SHA2-192s, but this project knows no public authority that issues
  the second kind (Appendix B, item 14).
- **SHA-384 is a common assumption** of digests, key ids and logs. Hash renewal protects complete
  containers that were renewed in time, not later signatures.
- **If SLH-DSA fails**, an identity that never recovered keeps working through rotation but has no
  recovery; its recovery public key was never shown. An identity that has recovered has shown one,
  and a forged second recovery conflicts with the genuine one. It stays usable only for verifiers
  that pin a head at or after its last recovery. Fallback epochs lose their ordinary keys as well.
  If both suites fail, this format gives no protection.
- No library named by this project is claimed to be validated or independently audited here.

### 13.5 Advice to operators and writers

- Keep control and recovery seeds offline and apart from each other and from record keys.
- Exchange inception digests through a channel that does not depend on the keys, and pin heads.
- Distribute a recovery event to every recipient quickly; until then they may trust the old branch.
  Recipients pin the new head after they have confirmed it.
- On suspicion choose `prev` as the last event certainly made by the owner; later own events become
  superseded and records signed under them must be signed again, revocations first (§5.5).
- Timestamp revocations: evidence from before a later cutoff keeps them effective.
- Never put a v2 signature into a v1 `sigs` array: v1 ignores or rejects it.
- v1 keys do not become v2 keys. Migrate by creating an identity, anchoring it out of band, and
  sealing v1 containers after verifying them.

## Appendix A. Worked values

Computed from the constructions above with non-secret dummy inputs.

- key id, composite, 1984 zero octets:
  `mldsa65-ed25519-sha512:249098e1c54f18425c93642307835d9e00f45e71175858dbe372b649aff5959ab150fead3ee19d17c49dee3c2f02d40c`
- key id, SLH-DSA, 48 zero octets:
  `slhdsa-sha2-192s:d3827b8440b33ff382d9e85f275f92d02e2ddcde6596465e989a03f3ae757700a794b94e521bd7809b3c96b3f8e51637`
- `D(record, "{}")`:
  `sha384:1b458936b0e4dcb0024d850702c2f01ed12e928d4201b20ba104e17f1c0b9962507b68c1265645f945a6094643b27753`
- `D(manifest, "{}")`:
  `sha384:828126612d1a0ad9eb6865488b18ef43dc70387135e751098eed68c4740005ecf3aa799ed7ff75b50760a2467d1a7a48`
- `D(file, "{}")`:
  `sha384:92890601b18448cf21c7aface9aaa0efdc9517bc1f88cec00f2d60c83a60980e06247e497c324c3d2cec6918332ff1a1`
- `M` with purpose `record`, identity `weave-id:` and 64 zeros, `event` and `digest` both
  `D(record, "{}")`, the composite key id above: length: 456 octets
- SHA-512 of that `M`:
  `f3834f2f38f3387a3a642cfed1c279ece2082fb18615c3a971a6e54f1ba3627d20e1159d89cc26f3868f7cb0bd55fe2d03d8584eefac4d49b6884084db5b93a7`
- SHA-384 of its `M'` (127 octets, no prefix):
  `db3bfca6403069fe88ebdfdaad93ec6ed7e7d6f18fedc84647c0dbeae5a4de8af9c615cbb6c57a33e1e0fc331a9a39e8`
- evidence digest for `manifest.json` with the two octets `{}` and no signatures:
  `sha384:c1d3b4b630e7fcf040ddc4b91525a804f22907dbdde70a07a7701fdc1cb6504edf7e29656fe55004e14be04f47ffa0e8`

## Appendix B. Decisions and open points

The project owner adopted this version on 2026-12-29 with points 1 to 13 as they are written here, and on
the same day the change that point 14 describes. The tests that points 4, 5, 7 and 14 say were not made are open.

1. SLH-DSA as the ordinary suite of a fallback epoch (§5.5) extends the use named in ADR 0001 D3.
2. Signatures of retired keys count unless the owner declares a cutoff (§5.8). A deactivation must
   declare one for its last keys, but not for keys removed by earlier rotations.
3. `evaluation_time` is a required operator input (§6.1).
4. The cost weights, the work limit and the JSON weight limit (§11.2) are choices, not results. Measured on
   one loaded development machine: 1,000 composite signatures took 10.7 s in the Python verifier and 0.4 s in
   the Rust verifier, 400 SLH-DSA signatures (4,000 units) 11.1 s and 0.3 s. The times at the limit in §11.2
   are extrapolated from these and were not run.
5. Interoperability of `ml-dsa-65` receipts has not been tested with any public TSA.
6. A new identity cannot start in a fallback epoch; if the composite suite has failed, only identities
   created earlier can continue (§5.3).
7. The Ed25519 component is stricter than RFC 10073. The example signature of the RFC passes in both
   verifiers' profile (`vectors-v2/external/`); that every conforming signer passes is an argument from
   how honest signatures are made, not a test result.
8. The v1 `owner` of automated keys has no successor (§1.5). For programs and devices nothing in the
   format names the responsible party.
9. Only the identity that gave a consent can withdraw it (§7.6). If that identity is lost or deactivated,
   the format has no withdrawal; the exporter must then act outside it.
10. A recovery with the reason `key-compromise` could leave
    `history_cutoff` null and `cutoffs` empty; a record signed afterwards with the compromised key was then `valid`
    with the notice `N_KEY_RETIRED`. Now such a recovery must state a cutoff for every record and manifest key
    of `prev`, or a `history_cutoff` (§5.4, §5.5). It does not stop an owner from writing a date without
    effect. Point 2 stays open for keys removed by ordinary rotations.
11. A thief of an agent's key could end what the agent had
    delegated, claiming any time, and the granter had no answer. Now a grant revocation has the member `cause`,
    and `compromised` ends the effect of the agent's revocations that have no earlier evidence (§7.1, §7.3).
    `revoke.at` stays a claim of the party that may end the grant anyway. Revocations signed with a suite past
    its cutoff still count; the answer to a broken suite is a `history_cutoff` (§5.5).
12. Any anchored `human` or `organization` could withdraw a
    consent whose record is not in the context. Such a record is still unverifiable, because the withdrawal
    may be genuine, but with the code `E_CONSENT_UNDECIDED` (§7.6). An alternative is to ignore the withdrawal
    with a notice; it would let an exporter hide a genuine one by leaving the consent out.
13. A deactivation could be undone by a recovery that forks from
    before it, and nothing asked for the destruction of the recovery key. Now there is a final deactivation,
    signed with the recovery key (§5.5). With a copy of that key a conflict can still be made; only a pin or the
    destruction of the key prevents it.
14. When the composite suite has failed because ML-DSA is broken, `ml-dsa-65` receipts fail with it, and RSA
    and ECDSA are the algorithms that a quantum computer breaks. New evidence, which a fallback epoch and
    renewals need (§5.5, §9.4), then had no signer algorithm that rests on hash functions alone. Now
    `slh-dsa-sha2-192s` is permitted for TSA signers (§9.4) and has the status `hash-based`. **This gives the
    format the possibility, not the service**: no public authority offers such receipts as far as this
    project knows, and an owner's own authority is no independent witness. Until there is one, new evidence
    after such a failure rests on RSA or ECDSA. The receipts were tested only with test authorities of this
    project. Every listed receipt now counts 10 units of work (§11.2), because its signer algorithm is not
    known before it is read.

Points 10 to 14 were found by reviews by AI on 2026-12-28 and are implemented in both verifiers with test
cases.
