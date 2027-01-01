<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Code registry for weave-record/2

> **Status: version 2.0, adopted on 2026-12-29.** Section and step numbers refer to
> `spec/weave-record-2.md`. This registry is separate from `archive/v1/spec/error-codes.md`, the
> closed registry of the retired `weave-record/1`. Some names occur in both; only the meaning given here applies
> to version 2.

The registry is closed. A verifier MUST NOT report a code, notice or limitation that is not listed,
and MUST NOT use a code for another condition. Every code has exactly one verdict.

## 1. Precedence

1. A usage or I/O error of an operator input ends the run with exit code 2 and no report. It has no code.
2. A container that fails the gate (§11.3, G1–G8) has exactly one container error, the first
   violation, and no record entries.
3. After the gate all container conditions are evaluated; `container.errors` has every code found once.
   The manifest signatures contribute at most one code.
4. A record has at most one error: the first failing step of §11.4. Where a step covers several
   signatures, the first invalid outcome in array order wins over any unverifiable one.
5. The error of one entry of `signatures` depends on that entry only (§11.5).
6. The verdict of a container is the worst of its errors and records: `invalid`, then `unverifiable`,
   then `valid`.

In the tables, "inv" is `invalid` and "unv" is `unverifiable`.

## 2. Errors

### 2.1 JSON (R1, G2, G4)

As in v1 §1.9.

| code | verdict | condition |
|---|---|---|
| `E_JSON_SIZE` | inv | the input is above its size limit, or nested deeper than 32 |
| `E_JSON_INVALID` | inv | not UTF-8, a byte order mark, a syntax error, or the top-level value is not an object |
| `E_JSON_DUPLICATE_KEY` | inv | a member name occurs twice in one object |
| `E_JSON_NUMBER_NOT_INTEGER` | inv | a number with a fraction or exponent |
| `E_JSON_NUMBER_RANGE` | inv | an integer outside ±(2^53−1) |
| `E_JSON_LONE_SURROGATE` | inv | an escape of an unpaired surrogate |
| `E_JSON_NOT_CANONICAL` | inv | `-0`, or bytes that are not the canonical file form |

### 2.2 Envelope (R2–R4)

| code | verdict | condition |
|---|---|---|
| `E_ENV_FORMAT` | inv | `format` of a record is absent or not `weave-record/2`; tested before all other members |
| `E_ENV_MISSING_FIELD` | inv | a required top-level member is absent |
| `E_ENV_UNKNOWN_FIELD` | inv | an unlisted top-level member is present |
| `E_ENV_KIND_SYNTAX` | inv | `kind` breaks v1 §7.1 |
| `E_ENV_ORIGIN` | inv | defect in `origin` |
| `E_ENV_ID` | inv | defect in `id` |
| `E_ENV_STAGE` | inv | `stage` is not in the vocabulary, or a registered kind is not `accepted` |
| `E_ENV_ACTOR` | inv | any defect in `actor`, `actor.grant` included |
| `E_ENV_TIME` | inv | `recorded_at` or `occurred_at` is not a TS |
| `E_ENV_REFS` | inv | any defect in the shape of `refs`, or `refs` in a `weave.identity` record |
| `E_ENV_LABELS` | inv | any defect in the shape of `labels`, `consent` on a registered kind, or `labels` in a `weave.identity` record |
| `E_ENV_SALT` | inv | `salt` is malformed, or absent although the sensitivity requires it |
| `E_ENV_BODY` | inv | `body` is not an object |
| `E_ENV_SIGNERS` | inv | `signers` breaks the shape rules of §4.3, or a revocation has not exactly one signer (R4) |
| `E_ENV_SIGS` | inv | `sigs` is not an array of closed `{key, value}` objects with string values |

### 2.3 Suites, keys and signatures (R3–R6, R10, I3, G3, G4, manifest)

| code | verdict | condition |
|---|---|---|
| `E_SUITE_UNKNOWN` | inv | a well-formed key id names a suite that is not registered |
| `E_SIG_REQUIRED` | inv | an `accepted` record has no signers |
| `E_SIG_MISMATCH` | inv | the signatures do not correspond one to one, in order, to the signers |
| `E_SIG_VALUE` | inv | a signature value is not strict base64url of the exact length of its suite |
| `E_KEY_ID` | inv | a public key is malformed or does not give its key id |
| `E_KEY_UNKNOWN` | unv | the identity event cited by a signer is not in the context |
| `E_SIGNER_KEY` | inv | the cited event is not of the named identity, or does not list the key for this purpose |
| `E_SIG_MLDSA` | inv | the ML-DSA-65 component of a composite signature does not verify |
| `E_SIG_ED25519` | inv | the Ed25519 component of a composite signature does not verify under the strict profile |
| `E_SIG_SLHDSA` | inv | an SLH-DSA signature does not verify |
| `E_SIG_ABSENT` | unv | a normal record without signers is not listed in an authenticated target container; never used for a placeholder |
| `E_SUITE_PROHIBITED` | unv | the policy prohibits the suite |
| `E_SUITE_CUTOFF` | unv | the suite cutoff has passed and there is no evidence from before it |
| `E_KEY_CUTOFF` | unv | a cutoff declared by the identity has passed and there is no evidence from before it |
| `E_KEY_EXPIRED` | unv | `valid_until` of the key has passed and there is no evidence from before it |

### 2.4 Identities (R4, R8, I1–I5, manifest)

| code | verdict | condition |
|---|---|---|
| `E_IDENTITY_EVENT` | inv | an event breaks a rule that needs no other event (§5.3 item 3) |
| `E_IDENTITY_SUCCESSION` | inv | an event breaks a rule relative to its predecessor or ancestors (§5.4) |
| `E_IDENTITY_AUTH` | inv | the signers of an event are not exactly the required set |
| `E_IDENTITY_UNTRUSTED` | unv | neither an anchor nor a grant gives a root for the identity (§5.6) |
| `E_IDENTITY_LOG` | unv | the root event, an ancestor or the connection of an event to the root is missing |
| `E_IDENTITY_PIN` | unv | the pinned head is not in the log |
| `E_IDENTITY_FORK` | unv | competing events are not decided, or the log contradicts the pinned head |
| `E_IDENTITY_POLICY` | unv | an unsettled event is authorised by a suite that the policy does not accept |
| `E_IDENTITY_SUPERSEDED` | inv | the event cited by a signer of a record or manifest is on a superseded branch of a resolved log |

### 2.5 Kinds, dependencies and authorisation (R4, R7, R9, R11, R12)

| code | verdict | condition |
|---|---|---|
| `E_KIND_UNREGISTERED` | inv | a kind in the `weave.` namespace that this specification does not register |
| `E_KIND_BODY_SCHEMA` | inv | the body of a registered kind, or a placeholder, breaks its table |
| `E_ACTOR_CLASS` | inv | the class of a signer does not fit `actor.type` |
| `E_DEP_MISSING` | unv | the target of a dependency is not in the context |
| `E_DEP_MISMATCH` | inv | the target found by digest contradicts the origin, id, kind or action of the reference |
| `E_DEP_NOT_VALID` | unv | the target of a dependency does not have the verdict `valid` |
| `E_GRANT_ISSUER` | inv | a `weave.grant` record by a program or device |
| `E_GRANT_GRANTEE` | inv | the authorising grant names another grantee, or another inception than the policy anchor of the grantee |
| `E_GRANT_SCOPE` | inv | the authorising grant does not contain the kind or a needed action |
| `E_GRANT_EXCEEDS` | inv | a delegated grant is not within its parent, or the parent has no depth left |
| `E_GRANT_PRINCIPAL` | inv | `on_behalf_of` is not the granter of the root grant |
| `E_GRANT_REVOKED` | unv | a revocation that counts (§7.3) ended a grant of the chain and there is no evidence from before that instant |
| `E_GRANT_EXPIRED` | unv | a grant of the chain has expired and there is no evidence from before that instant |
| `E_GRANT_REVOKER` | inv | a revocation is not by the granter as the same type of actor, or an agent's one cites another authorising grant |
| `E_CONSENT_ACTOR` | inv | a consent record by an actor that is not human or organization |
| `E_CONSENT_REVOKER` | inv | a consent revocation is not by the identity that gave the consent |
| `E_CONSENT_VALIDITY` | inv | `valid_from` is later than `valid_until` |
| `E_CONSENT_REVOKED` | unv | a revocation that counts (§7.6) ended the cited consent and there is no evidence from before that instant |
| `E_CONSENT_UNDECIDED` | unv | the cited consent is not in the context and a revocation that counts (§7.6) names it, so that nobody can say whether the giver of the consent signed it; there is no evidence from before that instant |
| `E_LABEL_DOWNGRADE` | inv | a derived record has a lower or absent sensitivity than its source |
| `E_ERASE_BASIS` | inv | an erasure by a program or device has no `basis` |
| `E_ERASE_MISMATCH` | inv | the erasure record of a placeholder names another origin, id or digest |
| `E_SEAL_MISMATCH` | inv | the sealed blob of a seal in the target container is not listed, or its size or bytes do not match the seal |

### 2.6 Target limits (R5, G8)

| code | verdict | condition |
|---|---|---|
| `E_WORK_LIMIT` | inv | the verification work is above the limit |
| `E_DIGEST_CUTOFF` | unv | the digest cutoff has passed; for a container: and there is no `sha512` evidence from before it |

### 2.7 Containers

| code | verdict | condition |
|---|---|---|
| `E_CONTAINER_ZIP` | inv | the archive breaks a structural zip rule or a member cannot be read |
| `E_CONTAINER_SIZE` | inv | a container limit on file count, bytes or JSON weight is exceeded |
| `E_CONTAINER_ENTRY` | inv | a file outside the layout, an unsafe or duplicate name, a link or a special file |
| `E_MANIFEST_MISSING` | inv | there is no `manifest.json` |
| `E_MANIFEST_FORMAT` | inv | `format` of the manifest is absent or not `weave-record/2` |
| `E_MANIFEST_SCHEMA` | inv | any other defect in the shape of the manifest |
| `E_MANIFEST_SIGNER` | inv | the publisher identity is not among the manifest signers |
| `E_ATTESTATION_MISSING` | inv | there is no `signatures/manifest.sig.json` |
| `E_ATTESTATION_SCHEMA` | inv | a defect in the shape of the attestation file |
| `E_MANIFEST_DIGEST` | inv | the attestation file names another manifest digest |
| `E_RECORD_MISSING` | inv | a listed record file does not exist |
| `E_RECORD_FILE` | inv | a record file does not have its listed file digest |
| `E_RECORD_EXTRA` | inv | a file in `records/` is not listed |
| `E_RECORD_ENTRY` | inv | record error (R5): record digest, id or kind differ from the manifest entry |
| `E_BLOB` | inv | a listed blob is missing or differs in size or digest, or a blob is not listed |
| `E_PREVIOUS_UNEXPECTED` | inv | `previous/manifest.json` exists although `previous_manifest` is null |
| `E_PREVIOUS_MISSING` | inv | `previous/manifest.json` is missing |
| `E_PREVIOUS_LINK` | inv | the previous manifest is malformed or does not fit the link (§8.5) |
| `E_LABEL_LOCAL_ONLY` | inv | a well-formed record of the container is labelled `local-only` |
| `E_ERASE_PLACEHOLDER` | inv | a valid erasure record has no matching well-formed placeholder in the container |
| `E_ERASE_CONTRADICTION` | inv | the manifest lists the digest of a well-formed placeholder's erased record, or two such placeholders name one digest |

### 2.8 Evidence

| code | verdict | condition |
|---|---|---|
| `E_EVIDENCE_SET` | inv | a carried evidence set is malformed, or the numbering has a gap or exceeds 64 |
| `E_TS_FILE` | inv | a listed receipt is missing, too large or has another digest, or a receipt is not listed |
| `E_TS_SCHEMA` | inv | a receipt is not strict DER of the required structure, or its `genTime` or `accuracy` is not a permitted value (T1, T8, T9) |
| `E_TS_IMPRINT` | inv | the hash algorithm, its parameters or the value of the message imprint is not the expected one |
| `E_TS_ALGORITHM` | inv | the signer's algorithms or key are not a row of the table in §9.4 |
| `E_TS_CMS` | inv | signer certificate, signed attributes or CMS signature are missing or wrong |
| `E_TS_CERT` | inv | extended key usage, key usage or validity period of the signer certificate is wrong |
| `E_TIME_STALE` | unv | a trusted receipt is later than `evaluation_time` |

## 3. Notices

A notice never changes a verdict. Record notices are reported only for records with the verdict
`valid` or `erased`. Container notices are reported whenever the gate passed.

| notice | on | condition |
|---|---|---|
| `N_KEY_RETIRED` | record, container | a signature (container: of the manifest) has `key_state` `retired` |
| `N_SUITE_DEPRECATED` | record, container | the suite of a signature (container: of the manifest) is `deprecated` in the policy; for an identity event only the authorising signature counts |
| `N_KIND_OPAQUE` | record | the kind is not registered |
| `N_NO_HUMAN_SIGNATURE` | record | the stage is `accepted`, the kind is not `weave.identity`, and no signer has the class `human` |
| `N_EVENT_SUPERSEDED` | record | a `weave.identity` record is not on the path of its resolved log |
| `N_REVOCATION_IGNORED` | record | the context has a revocation of a grant of the record's authorising chain, or of its cited consent, that satisfies the revoker rule but does not count (§7.3, §7.6) |
| `N_ERASE_OTHER_PARTY` | record | a placeholder whose attestation is not by, or on behalf of, its `origin.instance` |
| `N_CONTAINER_ONLY` | record | `authentication` is `container` and the record is not a placeholder |
| `N_CONSENT_UNRESOLVED` | record | the target of `labels.consent` is not in the context |
| `N_LABEL_UNCHECKED` | record | the source of a derivation reference is not a well-formed normal record of the context |
| `N_TIME_CLAIM` | record | the evidence bound is not null and `recorded_at` is not before it: the claimed time is contradicted |
| `N_SEAL_DETACHED` | record | a `weave.seal` record whose sealed bytes were not checked |
| `N_IDEMPOTENCY_DUPLICATE` | container | two well-formed records of the container have the same `origin` and the same `actor.idempotency_key` |
| `N_PREVIOUS_V1` | container | `previous_manifest.format` is `weave-record/1` |

## 4. Limitations

Each is reported if and only if its condition holds. If the gate failed or the record of a record
target is not well-formed, only `L_OFFLINE_CONTEXT` is reported.

| limitation | condition |
|---|---|
| `L_OFFLINE_CONTEXT` | always: missing events, revocations and records cannot be detected |
| `L_IDENTITY_FRESHNESS` | an entry of `identities` has `error` `null` and `pinned` `false` |
| `L_IDENTITY_CONFLICT` | an entry of `identities` has `conflict` `true` |
| `L_RETIRED_KEY` | a signature anywhere in the report has `key_state` `retired`: it could have been made after the key was retired |
| `L_REVOCATION_IGNORED` | a record has the notice `N_REVOCATION_IGNORED` |
| `L_CONTAINER_ONLY` | a record has the notice `N_CONTAINER_ONLY` |
| `L_TS_CLASSICAL` | a receipt has the state `good` and the quantum status `classical` |
| `L_TS_NO_EVIDENCE` | a receipt has the state `unusable` or `expired` |
| `L_PREVIOUS_UNVERIFIED` | `previous_manifest` is not null |
| `L_LABELS_ARE_CLAIMS` | a well-formed record of the target has `labels` |
| `L_LABEL_UNCHECKED` | a record has the notice `N_LABEL_UNCHECKED` |
| `L_KIND_OPAQUE` | a record has the notice `N_KIND_OPAQUE` |
| `L_SEAL_ONLY_BYTES` | a well-formed `weave.seal` record is in the target: the v1 container was not verified |
