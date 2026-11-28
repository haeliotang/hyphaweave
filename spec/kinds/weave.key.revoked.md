<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# `weave.key.revoked` — announce key revocation

**Kind:** `weave.key.revoked` · **Stage:** `accepted` only · **Per-record signature:** REQUIRED
· **Decision tags:** [E5] [D3] · **Normative parent:** `spec/weave-record-1.md` §9.3 and
§9.4. Every normative rule below is `decided (Inceptless decision 2026-11-10 #34; S2/Q11/
Q20)` where it implements those rulings.

## Purpose

Announces that a key must no longer be trusted, and why. The reason is load-bearing:

- `key-compromise` is **retroactive without relying on claimed time**: any signature by the
  compromised key is valid only when a verified, trusted RFC 3161 timestamp proves the
  signed manifest existed strictly before the revocation's effective time
  (`genTime + accuracy < T`; equality does not rescue). A thief cannot backdate
  `recorded_at` to evade the revocation; without any timestamp evidence the signature is
  invalid, and with only untrusted receipts it is unverifiable.
- `retired` (and `other`, treated as retired) applies only to signatures claimed after the
  effective time.

## Envelope requirements

- `kind` is exactly `weave.key.revoked`; `stage` **MUST** be `accepted`
  (`E_ENV_STAGE`).
- `sigs` **MUST** be present. The key-lifecycle exception of parent specification §4.2
  applies (the four agent-only envelope members are not required).
- Signer requirements:
  - `reason == "key-compromise"`: at least one valid signature by a key declared `human`
    or `organization` (`E_KEY_REVOKE_SIGNER`). The compromised key itself need not and
    normally cannot safely sign.
  - `reason == "retired"` or `"other"`: at least one valid signature by the revoked key
    itself, or by a key declared `human` or `organization` (`E_KEY_REVOKE_SIGNER`).
- For this kind the signer rules above are authoritative for counter-signatures (parent
  specification §5.1, Q30).
- When a signer is declared `human` or `organization` only by a declaration whose validity
  parent specification §5.3 leaves undecided, the revocation is `unverifiable` with
  `E_DEPENDENCY_UNDECIDED` instead of `E_KEY_REVOKE_SIGNER`, and possibly valid on the
  §9.5 ladder [S6/X2] decided by principle (Inceptless decision 2026-11-28 #1 ②).

## Body

| member | required | type | rule |
|---|---|---|---|
| `effective_at` | yes | TS | claimed instant from which the revocation applies |
| `key` | yes | key id | the revoked key id |
| `reason` | yes | string | one of `key-compromise`, `retired`, `other` |
| `note` | no | string | free-form note (not interpreted) |

## Semantic rules

1. **Effective time.** `effective_at` **MUST** be less than or equal to `recorded_at`
   (`E_KEY_REVOKE_EFFECTIVE`, invalid) [E5]. When several valid revocations of one key exist
   in the verification context (keyset records included), their effect is order-independent
   and the `retired`/`other` family and the `key-compromise` family are evaluated
   **independently** (T2): a `retired`/`other` revocation whose `effective_at` is at or
   before the signature's claimed `recorded_at` makes it invalid `E_KEY_REVOKED`, and that
   outcome cannot be rescued by timestamps; the compromise family uses the earliest `T`
   among the valid compromise revocations. When the retired/other family applies, its
   invalid result is the record's outcome even if a compromise revocation also exists
   [S2] decided (Inceptless decision 2026-11-11 #5; T2; 2026-11-11 #2; S2).
2. **Retired / other.** A signature by the revoked key whose claimed `recorded_at` is at or
   after `effective_at` is invalid (`E_KEY_REVOKED`); a signature claimed earlier is
   unaffected. The boundary belongs to revocation (equality counts as revoked) [Q11][M-2]
   decided (Inceptless decision 2026-11-10 #34; Q11).
3. **Compromise (S2/R3/R4).** After a `key-compromise` revocation with effective time `T`,
   a signature by the revoked key has exactly three outcomes (parent specification §9.4):
   - **rescued (valid)** only when a verified, trusted receipt of the manifest that contains
     the signature satisfies `genTime + accuracy < T` (strict; µs precision; absent
     `accuracy` = 0; equality does not rescue);
   - **unverifiable** (`E_TS_UNTRUSTED`) when timestamp receipts are present but none is
     verified and trusted (for example no matching `--tsa-trust` anchor);
   - **invalid** (`E_KEY_COMPROMISED`) when there is no timestamp evidence at all (single
     record target, no listed receipts, or a claimed level below L2), or when trusted
     receipt evidence exists but none of it satisfies `genTime + accuracy < T` (all of it
     places the signature at `T` or later).
   The claimed `recorded_at` is **not** evidence: it is attacker-controlled. For a manifest
   signature the same test uses the manifest's timestamp chain [S2][R3][R4] decided
   (Inceptless decision 2026-11-10 #42; R3/R4).
4. **Validity and self-evidencing.** A revocation record takes effect only if it is itself
   valid. A revocation signed by a key that was already revoked — by a valid revocation
   ordered before it by ascending `(recorded_at, record digest)` — is invalid (the §9.4
   outcome, normally `E_KEY_REVOKED`) and revokes nothing, though it still appears as an
   invalid record. **Self-revocation is exempt, but only from its own effect:** a key
   revoking itself is not invalidated by its own revocation, while prior valid revocations
   of that key still apply — a key already revoked by an earlier-ordered valid revocation
   cannot emit a new valid self-revocation, and such a record is invalid and revokes
   nothing. Mutual revocations resolve deterministically: the earlier
   `(recorded_at, record digest)` record is valid, the later one is invalid (parent
   specification §9.5, T9/U3).
5. **Revocation is a claim.** `effective_at` is a claim by the revoker; H0 does not
   establish when a compromise actually happened beyond the timestamp rule of rule 3.

## Error codes

| code | verdict | condition |
|---|---|---|
| `E_ENV_STAGE` | invalid | stage is not `accepted` |
| `E_KEY_REVOKE_EFFECTIVE` | invalid | `effective_at > recorded_at` |
| `E_KEY_REVOKE_SIGNER` | invalid | no signature by an allowed signer (per reason) |
| `E_SIG_REQUIRED` | invalid | `sigs` is absent or an empty array |
| `E_KIND_BODY_SCHEMA` | invalid | body shape, reason vocabulary or code grammar violation |
| `E_KEY_REVOKED` | invalid | a retired-key signature at or after `effective_at` |
| `E_KEY_COMPROMISED` | invalid | a compromised-key signature with no timestamp evidence at all |
| `E_TS_UNTRUSTED` | unverifiable | receipts present but none is verified and trusted (cannot rescue the signature) |
| `E_DEPENDENCY_UNDECIDED` | unverifiable | the signer rule passes only if an undecided human/organization declaration of a signer is valid (S6/X2) |
| `E_KEY_UNKNOWN` | unverifiable | a signer's key is not available in context, or a signature passes the certainly valid revocations and fails with the possibly valid ones of the §9.5 ladder (S6/X2) |
| `N_KEY_TOFU`, `N_KEY_UNDECLARED` | notice | trust-on-first-use reporting |

## Canonical JSON example

The root human key retires the rotated-out `key-old`; verified as a standalone record with
`--keys vectors/keys/keyset`:

<!-- spec-example: standalone-record -->
```json
{"actor":{"key":"ed25519:333f90d1d9dfb653b78df977b9b13ff2","type":"human"},"body":{"effective_at":"2026-11-03T12:00:00.000Z","key":"ed25519:f6a2edbfb48098da6eb9018c5ee78673","note":"example: old key retired after rotation","reason":"retired"},"format":"weave-record/1","id":"key-revoked-key-old","kind":"weave.key.revoked","origin":{"instance":"ed25519:333f90d1d9dfb653b78df977b9b13ff2","project":"example"},"recorded_at":"2026-11-04T00:00:00.000Z","sigs":[{"alg":"ed25519","key":"ed25519:333f90d1d9dfb653b78df977b9b13ff2","value":"4VbqPHcUa2BNOVXCFvVbVF8ifOm4vNbCvo9uQr9NkhGfSLrPASUbr-lJ0bAbM4-su61s1BxyWtXjU0jKM5w0Cg"}],"stage":"accepted"}
```

## Why this kind exists

Keys get lost, stolen, retired or compromised; the format must let any holder of the
container learn this offline. Publishing revocation as a signed record keeps trust local and
CA-free, and the S2 rule — timestamp-only evidence for compromises — is the only treatment
that cannot be defeated by backdating a claimed time [E5][S2] decided (Inceptless decision
2026-11-10 #34; S2).
