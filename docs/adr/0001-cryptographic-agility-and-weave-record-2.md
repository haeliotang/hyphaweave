<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# ADR 0001: cryptographic agility and `weave-record/2`

| Field | Value |
| --- | --- |
| Status | **Adopted** by the founder on 2026-12-29, together with the retirement of version 1; release 2.0.0 is pending |
| Date | 2026-12-26; status and D1 updated 2026-12-29 |
| Scope | This repository: specification, schemas, vectors, the two verifiers, tools, CI. No other repository. |

## Permanent constraints

1. No single cryptographic algorithm is an irreplaceable foundation of the architecture.
2. A user's ownership of data and logical identity are never permanently bound to one algorithm.
3. Replacing an algorithm does not change business semantics or data ownership.
4. Security policy is explicit, verifiable and versioned.
5. Availability is never kept by a silent downgrade.
6. Published standards and mature implementations come first.
7. No cryptographic primitive or combiner is invented here.
8. A security claim never exceeds its evidence.
9. Limits of external dependencies are stated, never presented as internal capability.
10. A shared cryptography library may be adopted later if it leaves the semantics of the format unchanged; none is required now.

## Context

When this was written, `weave-record/1` 1.0 was frozen, and its §0.3 promised that a verifier never
stops verifying it. The decision of 2026-12-29 ended that promise: it had no outside users, and three weaknesses of its
design could not be repaired without refusing honest records. It cannot be
migrated in place: it ignores signatures of unknown algorithms, caps their values at 2,048
bytes (ML-DSA-65 needs 3,309), names keys by a 128-bit truncated hash, equates an actor with a
key, authorises succession by the old key alone, and its timestamps do not cover signatures.

## Decisions

- **D1 New format version.** Post-quantum protection is `weave-record/2`. The text, vectors and
  verdicts of version 1 do not change, and none of its acceptance evidence carries over. Since
  2026-12-29 version 2 is the only format, and the verifiers refuse version 1.
- **D2 Closed suites.** A signature names a suite of a closed registry. An unknown suite is never
  ignored and never yields `valid`. A local, trusted policy gives every suite a state (approved,
  deprecated, prohibited); a file can never choose its own policy.
- **D3 Signatures.** Ordinary signatures: the composite `id-MLDSA65-Ed25519-SHA512` of RFC 10073,
  with fresh component keys. Recovery: pure SLH-DSA-SHA2-192s (FIPS 205), a hash-based assumption
  independent of lattices and curves. FN-DSA, the SP 800-230 parameter sets and stateful hash
  signatures are not used.
- **D4 Digests.** SHA-384, never truncated, including key ids.
- **D5 Logical identity.** An identity is a random 256-bit identifier, derived from no key. Its
  state is a hash-linked log of events. Trust in it comes only from a local anchor.
- **D6 Two independent ways forward.** Normal rotation is authorised by the current keys. Recovery
  is authorised by a recovery key committed to by hash in an earlier event, takes precedence over
  a competing rotation, and needs no signature by a key or suite that has failed. Competing
  rotations without a recovery are a fork and never `valid`.
- **D7 No stripping.** A record states its required signers inside the signed content, and its
  signatures must match them exactly.
- **D8 Timestamps cover signatures.** The timestamped value binds the manifest, the complete record
  bytes with their signatures, and the manifest signatures.
- **D9 Version 1 evidence.** A version 2 record can seal the exact bytes of a version 1 container.
  A seal proves the state at sealing time; it does not repair a signature already forged by then.
- **D10 Not applicable.** The repository has no key establishment, transport, encryption or password
  storage, so none is added. Keys, key files and signing belong to the writer library.

## Consequences

Records grow by about 4.5 kB per ordinary signature. Timestamp authorities remain an external,
mostly classical boundary. Writers and all downstream projects must migrate separately.
