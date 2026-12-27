<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# DRAFT, not published: a version 1 timestamp does not prove when a signature was made

| | |
|---|---|
| Identifier | S-01 (advisory number: to be assigned) |
| Status | **draft for the founder; not reviewed, not published** |
| Affected | `weave-record/1` version 1.0, section 9.4 (compromise rescue); both verifiers, every release up to 1.0.2 |
| Not affected | any verification in which no signing key has a valid `key-compromise` revocation; the draft `weave-record/2` |
| Kind | design of the format, not an implementation error: both verifiers follow the specification |
| Severity | our rating: high. No CVSS score was calculated. [to decide] |
| Found | 2026-12-27, in an internal audit made by AI agents; no report from outside, no known use |

## Summary

When a key is revoked with the reason `key-compromise`, version 1 still accepts a signature by that key if a
trusted timestamp receipt is older than the compromise (section 9.4, "rescued"). The receipt covers the manifest
digest. The manifest names each record by a digest that leaves out the record's signatures, and the receipt does
not cover the manifest signature either. So the receipt proves that the **content** existed before the
compromise. It does not prove that the **signature** did.

A person who holds the compromised key can therefore sign, after the compromise, content that was timestamped
before it, and both verifiers report `valid`.

## What an attacker needs

1. The exact record content, naming the victim's key as its actor, listed in a manifest that a trusted timestamp
   authority stamped before the effective time of the revocation. The attacker can prepare this without the key.
2. The victim's private key, at any later time.
3. A verification in which the revocation is known and the receipt is trusted.

What the attacker gains: a record that the victim never signed is reported as signed by the victim's key before
the compromise. What the attacker cannot do: change content after the receipt, or use a receipt for content it
does not list.

**Second case, keyset records.** The receipt of a container also rescues signatures on records of the keyset
(`--keys`), which the receipt does not cover at all (section 9.4, S5-FIX1/X). There the content need not exist
before the compromise: the holder of the stolen key can make a new record at any time, for example a key
declaration that names the victim as the owner of another key, and records signed by that other key are then
`valid`. The keyset is chosen by the person who verifies, so the attacker must get the record into that keyset.

## Demonstration

With the public test keys of this repository, on 2026-12-27, release 1.0.2: in the vector
`key-lifecycle/compromise-rescued-by-timestamp` the signature of the compromised key on
`record-before-compromise` was replaced by a different valid signature made on that day. Manifest and receipt were
not touched. The Python and the Rust verifier both report `valid`, exit code 0; the
verdicts and notices are the same as for the untouched vector, and no notice or limitation in them names the rescue.

Keyset case, 2026-12-28, same releases: in the vector `key-lifecycle/receipt-rescues-keyset-owner-cosignature`
the container says that the key `human-1` is compromised from 2026-12-01, and its receipt is from 2026-11-01. The
keyset declaration of `program-1` was replaced by a new declaration with another identifier and the time
2026-12-28, signed on that day with the keys `human-1` and `program-1`. The container was not touched. Both
verifiers report the container and the note signed by `program-1` as `valid`, exit code 0. Controls, the same in
both verifiers: without any declaration of `program-1`, with the new declaration but without the signature of
`human-1`, and with the new declaration but without trust in the receipt, the note is `unverifiable`
(`E_KEY_UNKNOWN`).

## What to do now

- Read a version 1 receipt as "this content existed at that time", never as "this signature existed at that
  time".
- If one of your keys was compromised: do not rely on a `valid` verdict for records of that key which you did not
  hold, with their signatures, before the compromise. Compare such records byte for byte with a copy from before
  it.
- Take keyset records only from sources you trust, and after a compromise do not add records signed by the
  compromised key to a keyset.
- When you publish a container, keep a timestamp receipt over the SHA-256 of the complete container file, outside
  the container. That receipt covers the signatures. The version 1 verifiers do not read it; it is evidence for a
  dispute.
- Revoke a compromised key as soon as you know. This problem does not make revocation weaker; it limits what a
  receipt can prove afterwards.

## Fix

Version 1.0 is frozen and its verdicts do not change. [to decide: see the mitigation plan.] The draft
`weave-record/2` stamps a value that covers the signatures (section 9.2) and can seal an existing version 1
container (section 10); three of its test cases try this attack and none is accepted. It is a draft and must not
be used for real records yet.

## Limits of this advisory

The audit and its checks were made by AI agents; nobody outside the project has confirmed the finding or the
rating.

## Contact

support@inceptless.com
