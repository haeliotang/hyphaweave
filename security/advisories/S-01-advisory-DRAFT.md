<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Not yet published: a version 1 timestamp does not prove when a signature was made

| | |
|---|---|
| Identifier | S-01 (advisory number: to be assigned at publication) |
| Status | text and rating decided by the founder on 2026-12-28; **not published**; to be published with release 1.1.0, together with S-19 and S-20 |
| Affected | `weave-record/1` version 1.0, section 9.4 (compromise rescue); both verifiers, every release up to 1.0.2 |
| Not affected | any verification in which no key has a valid `key-compromise` revocation; the draft `weave-record/2` |
| Kind | design of the format, not an implementation error: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated) |
| Found | 2026-12-27, in an internal audit made by AI agents. No report from outside, no known use; when this was written, no project had a key with a `key-compromise` revocation |
| Mitigation | release 1.1.0, whose default is version 1.1 of the specification text |

## Summary

When a key is revoked with the reason `key-compromise`, version 1 still accepts a signature by that key if a
trusted timestamp receipt is older than the compromise (section 9.4, "rescued"). The receipt covers the manifest
digest (section 12.2, check 4). The manifest names each record by a digest that leaves out the record's
signatures (section 2.2), and the receipt does not cover the manifest signature either. So the receipt proves that
the **content** existed before the compromise. It does not prove that any **signature** did.

A person who gets the key later can therefore sign content that was timestamped before the compromise, and both
verifiers report `valid`.

## What an attacker needs

1. Content that names the victim's key as its actor, listed in a manifest that a timestamp authority trusted by
   the verifying party stamped before the effective time of the revocation. No key is needed for this step: the
   attacker writes the content, has it stamped, and waits.
2. The victim's private key, at any later time. With it the attacker signs the records and, if the manifest
   names the victim too, the manifest.
3. A verification in which the revocation is known and the receipt is trusted.

What the attacker gains: records the victim never signed are reported as signed by the victim's key before the
compromise. This includes key declarations that name the victim as owner, rotations and grants, and so records
signed by other keys that rest on them. What the attacker cannot do: change content after the receipt, use a
receipt whose time is at or after the compromise, or use a receipt for content it does not list.

Two related cases:

- **Keyset records.** The receipt of a container also rescues signatures on records of the keyset (`--keys`),
  which the receipt does not cover at all (section 9.4, S5-FIX1/X). A keyset record signed with the stolen key at
  any time is rescued when the container under verification has a receipt older than the compromise. The keyset
  is chosen by the verifying party, and whoever can write to it can do more harm without any stolen key, so
  this case adds little on its own.
- **Previous container.** The signature of a compromised key on the manifest of a `--previous` container is
  judged by the time that manifest claims (`created_at`, section 11.5), not by a receipt. A signature made later
  on a manifest that claims an earlier time is accepted. Its content is fixed by the digest in the next
  manifest. This was found by the second reviewer and is now a test case
  (`container/previous-signed-by-compromised-key-claiming-earlier-time`).

## Demonstration

`tools/security_demos.py` builds the cases from the public test keys and runs any version 1 verifier on them. With
release 1.0.2 of both verifiers:

| Case | Verdict |
|---|---|
| Content written and stamped on 2026-11-01 without a key; the key is revoked as compromised from 2026-12-01; record and manifest signed with the key afterwards | **`valid`, exit code 0** |
| The same with a receipt at the time of the compromise | `invalid` |
| A committed vector in which the signature of the compromised key is replaced by another one, made later | **`valid`, exit code 0** |
| A keyset declaration signed with the stolen owner key after the compromise; the container has an older receipt | **`valid`, exit code 0** |
| The same declaration without the stolen key's signature | `unverifiable` |

Nothing in the reports names the rescue.

## What to do

- Read a version 1 receipt as "this content existed at that time", never as "this signature existed at that
  time".
- Verify with release 1.1.0. Its default, version 1.1 of the text, refuses every case of this advisory, the
  `--previous` case included.
- Who must keep version 1.0 (`--spec-version 1.0`) should add `--no-compromise-rescue` and `--strict-revocations` when a
  context holds, or may come to hold, a `key-compromise` revocation. The first option alone can be evaded
  through S-19. The first option does not cover the `--previous` case.
- When you publish a container, keep a timestamp receipt over the SHA-256 of the complete container file, outside
  the container. That receipt covers the signatures. The version 1 verifiers do not read it; it is evidence for a
  dispute.
- Revoke a compromised key as soon as you know.

## What version 1.1 changes

Under version 1.1 no receipt is evidence for section 9.4: every signature by a key with a valid
`key-compromise` revocation is `E_KEY_COMPROMISED`, in the container and in the keyset. Signatures that were truly
made before the compromise fail too. A `--previous` manifest signed with such a key breaks the link, whatever
time it claims (section 11.5). `--spec-version 1.0` brings the old verdicts back; the option
`--no-compromise-rescue` then applies the first of the two rules alone, and the report names it in the member
`strict_options`. A verdict can get better in one case: when a revocation signed with a compromised key was
itself rescued and made honest records fail, they pass again.

The draft `weave-record/2` stamps a value that covers the signatures (section 9.2) and can seal an existing
version 1 container (section 10). It is a draft and must not be used for real records yet.

## Limits of this advisory

The audit, the change and two reviews of an earlier form of this text were made by AI agents; the second reviewer was asked to refute
the finding and confirmed it with inputs of its own. Nobody outside the project has examined it.

## Contact

support@inceptless.com
