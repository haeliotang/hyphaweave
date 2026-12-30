<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# A version 1 timestamp does not prove when a signature was made

| | |
|---|---|
| Identifier | S-01 ([GHSA-25wj-7fmj-8h45](https://github.com/haeliotang/hyphaweave/security/advisories/GHSA-25wj-7fmj-8h45)) |
| Status | published on RELEASE-DATE with release 2.0.0, together with the other two of S-01, S-19 and S-20 |
| Affected | `weave-record/1` version 1.0, section 9.4 (compromise rescue); both verifiers, releases 1.0.0 to 1.0.2 |
| Not affected | any verification in which no key has a valid `key-compromise` revocation; `weave-record/2` |
| Kind | design of the format, not an implementation error: both verifiers follow the specification |
| Severity | high (our rating; no CVSS score was calculated) |
| Found | 2026-12-27, in an internal audit made by AI agents. No report from outside, no known use; when this was written, no project had a key with a `key-compromise` revocation |
| Mitigation | stop using `weave-record/1` and its verifiers. The format is retired; its successor `weave-record/2` comes with release 2.0.0 |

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

`tools/security_demos.py` (in commit `9c5e2d8`) builds the cases from the public test keys and runs any version 1 verifier on them. With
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

- **Do not rely on a `valid` verdict about a version 1 file, and write no new ones.** There will be no fixed version 1 release.
- Read a version 1 receipt as "this content existed at that time", never as "this signature existed at that time".
- To keep the content of an old container, check it by other means and sign it again as version 2 records.
- If you published version 1 containers, keep a timestamp receipt over the SHA-256 of the complete container file. It covers the signatures
  and is evidence in a dispute.

## Why there is no fix in version 1

A stricter text (version 1.1, never released) refused these cases. The price was that signatures truly made before a compromise failed too, because no receipt could tell them apart. The format had no users outside the project, so its owner
retired it on 2026-12-29 instead. Version 1.1 and its verifiers are in the history at commit `9c5e2d8`.

## How version 2 answers it

The stamped value covers the manifest, every record file with its signatures, and the manifest signatures (section 9.2). A
signature made later is a different file and is not covered. The `--previous` case does not exist: a claimed time never
decides (section 5.8).

| Attack on version 2 | Test case in `vectors-v2/` | Verdict |
|---|---|---|
| the record is signed again after the stamp | `evidence/carried-other-signature` | `unverifiable` |
| the manifest is signed again with the same key after the stamp | `evidence/s-01-same-key-signed-again` | `invalid` |
| the manifest gets one more signer after the stamp | `evidence/s-01-manifest-signed-later` | `invalid` |
| the thief claims a time before the compromise | `identity/key-compromised-backdated` | `unverifiable` |
| for comparison: a genuine signature with evidence from before the compromise | `evidence/compromised-key-with-evidence` | `valid` |

The two verifiers agree on these cases. A review by AI looked for the same family of flaws in version 2 and found no way to have
a forged signature accepted once the owner has answered a compromise as the text asks. Until that answer reaches a verifier, a stolen key
works. This is not a proof and not an independent audit.

## Impact on the projects that use version 1

The rescue works only when the verifying party gives the verifier a trusted timestamp authority
(`--tsa-trust`): with none, the verifier loads no trust anchors and honours no receipt. The two
repositories that embed a version 1 verifier never give it one. Koinoweave (`kw-weave-intake`)
builds every verifier call with an empty `tsa_trust`; Traceweave (`agent_os/weave_import`) builds
it from `VerifyOptions::new()` and never sets `tsa_trust`. An AI review ran Koinoweave's
option-building path and it is empty; for Traceweave it ran only the default of `VerifyOptions::new()`,
which is empty, and read in the code that nothing sets it afterwards. So no receipt is honoured and a `key-compromise`-revoked key is simply
invalid — exactly what the co-located case under S-19 showed (`E_KEY_COMPROMISED`, rejected). The
S-01 receipt rescue is therefore not reachable in either repository.

A full timestamp receipt was not built against the two repositories; this rests on the checks
just named and on the verifier loading no anchor when `tsa_trust` is empty. This was run with
the public test keys; it is not an independent audit.

## Limits of this advisory

The audit, the change and two reviews of an earlier form of this text were made by AI agents; the second reviewer was asked to refute
the finding and confirmed it with inputs of its own. Nobody outside the project has examined it.

## Contact

support@inceptless.com
