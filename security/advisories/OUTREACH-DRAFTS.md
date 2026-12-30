<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Drafts of texts that leave the project

**Nothing here was sent in this form.** Text 1 was replaced by the three advisories [S-01](S-01-advisory.md),
[S-19](S-19-advisory.md) and [S-20](S-20-advisory.md). Each text needs the founder's word, a recipient chosen by the founder, and a last look
at the release number.

## 1. Private security advisory on GitHub

*Title:* Signatures by stolen or undeclared keys can be reported as valid (weave-record/1 version 1.0)

*Package:* the Hyphaweave verifiers in Python and Rust. *Affected:* 1.0.0 to 1.0.2. *Patched:* 2.0.0, which no longer reads the affected
format. *Severity:* high (our rating, no CVSS score calculated).

*Text:*

> Version 1.0 of the `weave-record/1` specification has three weaknesses. The verifiers followed the specification, so
> releases 1.0.0 to 1.0.2 are affected.
>
> 1. **A timestamp does not cover signatures.** After a key was revoked as compromised, a signature by that key is still
>    accepted if a trusted receipt is older than the compromise. The receipt covers the content, not the signatures, so
>    content stamped in advance can be signed later with the stolen key.
> 2. **A stolen key can disable its own revocation.** Revocations are ordered by the time they claim. The holder of a stolen
>    key can write one that is ordered before the owner's.
> 3. **A key that nobody declared can act as a person.** A rotation record between two freshly made keys passes a supplied
>    keyset, and the new key can then claim any class of actor.
>
> For the first two an attacker needs a key that was later revoked as compromised. The third needs no key. We know of no
> use. In all three the content of records that others signed cannot be changed.
>
> **Fix.** There is no fixed version 1. The format is retired, and release 2.0.0 verifies only its successor `weave-record/2`, whose timestamps
> cover signatures, whose identities do not depend on claimed times, and whose trust comes only from the operator's policy file. Version 1 files
> are refused.
>
> **What to do:** do not rely on a `valid` verdict of releases 1.0.0 to 1.0.2, and write no new version 1 records.
>
> The findings and the fix were made and reviewed by AI agents. There has been no independent audit.

*Attach:* the texts of S-01, S-19 and S-20 from this directory.

## 2. Notice to projects that write version 1 records

*Subject:* `weave-record/1` is retired: please stop writing it

> Hello,
>
> your project writes or checks `weave-record/1` records. We found three weaknesses in the design of the format. With a stolen key, and in one
> case without any key, a forged record can be reported as valid. We have retired the format and replaced it by
> `weave-record/2`. Please keep this to yourselves until we publish it on [date].
>
> What we ask you to do:
>
> 1. Stop writing version 1 records.
> 2. Keep your existing containers unchanged, and make a timestamp receipt over the SHA-256 of each complete container file.
> 3. Tell us how many version 1 records you have and whether one of your keys was ever lost or revoked. Please send no data and no keys.
> 4. Plan to create a version 2 identity with new keys and to sign again what you still need. We will tell you when the writer
>    library supports it; it does not yet.
>
> Verifier 2.0.0 refuses version 1 files. If you need to read old ones, keep release 1.0.2 for that alone and do not
> treat its verdict as proof.
>
> The findings and the new format come from work by AI agents and have not been audited independently.
>
> Contact: support@inceptless.com
