<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Drafts of texts that leave the project

**Nothing here has been sent.** Each text needs the founder's word, a recipient chosen by the founder, and a last look
at the release number.

## 1. Private security advisory on GitHub

*Title:* Signatures by stolen or undeclared keys can be reported as valid (weave-record/1 version 1.0)

*Package:* the Hyphaweave verifiers in Python and Rust. *Affected:* 1.0.2 and earlier. *Patched:* 1.1.0. *Severity:* high
(our rating, no CVSS score calculated).

*Text:*

> Version 1.0 of the `weave-record/1` specification has three weaknesses. The verifiers followed the specification, so
> every release up to 1.0.2 is affected.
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
> **Fix.** Verifier 1.1.0 applies version 1.1 of the specification text by default and refuses all three. Files do not
> change. Some honest records are no longer accepted: signatures by a compromised key made before the compromise, and
> records signed with a rotated key that was never declared. For the second, publish the declaration.
> `--spec-version 1.0` reproduces the old verdicts and accepts the attacks.
>
> **Without the update:** do not rely on a `valid` verdict when a key in the context has a `key-compromise` revocation, or
> when the report shows `N_KEY_TOFU` although a keyset was given.
>
> The findings and the fix were made and reviewed by AI agents. There has been no independent audit.

*Attach:* the texts of S-01, S-19 and S-20 from this directory.

## 2. Notice to projects that write version 1 records

*Subject:* Hyphaweave 1.1.0 changes some verdicts: please check two things before you update

> Hello,
>
> your project writes or checks `weave-record/1` records. We found three weaknesses in version 1.0 of the specification
> and closed them in version 1.1, which verifier 1.1.0 applies by default. Please keep this to yourselves until we publish
> it on [date].
>
> Your files stay as they are. Before you update, please check:
>
> 1. **Have you rotated a key?** Every new key needs its own `weave.key.declared` record in the keyset or the container.
>    Without it, records signed with the new key become `unverifiable` (`E_KEY_UNKNOWN`).
> 2. **Has a key been revoked with the reason `key-compromise`?** All signatures by it are then refused, also those with an
>    older timestamp. If you need such records, sign the content again with a new key.
>
> Also run 1.1.0 over your existing containers and compare the verdicts with those of `--spec-version 1.0`. A difference that
> neither point explains may come from a zip file that is built in an unusual way; please send us the report, not the data.
>
> Two habits help in any case. Revoke a compromised key as soon as you know. And keep a timestamp receipt over the SHA-256 of
> each complete container file, outside the container: it covers the signatures, which the receipt inside does not.
>
> If your tests pin `verifier.version` or compare whole reports: the version is now `1.1.0`, and reports have a new member
> `spec_version`.
>
> The findings and the fix come from work by AI agents and have not been audited independently.
>
> Contact: support@inceptless.com
