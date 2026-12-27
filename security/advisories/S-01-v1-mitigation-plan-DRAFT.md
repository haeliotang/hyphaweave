<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# DRAFT: plan for S-01 in version 1

For the founder. Nothing here is decided or done. Finding and demonstration:
[the advisory draft](S-01-advisory-DRAFT.md), [the audit](../CRYPTO-AUDIT.md).

## Constraint

`weave-record/1` version 1.0 is frozen. The frozen vector `key-lifecycle/compromise-rescued-by-timestamp` expects
`valid` and fixes its notices, so no default verdict, code or notice of version 1.0 can change. The receipt cannot be made
to cover signatures without a new format.

## Options

| | Change | Closes the gap? | Cost |
|---|---|---|---|
| A | Advisory and guidance only (README, `spec/offline-verification.md`, SECURITY.md) | no; users know the limit | small |
| B | Verifier release 1.0.3 with a switch that is off by default, for example `--no-compromise-rescue`: a signature that only a receipt rescues becomes `invalid` with `E_KEY_COMPROMISED`. With the switch, a warning on standard error could also be given by default; the JSON report stays the same | yes, for operators who use the switch; they lose true rescues too | both verifiers, tests, cases outside the frozen set; a decision that a switch may give verdicts the specification does not |
| C | Version 1.1 of the specification: rescue removed, or reported as `unverifiable` | yes | breaks the freeze; every project and both verifiers follow; new frozen set |
| D | Writers keep a receipt over the whole container file, outside the container | evidence for people, not checked by a verifier | writer library, in another repository |
| E | Adopt `weave-record/2` and seal existing version 1 containers | yes, from the time of the seal on | version 2 is a draft with no writer |

**Recommended:** A now, together with D as guidance; B in 1.0.3; E as the lasting answer. Not C: it spends the
freeze on a rule that version 2 already replaces.

## State of option B

A draft is in the work tree (2026-12-28, not committed): `--no-compromise-rescue` for the container command of both
verifiers, off by default. Tested: the two demonstrated attacks of S-01 are refused; reports without a compromised
key do not change; all version 1 vectors give the same reports as before; with the option the two verifiers give
the same reports on the 15 `key-lifecycle` cases that carry a receipt. Open: the report does not say that the
option was used, because the report format of version 1 was not changed. The option does nothing against S-19.

## Order of steps

1. Founder decides the rating, the options and the date.
2. Open a private security advisory for the repository on GitHub with the advisory text; no public issue, no push
   of the branch `pqc/weave-record-2` before the date.
3. Tell the projects that write version 1 records, privately, with the "what to do now" list.
4. If B: implement and test it on a private branch; add cases outside `vectors/frozen/`.
5. On the date: publish the advisory, release 1.0.3 if B was chosen, add the guidance texts, then push the
   version 2 branch. Record the decision in the decision log.

## Open points

- Which projects have a key with a `key-compromise` revocation today? If none, nobody is exposed yet.
- The keyset case is now demonstrated (2026-12-28). Option B must cover keyset records too; for them a check
  outside the verifier (D) does not help, because no receipt lists them.
- S-19 (backdated revocation, [draft](S-19-advisory-DRAFT.md)) is demonstrated and is a second finding. Option B
  does not touch it. It needs its own rule, and a decision whether both findings are published together.
- Should a cryptographer outside the project confirm the finding before the date?
