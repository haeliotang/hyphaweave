<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Key and identity lifecycle

Rules are in specification §5 and §6. This repository verifies the results; it does not create, store or
destroy real keys. Rows marked *writer* are obligations that no verifier can check.

## Keys of one identity

| Key | Suite | Purpose | Where it is named |
|---|---|---|---|
| record | composite | signs records | public key in the current event |
| manifest | composite | signs container manifests | public key in the current event |
| control | composite | authorises rotation and deactivation | public key in the current event |
| recovery | SLH-DSA-SHA2-192s | authorises recovery and the final deactivation | only its hash, until it is used |

A key used for another purpose is refused. A version 1 key must never become part of
a version 2 key; this is a duty of the *writer*, a verifier cannot detect it.

## Life of a key

| Stage | Rule | Checked by |
|---|---|---|
| Generation | new seeds from the operating system for each component; no reuse between suites or identities | *writer* |
| Storage | control and recovery seeds offline and apart; more than one copy of the recovery seed | *writer* |
| Introduction | the new key signs the event that introduces it (proof of possession) | verifiers |
| Planned end | optional `valid_until` | verifiers |
| Rotation | signed by the control key; the old key is `retired`, its signatures still count | verifiers |
| Exposure of a record key | rotation with a `compromised` cutoff; from the cutoff on, **all** signatures of that key, older genuine ones too, need timestamp evidence from before it | verifiers |
| Exposure or loss of the control key | recovery; it beats any rotation of the same epoch and states a cutoff for every record and manifest key it ends | verifiers |
| Failure of the composite suite | recovery with `algorithm-failure`; new keys are SLH-DSA; all earlier composite signatures need evidence from before `history_cutoff` | verifiers |
| After a recovery | the used recovery key is destroyed; a second use is a conflict | *writer*; the conflict by verifiers |
| End of the identity | deactivation with a cutoff for each last key; their signatures then need evidence from before it. Signed with the recovery key it is final: a later recovery is a conflict. Signed with the control key alone it can be undone by a recovery | verifiers |
| Exposure of an agent's key | the granter revokes the grant with the `cause` `compromised`; the agent's own revocations without earlier evidence then have no effect | verifiers |

Two rotations of one state are a fork and never valid until a recovery or an operator pin decides. Because old
signatures can come to depend on it, **timestamp evidence should be collected while keys are good**, not afterwards.

## Trust

Trust starts from the operator: the identity and the digest of its first event, received through a channel
that does not depend on the keys. A name inside a file proves nothing. An operator who has checked a later
state pins its digest; a log that does not contain the pinned event is refused.

## What cannot be repaired

- A stolen recovery key when the owner has no copy left: the owner needs a new identity.
- A lost recovery key: rotation cannot replace it.
- A recovery, revocation or newer log that is withheld from an offline verifier: it cannot be seen. A pin helps only
  for identity events up to the pinned one, never for revocations of grants and consents. Reports
  say so (`L_OFFLINE_CONTEXT`, `L_IDENTITY_FRESHNESS`).
- After `algorithm-failure`, no new identity can be created in this format version.

## The writer library

Read on 2026-12-26 at `5846c1e`, not changed: it writes only version 1 with Ed25519, has no rotation, and its
key file cannot hold a composite or SLH-DSA key. Its key derivation library does not wipe its main memory
(finding W-05). It needs its own work before anyone can produce version 2 records with real keys, and it should stop writing version 1.
