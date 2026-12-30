<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Hyphaweave: positioning (non-normative)

| Field | Value |
| --- | --- |
| Document status | **Adopted** (Inceptless decisions 2026-12-26 #1 and #2) |
| Version | 1.1 (2026-12-29: `weave-record/2` replaces `weave-record/1`); 1.0 was adopted on 2026-12-26 |
| Date | 2026-12-29 |
| Basis | `weave-record/1` decision draft v0.1 (2026-11-07) and correction v0.1.1 |
| Normativity | **Non-normative.** This document does not modify any project's protocol, gates or storage, and it is not an authorization to build, publish or implement anything. |
| Decision owner | The founder. |

> This is a positioning document, not an architecture decision record and not a
> specification. The record format itself is defined by
> [`../spec/weave-record-2.md`](../spec/weave-record-2.md).

## 1. One line

**Hyphaweave — the common thread between independent systems.**

The name joins two images: *hyphae*, the filaments that connect a forest
underground without owning a single tree, and *weave*, the making of cloth.
Hyphaweave does the same for records: it lets independent projects reference
and verify each other's records, while each project keeps its own interior.

## 2. Core proposition

Several independent projects have each built an append-only, auditable ledger.
They all separate "claims" from "evidence", but that promise has no carrier
across project boundaries: evidence inside one project can be neither
referenced nor verified by another.

Hyphaweave does not unify them. It defines only the **exchange and reference**
layer: records are exported into one common format, accepted verbatim, and every
cross-project reference is "origin + id + digest".

Two principles run through everything:

1. **Built for decades.** Files must stay readable and verifiable without any
   particular software; algorithms and keys must be replaceable, revocable and
   re-timestampable; identity and references are based on digests, and URLs are
   only hints.
2. **Agent-heavy operations.** Every record states *who acted, on whose behalf,
   and under what authorization*; agent output is a proposal by default.

## 3. Scope: three parts

| Part | Content | Status |
| --- | --- | --- |
| **Records**: `weave-record/2` | Specification and schemas for the envelope, references, containers, erasure and authorization; test cases; two offline verifiers (Python and Rust) | **Version 2.0, adopted 2026-12-29, released RELEASE-DATE.** It replaces version 1, whose acceptance (J1, J2) does not carry over |
| **Identities and consent** | Record kinds `weave.identity`, `weave.grant`, `weave.consent.*`; trust from a local policy file (no central CA) | Specified and verified here; keys, key files and signing belong to a writer library, whose support of version 2 is not released yet |
| **Offline transport** | A shared component (framing, fragment reassembly, deduplication, TTL relay queue, QR text packages) that carries containers | **Not extracted or shipped here**, and not scheduled |

Records are the core; the other two depend on them. Keys and consent are
themselves records, and transport only moves record containers.

## 4. Responsibility boundaries

| Actor | Responsible for | Not responsible for |
| --- | --- | --- |
| **Hyphaweave** | Specification, schemas, conformance vectors, reference verifiers, the shared transport component | Writing any project's export/import adapters; touching any project's internal storage |
| **Each adopting project** | Its own export and import adapters; its internal format; its own gates | Replacing a received original with a re-hash |
| **Inceptless** | Making human keys real, which is the prerequisite for the agent rules | Owning the format because it provides a reference implementation |
| **Future evidence projects** | Carrying external reproduction results in Hyphaweave attestation records | Defining the record format |

## 5. Non-goals

- **Not an identity provider.** It does not decide who is a human, issue
  credentials or provide login. An identity is a random identifier with a log of its
  keys; whom it belongs to is the operator's decision.
- **Not a blockchain, and not a transparency log.** Time anchoring uses RFC 3161
  timestamps, and a record may carry timestamps from several services.
- **Not a sync service or a network.** The transport component moves files; it
  provides no server, relay network or discovery mechanism.
- **Does not unify storage.** Each project keeps its own internal storage.
- **Does not prove facts are true.** Signatures prove which key signed and that
  the content has not changed.
- **Does not guarantee global deletion.** Erasure constrains exported artifacts
  and references; copies that have already spread elsewhere are not promised to
  be deleted.
- **No exception channel for agents.** Strictest-label propagation and the
  `local-only` export refusal apply to agents exactly as they do to humans.

## 6. History and next steps

Version 1.0 was announced on 2026-12-05 after two round trips between projects (J1, J2) and a second verifier (H1). An
internal audit then found three weaknesses of its design, and it had no users outside the project. It was
retired on 2026-12-29 ([archive](../archive/v1/README.md)).

For version 2 the following is still to do: a writer, a round trip between two projects, a review by people
outside the project, and the offline transport component, which is not scheduled.

## 7. Evaluation metrics

- Two independent verifiers reach **the same conclusion, case by case**, on
  every conformance vector.
- An outsider can verify a container using only the specification (target: yes; not tested for version 2, which has no
  guide for manual verification yet).
- How many lines of adapter code and how much internal change a project needs
  to adopt the format (the "smallest internal change" promise is tested here; not measured yet).
- A container written a decade ago still verifies with the current verifier (from release 2.0.0 on; version 1 is the
  exception, see principle 4).
- The number of accepted records produced by agents without an authorization
  (target: 0, and the verifier rejects them).

## 8. Design principles

1. Use only published standards: RFC 8785 JCS, FIPS 204, FIPS 205, RFC 10073, SHA-2, RFC 3161, SPDX.
2. Everything is a plain file; no database or runtime is required.
3. The algorithm name is the interface for replacing algorithms; timestamps and
   signatures are renewed before they expire.
4. The verifier does not abandon old versions. Version 1 is the one exception: it was retired by the owner's
   decision while nobody outside the project used it, because its design was not safe.
5. Agents may only propose by default; human keys sign only human acts.
6. Labels propagate along derivation, taking the strictest; `local-only` never
   leaves the machine.
7. Received originals are preserved verbatim.
8. The specification is independent of any implementation and can be read on
   its own.

## 9. Licensing

Following decision K2 and the 2026-11-10 licensing decision: specification and
documentation prose are CC-BY-4.0; code, schemas and conformance vectors are
Apache-2.0; the brand assets in `assets/` are reserved under
`LicenseRef-Inceptless-Brand`. The Apache-2.0 patent grant matters for a format
that wants others to implement it independently and confidently. See
[`../LICENSING.md`](../LICENSING.md). Contributions require the Inceptless CLA
(see [`../CONTRIBUTING.md`](../CONTRIBUTING.md)).

## 10. Risks

| Risk | Mitigation |
| --- | --- |
| The specification exists but no project actually adopts it | J1 and J2 are acceptance conditions; both passed for version 1; they have to be repeated for version 2 |
| A single maintainer, so "independent implementation" would be a hollow claim | The second (Rust) verifier was written by a separate implementer within the same project, from the specification; it is not an outside implementation, and one by an outsider is still wanted |
| Human keys are delayed and the agent rules stay theoretical | The class of an identity is fixed by its first event and the operator's anchor; people do not sign records of agents |
| Every review so far was made by AI | Stated in every document; an outside review is wanted |
| Scope creep into an identity system or a sync network | The non-goals are fixed; new parts require a written proposal |
| Renaming the project changes the format name in already-written records | Project name and format identifier are separate: the project is Hyphaweave, the format identifier is `weave-record/2` |

## 11. Open questions

The open points of version 2 are in Appendix B of the specification and in
[the residual risks](../security/RESIDUAL-RISKS.md). The decision log governs over both.

The repository is public; this document did not decide the publication timing.

## 12. Adoption

Version 1.0 of this document was adopted on 2026-12-26. Version 1.1 follows the owner's decision of 2026-12-29 to make
`weave-record/2` the only format. It does not authorize publishing anything.
