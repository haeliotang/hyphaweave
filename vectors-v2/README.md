<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Conformance vectors for `weave-record/2`

They belong to version 2.0 of `spec/weave-record-2.md`, which release 2.0.0 will freeze. The cases of the retired version 1 are in
`archive/v1/vectors/`.

All keys are public test keys derived from published names (`tools/v2/build.py`). Never use them.

## Layout

`index.json` lists every case. A case is a directory `<category>/<name>/`:

| file | content |
|---|---|
| `case.json` | id, description, target, expected verdict and exit code, attack classes; `heavy` marks a slow case |
| `record.json`, `container/` or `container.zip` | the target |
| `policy.json` | the operator's policy |
| `context/` | the directory for `--context`; if `case.json` has `context: null` the option is not used |
| `expected.json` | the exact standard output; absent for a usage error (exit code 2) |

`external/` has third-party known-answer tests and no verifier cases.

## Use

```
python tools/v2/gen_vectors.py --check      # the files are what the generator makes
python tools/v2/check_kat.py                # external known-answer tests
python tools/v2/run_conformance.py --verifier "<command>" [--against "<second command>"]
```

## Where the expected results come from

No verifier is used. `tools/v2/oracle.py` derives each complete report from the text of the
specification. Beside that, each case has a verdict, codes and notices written by hand. The generator
stops when the two differ, when a report does not fit `schemas/v2/report.json`, or when a code of
`spec/error-codes-2.md` is neither covered nor listed with a reason in `NOT_COVERED`.

The oracle does not find three kinds of defects by itself; the case states them: a defect in the
structure of a zip file or in the layout of a container (step G1), the defect of a receipt, and the work
limit in the one case that exceeds it. A wrong statement there would be a wrong vector.

Every code, notice and limitation of the registry is in at least one expected report.

## What has no vector

- Symbolic links, special files, names that are not UTF-8 and empty directories in the directory form:
  git cannot store them portably.
- `E_CONTAINER_SIZE` by the size of the zip file or by 200,000 entries, and blobs, manifests or contexts
  above their limits: the inputs would be too large. The declared total size of a zip is covered.
- Most rules of the JSON reader, of the zip structure and of receipts that version 2 takes over from version 1: the vectors
  have one example of each code, not of each rule. `archive/v1/inherited.json` has the others, and the tests of both verifiers run it. The
  rules Z1 to Z9 of §8.2 have a vector each.
- Limits of counts that need large inputs, such as 50,000 records or 1,024 events, and the JSON weight of
  `--context`. The JSON weight of a container has a vector on each side of its limit.
- `E_WORK_LIMIT` for a record target; it is covered for a container.
