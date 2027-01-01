<!-- SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Provenance: RFC 10073 composite test case

- Source: RFC 10073, Appendix E, RFC Editor copy, retrieved 2026-12-26.
- URL: <https://www.rfc-editor.org/rfc/rfc10073.txt>
- License: IETF Trust Legal Provisions (BCP 78), `LICENSES/LicenseRef-IETF-Trust.txt`. Copyright (c)
  IETF Trust and the persons identified as the document authors. The copyright notice is in the RFC
  itself and is not part of the excerpt.

`id-MLDSA65-Ed25519-SHA512.txt` has the lines for the message `m`, the context `ctx` and the test case
`id-MLDSA65-Ed25519-SHA512`, verbatim and with the line wrapping of the RFC. It is therefore not a JSON
document. The private key in it is a published test key.

`tools/v2/check_kat.py` checks that

- the signature without a context (`s`) and the one with a context (`sWithContext`) verify through the
  composite interface of the library, and component by component through the construction of
  `spec/weave-record-2.md` §3.3, with the strict Ed25519 profile of the format;
- the private key gives the public key, and a new signature verifies;
- a changed octet in either component, or another context, is refused. These negative tests were
  written for this repository; the RFC has none.

The format itself uses only the empty application context.
