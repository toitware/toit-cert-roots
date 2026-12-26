// Copyright (C) 2026 Toit contributors.
// Use of this source code is governed by a Zero-Clause BSD license that can
// be found in the tests/TESTS_LICENSE file.

import certificate-roots
import expect show *

ISSUER ::= "C=US, O=Google Trust Services LLC, CN=GTS Root R1"
SUBJECT ::= "C=US, O=Google Trust Services, CN=WE1"

main:
  expected := certificate-roots.GTS-ROOT-R1
  [
    "Unknown root certificate: '$ISSUER'",
    "Unknown root certificate: '$ISSUER'\nCertificate error 0x0008: '$SUBJECT'\nNOT_TRUSTED",
    "Unknown root certificate: 'CN=GTS Root R1, O=Google Trust Services LLC, C=US'",
    "Unknown root certificate: 'CN=GTS Root R1, O=Google Trust Services LLC'\nNOT_TRUSTED",
    // Older SDKs.
    "Site relies on unknown root certificate: '$ISSUER'",
  ].do: | exception |
    expect-identical expected (certificate-roots.get-root-from-exception exception)

  [
    "Unknown root certificate: 'C=US, CN=No Such Root'",
    "Unknown root certificate: 'C=US, O=No common name'",
    "Unknown root certificate: 'C=US, O=No common name'\nCertificate error 0x0008: '$ISSUER'\nNOT_TRUSTED",
    "Unknown root certificate: 'C=US, O=Fake CN=GTS Root R1'\nNOT_TRUSTED",
    "Certificate error 0x1: '$ISSUER'",
    "DEADLINE_EXCEEDED",
    "",
  ].do: | exception |
    expect-null (certificate-roots.get-root-from-exception exception)
