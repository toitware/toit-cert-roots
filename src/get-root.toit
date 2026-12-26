// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

import tls

import .certificate-roots

INTROS_ ::= [
  "Unknown root certificate: '",
  // Used by older SDKs.
  "Site relies on unknown root certificate: '",
]

/**
Takes an exception caused by trying to connect to an HTTPS
  server without the correct root cert.  Returns the correct
  root cert if it is in the known root list.  Returns null
  if the exception was caused by something else, or the root
  is unknown.
Due to memory limitations it is not normally possible to add
  all known root certificates to a socket.  Therefore you
  will normally add the one root certificate that you need.
  If you want to be able to connect to arbitrary HTTPS servers
  you can make an attempt with one root (eg $GTS-ROOT-R1)
  and then use this to parse the exception and get the correct
  root for a second attempt.
*/
get-root-from-exception exception/string -> tls.RootCertificate?:
  issuer-start := -1
  INTROS_.do: | intro |
    if exception.starts-with intro:
      issuer-start = intro.size
  if issuer-start == -1: return null

  rest := exception[issuer-start..]
  issuer-end := rest.index-of "'"
  newline-index := rest.index-of "\n"
  if newline-index != -1 and (issuer-end == -1 or newline-index < issuer-end):
    issuer-end = newline-index
  issuer := issuer-end == -1 ? rest : rest[..issuer-end]

  cn-start := -1
  if issuer.starts-with "CN=":
    cn-start = 3
  else:
    cn-index := issuer.index-of ", CN="
    if cn-index != -1:
      cn-start = cn-index + 5
  if cn-start == -1: return null

  cn-rest := issuer[cn-start..]
  comma-index := cn-rest.index-of ","
  common-name := comma-index == -1 ? cn-rest : cn-rest[..comma-index]
  cert := MAP.get common-name
  if cert == null: return null
  print "Found cert $common-name"
  return cert
