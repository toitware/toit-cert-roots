// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

import tls

import .certificate-roots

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
  INTROS ::= [
    "Unknown root certificate: '",
    // Used by older SDKs.
    "Site relies on unknown root certificate: '",
  ]
  if not (INTROS.any: exception.starts-with it): return null
  cn-index := exception.index-of "CN="
  if cn-index == -1: return null
  issuer-rest := exception[cn-index + 3..]
  // The common name ends at the next field, or at the end of the issuer. The
  // message might continue after that.
  cn-end-index := issuer-rest.index-of "'"
  comma-index := issuer-rest.index-of ","
  if comma-index != -1 and (cn-end-index == -1 or comma-index < cn-end-index):
    cn-end-index = comma-index
  if cn-end-index == -1: return null
  common-name := issuer-rest[..cn-end-index]
  cert := MAP.get common-name
  if cert == null: return null
  print "Found cert $common-name"
  return cert
