#!/bin/sh

# Copyright 2021 Toitware ApS.  All rights reserved.

# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

set -e
if [ ! -f fetch.sh ]; then
  echo "Run this script from the tools directory." 1>&2
  exit 1
fi

scratch=$(mktemp -d ./.nss-refresh.XXXXXX)
trap 'rm -rf "$scratch"' EXIT INT TERM

git clone https://github.com/agl/extract-nss-root-certs.git "$scratch/extract-nss-root-certs"
(cd "$scratch/extract-nss-root-certs" && patch -p1) < extract.diff

curl -fL https://raw.githubusercontent.com/mozilla/nss/master/lib/ckfw/builtins/certdata.txt -o "$scratch/certdata.txt"
go run "$scratch/extract-nss-root-certs/convert_mozilla_certdata.go" "$scratch/certdata.txt" > "$scratch/certdata.new"
toit run -- to_toit_source.toit "$scratch/certdata.new" > "$scratch/certificate-roots.toit"

mv "$scratch/certdata.txt" certdata.txt
mv "$scratch/certdata.new" certdata.new
mv "$scratch/certificate-roots.toit" ../src/certificate-roots.toit
