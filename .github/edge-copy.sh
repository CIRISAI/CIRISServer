#!/bin/bash
# TEST ONLY: a copy of Edge beside the checkout, on the Persist revision this test names.
set -euo pipefail
REV=${1:?edge commit}; PERSIST=${2:?persist commit}
cd "$GITHUB_WORKSPACE/.."; rm -rf edge-copy; git clone -q --filter=blob:none https://github.com/CIRISAI/CIRISEdge edge-copy; cd edge-copy; git checkout -q "$REV"
sed -i -E "s|(CIRISPersist\", )rev = \"[0-9a-f]+\"|\1rev = \"$PERSIST\"|" Cargo.toml
grep -nE 'CIRIS(Persist|Verify)", ' Cargo.toml | cut -c1-160
