#!/bin/bash
# TEST ONLY: a copy of Edge beside the checkout, built on another Persist and Verify than its tag names.
set -euo pipefail
REV=${1:?edge commit}; PERSIST=${2:?persist commit}; VERIFY=${3:?verify tag}
cd "$GITHUB_WORKSPACE/.."; rm -rf edge-copy; git clone -q --filter=blob:none https://github.com/CIRISAI/CIRISEdge edge-copy; cd edge-copy; git checkout -q "$REV"
sed -i -E "s|(CIRISPersist\", )tag = \"v[0-9.]+\"|\1rev = \"$PERSIST\"|; s|(CIRISVerify\", )tag = \"v[0-9.]+\", version = \"[0-9]+\"|\1tag = \"$VERIFY\"|; s|(CIRISVerify\", )tag = \"v[0-9.]+\"|\1tag = \"$VERIFY\"|" Cargo.toml
grep -nE 'CIRIS(Persist|Verify)", ' Cargo.toml | cut -c1-160
