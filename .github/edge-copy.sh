#!/bin/bash
# TEST ONLY: a copy of Edge beside the checkout, built on another Persist and Verify than its tag names.
set -euo pipefail
REV=${1:?edge commit}; PERSIST=${2:?persist commit}; VERIFY=${3:?verify tag}
cd "$GITHUB_WORKSPACE/.."; rm -rf edge-copy; git clone -q --filter=blob:none https://github.com/CIRISAI/CIRISEdge edge-copy; cd edge-copy; git checkout -q "$REV"
sed -i -E "s|(CIRISPersist\", )tag = \"v[0-9.]+\"|\1rev = \"$PERSIST\"|; s|(CIRISVerify\", )tag = \"v[0-9.]+\", version = \"[0-9]+\"|\1tag = \"$VERIFY\"|; s|(CIRISVerify\", )tag = \"v[0-9.]+\"|\1tag = \"$VERIFY\"|" Cargo.toml
# Persist 63.5.0 has one more answer: the row is held and its text is being kept, ask again (Edge's own line for it).
python3 - <<'E'
p='src/store_port/persist.rs'; s=open(p).read()
old="D::Directory(_) | D::AtRest(_) | D::Person(_) => DisclosureFault::Row,"
assert s.count(old)==1, s.count(old)
open(p,'w').write(s.replace(old, old+"\n        D::Arriving => DisclosureFault::Transient(PortError::Unavailable(e.to_string())),"))
E
grep -nE 'CIRIS(Persist|Verify)", ' Cargo.toml | cut -c1-160
