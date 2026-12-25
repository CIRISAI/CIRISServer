#!/bin/bash
# TEST ONLY: a copy of Persist's preview beside the checkout with one case more in `grantable_all`: a mint of the
# signer's own voice of which no grant row is held yet goes to every member (asked of Persist on 2026-12-25).
set -euo pipefail
PERSIST=${1:?persist commit}
cd "$GITHUB_WORKSPACE/.."; rm -rf persist-copy; git clone -q --filter=blob:none https://github.com/CIRISAI/CIRISPersist persist-copy; cd persist-copy; git checkout -q "$PERSIST"
python3 - <<'E'
p='src/ask/key_grants/whole_room.rs'; s=open(p).read()
old="            false => false,\n            true => match judge.is_open(dir, minter, epoch).await {"
assert s.count(old)==1, s.count(old)
open(p,'w').write(s.replace(old,"            false => false,\n            true if own && !grants.iter().any(|g| g.author.as_ref() == Some(minter)) => true,\n            true => match judge.is_open(dir, minter, epoch).await {"))
E
git diff --stat
