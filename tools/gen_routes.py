#!/usr/bin/env python3
"""The routes a 0.6 node's read API mounts, as `VERB<TAB>/path/{param}` lines.

Generated from the `.route(...)` declarations under `src/` (axum cannot list a
built router) and from the named-refusal tables (`not_in_0_6::router`). The
list is CHECKED, not trusted: `tests/routes_897_v62.rs` boots a node and asks
every line; a line that answers axum's bare 404 fails the test. A source file
whose router the node does not mount is named in `UNMOUNTED` below, and the
test is what proves that list is right.

    python3 tools/gen_routes.py            # write python/ciris_server/routes.tsv
    python3 tools/gen_routes.py --check    # exit 1 if the file is stale
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "python" / "ciris_server" / "routes.tsv"
VERBS = ("get", "post", "put", "delete", "patch")

# Routers declared in the tree that the 0.6 node does not mount (the booted-
# node test fails if a file is missing here, or listed here while mounted).
UNMOUNTED = {
}

# Declared routes that are not on the read API of a release build.
NOT_ON_READ_API = {
    ("POST", "/v1/accord/canonical/gossip-partial"),   # the open peer listener
    # The diagnostics trim door (crate::diag::router): mounted only when the
    # node runs with diagnostics on; the two diagnostics reads are always on.
    ("POST", "/v1/node/diagnostics/memory/trim"),
    ("GET", "/v1/federation/test-blessed-self-record"),  # test-anchor builds only
    # The build registry (0.7.0 work): mounted only where the host sets
    # CIRIS_REGISTRY_BUILDS=1, so a node booted without it serves none of them.
    ("POST", "/v1/builds/draft"),
    ("POST", "/v1/builds"),
    ("GET", "/v1/builds/{a}/{b}"),
    ("PUT", "/v1/builds/{a}/{b}"),
    # The registry's old read paths (crate::registry_legacy), same gate.
    ("GET", "/v1/builds/{version}"),
    ("GET", "/v1/builds/hash/{hash}"),
    ("GET", "/v1/verify/binary-manifest/{version}"),
    ("GET", "/v1/verify/function-manifest/{version}/{target}"),
    ("GET", "/v1/verify/function-manifests/{version}"),
    ("GET", "/v1/revocation/{id}"),
    ("GET", "/v1/verify/key/{fingerprint}"),
    # Device integrity (crate::registry_integrity), same gate.
    ("GET", "/v1/integrity/nonce"),
    ("POST", "/v1/integrity/verify"),
    ("POST", "/v1/integrity/auth"),
    ("GET", "/v1/integrity/ios/nonce"),
    ("POST", "/v1/integrity/ios/verify"),
    ("POST", "/v1/integrity/ios/assert"),
    # The ceremony routes (crate::ceremony_pipeline): same gate, loopback only.
    ("POST", "/v1/ceremony/pipeline/key-record-draft"),
    ("POST", "/v1/ceremony/pipeline/binding-draft"),
    ("POST", "/v1/ceremony/pipeline/grant-draft"),
    ("POST", "/v1/ceremony/pipeline/voice-draft"),
    ("POST", "/v1/ceremony/pipeline/acceptance-draft"),
    ("POST", "/v1/ceremony/pipeline/statements"),
    ("GET", "/v1/ceremony/pipeline/holders"),
    ("POST", "/v1/ceremony/pipeline/seat-drafts"),
}


def calls(text, opener):
    """Each parenthesised argument text of `opener(`...`)` in `text`."""
    i = 0
    while True:
        i = text.find(opener, i)
        if i < 0:
            return
        j = i + len(opener)
        depth, k, in_str = 1, j, False
        while k < len(text) and depth:
            c = text[k]
            if in_str:
                if c == "\\":
                    k += 1
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            k += 1
        yield text[j : k - 1]
        i = k


def strip_comments(src):
    return "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("//"))


def drop_test_modules(src):
    """`src` without its `#[cfg(test)] mod … { … }` blocks, wherever they sit.

    The file used to be cut at its FIRST `#[cfg(test)]`, which is right only
    while every test module is at the end: a test module in the middle of
    `contacts_chat.rs` hid the router declared after it, and a regenerated
    table dropped seven mounted routes. A `#[cfg(test)]` on anything but a
    module (an item, a field) is left alone; one whose block cannot be
    matched cuts the rest of the file, as before."""
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+\w+\s*\{", src):
        if m.start() < i:
            continue
        out.append(src[i : m.start()])
        depth, k, in_str = 1, m.end(), False
        while k < len(src) and depth:
            c = src[k]
            if in_str:
                if c == "\\":
                    k += 1
                elif c == '"':
                    in_str = False
            elif c == "'" and src[k + 2 : k + 3] == "'":
                k += 2  # a one-character literal: '"', '{', '}'
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            k += 1
        if depth:
            return "".join(out)
        i = k
    out.append(src[i:])
    return "".join(out)


def routes_of(path):
    src = drop_test_modules(strip_comments(path.read_text()))
    # A path named by a constant of the same file (`.route(ROUTE, get(h))`
    # with `pub const ROUTE: &str = "/v1/operations";`). Until 0.7.4 only a
    # literal first argument was read, so every route declared this way was
    # missing from the list: `/v1/operations`, `/v1/vocabulary`,
    # `/v1/system/local-shutdown` and the memory and diagnostics routes.
    consts = dict(re.findall(r"const\s+([A-Z][A-Z0-9_]*)\s*:\s*&(?:'static\s+)?str\s*=\s*\"(/[^\"]*)\"\s*;", src))
    out = set()
    for arg in calls(src, ".route("):
        m = re.match(r'\s*"([^"]+)"\s*,(.*)', arg, re.S)
        if not m:
            c = re.match(r'\s*([A-Z][A-Z0-9_]*)\s*,(.*)', arg, re.S)
            if not c or c.group(1) not in consts:
                continue
            p, rest = consts[c.group(1)], c.group(2)
        else:
            p, rest = m.group(1), m.group(2)
        if not p.startswith("/"):
            continue
        for v in VERBS:
            if re.search(r"(?<![A-Za-z_])%s\s*\(" % v, rest):
                out.add((v.upper(), p))
        if re.search(r"(?<![A-Za-z_])any\s*\(", rest):
            out.add(("ANY", p))
    for arg in calls(src, "not_in_0_6::router("):
        for p, v in re.findall(r'\(\s*"(/[^"]+)"\s*,\s*"([a-z]+)"\s*\)', arg):
            out.add((v.upper(), p))
    return out


def generate():
    rows = set()
    for f in sorted((ROOT / "src").rglob("*.rs")):
        rel = str(f.relative_to(ROOT))
        if rel in UNMOUNTED or rel == "src/not_in_0_6.rs":
            continue
        rows |= routes_of(f)
    rows -= NOT_ON_READ_API
    return "".join("%s\t%s\n" % (v, p) for p, v in sorted((p, v) for v, p in rows))


def main():
    text = generate()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("routes.tsv is stale: run python3 tools/gen_routes.py", file=sys.stderr)
            return 1
        return 0
    if "--stdout" in sys.argv:
        sys.stdout.write(text)
        return 0
    OUT.write_text(text)
    print("wrote %s (%d routes)" % (OUT, text.count("\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
