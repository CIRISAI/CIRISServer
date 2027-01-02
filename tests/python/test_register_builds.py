"""Each released wheel's two records (its file manifest and its library's binary manifest) are staged from PyPI's own
bytes and registered on every node or refused by name, one record's failure never hiding another's (CIRISServer#1091).

Run: `python3 -m pytest -q tests/python/test_register_builds.py` (no network: PyPI, the nodes and both tools are faked).
"""

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "register_builds", Path(__file__).resolve().parents[2] / "tools/release/register_builds.py"
)
rb = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rb)

V = "0.7.7"
KEY = "k" * 43
HEAD = "a1" * 32
STANDS_ON = "b2" * 32
LINUX = "wheel-x86_64-unknown-linux-gnu"
WINDOWS = "wheel-x86_64-pc-windows-msvc"
LINUX_WHL = f"ciris_server-{V}-cp310-abi3-manylinux_2_39_x86_64.whl"
WINDOWS_WHL = f"ciris_server-{V}-cp310-abi3-win_amd64.whl"


def library(target, marker=True):
    return b"\x7fELF..." + (f"ciris-self-manifest-target={target};".encode() if marker else b"") + b"more bytes"


def wheel(target, extra=None, marker=True):
    """A wheel's bytes: the package folder, a bundled-library folder and the dist-info pip rewrites."""
    files = {
        "ciris_server/__init__.py": b"from ._native import *\n",
        "ciris_server/_native.abi3.so": library(target, marker),
        "ciris_server.libs/libz-1a2b.so.1": b"a bundled library",
        f"ciris_server-{V}.dist-info/RECORD": b"rewritten at install",
        f"ciris_server-{V}.dist-info/METADATA": b"Name: ciris-server",
    }
    files.update(extra or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.fixture
def pypi(monkeypatch):
    """PyPI with two server wheels and a phone wheel of V; both tools write a blob of what they were given."""

    class PyPI:
        wheels = {
            LINUX_WHL: wheel(LINUX),
            WINDOWS_WHL: wheel(WINDOWS),
            f"ciris_server-{V}-cp310-abi3-android_24_arm64_v8a.whl": wheel("wheel-aarch64-linux-android"),
            f"ciris_server-{V}-cp310-abi3-ios_13_0_arm64_iphoneos.whl": wheel("wheel-aarch64-apple-ios"),
        }
        digests = {}
        made = []  # file-manifest calls
        binaries = []  # generate-blob calls: (target, the library's bytes as given to the tool)
        broken_binary = set()  # targets whose generate-blob fails

    state = PyPI()

    def call(url, body=None):
        assert url == f"{rb.PYPI}/ciris-server/{V}/json", url
        urls = [{"filename": n, "packagetype": "bdist_wheel", "url": "https://files.example/" + n,
                 "digests": {"sha256": state.digests.get(n, hashlib.sha256(d).hexdigest())}}
                for n, d in state.wheels.items()]  # fmt: skip
        urls.append({"filename": f"ciris_server-{V}.tar.gz", "packagetype": "sdist", "url": "x", "digests": {}})
        return 200, {"urls": urls}

    def tool(argv):
        assert argv[0] == "file-manifest"
        tree = Path(argv[argv.index("--tree") + 1])
        include = argv[argv.index("--tree-include") + 1 : argv.index("--project")]
        listed = sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file())
        state.made.append({"target": argv[argv.index("--target") + 1], "include": include, "files": listed})
        Path(argv[argv.index("-o") + 1]).write_bytes(json.dumps(listed).encode())
        return ""

    def manifest_tool(argv):
        assert argv[0] == "generate-blob" and "--inline-functions" in argv
        target = argv[argv.index("--target") + 1]
        if target in state.broken_binary:
            raise rb.RegisterError("NoFunctionsFound")
        lib = Path(argv[argv.index("--binary") + 1])
        state.binaries.append((target, lib.name, lib.read_bytes()))
        Path(argv[argv.index("--output") + 1]).write_bytes(b"binary blob of " + target.encode())
        return ""

    monkeypatch.setattr(rb, "_call", call)
    monkeypatch.setattr(rb, "_download", lambda url: state.wheels[url.rsplit("/", 1)[1]])
    monkeypatch.setattr(rb, "_tool", tool)
    monkeypatch.setattr(rb, "_manifest_tool", manifest_tool)
    return state


def kinds(index):
    return sorted((r["kind"], r["target"]) for r in index["records"])


def test_stage_makes_both_records_per_server_wheel_the_librarys_for_android_and_none_for_an_iphone(pypi, tmp_path):
    index = rb.stage(V, tmp_path)
    assert kinds(index) == [
        ("build_manifest", "android-arm64-v8a"),
        ("build_manifest", "x86_64-pc-windows-msvc"),
        ("build_manifest", "x86_64-unknown-linux-gnu"),
        ("file_manifest", WINDOWS),
        ("file_manifest", LINUX),
    ]
    assert index["failed"] == []
    assert json.loads((tmp_path / "index.json").read_text()) == index


def test_the_binary_manifest_is_of_the_library_inside_the_published_wheel(pypi, tmp_path):
    rb.stage(V, tmp_path)
    got = {t: (name, data) for t, name, data in pypi.binaries}
    assert got["x86_64-unknown-linux-gnu"] == ("_native.abi3.so", library(LINUX))
    assert got["x86_64-pc-windows-msvc"] == ("_native.abi3.so", library(WINDOWS))


def test_the_binary_target_is_the_triple_verify_looks_itself_up_by():
    assert rb.binary_target("wheel-aarch64-apple-darwin") == "aarch64-apple-darwin"
    assert rb.binary_target(LINUX) == "x86_64-unknown-linux-gnu"


def test_stage_lists_every_package_folder_and_nothing_from_dist_info(pypi, tmp_path):
    extra = {"ciris_server_extra/x.py": b"x", "ciris_server/desktop_app/app.jar": b"jar", "ciris_server/routes.tsv": b"t"}
    pypi.wheels = {LINUX_WHL: wheel(LINUX, extra)}
    rb.stage(V, tmp_path)
    [made] = pypi.made
    assert made["include"] == ["ciris_server", "ciris_server.libs", "ciris_server_extra"]
    assert not [f for f in made["files"] if ".dist-info" in f], made["files"]
    assert "ciris_server/_native.abi3.so" in made["files"]
    assert {"ciris_server/desktop_app/app.jar", "ciris_server/routes.tsv"} <= set(made["files"]), "every file, any extension"


def test_a_wheel_that_is_not_pypis_bytes_is_named_and_the_others_staged(pypi, tmp_path):
    pypi.digests[LINUX_WHL] = "00" * 32
    index = rb.stage(V, tmp_path)
    [f] = index["failed"]
    assert f["wheel"] == LINUX_WHL and "PyPI says" in f["error"]
    assert {r["target"] for r in index["records"]} == {WINDOWS, "x86_64-pc-windows-msvc", "android-arm64-v8a"}


def test_a_library_that_names_no_target_is_named(pypi, tmp_path):
    pypi.wheels = {WINDOWS_WHL: wheel(WINDOWS, marker=False), LINUX_WHL: wheel(LINUX)}
    index = rb.stage(V, tmp_path)
    assert [f["wheel"] for f in index["failed"]] == [WINDOWS_WHL] and "no target" in index["failed"][0]["error"]
    assert len(index["records"]) == 2


def test_a_binary_manifest_that_fails_does_not_hide_the_file_manifest(pypi, tmp_path):
    pypi.broken_binary.add("x86_64-unknown-linux-gnu")
    index = rb.stage(V, tmp_path)
    [f] = index["failed"]
    assert (f["kind"], f["target"]) == ("build_manifest", "x86_64-unknown-linux-gnu")
    assert ("file_manifest", LINUX) in kinds(index), "the same wheel's file manifest is still staged"


@pytest.mark.parametrize(
    "bad", ["../escape.py", "/abs.py", "ciris_server/../../x.py", "loose.py", "a\\b.py", f"ciris_server-{V}.data/purelib/x.py"]
)
def test_a_path_that_is_not_plain_is_refused(pypi, tmp_path, bad):
    pypi.wheels = {WINDOWS_WHL: wheel(WINDOWS, {bad: b"x"})}
    index = rb.stage(V, tmp_path)
    assert index["records"] == [] and [f["wheel"] for f in index["failed"]] == [WINDOWS_WHL]


# ─── register ───────────────────────────────────────────────────────────────

RECORDS = [("file_manifest", LINUX), ("build_manifest", "x86_64-unknown-linux-gnu"),
           ("file_manifest", WINDOWS), ("build_manifest", "x86_64-pc-windows-msvc")]  # fmt: skip


@pytest.fixture
def staged(tmp_path):
    (tmp_path / "blobs").mkdir()
    records = []
    for kind, target in RECORDS:
        raw = f"{kind} blob of {target}".encode()
        name = f"{kind}.{target}.blob"
        (tmp_path / "blobs" / name).write_bytes(raw)
        records.append({"kind": kind, "target": target, "blob": name, "blob_sha256": hashlib.sha256(raw).hexdigest(), "files": 12})
    (tmp_path / "index.json").write_text(json.dumps({"version": V, "records": records, "failed": []}))
    return tmp_path


def ours(staged, kind, target):
    return hashlib.sha256((staged / "blobs" / f"{kind}.{target}.blob").read_bytes()).hexdigest()


@pytest.fixture
def nodes(monkeypatch, tmp_path_factory):
    """Three nodes that hold what the tool sends them."""

    class Nodes:
        version = {n: "0.7.7" for n in rb.NODES}
        payload = {n: "a1" + HEAD + "58" + STANDS_ON for n in rb.NODES}
        signer = KEY

    state = Nodes()
    state.rows, state.sent, state.posted_drafts = {}, [], []

    def call(url, body=None):
        node = next(n for n in rb.NODES if url.startswith(n))
        if url.endswith("/health"):
            return 200, {"version": state.version[node]}
        if url.endswith("/v1/builds/draft"):
            state.posted_drafts.append((node, body["kind"]))
            assert body["kind"] in ("file_manifest", "build_manifest") and body["pipeline_key_id"] == rb.KEY_PREFIX + KEY
            return 200, {"payload": state.payload[node]}
        assert f"/v1/builds/ciris-server/{V}?target=" in url, url
        target = url.split("target=")[1]
        return 200, {"rows": state.rows.get((node, target), [])}

    def value(argv, flag):
        return argv[argv.index(flag) + 1]

    def tool(argv):
        assert argv[0] == "register-edition2"
        out = Path(value(argv, "--statement-output"))
        signed = b"\xd2" + (rb.KEY_PREFIX + state.signer).encode() + b"\x00"
        out.write_bytes(signed)
        tree = "--tree-manifest" in argv
        assert tree != ("--manifest" in argv) and tree == ("--approve" in argv), argv
        if tree:
            Path(f"{out}.approval").write_bytes(signed)
        if "--server" in argv:
            node, target = value(argv, "--server"), value(argv, "--target")
            blob = value(argv, "--tree-manifest" if tree else "--manifest")
            h = hashlib.sha256(Path(blob).read_bytes()).hexdigest()
            state.sent.append(argv)
            kinds_ = ("file_manifest", "build_approval") if tree else ("build_manifest",)
            state.rows[(node, target)] = [{"kind": k, "stands": True, "blob_held": True, "manifest_hash": h} for k in kinds_]
        return ""

    keys = tmp_path_factory.mktemp("keys")
    for name in ("CIRIS_PIPELINE_ED25519_SEED_FILE", "CIRIS_PIPELINE_MLDSA_SEED_FILE"):
        (keys / name).write_bytes(b"0" * 32)
        monkeypatch.setenv(name, str(keys / name))
    monkeypatch.setenv("CIRIS_PIPELINE_KEY", KEY)
    monkeypatch.setenv("CIRIS_PIPELINE_HEAD", HEAD)
    monkeypatch.setenv("CIRIS_PIPELINE_STANDS_ON", STANDS_ON)
    monkeypatch.setattr(rb, "_call", call)
    monkeypatch.setattr(rb, "_tool", tool)
    return state


def go(staged, send=True):
    rb.register(V, staged, list(rb.NODES), send)


def sent_to(nodes, target):
    return [a[a.index("--server") + 1] for a in nodes.sent if a[a.index("--target") + 1] == target]


def test_a_dry_run_signs_nothing_and_posts_nothing(nodes, staged):
    go(staged, send=False)
    assert nodes.sent == [] and nodes.posted_drafts == []


def test_every_node_gets_both_records_of_every_wheel_at_one_instant(nodes, staged):
    go(staged)
    assert len(nodes.sent) == len(RECORDS) * len(rb.NODES)
    for _, target in RECORDS:
        assert sent_to(nodes, target) == list(rb.NODES), target
    assert len({a[a.index("--asserted-at") + 1] for a in nodes.sent}) == 1
    builds = [a for a in nodes.sent if "--manifest" in a]
    assert builds and all("--approve" not in a for a in builds), "a binary manifest has no approval"
    assert {k for _, k in nodes.posted_drafts} == {"file_manifest", "build_manifest"}


def test_one_old_node_stops_it_before_anything_is_sent(nodes, staged):
    nodes.version[rb.NODES[2]] = "0.7.5"
    with pytest.raises(rb.RegisterError, match="0.7.5"):
        go(staged)
    assert nodes.sent == []


def test_another_blob_for_one_target_is_named_and_the_others_still_register(nodes, staged):
    bad = "x86_64-pc-windows-msvc"
    nodes.rows[(rb.NODES[1], bad)] = [{"kind": "build_manifest", "stands": False, "manifest_hash": "cd" * 32}]
    with pytest.raises(rb.RegisterError, match=f"1 record\\(s\\) not registered: build_manifest {bad}: .*another blob"):
        go(staged)
    assert sent_to(nodes, bad) == [], "nothing of that record was sent to any node"
    for _, target in RECORDS:
        if target != bad:
            assert sent_to(nodes, target) == list(rb.NODES), target


def test_a_staging_failure_is_named_after_the_others_register(nodes, staged):
    index = json.loads((staged / "index.json").read_text())
    index["failed"] = [{"wheel": "ciris_server-0.7.7-cp310-abi3-macosx_11_0_arm64.whl", "kind": "wheel", "error": "sha256"}]
    (staged / "index.json").write_text(json.dumps(index))
    with pytest.raises(rb.RegisterError, match="macosx_11_0_arm64.whl wheel: staging: sha256"):
        go(staged)
    assert len(nodes.sent) == len(RECORDS) * len(rb.NODES)


def test_a_build_that_stands_is_not_sent_again(nodes, staged):
    go(staged)
    nodes.sent.clear()
    go(staged)
    assert nodes.sent == []


def test_another_key_stops_every_record_before_anything_is_sent(nodes, staged):
    nodes.signer = "x" * 43
    with pytest.raises(rb.RegisterError, match="4 record\\(s\\) not registered.*not by the pipeline key"):
        go(staged)
    assert nodes.sent == []


@pytest.mark.parametrize("lost", ["HEAD", "STANDS_ON"])
def test_a_node_on_another_trust_root_stops_it_before_anything_is_sent(nodes, staged, lost):
    nodes.payload[rb.NODES[2]] = nodes.payload[rb.NODES[2]].replace(globals()[lost], "90" * 32)
    with pytest.raises(rb.RegisterError, match="out of date"):
        go(staged)
    assert nodes.sent == []


@pytest.mark.parametrize("name", ["CIRIS_PIPELINE_HEAD", "CIRIS_PIPELINE_STANDS_ON"])
def test_the_public_values_must_be_set_to_send(nodes, staged, monkeypatch, name):
    monkeypatch.delenv(name)
    with pytest.raises(rb.RegisterError, match=f"{name} is not set"):
        go(staged)
    assert nodes.sent == []


def test_the_release_signs_with_the_key_the_server_asks_about():
    hint = (Path(__file__).resolve().parents[2] / "src/self_manifest.rs").read_text()
    assert f'"{rb.KEY_PREFIX}{rb.PIPELINE_KEY}"' in hint, "the release signs with the key the server asks about"


def test_a_blob_changed_after_staging_is_named(nodes, staged):
    (staged / "blobs" / f"file_manifest.{LINUX}.blob").write_bytes(b"changed")
    with pytest.raises(rb.RegisterError, match="not the blob the staging job made"):
        go(staged, send=False)


def test_no_address_that_spreads_over_nodes():
    assert not [n for n in rb.NODES if "//registry." in n or "//api.registry." in n]
