"""A wheel's record is registered on every node or refused, and staged from PyPI's own bytes (CIRISServer#1091).

Run: `python3 -m pytest -q tests/python/test_register_builds.py` (no network: PyPI, the nodes and the tool are faked).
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


def wheel(target, extra=None, marker=True):
    """A wheel's bytes: the package folder, a bundled-library folder and the dist-info pip rewrites."""
    lib = b"\x7fELF..." + (f"ciris-self-manifest-target={target};".encode() if marker else b"") + b"more bytes"
    files = {
        "ciris_server/__init__.py": b"from ._native import *\n",
        "ciris_server/_native.abi3.so": lib,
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
    """PyPI with two server wheels and a phone wheel of V."""

    class PyPI:
        wheels = {
            f"ciris_server-{V}-cp310-abi3-manylinux_2_39_x86_64.whl": wheel(LINUX),
            f"ciris_server-{V}-cp310-abi3-win_amd64.whl": wheel(WINDOWS),
            f"ciris_server-{V}-cp310-abi3-android_24_arm64_v8a.whl": wheel("wheel-aarch64-linux-android"),
        }
        digests = {}
        made = []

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

    monkeypatch.setattr(rb, "_call", call)
    monkeypatch.setattr(rb, "_download", lambda url: state.wheels[url.rsplit("/", 1)[1]])
    monkeypatch.setattr(rb, "_tool", tool)
    return state


def test_stage_makes_one_record_per_server_wheel_and_none_for_a_phone(pypi, tmp_path):
    entries = rb.stage(V, tmp_path)
    assert sorted(e["target"] for e in entries) == [LINUX, WINDOWS]
    index = json.loads((tmp_path / "index.json").read_text())
    assert index["version"] == V and len(index["wheels"]) == 2


def test_stage_lists_every_package_folder_and_nothing_from_dist_info(pypi, tmp_path):
    extra = {"ciris_server_extra/x.py": b"x", "ciris_server/desktop_app/app.jar": b"jar", "ciris_server/routes.tsv": b"t"}
    pypi.wheels = {f"ciris_server-{V}-cp310-abi3-manylinux_2_39_x86_64.whl": wheel(LINUX, extra)}
    rb.stage(V, tmp_path)
    [made] = pypi.made
    assert made["include"] == ["ciris_server", "ciris_server.libs", "ciris_server_extra"]
    assert not [f for f in made["files"] if ".dist-info" in f], made["files"]
    assert "ciris_server/_native.abi3.so" in made["files"]
    assert {"ciris_server/desktop_app/app.jar", "ciris_server/routes.tsv"} <= set(made["files"]), "every file, any extension"


def test_a_wheel_that_is_not_pypis_bytes_is_refused(pypi, tmp_path):
    name = next(iter(pypi.wheels))
    pypi.digests[name] = "00" * 32
    with pytest.raises(rb.RegisterError, match="PyPI says"):
        rb.stage(V, tmp_path)


def test_a_library_that_names_no_target_is_refused(pypi, tmp_path):
    pypi.wheels = {f"ciris_server-{V}-cp310-abi3-win_amd64.whl": wheel(WINDOWS, marker=False)}
    with pytest.raises(rb.RegisterError, match="no target"):
        rb.stage(V, tmp_path)


@pytest.mark.parametrize(
    "bad", ["../escape.py", "/abs.py", "ciris_server/../../x.py", "loose.py", "a\\b.py", f"ciris_server-{V}.data/purelib/x.py"]
)
def test_a_path_that_is_not_plain_is_refused(pypi, tmp_path, bad):
    pypi.wheels = {f"ciris_server-{V}-cp310-abi3-win_amd64.whl": wheel(WINDOWS, {bad: b"x"})}
    with pytest.raises(rb.RegisterError):
        rb.stage(V, tmp_path)


# ─── register ───────────────────────────────────────────────────────────────


@pytest.fixture
def staged(tmp_path):
    (tmp_path / "blobs").mkdir()
    wheels = []
    for target in (LINUX, WINDOWS):
        raw = f"blob of {target}".encode()
        (tmp_path / "blobs" / f"{target}.blob").write_bytes(raw)
        wheels.append({"target": target, "blob": f"{target}.blob", "blob_sha256": hashlib.sha256(raw).hexdigest(), "files": 12})
    (tmp_path / "index.json").write_text(json.dumps({"version": V, "wheels": wheels}))
    return tmp_path


@pytest.fixture
def nodes(monkeypatch, tmp_path_factory):
    """Three nodes that hold what the tool sends them."""

    class Nodes:
        version = {n: "0.7.7" for n in rb.NODES}
        payload = {n: "a1" + HEAD + "58" + STANDS_ON for n in rb.NODES}
        signer = KEY
        rows = {}  # (node, target) -> rows
        sent = []
        posted_drafts = []

    state = Nodes()
    state.rows, state.sent, state.posted_drafts = {}, [], []

    def call(url, body=None):
        node = next(n for n in rb.NODES if url.startswith(n))
        if url.endswith("/health"):
            return 200, {"version": state.version[node]}
        if url.endswith("/v1/builds/draft"):
            state.posted_drafts.append(node)
            assert body["kind"] == "file_manifest" and body["pipeline_key_id"] == rb.KEY_PREFIX + KEY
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
        Path(f"{out}.approval").write_bytes(signed)
        if "--server" in argv:
            node, target = value(argv, "--server"), value(argv, "--target")
            ours = hashlib.sha256(Path(value(argv, "--tree-manifest")).read_bytes()).hexdigest()
            state.sent.append(argv)
            state.rows[(node, target)] = [
                {"kind": k, "stands": True, "blob_held": True, "manifest_hash": ours} for k in ("file_manifest", "build_approval")
            ]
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


def test_a_dry_run_signs_nothing_and_posts_nothing(nodes, staged):
    go(staged, send=False)
    assert nodes.sent == [] and nodes.posted_drafts == []


def test_every_node_gets_the_same_rows_for_every_wheel(nodes, staged):
    go(staged)
    assert len(nodes.sent) == 2 * len(rb.NODES)
    assert len({a[a.index("--asserted-at") + 1] for a in nodes.sent}) == 1
    assert all("--approve" in a for a in nodes.sent)


def test_one_old_node_stops_it_before_anything_is_sent(nodes, staged):
    nodes.version[rb.NODES[2]] = "0.7.5"
    with pytest.raises(rb.RegisterError, match="0.7.5"):
        go(staged)
    assert nodes.sent == []


def test_another_blob_on_any_node_stops_it_before_anything_is_sent(nodes, staged):
    nodes.rows[(rb.NODES[1], WINDOWS)] = [{"kind": "file_manifest", "stands": False, "manifest_hash": "cd" * 32}]
    with pytest.raises(rb.RegisterError, match="another blob"):
        go(staged)
    assert nodes.sent == []


def test_a_build_that_stands_is_not_sent_again(nodes, staged):
    go(staged)
    nodes.sent.clear()
    go(staged)
    assert nodes.sent == []


def test_another_key_stops_it_before_anything_is_sent(nodes, staged):
    nodes.signer = "x" * 43
    with pytest.raises(rb.RegisterError, match="not by the pipeline key"):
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


def test_a_blob_changed_after_staging_is_refused(nodes, staged):
    (staged / "blobs" / f"{LINUX}.blob").write_bytes(b"changed")
    with pytest.raises(rb.RegisterError, match="not the blob the staging job made"):
        go(staged, send=False)


def test_no_address_that_spreads_over_nodes():
    assert not [n for n in rb.NODES if "//registry." in n or "//api.registry." in n]
