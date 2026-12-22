# 0.7.7 work package: the node's own manifest check (CIRISServer#1091)

Nothing here was compiled or run (RULES.md). Every claim below is from reading the code and the pinned sources.

## What works and what does not (as written)

- **Works by construction:** a node with no agent finds its installed folder, asks Persist for the
  file-tree row of `ciris-server` at its version and target and for that tree's approval, shows
  Verify's verdict tokens unchanged, passes the tree and the folder to Verify's file check (one seam),
  and reduces Verify's words to one state for the app. `GET /v1/system/verify-status` carries the
  answer in `manifest`; `registry_ok` and `file_integrity_ok` are true only when that state is
  `verified`. A fresh check is `POST /v1/system/verify-status/manifest` (owner's session or this device).
  Each finished check logs one line.
- **Release side:** a tag-only job registers and approves each desktop/server wheel's tree with
  `ciris-build-sign register-edition2 --tree --approve`, reads it back, and ends red by name when the
  pipeline secrets are absent, without touching the PyPI upload.
- **Does not work yet:**
  - Today no pipeline is granted for `ciris-server`, so every node answers `not_registered`, and
    `registry_ok` goes from `true` (it meant "has a key") to `false`. In the app, `registry_ok` feeds
    the trust page's level 3/5 badges (TrustPage.kt, SettingsScreen.kt). Nodes will show "Registry ✗"
    until the ceremony has run and a tag has registered its trees. This is the change the brief
    asked for. The Client session should know about it.
  - A plain (non-serve) node gets the rows only if it can name the pipeline (see "Fetching" below).
    Until it holds one tree row of the project, it answers `not_registered` and asks nobody.
  - The standalone binaries (`release.yml`) are not registered. A node run from one answers `not_registered`.
  - Android and iOS answer `not_checkable` (`self_manifest.platform_not_registered`). Verify has been asked for a rule.

## Files

| file | change |
|---|---|
| `src/self_manifest.rs` (new) | the module: target, installed tree, the seam to Verify, the state mapping, the check, the loop, the recheck route, unit tests |
| `src/health.rs` | `verify_status` takes headers and extensions, adds `manifest`, `file_integrity_ok`, `registry_ok = verified`; `binary_ok` unchanged with a comment; new `verify_status_router_with` |
| `src/compose.rs` | build one `SelfCheck`, mount `verify_status_router_with`, spawn the loop supervised (shutdown beside the registry blobs loop) |
| `src/lib.rs` | `pub mod self_manifest;` |
| `src/registry_builds.rs` | `SeatsUpstream::new` (its field is private) |
| `build.rs` | `cargo:rustc-env=CIRIS_BUILD_TARGET=$TARGET` |
| `python/ciris_server/routes.tsv` | `POST /v1/system/verify-status/manifest` after the verify-status line (the generator's sort order) |
| `tools/check_server_localization.py` | 15 `self_manifest.*` ids queued on `KNOWN_UNLOCALIZED` |
| `.github/workflows/ci.yml`, `scripts/preflight.sh` | `--test self_manifest` added to the named suites |
| `.github/workflows/publish-pypi.yml` | new job `register-file-manifests` |
| `.github/workflows/release.yml` | the TODO(post-#210) about self-attestation replaced by a pointer to the new job |
| `tests/self_manifest.rs` (new) | integration suite |
| `harness/scenarios_077/manifest_scenarios.py` (new) | harness scenario |

## The target names and why

- The target is `wheel-{rust target triple}` when the code runs from the wheel (the `python` feature)
  and `binary-{triple}` for the standalone `ciris-server`. The triple comes from cargo's `TARGET` for
  the compile (`build.rs` → `CIRIS_BUILD_TARGET`), so it is a compile-time fact. Examples:
  `wheel-x86_64-unknown-linux-gnu`, `wheel-aarch64-unknown-linux-gnu`, `wheel-aarch64-apple-darwin`,
  `wheel-x86_64-apple-darwin`, `wheel-x86_64-pc-windows-msvc`.
- Verify's grammar (`file_manifest::check_target`) is printable ASCII, 1 to 64 bytes. The name also
  avoids `:`, because it is the `{target}` of the dimension `provenance:file_manifest:{target}:v1`.
  `registry_builds::Kind::of_dimension` would read it either way, but persist's `family_of_dimension`
  resolver was not checked against a colon. A unit test asserts the grammar.
- A wheel and the binary install different files, so they get different names.
- **The release cannot name a target the node does not:** the library carries the framed literal
  `ciris-self-manifest-target=wheel-<triple>;` (`TARGET_MARKER`, read through `black_box` by
  `target()` so the literal is kept). The release job greps it out of the `_native*` library it is
  registering. There is no mapping table from wheel tags.

## The installed tree

- Wheel: the path of the loaded library comes from `dladdr` (Unix) or `GetModuleHandleExW` +
  `GetModuleFileNameW` (Windows, declared against kernel32 with no new crate). The library must sit in a
  `ciris_server/` folder, and the root is the folder holding it (site-packages). The registered paths
  are `ciris_server/...` and `ciris_server.libs/...`. macOS keeps its bundled libraries in
  `ciris_server/.dylibs`, so they are covered by `ciris_server/`. `*.dist-info` is never registered.
- Binary: `current_exe()`, and the root is its folder.

## The seam to Verify (`compare_files`)

Verify has no function yet that compares an edition-2 `FileManifest` with a folder offline. Until it
does, the seam converts the tree to `security::file_integrity::FileManifest` and calls `check_full`.

- Hashes become bare lowercase hex (`hex::encode`), which is what `check_full` compares.
- `manifest_hash` is set to the concatenation construction `check_full` reproduces, only so that its
  structural check passes.
- `check_full` also walks its root for `.py` files the manifest does not list (exempting
  `__pycache__`, `.pyc` and others, by Verify's list). If it were rooted at site-packages it would
  report every other package as unexpected. So the seam calls it once per top-level folder of the tree
  (`ciris_server`, `ciris_server.libs`), rooted at that folder, adds up Verify's counts, and restores
  the folder prefix on the paths. Verify's `failure_reason` from each call is kept as given (no
  precedence of my own).
- When Verify's edition-2 call exists, only the body of `compare_files` changes.

## The state, from Verify's words only (`summarize`, one unit test per line)

| tree row (blob held?) | approval | files (Verify) | state | reason_id |
|---|---|---|---|---|
| none held | - | - | not_registered | self_manifest.not_registered |
| any, blob not held | - | - | waiting | self_manifest.blob_not_held |
| `refused:*` | - | - | not_registered | self_manifest.row_refused |
| `waiting:*` | - | - | waiting | self_manifest.row_waiting |
| `stands` | none held | - | waiting | self_manifest.approval_not_held |
| `stands` | `refused:*` | - | not_registered | self_manifest.approval_refused |
| `stands` | `waiting:*` | - | waiting | self_manifest.approval_waiting |
| `stands` | `stands` | not run | waiting | self_manifest.not_checked_yet |
| `stands` | `stands` | valid | **verified** | self_manifest.verified |
| `stands` | `stands` | not valid | mismatch | self_manifest.files_differ |

The blob row is there because Persist reads an absent blob as an empty one. Its verdict then is not
about this tree. Files are hashed only when both rows stand, on a blocking thread, at most once per
start plus once per request.

`not_checkable` comes from the tree search: `no_installed_tree` or `platform_not_registered`.
`store_unavailable` is a waiting state.

## How a row is fetched when this node does not hold it

1. **The node's own store** (`Engine::file_trees_of`, `Engine::approval_standing`).
2. **Tree row held, blob not held:** the blob is pulled by its row through edge's blob plane
   (`Blobs::pull(row, None)`, then `done()` with a 20 s cap), the same call the serve nodes'
   `registry_blobs` loop makes. Persist's door judges the bytes.
3. **No tree row held:** the node names the pipelines it can, meaning the signers (`iss`) of any held
   tree row whose `tree.project` is `ciris-server`, at any version. For each one it asks a seat for the
   rows about that key with `registry_builds::Upstream::rows_about` (`SeatsUpstream` →
   `MeshRuntime::fetch_person` → edge `MeshHandle::fetch_person`, PERSON_ROWS). Persist's
   `person_rows` includes "rows the identity authored" when their placement is not `self`, so the
   pipeline's manifest and approval rows should come with it.

**Which path can really fetch a build row by project and version today: none.**
- PERSON_ROWS is keyed by identity, not by project and version.
- Edge has no by-row-id or by-family request; `registry_builds`' own header says the same.
- The HTTP read-back `GET /v1/builds/{project}/{version}` on a serve node returns verdicts, not
  statements. Its rows could only be trusted because of where they came from.

So a fresh non-serve node that has never held a `ciris-server` tree row has nobody to ask, and
answers `not_registered`. It retries hourly, and every minute after a seat was asked.

**The smallest honest addition, proposed and not written (it belongs below the server):** a
`BUILD_ROWS` request beside PERSON_ROWS in edge. It takes `(family, descriptor project, version,
target)` and answers statement ids that the asker offers to the replication session, as PERSON_ROWS
does, so every row enters through the store's door. Persist would need the matching read (manifest
rows of a family by descriptor; `ask::builds::manifest_rows_of` is the local form of it). Writing it
in the server would mean the server reaching into edge's replication session. A lighter alternative
needs the owner's word: ship the granted pipeline's identity ref in the release, so step 3 has a key
to ask about from the first start.

## Platforms

| platform | installed tree found | what is compared | answer |
|---|---|---|---|
| Linux x86_64 / aarch64 wheel | `dladdr` → `site-packages/ciris_server/_native.abi3.so` | `ciris_server/`, `ciris_server.libs/` | verified or mismatch, once registered |
| macOS arm64 / x86_64 wheel | `dladdr` | `ciris_server/` (including `.dylibs/`) | verified or mismatch, once registered |
| Windows x64 wheel | `GetModuleFileNameW` → `..\ciris_server\_native.pyd` | `ciris_server/`, `ciris_server.libs/` (delvewheel) | verified or mismatch, once registered |
| standalone binary (release.yml) | `current_exe()` | the binary in its folder | not_registered (the release does not register binaries yet) |
| Android (Chaquopy wheel) | not attempted | nothing | not_checkable `platform_not_registered`; the detail names where the library was loaded from. App packaging may strip or move the library, and the release does not register Android wheels |
| iOS | not attempted | nothing | not_checkable `platform_not_registered`; the library is re-signed inside the app, so its bytes are not the wheel's |

## Release job (`publish-pypi.yml` → `register-file-manifests`)

- Runs on tags only, `needs: [build]`, `environment: release`, `contents: read`. It is not a `needs`
  of `publish`.
- Step one checks `CIRIS_PIPELINE_ED25519_SEED` and `CIRIS_PIPELINE_MLDSA_SECRET` and fails naming
  whichever is missing. It never echoes a value. The seeds are decoded (hex, base64 or raw) into a
  0700 temp folder and shredded on exit.
- `ciris-build-sign` is installed with `cargo install --git CIRISVerify --tag <the server's Verify tag,
  read from Cargo.toml>`, so the tool is pinned to the Verify the server links (v25.2.0 today).
- For each wheel except Android:
  1. Check that the wheel's version equals the tag.
  2. Unzip it and read the target from the library.
  3. Run `register-edition2 --tree <unzipped> --tree-include ciris_server [ciris_server.libs] --approve --wait-secs 600`.
  4. Read back `GET /v1/builds/ciris-server/{v}?target=` and require a standing `file_manifest` row
     and a standing `build_approval` row with the blob held.
- The server is `vars.CIRIS_REGISTRY_URL`, defaulting to `https://api.registry.ciris-services-1.ai` (an assumption, below).

## Reason ids (all new; queued on `KNOWN_UNLOCALIZED`)

`self_manifest.verified`, `files_differ`, `not_registered`, `row_refused`, `row_waiting`,
`blob_not_held`, `approval_not_held`, `approval_refused`, `approval_waiting`, `store_unavailable`,
`no_installed_tree`, `platform_not_registered`, `not_checked_yet`, `check_running`,
`owner_or_device_only` (the 403 of the recheck route). Their English is in `self_manifest::REASONS` /
`NOT_ALLOWED` as `("id", "text")` pairs, the shape the guard's `_SERVER_MSG` reads.

## Routes

- `GET /v1/system/verify-status` (changed; still unauthenticated) adds `manifest`:
  `{project, version, target, state, reason_id, checked_at, files_checked, files_failed, row_id,
  standing, approval_row_id, approval, files: {valid, total_files, files_checked, files_passed,
  files_failed, files_missing, files_unexpected, reasons}}`, plus `file_integrity_ok`.
  `registry_ok` is now `state == verified`. `files_failed` at the top is the number of paths Verify did
  not pass (failed + missing + unreadable + unexpected).
  - The owner's session or this device (loopback with no forwarding header) also gets
    `files.paths[{path,status}]`, `detail` (where the code was loaded from) and `asked_about`.
    Anonymous readers get counts only.
- `POST /v1/system/verify-status/manifest` (new): the owner's session or this device. 200
  `{data:{manifest}}` after a check, 202 with the last result and `running: true` while one runs, 403
  `self_manifest.owner_or_device_only` for anyone else.
- Feature words: none. Settings: none (the release reads the `vars.CIRIS_REGISTRY_URL` repo variable).

## Substrate calls added (pinned sources)

- Persist (`~/CIRISServer-mls/persist-snap`, 63.3.1):
  - `Engine::file_trees_of`: `src/engine.rs:5392` → `ask/file_trees.rs:110`
  - `Engine::approval_standing`: `src/engine.rs:5347` → `ask/file_trees.rs:207`
  - `ask::rows::rows_by_family`: `src/ask/rows.rs:2331`
  - `emit::family_of_dimension`: `src/federation/edition2/emit.rs:457`
  - `ask::rows::decode_statement`, `edition2_voices`: as already used in `registry_builds.rs`
  - `RootError`: `src/ask/root.rs:67`
- Verify (7118d79, v25.2.0):
  - `BuildStanding::token`: `edition2/build_standing.rs:2205`
  - fields `stands`, `manifest_hash`, `file_manifest`: `edition2/build_standing.rs:2073-2116`
  - `file_manifest::FileManifest`: `edition2/file_manifest.rs`
  - `security::file_integrity::{check_full, FileManifest, FileCheckStatus}`: `security/file_integrity.rs:314, 138, 36`
- Edge (d7e3a1c, v47.6.3):
  - `MeshHandle::blobs`: `src/mesh/node.rs:7885`
  - `Blobs::pull`: `src/mesh/wire/blob.rs:760`
  - `Pull::done`: `src/mesh/wire/blob.rs:598`
  - `fetch_person` (through `SeatsUpstream`, unchanged): `src/mesh/node.rs:6701`
- libc 0.2.189 (in the lock): `dladdr` and `Dl_info` (`src/unix/mod.rs:2265`, linux_like, apple).

## Tests

Integration (`tests/self_manifest.rs`, `--features test-anchor`). Each test builds a node on persist's
test genesis with a pipeline granted for `ciris-server` (the recipe from `tests/registry_builds.rs`),
registers through the registry routes, and writes a fake installed tree.

| test | asserts |
|---|---|
| `registered_approved_and_matching_files_read_verified_in_verifys_words` | `verified`; the `standing` and `approval` tokens equal Persist's own `file_trees_of` / `approval_standing` tokens; 4/4 files; `__pycache__` is no finding; no fetch |
| `one_changed_byte_is_a_mismatch_naming_the_file` | `mismatch`, path `ciris_server/cli.py` `failed`, Verify's reason `modified` |
| `a_missing_file_is_a_mismatch_naming_it` | `ciris_server.libs/...` `missing` |
| `an_added_module_is_a_mismatch_naming_it` | `ciris_server/extra.py` `unexpected`; another package beside it is not walked |
| `no_row_is_not_registered_and_a_known_pipeline_is_asked_about` | `not_registered`, nobody asked; after another version's tree is held, its pipeline is asked once |
| `a_row_by_an_ungranted_key_is_not_taken` | never `verified`, no file compared; if held, its token equals Persist's and is `refused:` or `waiting:` |
| `a_tree_without_its_approval_waits_and_compares_nothing` | `waiting` / `approval_not_held` |
| `a_withdrawn_row_is_shown_in_verifys_words_and_never_verified` | after the pipeline's `claim_withdraw` of the tree row: the token equals Persist's, starts `refused:`, state `not_registered` / `row_refused` |
| `the_seam_returns_verifys_comparison_unchanged` | `compare_files` gives `check_full`'s counts and reason on the same folder |
| `verify_status_shows_the_answer_and_the_paths_only_to_this_device` | before a check: `waiting`, both flags false; a stranger's recheck is 403; this device's recheck is `mismatch` with paths; a stranger's GET has counts and no paths; after the fix `verified`, both flags true, `binary_ok` still true |

Unit tests (`src/self_manifest.rs`):
- the target is framed and meets the grammar;
- the tree of a wheel and of the binary;
- the token parse;
- one test per mapping line (10);
- paths hidden from anonymous readers;
- the retry schedule;
- the reason ids are unique.

Helpers used that I could not check by running: all of `tests/registry_builds.rs`'s setup, copied
(`Engine::with_signer_test_genesis`, `owner_binding_draft`, `submit_owner_binding`, `submit_voice`,
`pipeline_grant`, `grant_acceptance_draft`, `CompositeSigningKey::from_seeds`).

## Harness scenario (`harness/scenarios_077/manifest_scenarios.py`)

`self_manifest` runs on `fold-codes-only`: alice is booted from the installed wheel (`fold`), bob from
the binary. For each node it checks that:
- the first check ends unasked;
- the target is `wheel-*` for alice and `binary-*` for bob;
- the state is one of the five;
- no pass is claimed (`verified`, `registry_ok` and `file_integrity_ok` are all off);
- a recheck from loopback gives the same state;
- the wheel node's detail names `ciris_server`;
- a log line is written for each check.

**What the harness lacks:** its nodes boot on the release's baked genesis, whose holders are real
people, so no pipeline grant can be minted and no tree registered in a run. `verified` and `mismatch`
cannot be shown there. They need a node booted from an installed (or `test-anchor`) wheel on a test
genesis. `tests/self_manifest.rs` covers them.

## Assumptions not checked by reading (or not checkable without running)

1. That Verify reads `claim_withdraw` (a generic `withdraws`, head `None`) of a tree row as the
   pipeline's withdrawal (`build_row_state` → `build_manifest_withdrawn`). If it does not, the withdrawn
   test fails. That would be a real finding about how a pipeline withdraws a tree row; no dedicated
   producer exists in persist.
2. That persist's `person_rows` serves a pipeline's manifest rows to a non-seat. Edge answers empty for
   an identity "whose rows carry no owner binding or no occurrence", and a CI pipeline has an owner
   binding but likely no occurrence or route. `registry_builds` relies on the same pull.
3. That `dladdr` returns the absolute path Python used to `dlopen` `_native` (canonicalized afterwards),
   and that `GetModuleHandleExW` with `FROM_ADDRESS` finds the `.pyd`.
4. That pip installs the wheel's `ciris_server/` and `ciris_server.libs/` byte for byte. It does for
   regular files. Pip writes `.pyc` only into `__pycache__`, which Verify exempts.
5. That the desktop app or the node never writes inside `ciris_server/` at runtime. If it does, a `.py`
   written there would read as `unexpected`, and other files are not walked.
6. That maturin's `--strip` leaves the framed target literal in `.rodata`. It should, since stripping
   removes symbols, not data, and `black_box` keeps the literal referenced. The release job fails by
   name if it is missing.
7. That `https://api.registry.ciris-services-1.ai` is a node serving the 0.7.x build registry and is
   the right place to register. Set the `CIRIS_REGISTRY_URL` repo variable if it is not.
8. That the approval drafted through `/v1/builds/draft` with `cites: [tree_row]` is what
   `register-edition2 --approve` sends. It matches `the_real_tool_registers_a_file_tree_and_its_approval`.

## Questions for the owner

1. **`registry_ok` turns false on every node until the first registered tag.** Accept that, or keep it
   at "has a key" until the pipeline is granted? (The brief said verified-only; the app's trust page
   will show the drop.)
2. **Fetching on a plain node:** add a by-descriptor build-rows request in edge and persist (proposed
   above), or ship the granted pipeline's identity in the release so a fresh node knows whom to ask?
3. **Android:** should the release register Android wheels, once Verify has a rule for a library the
   app's packaging may strip? And iOS: should Verify compare the Python files only, leaving out the
   re-signed library?
4. **Standalone binaries:** register them too (one file per target, `binary-<triple>`)? Verify's
   `check_full` would walk the binary's folder (e.g. `/usr/local/bin`) for `.py` files, so the edition-2
   call from Verify should come first.
