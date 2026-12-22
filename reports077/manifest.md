# 0.7.7 work package: the node's own manifest check (CIRISServer#1091)

Nothing here was compiled or run (RULES.md); Python and YAML only syntax-parsed. Rounds 1 and 2 are committed
(5e412a39, 95eea169); rounds 3 and 4 are uncommitted on top. **The seam now calls Verify 26's
`edition2::file_tree::check_file_tree`** (read from `~/CIRISServer-mls/verify-26t`, Verify 26.0.0 uncommitted): the
worktree's Cargo.toml still pins Verify v25.2.0, so this compiles only on the integration tree that moves to Verify 26.

## Reason ids and their English (for the Client's 29 languages)

One id, one sentence, defined only in `self_manifest::REASONS` (a unit test checks each id is paired with English
exactly once in the file, and that no sentence says reset, wipe, safe, certified or names an internal component).
`{caches}` is the one placeholder: the app fills it from `manifest.files.caches`. Only `files_differ` is bad news;
`record_withdrawn` asks the person to update.

| reason_id | state | sentence |
|---|---|---|
| `self_manifest.verified` | verified | This version's files match the record registered by the project's build pipeline. |
| `self_manifest.files_match_with_caches` | files_match_with_caches | Every published file is unchanged. Python has also made {caches} working copies on this device. They aren't in the published record, so they weren't checked. |
| `self_manifest.files_differ` | mismatch | Some of this version's files differ from the record registered by the project's build pipeline. Reinstall this version from its official source. |
| `self_manifest.cannot_compare_yet` | not_checkable | This version is on record as published. It can't compare its own files with that record yet. |
| `self_manifest.install_folder_unreadable` | not_checkable | This version is on record as published, but this device couldn't read the folder it is installed in, so its files weren't compared. Nothing is known to be wrong. |
| `self_manifest.files_unreadable` | not_checkable | This version is on record as published, but some of its files couldn't be read, so the comparison couldn't finish. Nothing else is known to be wrong. |
| `self_manifest.record_unusable` | not_checkable | This version is on record as published, but that record can't be used to compare files. Nothing is known to be wrong with the files. |
| `self_manifest.not_registered` | not_registered | No record of this version from the project's build pipeline was found, so its files can't be checked yet. Nothing is known to be wrong. |
| `self_manifest.nobody_asked_yet` | waiting | This device hasn't been able to ask for this version's record yet. It will try again by itself. Nothing is known to be wrong. |
| `self_manifest.record_withdrawn` | not_registered | This version's published record was withdrawn. Update to the latest version. |
| `self_manifest.record_superseded` | not_registered | The project's build pipeline replaced its record of this version, and the new record hasn't arrived here yet. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.row_refused` | not_registered | This version's record isn't accepted, so its files can't be checked. Updating to the latest version is recommended. |
| `self_manifest.approval_refused` | not_registered | The release approval for this version isn't accepted, so its files can't be checked. Updating to the latest version is recommended. |
| `self_manifest.row_waiting` | waiting | This version's record is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.blob_not_held` | waiting | The list of this version's files is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.approval_not_held` | waiting | The release approval for this version is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.approval_waiting` | waiting | The release approval for this version is still being confirmed. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.store_unavailable` | waiting | This device couldn't read its own records just now. It will try again by itself. Nothing is known to be wrong. |
| `self_manifest.not_checked_yet` | waiting | This device hasn't checked its files yet. It will do so by itself shortly. Nothing is known to be wrong. |
| `self_manifest.no_installed_tree` | not_checkable | This device couldn't find where it is installed, so its files can't be checked. Nothing is known to be wrong. |
| `self_manifest.phone_app` | not_checkable | On phones the app store repackages the app, so its files can't be compared with the published record. Nothing is known to be wrong. |
| `self_manifest.standalone_binary` | not_checkable | This kind of install can't be compared with a published record yet. Nothing is known to be wrong. |
| `self_manifest.comparison_stopped` | not_checkable | This device started to compare its files and couldn't finish. Ask it to check again. Nothing is known to be wrong. |

## Round 4 changes

- `compare_files` calls `check_file_tree(&FileManifest, root, TreeWalk::ListedDirectories)` on the blocking thread
  and carries its reading over field for field into the server's own `FileTreeReading` (Verify's types stay inside
  that one function: it may still change). Paths are Verify's (up to 256 per class); the answer cuts them to 20 and
  shows them only to the owner's session or this device; `files.reason` is Verify's token (`equal`, `not_equal`,
  `not_checked:{reason}`).
- Mapping (record and approval standing): `equal` -> verified; `not_equal` with nothing mismatched, missing, not a
  file, unlisted (Verify counts caches apart) or unreadable, and caches > 0 -> files_match_with_caches; any other
  `not_equal` -> mismatch; `not_checked:root_not_a_directory` -> install_folder_unreadable,
  `:unreadable` -> files_unreadable, `:manifest_malformed` and `:occupied_root_not_walked` -> record_unusable, any
  other -> cannot_compare_yet.
- `files` is now shown whenever Verify was asked (with its token, also for `not_checked`); `null` only before.
- `record_withdrawn` has the Client's sentence; `files_match_with_caches` has the Client's sentence word for word.
- Trust root v2 not held / a head the node does not hold reads as Persist's `waiting:bundle` -> `waiting` /
  `row_waiting` (a unit test). A head held and outside the grant's lineage is Verify's refusal
  `build_row_other_head` -> `row_refused`.
- Tests with real files and Verify's real answer: verified (with another package beside, not walked),
  python caches -> files_match_with_caches (`files_failed_count` 0), one changed byte -> mismatch naming the path,
  a missing file, an added file of any type beside a cache -> mismatch. The enum tests keep every mapping line.

## Status

- **Done (written):**
  - The node reads its build's record through Persist (`file_trees_of`, `approval_standing`) and shows
    the standing tokens unchanged.
  - When it holds no record, it asks a seat about the shipped pipeline hint and about any pipeline
    known from held rows. It then tells "nobody could be asked" (`waiting`) from "a seat was asked and
    nothing arrived" (`not_registered`).
  - It hands the decoded tree and the folder to Verify 26's `check_file_tree` (one seam) and reduces
    the result to one of six states in one pure function, with a unit test per line.
  - `verify-status` answers at once in the settled shape; `?refresh=true` starts at most one check a
    minute.
  - The release side is `register-builds.yml` plus `tools/release/register_builds.py`.
- **Depends on the integration tree:** Verify 26 (uncommitted on its side); this worktree pins 25.2.0.
- **Blocked below the server (found by reading, not fixable here): a fresh node asking about the
  pipeline will get nothing.** Edge's PERSON_ROWS handler (`edge src/mesh/person_rows.rs:292-380`,
  v47.6.3) answers an EMPTY page for any identity whose rows do not include both an owner binding
  (`ownership:*`) and an `identity:occurrence`. A CI pipeline key has the binding but no occurrence. So
  `rows_about(pipeline)` returns nothing, and a fresh node reads `not_registered` even after the
  grant. The same holds for `registry_builds`' existing pipeline pull. Fixing it needs one of:
  - edge serves a key's federation-placed rows without the occurrence gate (for keys that are not
    persons), or
  - the pipeline key publishes an occurrence row, if the Constitution allows one for a machine key.
  Either needs the owner's word.

## The two questions checked by reading

1. **Is the owner's acceptance among what one `rows_about(pipeline)` returns? Yes, by persist's side.**
   - `ask::produce::grant_acceptance` (persist `src/ask/produce.rs:3244-3276`) calls
     `finish(pen, grantee, …)`, so the acceptance's `sub` is the GRANTEE (the pipeline), and its author
     is the owner.
   - `person_rows` returns "rows whose `sub` is the identity" (`src/ask/person.rs:344-376`).
   - The grant (`pipeline_grant`: `finish(pen, key, DELEGATES_TO, …)`) and the owner binding (`sub` =
     the bound key) also name the pipeline as `sub`.
   - The manifest and approval rows are authored by the pipeline. A counted row's voices travel with it.
   - No second request about the owner is needed.
   - This is persist's answer. Edge's gate (above) stops it before it leaves the seat.
2. **May a person's node ask a seat about a key it has no relation to? Persist yes, edge no (today).**
   - Persist's stranger path (`person.rs` docs at 361-370) serves rows that can reach a stranger: rows
     not placed at `self`. These are all `federation` here, so they reach it, judged per row by
     `may_receive_in`.
   - Edge's handler then applies the reachability gate (owner binding AND occurrence) before any entry
     leaves, and answers empty otherwise. See the blocker above.

## The pipeline hint

- `self_manifest::PIPELINE_HINT` =
  `urn:ietf:params:oauth:ckt:sha-256:ggFCZ2gKwZiTpH2VFO2ERpHrlSZQxj8Lk9yc17M6pP4`.
- Its doc says it is whom to ask, never a trust statement. Trust is only the grant and acceptance as
  Persist reads them.
- Discovery from held rows (the signers of any held `ciris-server` tree row) stays beside it, so a
  later key works without a release.
- `register_builds.py` defaults to the same key (`PIPELINE_KEY`; `CIRIS_PIPELINE_KEY` overrides it).
  A Python test checks that the release key and the server's hint are the same string.

## The six states (`summarize`, one pure function)

The record row is either not held (and a seat was or was not asked), or held, with its standing
token from Persist and whether its blob is held. The approval and the seam's reading only count once
the row is held, stands and has its blob.

| record | approval | seam reading | state / reason |
|---|---|---|---|
| not held, nobody asked | - | - | waiting / nobody_asked_yet |
| not held, a seat asked | - | - | not_registered / not_registered |
| held, blob not held | - | - | waiting / blob_not_held |
| `refused:build_manifest_withdrawn` | - | - | not_registered / record_withdrawn |
| `refused:build_manifest_superseded` | - | - | not_registered / record_superseded |
| other `refused:` | - | - | not_registered / row_refused |
| `waiting:` | - | - | waiting / row_waiting |
| stands | none | - | waiting / approval_not_held |
| stands | refused (withdrawn/superseded as above, else) | - | not_registered / approval_refused |
| stands | waiting | - | waiting / approval_waiting |
| stands | stands | none (blocking thread failed) | not_checkable / comparison_stopped |
| stands | stands | `not_checked:root_not_a_directory` | not_checkable / install_folder_unreadable |
| stands | stands | `not_checked:unreadable` | not_checkable / files_unreadable |
| stands | stands | `not_checked:manifest_malformed` or `:occupied_root_not_walked` | not_checkable / record_unusable |
| stands | stands | any other `not_checked:` | not_checkable / cannot_compare_yet |
| stands | stands | `equal` | **verified** |
| stands | stands | `not_equal`, caches > 0, and nothing mismatched, missing, not a file, unlisted (caches apart) or unreadable | **files_match_with_caches** |
| stands | stands | any other `not_equal` | **mismatch** |

- I also count "not a file" against a match with caches; Verify lists it as a class.
- `waiting` is said only where the node retries by itself (`next_try`: backoff 1 to 32 minutes).
  `not_registered` retries hourly.

## The seam

`compare_files(&FileManifest, root) -> FileTreeReading` (the server's own struct) calls
`ciris_verify_core::edition2::file_tree::check_file_tree(manifest, root, TreeWalk::ListedDirectories)` and copies
`verdict`/`not_checked`, `token()`, `listed`, `matched`, each `Found` (`count`, `paths`) of `mismatched`, `missing`,
`not_files`, `unlisted`, `unreadable`, and `unlisted_cache_files`. Verify's types appear nowhere else.

## `manifest` in `GET /v1/system/verify-status`

```
{project, version, target, state, reason_id, checked_at, row_id, standing, approval,
 files: null | {checked, passed, failed, missing, unexpected, caches, not_files, unreadable, reason: <Verify's token>},
 files_failed: [<= 20 relative paths]   (owner's session or this device),
 files_failed_count}
```

- `files` is `null` only before Verify was asked; with `not_checked:{reason}` it carries Verify's partial counts and
  token.
- `unexpected` is Verify's `unlisted` (caches apart); `caches` its `unlisted_cache_files`.
- `files_failed_count` = mismatched + missing + not_files + unlisted + unreadable (caches never count).
- `not_files` and `unreadable` are the two counts Verify's reading adds beyond the agreed shape.
- Other fields:
  - unchanged: `loaded: true`, `version`, `registry_ok` (key registered);
  - added: `verify_version`, read from the lock by `build.rs`;
  - changed: `binary_ok: false`, `binary_self_check: "unavailable:not_run"`;
  - not added: `file_integrity_ok`.
- `?refresh=true` is parsed by hand from the raw query, so a malformed query never causes a 400.

## Release side

- **`.github/workflows/register-builds.yml`:**
  - started by hand from main; the mode comes first in `run-name`; `send` is off by default;
  - `stage` holds no key: PyPI wheels, sha256 checked, one blob each;
  - `register` runs in `build-registry` with secrets `CIRIS_PIPELINE_ED25519_SEED` and
    `CIRIS_PIPELINE_MLDSA_SEED`: it checks out `github.sha`, unpacks the blobs as data
    (`filter="data"`) and runs no wheel code.
- **`tools/release/register_builds.py`:**
  - Lists every file under every top folder of the wheel, any name or extension, except `*.dist-info`.
  - Fails the job for a file at the top level of site-packages, a `*.data` folder, a link, or a path
    that is not plain.
  - Reads the target from the library's bytes, and skips phone wheels.
  - With `--send`:
    1. refuses a node older than 0.7.6, or one that holds another blob for the version and target;
    2. checks each node's draft against `CIRIS_PIPELINE_HEAD` and `CIRIS_PIPELINE_STANDS_ON` (public
       repository variables, set after the grant);
    3. signs once and checks the signer;
    4. sends the same statements to each node;
    5. reads back both rows standing with the blob held.
- `publish-pypi.yml` is unchanged; `release.yml` has one line naming the workflow.
- **Limit:** a `.pth` file in site-packages runs at Python's start, outside every listed folder.

## Platforms

| platform | answer in 0.7.7 |
|---|---|
| Linux, macOS, Windows wheels | `not_registered` (or `nobody_asked_yet`) until registered, then `cannot_compare_yet`; `verified`, `files_match_with_caches` or `mismatch` once Verify compares (an ordinary pip install will read `files_match_with_caches`) |
| Android, iOS | `not_checkable` / `phone_app` |
| standalone binary | `not_checkable` / `standalone_binary` (left out of 0.7.7) |

## Tests

**`tests/self_manifest.rs`:**
- `a_record_that_stands_and_is_approved_cannot_be_compared_yet_and_is_never_verified`: Persist's tokens
  are passed through, the seam reads `not_checked`, and `files` is null.
- `with_no_record_held_nobody_asked_waits_and_a_seat_asked_is_not_registered`, in three steps:
  1. an unreachable seat gives `nobody_asked_yet` (the hint is whom it tried);
  2. a reachable seat gives `not_registered`;
  3. a held other version adds its signer after the hint.
- `a_row_by_an_ungranted_key_is_not_taken`: the stranger is even the hint; never `verified` or a match.
- `a_tree_without_its_approval_waits_and_compares_nothing`.
- `a_withdrawn_row_is_shown_in_the_records_words_and_never_verified`: the token is
  `refused:build_manifest_withdrawn`, the reason `record_withdrawn`.
- `verify_status_answers_at_once_in_the_settled_shape_and_refreshes_at_most_once_a_minute`.

**Unit tests (`src/self_manifest.rs`):**
- the target and its framing;
- the hint is an identity reference;
- the tree of a wheel;
- the seam answers `not_checked`;
- the token parse;
- one test per mapping line (15 lines, plus one asserting that a match or mismatch needs both rows
  standing);
- the JSON shape, with caches, the 20-path cap and privacy;
- the retry schedule;
- `asks_refresh`;
- every reason id is unique, has a sentence with no internal names and no "certified" or "safe", and
  covers every summary.

**Python:**
- staging takes every file of any extension and refuses `.data`, loose files and non-plain paths;
- a dry run signs and posts nothing;
- one instant for every node;
- an old node, another blob, another key or another trust root stops it before any send;
- HEAD and STANDS_ON are required;
- a blob changed after staging is refused;
- the release key equals the server's hint;
- the key is kept apart (environment, secrets, data-only job).

**Harness:** `harness/scenarios_077/manifest_scenarios.py`. The wheel node reads `not_registered` or
`nobody_asked_yet`, and the binary node `standalone_binary`. It cannot show a standing record, since
the harness genesis holders are real people.

## Assumptions not checked by reading

1. Verify reads persist's generic `claim_withdraw` of a tree row as `build_manifest_withdrawn`; the
   withdrawn test now asserts it.
2. The `ciris-verify` PyPI package ships `ciris-build-sign`, and its `--dry-run` writes
   `<statement>.approval`.
3. Sending the same statements to a node that already holds a row for the same blob is harmless (the
   script skips nodes where both rows stand).
4. maturin's `--strip` keeps the framed target string; staging refuses the wheel by name if not.
5. The field names of Verify's `FileTreeReading` may change before it ships; the mapping is one edit.

## Questions for the owner

1. **The edge gate:** should PERSON_ROWS serve a non-person key's federation rows without an
   occurrence, or should the pipeline key publish an occurrence? Without one of these the shipped
   hint asks and gets nothing.
2. Should `CIRIS_PIPELINE_HEAD` and `CIRIS_PIPELINE_STANDS_ON` be repository variables (as written)
   or constants in the script, as the Agent has them?

## Round 4: the same check for the assistant's tree, from Python (branch `wip/077/manifest-2`)

Written, not compiled or run.

- **`ciris_server.check_build(project, version, target, root, walk="listed_directories") -> dict`**
  (`src/python.rs`). Built by the same code as the node's own check:
  - `self_manifest::check_build(engine, upstream, subject, root, walk, landing)` builds an
    `InstalledTree` for `root` and calls `check`. There is no second copy; the node's `SelfCheck` uses
    `check` too.
  - The dict has the members of verify-status's `manifest` (`Report::to_json_for_host`): the owner's
    view, plus every path Verify reported in `files_failed` (Verify's own cap of 256 per class, not
    cut to 20) and the same paths by class in `files_failed_by_class`.
  - It runs through `block` (persist's runtime, a sized worker thread, GIL released), so it works
    while the node runs in the same process.
  - With no node store open it raises `RuntimeError` (the module's usual "no persist Engine is open").
    With a store and no mesh, a seat cannot be asked, and the answer is `waiting` / `nobody_asked_yet`.
  - When a seat is asked it may take up to 20 s (`LANDING`).
  - A bad `walk` raises `ValueError`.
- **Walk.** New `self_manifest::Walk { ListedDirectories (default), WholeRoot }`, carried on `InstalledTree`
  and mapped to Verify's `TreeWalk` inside `compare_files` only.
- **Hints by project.** `PIPELINE_HINTS` has `ciris-server` →
  `…ggFCZ2gKwZiTpH2VFO2ERpHrlSZQxj8Lk9yc17M6pP4`, and `ciris-agent` →
  `urn:ietf:params:oauth:ckt:sha-256:fE2ngZUsFNfE2bkmOwhrPZhK11qa2H7He9bqi1qm14Q`. Read it with `hints_for(project)`.
  - **Where I found the agent's key:** CIRISAgent main, `tools/release/register_builds.py`, constant
    `PIPELINE_KEY`, documented there as "the pipeline key the grant names (December 2026 ceremony)".
    I read it on 2026-12-22 with `gh api …/contents` for the release-side work.
  - Not found in this repository. Neither `src/ceremony_plan.rs` nor `tools/genesis-ceremony` carries
    the 2026-12-20 pipeline list, and its keys appear in no file here.
  - Please check it against the ceremony plan, and against the row e19b9e8a… on a serve node: its
    `pipeline` member in `GET /v1/builds/ciris-agent/3.0.11?target=python-source-tree`.
  - Discovery from held rows (`pipelines_of`) still runs beside the hints.
- **`src/registry_legacy.rs`.** Every "no standing build of …" text now ends with
  " (no project was named; ciris-agent is assumed)" when the request named no project
  (`ProjectQuery::assumed`; a unit test). Text only.
- **Exports and docs.**
  - `check_build` is added to `python/ciris_server/__init__.py`: the `__all__` list and the module doc's
    list of functions.
  - `tests/python_module_smoke.py` checks its parameter names.
  - README gets one line in "A node *and* a client".
- **Tests (`tests/self_manifest.rs`).** The test pipeline's grant now names `ciris-server` and
  `ciris-agent`.
  - `check_build_reads_another_projects_tree_by_the_same_code` covers a `ciris-agent`
    `python-source-tree` record:
    - equal reads `verified`, with the row id and `files.checked` of 3;
    - one changed file reads `mismatch`, with the path in `files_failed` and in
      `files_failed_by_class.mismatched`;
    - no record of 9.9.9 reads `not_registered`, after asking about the agent's hint first and then
      the held tree's signer.
  - `check_build_walks_an_app_folder_whole_when_asked` covers a tree with a top-level `main.py`:
    - `WholeRoot` reads `verified`;
    - `ListedDirectories` reads `not_checkable` / `record_unusable` (Verify's
      `not_checked:occupied_root_not_walked`);
    - a file added at the top reads `mismatch` under `WholeRoot`.
  - Unit tests: every hint is an identity reference and `hints_for` reads the table; `Walk::of_word`.
- **No new reason id, route or feature word.**
- **Not verified:**
  - that the agent's key above is the one the grant names;
  - that pyo3 0.29's `py.import(...)?.call_method1(...)?.unbind()` gives a `Py<PyAny>`
    (`src/traces/py.rs` uses the same calls);
  - that Verify 26's `TreeWalk::WholeRoot` is spelled as in the copy I read.

## Round 5: the binary manifest of each wheel's library (branch `wip/077/manifest-3`)

Written, not run. The Python and YAML were syntax-parsed only.

### What was written
- **`tools/release/register_builds.py`**: each published wheel now gets two records.
  1. The file manifest, as before.
  2. The binary manifest (`provenance:build_manifest:{triple}`, a `ciris-binary-manifest/1` blob).
     - `stage` makes it with `ciris-manifest-tool generate-blob --binary <ciris_server/_native*> --project
       ciris-server --version V --target <triple> --inline-functions --output …`.
     - The library is the one inside the unpacked PyPI wheel, sha256 checked against PyPI, so it is never
       one from a build folder.
     - `register` sends it with `ciris-build-sign register-edition2 --manifest <blob>` and no `--approve`.
       In 26.1.0 the flag is `--manifest`; there is no `--kind` (`src/ciris-build-tool/src/sign.rs`, the
       `RegisterEdition2` arguments, around line 337).
     - It goes through the same dry run, the same per-node checks (version, another blob, the node's own
       draft with `kind: build_manifest`), one signing, and the same read-back on every node. Here the
       read-back means: a standing `build_manifest` row naming our blob, with the blob held.
- **One failure never hides another.**
  - `stage` records each failure in `index.json` under `failed`, naming the wheel and the kind (`wheel`,
    `file_manifest` or `build_manifest`), and goes on.
  - `register` registers every other record, then fails with one line per record that did not register,
    staging failures included.
  - Two things still stop everything, as before: a node older than 0.7.6, and missing
    `CIRIS_PIPELINE_HEAD` / `CIRIS_PIPELINE_STANDS_ON`.
- **`register-builds.yml`**: the stage job also installs `ciris-manifest-tool`. It is built with
  `cargo install --git CIRISVerify --tag v<the Verify tag in Cargo.toml> ciris-manifest-tool --locked`,
  because no Python package ships it.
  - A Cargo.toml that pins Verify by rev fails the step by name.
  - The register job is unchanged in shape. It holds the key and only takes blobs.
- **`src/self_manifest.rs`**: a NOT WIRED note in `SelfCheck::run_now` marks where the node knows its own
  build's row and would hand it to `set_host_build`. Nothing calls it.
- **Tests**: `tests/python/test_register_builds.py` is rewritten.
  - Staging:
    - both records per server wheel, none for a phone wheel;
    - the binary blob is made from the library bytes inside the wheel;
    - the binary target is the triple;
    - a sha mismatch, a missing target, a non-plain path or a failing `generate-blob` is named while the
      other records (the same wheel's file manifest included) are still staged.
  - Registering:
    - a dry run signs and posts nothing;
    - all four records reach all three nodes at one instant, with no approval on a binary manifest and a
      draft of each kind;
    - another blob for one target is named and the other three still register;
    - a staging failure is named after the others register;
    - a standing build is not re-sent;
    - another key, another trust root, or missing public values stop every send;
    - a blob changed after staging is named.

### 2. Target names
- The binary manifest's target is the plain Rust triple, e.g. `x86_64-unknown-linux-gnu`,
  `aarch64-apple-darwin` or `x86_64-pc-windows-msvc`.
- That is what Verify's runtime looks itself up by: `registry::current_target()`
  (`verify-261/src/ciris-verify-core/src/registry.rs:1662-1676`) returns `env!("TARGET")` off Android, and
  the ABI names `android-arm64-v8a`, `android-armeabi-v7a` and `android-x86_64` on Android.
- Verify is compiled into our `_native` for the wheel's own target, so its `TARGET` is the same triple
  cargo gives our `build.rs`. The release therefore takes the triple from the library's framed
  `wheel-<triple>` and drops the `wheel-` prefix (`binary_target`).
- **Not checked by reading:** the reader 26.3.0 will use behind `set_host_build`. If it takes the target
  from the host rather than from `current_target()`, the node must pass the same triple.
  `self_manifest::target()` minus `wheel-` gives it.

### 3. Where the installed library cannot equal the wheel's
- **Hashing:** the blob's `binary_hash` is `binary_format::canonical_binary_hash`. For Mach-O this is
  SHA-256 of the `__TEXT` code region, "stable across codesign". For ELF and PE it is SHA-256 of the whole
  file.
- **Wheels, no difference:**
  - pip writes the wheel's files byte for byte; it compiles `.pyc` only into `__pycache__`.
  - Our wheel build does every post-link step before the wheel is final: maturin `--strip`, and on Linux
    patchelf through maturin. No later step in our tooling signs or rewrites `_native`; I found no
    signtool or codesign on it in `build-wheels.yml`.
  - So Linux x86_64/aarch64, macOS (even if a user re-signs, since `__TEXT` is what is hashed) and Windows
    wheels installed with pip can match.
- **Cannot match:**
  - **Windows desktop installer** (`windows-installer.yml`): it builds its OWN wheel (`maturin … --out
    dist-wheel`) and freezes it with PyInstaller, so its `_native.pyd` is a different compile from the
    PyPI file. A user of that installer never has the registered library. Fixes: build the installer from
    the PyPI wheel of the tag, or register the installer's library too, under its own target. UPX
    compression in PyInstaller would also rewrite it; it is not set here, but it is PyInstaller's default
    when UPX is on the runner's PATH.
  - **iOS:** the library is re-signed and wrapped in a framework, and App Store distribution encrypts
    `__TEXT` (FairPlay). The hashed region changes, so Level 1 cannot pass this way. It is not registered.
  - **Android:** Verify names Android by ABI, not by the triple, and the library runs from the agent's
    app package, which is the agent's build, not this wheel. It is not registered, and Verify knows this
    already.
  - **The standalone `ciris-server` binary** (`release.yml`): not registered (round 2).
- **Assumption:** the macOS `.app` from `desktop-installers.yml` installs the PyPI wheels with pip (it runs
  `pip install ciris-agent==…`), so it can match. I did not trace whether it signs anything inside the app.

### Not checked by reading
1. That the `ciris-verify` PyPI package and `cargo install … ciris-manifest-tool` at the same tag produce
   blobs whose `tool` member names the same Verify version.
2. That a stripped `_native` still gives `generate-blob` the `ciris_verify_*` functions. CI's FFI-fold
   check says they stay exported, but the tool's parser table for ELF and Mach-O was not read.
   `NoFunctionsFound` would be named per target.
3. The blob's size with `--inline-functions`. The store keeps blobs of up to 1 MiB inline, and about 84
   functions is far below that.
