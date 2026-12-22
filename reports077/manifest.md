# 0.7.7 work package: the node's own manifest check (CIRISServer#1091), round 2

Nothing here was compiled or run (RULES.md). The Python and YAML files were only syntax-parsed.

## Reason ids and their English (for the Client's 29 languages)

One id, one sentence, used only through `self_manifest::REASONS`. Only `files_differ` is bad news.

| reason_id | state | sentence |
|---|---|---|
| `self_manifest.verified` | verified | This version's files match its published record. |
| `self_manifest.files_differ` | mismatch | Some of this version's files differ from its published record. Reinstall this version from its official source. |
| `self_manifest.cannot_compare_yet` | not_checkable | This version is on record as published. It can't compare its own files with that record yet. |
| `self_manifest.not_registered` | not_registered | This version has no published record here yet, so its files can't be checked. Nothing is known to be wrong. |
| `self_manifest.row_refused` | not_registered | This version's published record isn't accepted, so its files can't be checked. Updating to the latest version is the safest choice. |
| `self_manifest.approval_refused` | not_registered | This version's release approval isn't accepted, so its files can't be checked. Updating to the latest version is the safest choice. |
| `self_manifest.row_waiting` | waiting | This version's published record is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.blob_not_held` | waiting | The list of this version's files is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.approval_not_held` | waiting | This version's release approval is still arriving. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.approval_waiting` | waiting | This version's release approval is still being confirmed. This device will check again by itself. Nothing is known to be wrong. |
| `self_manifest.store_unavailable` | waiting | This device couldn't read its own records just now. It will try again by itself. Nothing is known to be wrong. |
| `self_manifest.not_checked_yet` | waiting | This device hasn't checked its files yet. It will do so by itself shortly. Nothing is known to be wrong. |
| `self_manifest.no_installed_tree` | not_checkable | This device couldn't find where it is installed, so its files can't be checked. Nothing is known to be wrong. |
| `self_manifest.phone_app` | not_checkable | On phones the app store repackages the app, so its files can't be compared with the published record. Nothing is known to be wrong. |
| `self_manifest.standalone_binary` | not_checkable | This kind of install can't be compared with a published record yet. Nothing is known to be wrong. |
| `self_manifest.comparison_stopped` | not_checkable | This device started to compare its files and couldn't finish. Ask it to check again. Nothing is known to be wrong. |

## Working and not working

**Written:**
- The node reads its build's record (Persist's `file_trees_of` and `approval_standing`) and shows the
  standing tokens unchanged.
- It passes the decoded tree and the installed folder to one seam, and answers `verify-status` in the
  shape settled with the Client.
- `?refresh=true` starts one background check at most once a minute. The route never waits for it.
- The release side is a separate, owner-approved workflow, built on the Agent's design.

**Not working by design:**
- The seam compares nothing (`NotChecked { why: "no_comparison_in_verify" }`). A record that stands
  and is approved reads `not_checkable` / `cannot_compare_yet`, never `verified`.
- `verified` and `mismatch` are written and unit-tested against the seam's enum. Swapping in Verify's
  function changes only the body of `compare_files`.

**Not working until the ceremony:**
- No pipeline is granted for `ciris-server` yet. Every wheel node answers `not_registered` until a
  version is registered with `register-builds.yml`.

## Changes this round, over the first commit (5e412a39)

- **`src/self_manifest.rs`**: rewritten.
  - **Removed:**
    - the conversion to Verify's older type and the call to `check_full`;
    - my own `dladdr`/Windows module lookup. It is replaced by Verify's
      `registry::self_module_path()` (`registry.rs:1512`), which also refuses an APK-mapped library;
    - the POST route.
  - **Seam:** `compare_files(&FileManifest, &Path) -> FileComparison { Compared(FilesResult) | NotChecked { why } }`.
  - **Not checkable:** phones answer `phone_app`. The standalone binary answers `standalone_binary`
    (left out of 0.7.7: there is no comparison of a running module with an edition-2 binary manifest).
  - **`waiting`:** only for reasons the node retries by itself (`next_try`).
- **`src/health.rs`**:
  - `verify_status` takes `RawQuery`. `?refresh=true` is parsed by hand, so a malformed query can
    never turn the answer into a 400.
  - Unchanged: `loaded: true`, `version`, and `registry_ok` (key registered).
  - New: `verify_version`, from `build.rs` reading `ciris-verify-core` in the lock (Verify exports no
    version constant).
  - Changed: `binary_ok: false`, `binary_self_check: "unavailable:not_run"`.
  - New: `manifest`.
  - Removed: `file_integrity_ok`.
  - `verify_status_router` now takes the `SelfCheck`. The `_with` variant is gone.
- **Self-check:** Verify does have `registry::verify_self_against_manifest` (`registry.rs:1688`), but
  it compares the file Verify's code runs from with a CIRISVerify release's binary manifest. Linked
  statically, that file is the server's own `_native` library, which no CIRISVerify manifest lists. So
  nothing is run and nothing is claimed.
- **Workflows:**
  - `publish-pypi.yml` is back to its original; the release job is removed.
  - `release.yml`'s TODO is replaced by one line naming `register-builds.yml`.
- **New `.github/workflows/register-builds.yml`:** `workflow_dispatch` from main, inputs `versions`
  and `send` (default off), with the mode first in `run-name`. Two jobs:
  1. `stage`, no key: takes PyPI's released wheels, checks each against PyPI's sha256, makes one blob
     per wheel with `ciris-build-sign file-manifest`.
  2. `register`, environment `build-registry`, secrets `CIRIS_PIPELINE_ED25519_SEED` and
     `CIRIS_PIPELINE_MLDSA_SEED` (base64): checks out `github.sha`, takes the blobs as data
     (tar `filter="data"`), runs no wheel code.
  The tool is `pip install ciris-verify==<the Verify tag in Cargo.toml>`.
- **New `tools/release/register_builds.py`** (`stage` / `register`):
  - The folders listed are taken from the wheel: every top folder but `*.dist-info` and `*.data`.
  - Refused: a loose top-level file, a link, and any path that is absolute, contains `..` or contains a backslash.
  - The target is read as bytes from `ciris_server/_native*` (the framed
    `ciris-self-manifest-target=…;`); a wheel without it (before 0.7.7) is refused. Phone wheels are skipped.
  - `register` without `--send` sends GETs only.
  - With `--send`, every node is judged before any is written to:
    1. refuse a node older than 0.7.6;
    2. stop when any row about the version and target names another blob;
    3. the node's own draft must name `CIRIS_PIPELINE_HEAD` and `CIRIS_PIPELINE_STANDS_ON`;
    4. one signing (`--dry-run`), with the pipeline key checked in the row and in the approval;
    5. the same statements go to each node not already standing;
    6. read back: the file-tree row and its approval stand, with our blob held.
- **Tests:**
  - New `tests/python/test_register_builds.py` and `tests/python/test_register_builds_keeps_the_key_apart.py`.
    Both run in ci.yml's CSD/4 step and in preflight (`register-builds`).
  - `tests/self_manifest.rs` is rewritten (below).
- **Localization:** the queued ids are updated to the 16 above. The route line is removed from
  `routes.tsv`, since there is no new route.
- **Harness:** `harness/scenarios_077/manifest_scenarios.py` updated (below).

## The `manifest` object

```
{project, version, target, state, reason_id, checked_at, row_id, standing, approval,
 files: null | {checked, passed, failed, missing, unexpected, reason},
 files_failed: [<= 20 relative paths]   (owner's session or this device only),
 files_failed_count}
```

`files` is `null` while nothing was compared, so every node in 0.7.7 sends `null`. I chose `null`
over zero counts: a 0 would read as "checked nothing and found nothing wrong".

## Targets

- `wheel-{cargo TARGET triple}`, from a compile-time `build.rs` env. The library carries it framed;
  the release reads it from the library, so the node and the release cannot disagree.
- Printable ASCII, at most 64 bytes, no `:`.
- Windows and Linux files differ, so there is one record per wheel and target.

## Fetching a row this node does not hold

Unchanged from round 1:
1. the node's own store;
2. a tree row held without its blob: the blob is pulled by edge's `Blobs::pull`;
3. no tree row held: a seat is asked for the rows about each pipeline the node can name (edge PERSON_ROWS).

No path fetches a build row by project and version today. A fresh node that holds no
`ciris-server` tree row has nobody to ask, and answers `not_registered`. The fix belongs in edge and
persist: a by-descriptor build-rows request.

## Platforms

| platform | installed folder | answer in 0.7.7 |
|---|---|---|
| Linux x86_64/aarch64 wheel | `self_module_path` → `site-packages/ciris_server/_native.abi3.so`; root = site-packages | `not_registered`, then `not_checkable`/`cannot_compare_yet` once registered; `verified`/`mismatch` when Verify compares |
| macOS wheel | same | same |
| Windows wheel | `_native.pyd` | same |
| Android, iOS | not looked for | `not_checkable` / `phone_app` |
| standalone binary | not looked for | `not_checkable` / `standalone_binary` |

**Limit:** a `.pth` file in site-packages runs at Python's start and lies outside every folder a
record lists. No record speaks for it.

## Tests

**`tests/self_manifest.rs`** (test genesis, a granted pipeline):
- `a_record_that_stands_and_is_approved_cannot_be_compared_yet_and_is_never_verified`:
  - tokens equal Persist's;
  - the seam's `NotChecked` is passed on;
  - `files` is null.
- `no_row_is_not_registered_and_a_known_pipeline_is_asked_about`.
- `a_row_by_an_ungranted_key_is_not_taken`.
- `a_tree_without_its_approval_waits_and_compares_nothing`.
- `a_withdrawn_row_is_shown_in_the_records_words_and_never_verified`:
  - the token is passed through and is `refused:`;
  - the state is `row_refused`.
- `verify_status_answers_at_once_in_the_settled_shape_and_refreshes_at_most_once_a_minute`:
  - `loaded`, `binary_ok: false`, `unavailable:not_run`, `registry_ok` true for a keyed node, no
    `file_integrity_ok`, and `verify_version` are present;
  - the state is `waiting` before any check;
  - a refresh starts one check;
  - a second refresh starts nothing and answers at once with the last result;
  - a stranger gets no `files_failed`, and this device gets the list.

**Unit tests in `src/self_manifest.rs`:**
- the target and its framing;
- the tree of a wheel (Unix and Windows paths);
- the seam answers `NotChecked`;
- the token parse;
- one test per `summarize` line (11), including `cannot_compare_yet` and the `verified`/`mismatch`
  lines against `Compared`;
- the JSON shape, with the 20-path cap and privacy;
- the retry schedule;
- every `waiting` reason is retried;
- `asks_refresh`;
- every reason id is unique, has a sentence without internal names, and covers every summary.

**Python:**
- staging:
  - one record per server wheel and none for a phone;
  - folders come from the wheel, dist-info is excluded;
  - sha256 mismatch, missing target and non-plain paths are refused.
- registering:
  - a dry run signs and posts nothing;
  - every node gets the same instant;
  - an old node, another blob, another key or another trust root stops it before any send;
  - a standing build is not re-sent;
  - the public values are required;
  - a blob changed after staging is refused.
- the key stays apart:
  - the secrets appear only in the `register` job, in `build-registry`;
  - no other workflow names them;
  - the register job runs nothing from PyPI or a wheel;
  - starts by hand from main, sends only when asked, and the mode comes first.

## Harness

`self_manifest` runs on `fold-codes-only`:
- the wheel node answers `not_registered` with a `wheel-` target;
- the binary node answers `not_checkable` / `standalone_binary` with a `binary-` target;
- `binary_ok` is false and `binary_self_check` is `unavailable:not_run`; there is no
  `file_integrity_ok`, and `verify_version` is present;
- `?refresh=true` answers 200. The scenario asks again until a check runs, because of the one-a-minute
  limit;
- each finished check writes a log line.

The harness cannot mint a pipeline grant (its genesis holders are real people), so a record that
stands is shown only in `tests/self_manifest.rs`.

## Substrate calls

- Persist 63.3.1:
  - `Engine::file_trees_of` (`engine.rs:5392`)
  - `Engine::approval_standing` (`engine.rs:5347`)
  - `ask::rows::rows_by_family` (`ask/rows.rs:2331`)
  - `emit::family_of_dimension` (`federation/edition2/emit.rs:457`)
  - `decode_statement` and `edition2_voices`, as in `registry_builds.rs`
- Verify 25.2.0:
  - `registry::self_module_path` (`registry.rs:1512`)
  - `BuildStanding::token` (`edition2/build_standing.rs:2205`), only on what Persist returned
  - `edition2::file_manifest::FileManifest`
- Edge 47.6.3:
  - `MeshHandle::blobs` (`mesh/node.rs:7885`)
  - `Blobs::pull` (`mesh/wire/blob.rs:760`)
  - `Pull::done` (`:598`)

## Assumptions not checked by reading

1. Verify reads persist's generic `claim_withdraw` of a tree row as the pipeline's withdrawal. The
   withdrawn test will show it.
2. Edge's PERSON_ROWS serves a pipeline's rows to a non-seat. A CI key likely has no route.
3. The `ciris-verify` PyPI package ships `ciris-build-sign`, and `register-edition2 --tree-manifest
   --approve --head --stands-on --asserted-at --dry-run --statement-output` writes the approval
   statement at `<path>.approval` (the tool's help says so).
4. Sending the same statements to a node that already holds an earlier run's row for the same blob is
   harmless. Verify's equivocation rule compares `build`/`tree` members, which would be identical, but
   I did not trace it. The script skips nodes where both rows already stand.
5. A wheel's PyPI platform tag contains `android` or `ios` for phone wheels.
6. maturin's `--strip` keeps the framed target string. The stage step refuses the wheel by name if not.

## Questions for the owner

1. The pipeline key id, the trust-root head and the acceptance row id go in as repository variables
   `CIRIS_PIPELINE_KEY`, `CIRIS_PIPELINE_HEAD` and `CIRIS_PIPELINE_STANDS_ON`, set after the ceremony.
   Or bake them as constants, as the Agent does?
2. Plain-node fetching: a by-descriptor build-rows request in edge and persist, or ship the pipeline's
   identity in the release?
