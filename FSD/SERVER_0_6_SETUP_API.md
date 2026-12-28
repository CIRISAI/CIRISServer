# Server 0.6 first run: the setup API (client reference)

Status: built on `feat/0.6-setup` (base `feat/0.6-v62-47` @ 77f46205; edge 000e2739,
persist d5c98b11, Verify v23.8.2). Code: `src/setup_options.rs`, `src/prior_mesh.rs`,
the `prior_mesh` field in `src/auth/bootstrap.rs`, the mesh wiring in
`src/mesh_runtime.rs` and `src/compose.rs`. Tests: `tests/setup_first_run.rs`.

## 1. `GET /v1/setup/options`

Auth: open before the node is claimed (no session, any address). After the claim:
the owner session (`Authorization: Bearer <SYSTEM_ADMIN session>`), else
401/403 as the other owner routes answer.

```json
{
  "announce": {"default": true},
  "shaping": {
    "node_class": "server",
    "positions": ["off", "offering", "shaped_only"],
    "default_position": "offering",
    "link_count": 8,
    "classes": [
      {"class": "server",         "on_by_default": true,  "mean_latency_ms": 200,  "bytes_per_s": 7000, "monthly_cell_bytes_each_way": 145152000000, "monthly_cover_bytes_each_way": <edge>, "file_1mb_ms": 149797},
      {"class": "home",           "on_by_default": false, "mean_latency_ms": 500,  "bytes_per_s": 2800, "monthly_cell_bytes_each_way": 58060800000,  "monthly_cover_bytes_each_way": <edge>, "file_1mb_ms": 374492},
      {"class": "phone_wifi",     "on_by_default": false, "mean_latency_ms": 1000, "bytes_per_s": 1400, "monthly_cell_bytes_each_way": 29030400000,  "monthly_cover_bytes_each_way": <edge>, "file_1mb_ms": 748983},
      {"class": "phone_cellular", "on_by_default": false, "mean_latency_ms": 4000, "bytes_per_s": 350,  "monthly_cell_bytes_each_way": 7257600000,   "monthly_cover_bytes_each_way": <edge>, "file_1mb_ms": 2995932}
    ],
    "files_max_bytes": {"off": null, "offering": null, "shaped_only": 0}
  },
  "relay": {
    "default": {"off": true, "offering": true, "shaped_only": true},
    "carries": {"shaped_only": "rows_and_tier_packets"},
    "reach": {"announced": "all", "unannounced": "contacts_only"},
    "can_opt_out": true,
    "phone_wifi_charging_only": false,
    "is_fact": false
  },
  "anonymous": {
    "available": false,
    "refusal_token": "onion_tier_unavailable_floor",
    "text": "The mesh is not large enough for anonymous mode yet",
    "relays_per_layer": [],
    "min_relays_per_layer": 3
  }
}
```

Field sources:

| field | source |
|---|---|
| `shaping.classes[*]` except `file_1mb_ms` | edge `ShapingPolicy::wizard_class_table(8)` (`src/mesh/shape/book.rs`), serialized as is. The numbers above are edge 000e2739's; `<edge>` = `monthly_cover_bytes_each_way` as edge computes it (cell bytes plus seal, packet header and proof overhead). Read them from the response, never from this page. |
| `file_1mb_ms` | the server's only number: `ceil(1_048_576 * 1000 / bytes_per_s)` (integer ceiling) |
| `mean_latency_ms` | edge; `null` only for an off class (never in this table) |
| `shaping.default_position` | edge `ShapingPolicy::for_node(class, ..).position()`: `"offering"` on the server class, `"off"` elsewhere. On `phone_wifi` / `phone_cellular` it is an object: `{"wifi": "off", "cellular": "off"}` |
| `shaping.files_max_bytes` | 0.6 rev 16: the largest file (whole size, bytes) a node at each position delivers, so the wizard never over-promises. `null`: no shaped-link bound (the 1 MiB inline cap applies); `0`: no files. One constant per position (`setup_options::FILES_MAX_BYTES_OFF` / `_OFFERING` / `_SHAPED_ONLY`). `shaped_only` is `0` in 0.6.0: the shaped tier carries rows only and persist has no in-row file member yet; it becomes `16384` (the shaped tier's bound) when that member lands. On a shaped_only node every file upload and pull (of bytes not held) ends by name: over 16 KiB `mesh_shape_file_too_large` (edge's token, 413), otherwise `mesh_wire_shape_never_shaped` (409, the shaper's own token, edge `mesh::wire::shaper::TOKEN_NEVER_SHAPED`) |
| `shaping.node_class` | the host: a phone build (android/ios) is `phone_wifi`; a person's desktop or the desktop app's node (`host_kind::is_desktop`) is `home`; anything else `server`. `CIRIS_DEVICE_CLASS` = `phone_wifi`/`phone`/`phone_cellular`/`home`/`laptop`/`desktop`/`server` overrides |
| `relay.can_opt_out` / `relay.is_fact` | `!seat` / `seat`, where seat = `Engine::is_canonical(this node)` (a serve seat) |
| `relay.phone_wifi_charging_only` | `true` on the phone classes |
| `anonymous` | edge `onion_tier_status(counts, liveness)` on the running mesh's own deal (`MeshHandle::onion_tier()`). No mesh, or no onion tier: `available: false`, the floor token, edge's `ANONYMOUS_UNAVAILABLE_TEXT`, `relays_per_layer: []`. Available: `refusal_token: null`, `text: null`, the three counts. Floor met but not liveness: `onion_tier_unavailable_liveness` |

## 2. `POST /v1/setup/options`

Auth: before the claim, loopback callers only (403 otherwise, plain text, as the other
setup routes). After the claim: the owner session.

Request (all four members required, no others):

```json
{"announce": false, "shaping": "offering", "relay": true, "anonymous": false}
```

On a phone class `shaping` is `{"wifi": "<pos>", "cellular": "<pos>"}` (a single string is
also accepted there and used for both networks). `<pos>` is one of `off`, `offering`,
`shaped_only`.

Success, 200:

```json
{"applied": {"announce": false, "shaping": "offering", "relay": true, "anonymous": false},
 "effective": "next_start"}
```

`applied` echoes the kept choices in the request's shape. `effective` is always
`"next_start"` at this edge pin: edge 000e2739 has no runtime setter for shaping, relay or
`announced` (they are `MeshConfig` fields read at `Mesh::start`). The choices are kept in
`<home>/setup_options.json` (written to a temp file, then renamed) and the mesh reads them at
its next start: shaping = edge `ShapingPolicy::for_node(class, owned, relay_opt_out =
!relay).with_position(pos)`; relay off = `OnionConfig.relay = OptedOut`; announce =
`MeshConfig.announced`; anonymous = `MeshHandle::onion_enable_anonymous()` right after start
(edge refuses it again if the tier fell below the floor; logged by token). Without a kept
choice the mesh starts exactly as before (no shaper, relay default, announced).

Refusals, one shape, checked in this order; the first one that fires is returned and
NOTHING is kept or applied:

| order | condition | status | body |
|---|---|---|---|
| a | `announce` and `anonymous` both true | 409 | `{"reason_id": "setup_anonymous_requires_unannounced", "field": "anonymous", "text": "Anonymous mode needs an unannounced node"}` |
| b | `anonymous` true while the tier is unavailable | 409 | `{"reason_id": "onion_tier_unavailable_floor" \| "onion_tier_unavailable_liveness", "field": "anonymous", "text": "The mesh is not large enough for anonymous mode yet", "relays_per_layer": [n, n, n]}` (`[]` when no mesh runs) |
| c | `relay` false on a serve seat | 409 | `{"reason_id": "setup_seat_must_relay", "field": "relay", "text": "A serve seat always relays"}` |

Outside the contract's three refusals, the same body shape is used for:

- 400 `setup_options_bad_request`, `field` = `"body"` (not the request shape) or `"shaping"`
  (a per-network object on a non-phone node);
- 503 `setup_options_store_unavailable`, `field` = `"body"` (the choices file could not be
  written).

## 3. `prior_mesh` on `GET /v1/setup/status`

`GET /v1/setup/status` (unchanged auth: loopback) answers `{"data": {...}}`; `data` gains:

```json
"prior_mesh": {"edition": 1, "reset_at": "2026-11-30T12:00:00Z", "archive_until": null}
```

- Present from the start that archived a 0.5.x mesh until setup completes; then omitted.
  Absent means a fresh install (or a home that never held a 0.5 mesh). Instants are
  RFC 3339, UTC, whole seconds. While the field is served `archive_until` is `null`.
- Detection, BEFORE persist opens the store (`compose`, right after the serve-marker
  check): persist's own finder, dry run
  (`ciris_persist::store::edition_upgrade::delete_earlier_store(Sqlite(data/ciris_engine.db),
  DryRun)`). Only `StoreFinding::EditionOne` (history V1..V216 beginning with persist's
  edition-1 V001) counts. An edition-2 store, an absent one, a foreign one or a failed read
  is never moved. Skipped while an earlier serve of the same home is still running.
- The move: `<home>/data/` (the store and its sidecars, edge 45's `data/edge/` state and
  keys, blobs, the MLS store: everything 0.6 cannot read) is renamed to
  `<home>/archive/mesh-v1-<YYYYMMDD>/data` (`-2`, `-3` if that name is taken) and an empty
  `data/` is recreated. `identity/` (the node's keys, which 0.6 reads), `operator.toml`,
  the halt latch and logs are never touched. Nothing is deleted at upgrade.
- Crash safety: `<home>/prior_mesh.json` is written (temp file + rename + fsync) with
  `moved: false` before anything moves; the move is one `rename(2)` on the home's
  filesystem. If `data/` is its own mount, each entry is renamed instead (the store first,
  then its `-wal`/`-shm`/`-journal`), and a start that finds `moved: false` resumes the
  move before persist opens. If no rename works the start fails with the reason (it never
  falls through to persist, which would delete the store).
- Setup complete = the first-run claim (`POST /v1/setup/root`) succeeds; it sets
  `archive_until` = completion + 30 days (`prior_mesh::mark_setup_complete`).
- A sweep at start and every 6 h deletes `<home>/archive/mesh-v1-*` once `archive_until`
  has passed, and records `swept_at` in the state file.

State file (`<home>/prior_mesh.json`, internal; the API serves only the three fields):

```json
{"edition": 1, "reset_at": "...", "archive_until": null, "archive": "mesh-v1-20261130", "moved": true}
```

## 4. Localization

The contract's reason_ids are flat tokens (`setup_anonymous_requires_unannounced`,
`setup_seat_must_relay`, edge's `onion_tier_unavailable_*`, plus
`setup_options_bad_request` and `setup_options_store_unavailable`). The server's
localization gate (`tools/check_server_localization.py`, `tests/localization_gate.rs`)
scrapes only dotted ids from emitter calls, so these ids are outside it and nothing was
added to `KNOWN_UNLOCALIZED` (an entry the scanner cannot see emitted would itself fail
`unlocalized-debt-current`). The client resolves a one-part key at the top level of its
bundle and adds the strings; the English fallbacks are the `text` values above.

## 5. Known limits

- `effective` is always `next_start` (no edge runtime setter at this pin).
- A phone is reported `phone_wifi`; the server cannot see Wi-Fi vs cellular or charging
  (TODO in `NodeClass::of_host` and the onion `DeviceRelay`). The mesh runs the Wi-Fi
  position until the host reports its network.
- An embedded node whose host opens persist itself before `serve` (the Python fold's
  `Engine(...)`) reaches persist's edition upgrade, which deletes the edition-1 store, before
  the server's archive step runs. The archive covers the standalone server and the
  wheel's own `serve`.
- The claim is blocked on this persist pin by G0 (`FSD/SERVER_0_6_REV6_ROOMS_CHAT.md`), so the
  setup-complete step is tested by calling `mark_setup_complete` directly.
