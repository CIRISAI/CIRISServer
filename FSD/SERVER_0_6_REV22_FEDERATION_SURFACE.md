# Server 0.6 rev 22: `/v1/federation/identity` and `/v1/federation/metrics` restored; the client's English

Branch `feat/0.6-v62-47`, pins unchanged (edge v47.0.0 `ad0b2103`, persist v62.0.2 `54d0c9ab`,
Verify v23.9.0 `5deb3b44`). The KMP client (CIRISClient `CIRISApiClient.getFederationIdentity`,
`getFederationMetrics`; `RemoteNodeViewModel.METRICS_PATH` over `POST /v1/mesh/relay`) reads two
routes from the LOCAL node (:4243) that 0.5 served from `src/federation_surface.rs` over the
legacy `Edge` and 0.6 deleted with it. Both are back in `src/federation_surface.rs`, with 0.5's
response shape (the `{data: …}` envelope, the same field names) over 0.6's state.

`/v1/federation` is a node prefix: no brain proxies it (`brain_fold::BRAIN_PREFIXES`), and
`build.rs`'s `NODE_ROUTES` now lists both paths, so the fold's collision check covers them.

**Decoding rule.** The client decodes with `ignoreUnknownKeys = true` and without
`coerceInputValues`, so a `null` in a non-nullable field fails the whole read. Every field the
client types as non-nullable is therefore served with a value of its type; the "no 0.6 source"
fields are named in the body (`unsourced`, `peer_counts_standing`) rather than nulled.

## 1. `GET /v1/federation/identity`

Public. The node's host (loopback) or its owner's session (`auth::operator_gate::is_operator`,
0.5's gate) also gets the peer counts; a stranger gets the card without them, as on 0.5.

```json
{ "data": {
    "signer_key_id": "<the node's derived key id>",
    "crate_version": "47.0.0",
    "server_version": "0.5.255",
    "capabilities": ["metrics"],
    "peer_count_total": 0,
    "peer_count_canonical": 0,
    "peer_counts_standing": "measured | mesh_not_running | store_unavailable"
} }
```

| 0.5 field | 0.6 source |
|---|---|
| `signer_key_id` | `Engine::local_derived_key_id()` (the node key); the running mesh's key id if that read fails; `null` only when neither answers |
| `crate_version` | `ciris_edge::version::VERSION` (edge's crate version, as 0.5 served) |
| `peer_count_total` | the peers attributed on the running mesh (`MeshRuntime::attributed_peers`, deduplicated) |
| `peer_count_canonical` | those of them whose key id is a baked canonical record (`Engine::canonical_bootstrap_hints`) |
| `peer_counts_standing` | `measured`; `mesh_not_running` (no mesh: both counts 0 and not a reading); `store_unavailable` (canonical records unreadable: `peer_count_canonical` 0 and not a reading). The client draws anything but `measured` as not read (`peerCountReading`). |
| `capabilities` | 0.5's literals, each advertised only when this build mounts its route (`NODE_ROUTES`): `sas` ← `/v1/federation/peers/{key_id}/sas`, `fetch_content` ← `/v1/federation/content/{content_id}`, `metrics` ← `/v1/federation/metrics`, `subscribe_events` ← `/v1/federation/events/{channel}`. `inline_text` (the legacy edge's InlineText type) has no 0.6 route. On this rev: `["metrics"]`. |
| `server_version` | new (additive): the server crate version |

## 2. `GET /v1/federation/metrics`

The node's host or its owner (`require_operator`, 0.5's gate; 401 to a stranger). Over the mesh
relay the remote node answers it like any other operator read.

```json
{ "data": {
    "envelopes_sent_total":      { "<edge 47 token>": 0 },
    "envelopes_received_total":  { },
    "send_failures_total":       { },
    "verify_failures_total":     { },
    "durable_queue_depth":       null,
    "durable_enqueued_total":    { },
    "transport_bytes_in_total":  { },
    "transport_bytes_out_total": { },
    "peer_reachability_ratio":   { },
    "inline_text_subscriber_count": 0,
    "replication_envelopes_served_total": { },
    "replication_applied_total": { },
    "mesh_started": true,
    "edge_version": "47.0.0",
    "unsourced": ["durable_queue_depth", "durable_enqueued_total", "peer_reachability_ratio", "inline_text_subscriber_count"],
    "plane_note": "…",
    "metrics_totals": { "<every edge 47 token>": 0 }
} }
```

- `metrics_totals` is edge 47's `MeshHandle::metrics_totals()` as-is (every counter summed over
  its scopes); `{}` with no mesh.
- Each 0.5 family is a JSON object holding the edge 47 tokens mapped to it (§3), keyed by token,
  each value that token's total. A token edge has not booked yet is absent (edge: "a reader takes
  a missing counter as zero"). The client sums each family's values (`getEnvelopesSent()` etc.),
  so its totals read the 47 counters without a change.
- `durable_queue_depth` is `null`: the client types it nullable and draws `null` as not read
  (0.5's own rule, "never 0, which would read as drained").
- `inline_text_subscriber_count` is `0` because the client types it as a non-nullable `Long`; it
  is listed in `unsourced`.
- 0.5's other keys (`carriage_standing`, `receive_standing`, `series`, the replication ledgers)
  read the legacy bundle and are not served; the client types each as nullable.

## 3. The 0.5 → edge 47 metric mapping

Edge 47 tokens: `docs/TELEMETRY_TOKENS.md` and `docs/TELEMETRY.md` in the v47.0.0 checkout
(`ad0b210`). The code list is `federation_surface::FAMILY_TOKENS`.

| 0.5 key the client reads | edge 47 token(s) | note |
|---|---|---|
| `envelopes_sent_total` | `mesh_row_served`, `mesh_accord_row_sent`, `mesh_accord_object_sent` | 0.5 counted application envelopes by message type; 47 has no application envelope. Rows served to peers, plus accord rows and objects sent as a link's first frames |
| `envelopes_received_total` | `mesh_row_received`, `mesh_accord_row_received`, `mesh_accord_object_received` | wanted rows received; accord rows and objects received in the first-frames window |
| `send_failures_total` | `mesh_node_send_failed`, `mesh_peer_send_seal_failed`, `blob_wire_send_failed` | 0.5 keyed `<transport>:<cause>`; 47 keys by token |
| `verify_failures_total` | `seal_open_failed`, `seal_replayed`, `seal_truncated`, `mesh_request_bad_proof` | transit seal refusals and a bad request proof. A row the store refuses (signature included) is `mesh_row_refused`, not split by cause in 47 |
| `durable_queue_depth` | no 47 equivalent | 47 has no durable outbound queue; served `null` |
| `durable_enqueued_total` | no 47 equivalent | served `{}` |
| `transport_bytes_in_total` | `mesh_row_received_bytes` | body bytes of rows received (0.5: application envelope bytes by transport id, never the wire) |
| `transport_bytes_out_total` | `mesh_row_served_bytes` | body bytes of rows served |
| `peer_reachability_ratio` | no 47 equivalent | 47 keeps no per-peer ratio; the attributed peers are on `/v1/node/state` (`mesh.peers`) and `GET /v1/mesh/node`; served `{}` |
| `inline_text_subscriber_count` | no 47 equivalent | no verified-feed broadcast on 47; served `0` (non-nullable in the client) |
| `replication_envelopes_served_total` | `mesh_row_served` | |
| `replication_applied_total` | `mesh_row_admitted`, `mesh_accord_row_applied`, `mesh_accord_object_applied` | |

To move its reads, the client reads `data.metrics_totals["<token>"]` (absent = 0) for the
tokens above, or keeps summing the families, which hold the same numbers.

## 4. The client's English

### 4a. 45 rewordings adopted

The client sent 45 rewordings of the server's fallback English
(`FSD/l10n/client_rewordings_2026-12-02.tsv`, id TAB English, committed with this rev). Each is
now the literal beside its id in `src/` (44 dotted ids at 58 sites across 16 files, plus the shaped-link 409 in `src/rooms.rs`), exactly as
written. `mesh_wire_shape_never_shaped` (the 409 in `rooms::shaped_link_allows`) keeps its
`{size}` placeholder: "At this node's privacy level, files aren't carried yet ({size} bytes)."
`mesh_shape_file_too_large` keeps the server's text. Checked with the guard's own
`check_server_id_text_matches_source` against the client's working-tree en.json
(CIRISClient `desktopMain/resources/localization/en.json`, which carries all 45): 0 divergences
over 233 ids.

### 4b. Four ids given fixed English

Each can reach a person (the accord duty conferral is an operator ceremony route; the trust-root
withdraw is the owner's). The text that varied moved to `detail`
(`auth::refusal::refuse_detail`).

| id | status | English |
|---|---|---|
| `accord.duty.assemble` | 500 | This node couldn't assemble the conferral. |
| `accord.duty.holder_identity_mismatch` | 409 | The key that opened the custody isn't the holder this conferral names. |
| `accord.duty.no_duty` | 400 | A conferral needs at least one duty. |
| `trust_root.withdraw_failed` | 422 | This node couldn't withdraw its acceptance of that trust root. |

## 5. Tests

| run | result |
|---|---|
| `federation_surface_rev22` | **3/3 pass**: `fresh_node_answers_both_routes_in_the_0_5_shape` (unclaimed, no mesh: every 0.5 field, `mesh_not_running`, `mesh_started: false`), `claimed_node_answers_both_routes_in_the_0_5_shape` (claimed, mesh running: `measured`, each family holds only its mapped tokens at edge's totals, `metrics_totals` is edge's map as-is, the owner's session reads metrics remotely), `a_stranger_gets_the_card_without_counts_and_no_metrics` (card without counts; metrics 401) |
| `every_route_answers` (fresh + claimed) | **2/2 pass**, 193 routes / 220 calls each (rev 21: 191 / 218, now the two federation GETs), **0 backstop answers** |
| `localization_gate` | ratchet **pass**, held at 123 (this scraper's measure; rev 22 adds no id); 8/9: `localization_bundles_pass_the_guard` (`--strict`) red on its coverage warning only (119 ids not in the installed 0.5.243 client bundle, as at rev 21). `server-id-text` 0 findings over 233 ids; against the client's working-tree en.json (which carries the 45 rewordings) also 0 |

The claimed node's bodies (test output):

```json
{"data":{"capabilities":["metrics"],"crate_version":"47.0.0","peer_count_canonical":0,"peer_count_total":0,"peer_counts_standing":"measured","server_version":"0.5.255","signer_key_id":"urn:ietf:params:oauth:ckt:sha-256:N_3nWaZB0RJtRo2n5YAcaxUVdsK4vfy1Bt4mSCpBZG4"}}
```

`metrics_totals` on a lone claimed node: `{"blob_wire_store_unavailable":1,"onion_relay_set_waiting":1}`; every family `{}`.

## 6. Wheel and binary

Built from `b8f89ee6` (the code of this rev; the next commit adds only this FSD) through the
build scheduler: the binary `cargo build --release --offline --bin ciris-server` (556 s, memory
peak 5.69 GB), then the wheel `maturin build --release --strip --offline --auditwheel skip -i
python3` (654 s, peak 7.3 GB). Each replaced rev 21's copy at the same path; checksums also in
`/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev22`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `23e5923cf0a3c02f3fd3ee7a4938a11799eb4b0c80291478366b716d037971f4` | 33,610,601 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `02c2758ef009b3fea155cc3e18412bf4b1fc4bc22c4dc857ec23df9e045959fa` | 74,895,136 |

Wheel smoke: `tests/python_module_smoke.py` in a fresh venv under `python -I`, **SMOKE OK** with
`FOLD OK` (`smoke_rel_module_rev22.txt` beside the wheel). Binary by hand on a fresh home
(`smoke_rel_binary_rev22.txt`): `--version` names persist 62.0.2 (54d0c9ab), edge 47.0.0
(ad0b2103), verify 23.9.0 (5deb3b44); `/health` in 2 s; `GET /v1/federation/identity` 200 with
the card and `measured` counts; `GET /v1/federation/metrics` 200 in the shape of §2
(`mesh_started: true`); SIGTERM stops it. The version string is still 0.5.255 (no bump).

## 7. Left, and on whom

- **Client**: move the metrics reads to the 47 tokens (§3) or keep summing the families; add the
  four §4b texts to en.json; the 0.5 standing fields (`carriage_standing`, `receive_standing`)
  are not served on 0.6 and stay null.
- **Server, later**: `sas`, `fetch_content` and `subscribe_events` come back in `capabilities`
  by themselves when their routes are mounted.
