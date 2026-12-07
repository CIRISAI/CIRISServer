# Server 0.6 rev 1: what was deleted, what is stubbed

0.6 rev 1 compiles the server library on edge 47 rev 1 (f75ea1c8), persist
v62 candidate (b4f1a919) and CIRISVerify v23.8.0. Modules outside the day-one
set were deleted (git history holds them). Day-one code that called a
substrate API that is gone was stubbed with `todo!`. The port list is the
stub list below.

## Deleted

| module | reason |
|---|---|
| `crates/ciris-lens-core` (workspace member + dep) | trace plane, not day one; does not build on edge 47 / persist v62 |
| `call_frames`, `call_ring`, `call_routes`, `qa_call` | calls / A-V, not day one |
| `media_render` | image renditions, not day one (`/v1/files/{id}/rendition` route removed) |
| `contact_trace`, `trace_plane_watch`, `trace_receipt`, `ingest_http`, `retention_loop`, `import`, `capacity_monitor`, `capacity_read`, `attestation_crossing`, `field_conformance` | trace plane / lens, not day one. The canonical-read roster moved to `canonical_reads.rs`; `is_placement_widening*` moved to `attest.rs` |
| `withdraws_arbitrage`, `equivocation` | scoring, not day one. `scorer` was RESTORED on persist 62 for CIRISServer#931 (`src/scorer.rs`, `src/scorer/`); the 0.5 capacity read stays parked until the evidence read replaces it |
| `room_moderation`, `room_takedown`, `safety`, `commons_surface` | moderation / objections / age assurance (`POST /v1/self/age` removed), not day one |
| `mesh_relay`, `announced_relay`, `mesh_config_effect`, `mesh_config_surface`, `replication_reconcile`, `radio`, `receive_axis` | mesh control relay, store-and-forward, replication controller, packet radio, not day one |
| `background_scheduler`, `edge_hooks` | load shedding and edge host hooks; no edge runtime in rev 1 |
| `telemetry_otlp`, `benchmarks` | telemetry export beyond health, not day one |
| `delegation_transparency`, `agent_deferral` | delegation chains / agent deferral, not day one (the owner decision queue lists no deferrals) |
| `location` | geo class, not day one |
| `admin_ops` | purge / graded admin-op ladder, not day one |
| `memory_api`, `compliance` | agent graph memory and compliance map, not day one |
| `operator_surface` | operator telemetry beyond health, not day one |
| Python surface: `lib.rs` `mod python`, `py_adapter`, `py_log_sink` | edge has no Python binding; not day one |

## Placeholder shim

Every `ciris_edge::`, `ciris_persist::`, `ciris_verify_core::` and
`ciris_lens_core::` path in `src/` now reads `crate::gone::{edge,persist,verify,lens}::`.
`src/gone/mod.rs` glob re-exports the real crate under each, and adds an empty
placeholder (unit struct, empty trait, `todo!` fn, `()` const) for every name
the server still mentions that the substrate no longer exports. Every item
defined in that file is a gone substrate API and a port item. When the port is
done the file is deleted and the paths are rewritten back.

## Stubs that are not `todo!`

- `compose::serve_with_adapter` was hand-ported: no edge runtime (no
  transport binding, peering, replication, mesh relay, mesh-config consumers,
  background scheduler, MLS re-address, scorer, retention, equivocation);
  the read API is axum directly (`compose::ReadApi`) instead of lens-core.
- Identity gate at boot is skipped (it probed `Engine::sign_hybrid`, gone in v62).
- The chat/drive/self-room node signer is the edge `LocalSigner` placeholder
  (edge 47 has no `LocalSigner`).
- Routers take `HybridPolicy::default()` (placeholder; persist v62 has no `HybridPolicy`).
- `compose::{kick_replication, audience_changed, release_parked_on}` are no-ops
  (no replication runtime).
- `canonical_reads::roster_from_hints` and `compose::ip_addrs_from_hints` read
  the v62 bundle's edition-2 `fedcode::Hint` (`Tcp`, `Http`) instead of
  `TransportHint`: a real port, done.
- `peer::DEFAULT_GRANT_ATTESTATION_PREFIXES` carries edge v45.3.1's list (edge
  47 no longer exports `DEFAULT_CONSENT_PREFIXES`).
- `edge::files::STREAM_WINDOW_BYTES` placeholder is 1 MiB (edge v45's value).
- `auth::consent` / `auth::attestation`: `promote: true` is a `todo!` (the v39
  tier crossing is gone).
- `communities::deferral_decisions` lists none (agent deferral deleted).
- `drive::{publish_into, publish_upload}` lost the image-canonicalisation path
  (renditions deleted); `drive::{open_for_viewer, move_file}` lost the
  moderation hold.
- `media_gate` reports `renditions: false`; `conformance` declares no call feature.
- The Python surface (`lib.rs` `mod python`, `py_adapter`, `py_log_sink`) and
  `operator_surface` were deleted. Rev 2 removed the `python` /
  `extension-module` features, the `pyo3` and `ciris-verify-ffi` deps and the
  code they gated (`federation_delivery` held-delivery / embedded consent
  authoring, `test_bless` delivery-path bless, compose's embedded-engine
  reuse), and the `import-traces` / `scoreboard` / `bench-results` subcommands.

## Rev 2: boot to /health

Rev 2 builds the `ciris-server` binary and boots it on an empty home to a
serving `/health`, with the node's own key record written through persist v62.
Rev 2 re-pinned edge 8c705286 (same code as f75ea1c8), persist 76ec0c57 and
CIRISVerify v23.8.1 (ciris-kernel follows to kernel-v0.5.1).

### Ported

- `compose::build_engine` opens the engine with the node's composite signer
  (`LocalSigner::from_hardware_parts` → `Engine::with_signer`), which imports
  the baked 11-21 genesis at open.
- `compose::register_self_key` calls `Engine::register_self_federation_key`
  (persist drafts, signs and admits the `key:record`; the server writes no
  key-record payload). `tests/self_key_record_v62.rs` reads the held
  statement Valid under Verify's `verify_row_in_family_with` (`key:record`
  vendored family).
  `EngineSelfSigner` and `build_self_key_record` (the v39 `KeyRecord`) are gone.
- `compose::node_self_code` takes the key id and Ed25519 half from the
  engine's composite signer.
- `mesh_genesis::install_baked_trust_root`: persist imports the baked genesis
  at open; the server installs nothing (logs one line).
- `node_key::node_engine`: standalone (no split) is the engine itself. The
  split case is still `todo!` (no `Engine::from_shared_with_local` in v62).
- `node_key::anchor_agent_to_owner_inner`: the standalone guards are ported;
  the split-home anchor ceremony is skipped.
- `--listen <host:port>` serve flag overrides `net.listen_addr` (the read API
  binds the next port), until `config set` is ported.

### Skipped at boot (one log line each, `0.6: ...`)

- MLS state store (`mls_state::open_for_node` → `Posture::Ephemeral`): rooms
  have no store until the room port.
- Accord halt routes (`accord::router_with_halt` → empty router).
- Owner root acceptance (`node_key::accept_roots_as_owner`): persist's
  accept-root producer emits rows Verify refuses (v62 producer audit).
- Split-home agent anchor to owner.
- `GET /v1/federation/self-key-record` serves `null` (the v39
  `SignedKeyRecord` JSON is gone; the peering door that read it is not day one).
- Test bless (`test_bless::maybe_test_bless_self`) bails under a test anchor.
- Identity gate (already skipped in rev 1).
- `substrate_persist` key: neither minted nor registered (its one consumer,
  the content_class flag, was deleted; it registered through the v39
  KeyRecord admission, `hardware_attestation::admit_hardware_class_against_root`).
- Allegiance carry from the canonicals (`mesh_genesis::carry_allegiance_from_canonicals`):
  an outbound HTTP fetch of v39 rows; rev 2 dials no peer.
- `/health` serves `conformance.wire_vocabulary_sha256: null`: edge 47 exports
  no `WIRE_VOCABULARY_HASH`. `conformance::wire_vocabulary_sha256` (peer
  negotiation, `/v1/federation/conformance`) is still `todo!`.
- Room loops: `communities::escape_founder_only_rooms` moves no room and
  `contacts_chat::drive_pair_rooms` drives none (`MembershipWidener` and the
  v39 room-membership producers are gone). Calls/rooms are day one: these
  return with the room port.
- `self_room_drive::drive_once` is a no-op since rev 3 (see Rev 3).
- Nothing binds `net.listen_addr` itself (no edge runtime in this rev);
  `/health` is on the read API, `listen_addr` port + 1. (Rev 5: the mesh's
  Reticulum TCP server binds it.)

## Rev 3: CLAIM and OWN (one node, persist v62)

Rev 3 gives a node an owner through the existing routes
(`POST /v1/self/identity`, `POST /v1/setup/root`), on persist's producers
(`FSD/PERSIST_V62_PRODUCERS_AUDIT.md` USE list). No mesh: everything is
local to one node. `tests/claim_v62.rs` boots an engine on an empty home,
mints a software owner key through `/v1/self/identity`, claims through
`/v1/setup/root`, and reads the person's `key:record` and both statements of
the owner binding Valid under Verify's `verify_row_in_family_with`.

### Ported

- Person key record (claim: key record + person roster founding):
  `ownership::ensure_person_key_record`. Persist drafts
  (`ceremony::key_record_draft`, identity set `user`, no end), the person's
  composite key signs, `Engine::put_edition2_statement` admits it. A held
  record is reused. `/v1/self/identity` calls it after the mint and answers
  `key_id` = the person's identity-ref (`urn:ietf:params:oauth:ckt:sha-256:...`),
  not the v39 derived `<alias>-<fp>`.
- Owner binding (own): `ownership::build_signed_owner_binding(engine, signer,
  node, scopes, cohort)`: `Engine::owner_binding_draft`, the person's key
  signs. `apply_signed_owner_binding`: admits the carried key record, then
  `Engine::submit_owner_binding` (adds the node's own statement, iss = the
  row's `sub`), requires `Seated`, and reads `Engine::node_owner_binding` back
  naming the person. One `delegates_to` row of the ownership family, two
  statements, no `refs`.
- `verify_signed_owner_binding`: persist's pure
  `self_at_login::check_owner_binding_statement` (shape against this node);
  the signature is the door's at apply.
- `is_steward_bound` reads `Engine::node_owner_binding` (the revocation-bound
  check `owner_binding_stands` is unchanged).
- `rebind_owner_key_record`: the v39 unbound-record heal is gone; held =>
  `Bound`, absent with the owner's pen in hand => made (`Rebound`).
- `claim_remote::{build_claim_for_target, claim_remote, stage_owner_binding}`
  take the claiming node's engine (persist drafts there). The CLI claim drafts
  in an in-memory engine of the owner's key.
- `self_room_drive::drive_once` is a no-op answering `Idle`; compose logs
  `0.6: self-room drive not ported` once at startup. Boot logs no per-tick
  ERROR (100 s boot on an empty home: 0 ERROR lines).

### Wire shape change

`POST /v1/setup/root` keeps its request and response fields; the
`owner_binding` object inside it is now
`{attesting_key_id, key_record_statement_hex, statement_hex}` (two
`COSE_Sign1` statements, hex). The v39 JSON envelope and its JCS hybrid
signatures do not exist in v62.

### Still stubbed / skipped on these paths

- persist v62 places every owner binding at `cohort_scope: federation`; the
  claim's `cohort_scope` (`self` by default) is validated and echoed, not
  applied.
- `owner_roster_proof` (v39 roster proof): ignored at `/v1/setup/root`;
  `claim_remote::roster_proof_for` answers `None`.
- `claimer_key_record` (`/v1/setup/root`) and `self_key_record` in
  claim-remote are still the v39 `SignedKeyRecord` (claim-remote logs it does
  not parse); a remote claim introduces no claimer key.
- `mint_user_identity` still runs verify's `create_federation_identity_in`
  for the key material and the fedcode; the fedcode names the classical
  derived id, not the identity-ref.
- `peer::signer_holds` compares the pen's v39 `key_id()` to the owner's
  identity-ref, so `owner_consent_pen` resolves no pen for a v62 owner.
- Add-device (`add_device::preflight`) still checks v39 occurrence rows; with
  the binding's JSON pubkeys gone its threshold check refuses. Not ported.
- Root acceptance at claim stays skipped (accept-root emits rows Verify
  refuses). Split-home anchor stays skipped.
- `ownership::{persist_user_signed_owner_binding, emit_steward_binding,
  promote_owner_binding_to_federation, announce_bundle}` are v39 and unused on
  the claim path.

## Python module (rev 4a)

The THIN `ciris_server` module CIRISAgent 3.0 imports in-process (no listener;
phones). `src/python.rs`, feature `python` (`extension-module` for the wheel;
the binary never links libpython). One wheel, one engine, as in 0.5:

- `python = ["dep:pyo3", "ciris-persist/pyo3-sqlite"]`. persist at 76ec0c57
  keeps its pyo3 surface; `pyo3-sqlite` is its portable shape (no postgres, no
  openssl). On Linux the target table adds persist `postgres`, which makes it
  the same surface as persist's `pyo3`.
- `ciris_persist::ffi::pyo3::register` re-hosts persist's surface unchanged:
  `Engine` (the agent's plain-storage methods), the exception hierarchy and
  persist's free functions, at top level and as `ciris_server.persist`.
  `__version__` is the server's; persist's is `persist_version`.
- The server's functions read through the Engine Python opened
  (`current_rust_engine`, on its runtime; the GIL is released, and a caller
  that already has a tokio context hops to a scoped thread):

| Function | Source | State |
|---|---|---|
| `sign(bytes) -> (ed25519_sig, mldsa65_sig)` | the Engine's composite local key; bound hybrid: `pqc = ML-DSA-65(msg ‖ ed_sig)` (the agent's `sign_hybrid`) | works; a custodied classical key signs through the engine's hardware signer only when that signer is the same key |
| `verify(key_id, msg, ed_sig, pqc_sig) -> bool` | rev 5: `crate::held_key::held` (held `key:record` statements) | works; no record → `LookupError`; a record with no ML-DSA-65 key → `False` |
| `verify_hybrid(msg, ed_sig, pqc_sig, ed_pub, pqc_pub) -> bool` | ciris-crypto Ed25519 (strict) + ML-DSA-65 | works; hybrid required, raw keys; malformed → `False` |
| `public_keys(key_id) -> {ed25519, ml_dsa_65} \| None` | rev 5: `crate::held_key::held` | works (raw bytes) |
| `node_owner() -> str \| None` | `Engine::node_owner_binding(local_derived_key_id)` | works |
| `canonical_servers() -> [str]` | `genesis_in_force().seats()` identity-refs | works; empty before genesis (the smoke home answers the baked bundle's one seat) |
| `rows_about(subject, family=None) -> [bytes]` | `edition2_statements_about`; no family → every family persist maps + `key:record` | works |
| `audit_canonicalize_for_signing(entry)` | `audit::verify::entry_signing_preimage` (v62's signed bytes; persist removed the JSON form) | works; `entry` is JSON str or dict |
| `signer_key_id()` | `local_derived_key_id` (identity-ref) | works |
| `crate_version()` | `CARGO_PKG_VERSION` | works |
| `knows_peer`, `resolve_peer_kex_pubkeys`, `list_peers`, `metrics_snapshot`, `close` | edge 47's `MeshHandle` (`mesh_runtime::current`) | rev 5: wired; before a mesh starts, `NotImplementedError("0.6: mesh not started")` |
| `start_mesh(home, listen=None, bootstrap=None, announced=False) -> str` | `mesh_runtime::MeshRuntime::start` on the open Engine | rev 5: new; returns the destination hash (hex) |

A backend read that answers `Unsupported` raises
`NotImplementedError("0.6: <read> not yet in persist")`; nothing panics across
the boundary.

`python/ciris_server/__init__.py` no longer imports `main` / `import_traces`
(gone with the 0.5 module). `cli.py`'s `ciris-server` console script still
calls `_native.main` and fails until a 0.6 entry exists.

Smoke test: `tests/python_module_smoke.py` (how to build the wheel and run it
is in its docstring).
Passed 2026-11-30 (dev-profile wheel `ciris_server-0.5.255-cp310-abi3-linux_x86_64`,
maturin 1.13.3, peak 9.2 GB): Engine on a temp sqlite home, `task_upsert` /
`task_get`, `sign` 64 + 3309 bytes, `verify_hybrid` True on its own output and
False on a tampered message, `node_owner()` None, mesh stubs raise.

## Rev 5: edge 47 rev 4, persist's new door, the mesh at boot

Pins: ciris-edge ae8f53ac (edge 47 rev 4), ciris-persist 38155d63 (v62/present,
the new door: no derived tables), CIRISVerify v23.8.2. One ciris-persist and one
ciris-crypto in the lock. Failures: `FSD/SERVER_0_6_REV5_FAILURES.md`.

### Ported

- **The mesh starts at boot** (`src/mesh_runtime.rs`, compose phase `mesh_start`,
  after `register_self_key`). Edge's `Mesh::start` reads and does not publish,
  so first: the node's route row, the self-pair `identity:occurrence` bind with
  the Reticulum keys, app `ciris` / aspects `["edge"]`, the transit X-Wing key
  (edge custody, `identity/transit.xwing.seed`) and a `tcp` dial hint, through
  persist `occurrence::publish_bind` signed by the engine's composite signer.
  `refs.head` is the node's own `key:record` on a first bind, else the route row
  in force; a route in force with the same keys is kept (no re-publish per boot).
  Then `PersistStore::new(engine)` (no anchor), `SealedKv::open` for room keys
  (`data/edge-room-state.db`), `RnsLink` (listen = `net.listen_addr`, bootstrap
  = the dial set), and `MeshConfig` with `own_kid`, `SystemClock::with_wall_base`,
  `owned` from the owner binding, `announced: true` (the headless server serves
  its route to any dialler), `mail_opt_out: false`, `shaping: None`,
  `layer_idle_timeout` = the layer's (15 min). Requests are signed with the
  composite key; a request's proof is checked against its self-signed
  `key:record` (Verify `check_key_record` + `verify_row_statement`). A start
  edge refuses (`OwnRouteMissing`, `OwnRouteWaiting`, `OwnRouteContested`,
  `OwnHelloSetOverBound`, `IdleTimeoutTooShort`, ...) logs its token and a plain
  line; the node serves on without a mesh.
- **Bounded stop**: `MeshHandle::shutdown(5 s)` then the layer, as teardown
  step `mesh` (3 ms on an idle node).
- `GET /v1/mesh/node`: own destination, keyed links, and for each attributed
  peer whether its route reads in force (`PersistStore::node_route`).
- `--bootstrap <host:port,...|none>` serve flag: the dial set for this process,
  with no baked canonical hints (a harness never dials a public peer).
- Python: `key_record` / `public_keys` / `verify` read the held `key:record`
  statements (`crate::held_key`); the mesh verbs read the running handle;
  `start_mesh` starts one on the open Engine.
- `tests/mesh_two_node.rs`: two `ciris-server` processes on fresh homes, A with
  `--bootstrap none`, B bootstrapping to A over loopback. Each shows a link
  attributed to the other and the other's route in force: passed in 2.3 s.

### Still stubbed / not ported

- TODO `mesh_pairing_no_listener`: the server takes no `pairing_events()`, so
  a device-join request (kind 2) is refused by edge instead of held for
  `confirm_pairing`.
- No `prefer` destinations, no direct-link wire, no blob / call wire, no mail
  host, no hidden groups (all `WireConfig` defaults except `room_state`).
- `announced` is not yet read from the node's own announce state; an embedded
  (agent) node started through `start_mesh` defaults to unannounced.
- Day-one `lookup_public_key` sites outside the Python module still read the
  key table (28 sites, `FSD/SERVER_0_6_DIRECTORY_CALLS.md`); none is reached by
  a test that compiles. The split-home `node_key::register_node_key_with_record`
  still offers a v39 bound-hybrid registration, which the door refuses.
- `degradation::report_edge_metrics*` deleted (edge 47 rev 4 has no round
  counters).
- 60 integration-test targets do not compile (gone APIs); 37 were deleted as
  not day one; 13 unit-test modules were deleted. Lists in the failures file.

### Build note

On the shared box the server's debug build of `--features python` peaks near
8.9 GB with `CARGO_BUILD_JOBS=2`; the binary alone about 6.5 GB. Build them as
two jobs, with `CARGO_PROFILE_DEV_DEBUG=0`.

## todo! stubs

284 stubs in 45 files. Each is `file::fn`, then what broke (the first compiler error, which names the gone API).


### `src/accord.rs` (19)

- `concur_invocation`: expected function, found module parse_accord_invocation: not a function
- `family_supersede`: mismatched types: expected Vec<RetiredMemberPairSignature>, found Vec<ThresholdSignature>
- `genesis_assemble`: () doesn't implement std::fmt::Display: method cannot be called on () due to unsatisfied trait bounds
- `genesis_envelope`: expected function, found module build_accord_family_envelope
- `halt_plane_threshold`: no method named required_signatures found for struct InvocationKind in the current scope: method not found in InvocationKind
- `hardware_sign_invocation`: no method named canonical_bytes found for reference &humanity_accord::Invocation in the current scope: method not found in &humanity
- `initiate_announce`: expected function, found module build_accord_invocation_object
- `initiate_drill`: no field invocation_kind on type humanity_accord::Invocation: unknown field
- `initiate_halt`: no field invocation_kind on type humanity_accord::Invocation: unknown field
- `invocation_response`: expected function, found module parse_accord_invocation
- `list_invocations`: expected function, found module parse_accord_invocation: not a function
- `open_invocation`: expected function, found module build_accord_invocation_object
- `prune_pending`: expected function, found module parse_accord_invocation: not a function
- `register_holder`: this function takes 0 arguments but 3 arguments were supplied
- `replicate_and_maybe_halt`: expected function, found module parse_accord_invocation
- `resolve_kill_switch_roster`: this function takes 0 arguments but 2 arguments were supplied
- `router_with_halt`: no associated function or constant named new found for struct InvocationDedup in the current scope: associated function or constant 
- `synth_invocation`: struct humanity_accord::Invocation has no field named invocation_kind: humanity_accord::Invocation does not have this field
- `verify_invocation_handler`: no method named record_or_reject found for struct std::sync::MutexGuard<'_, InvocationDedup> in the current scope: method not found 

### `src/accord_custody.rs` (1)

- `provision_portable_holder`: expected function, found module produce_accord_holder_record

### `src/accord_provision.rs` (8)

- `admit_node_impl`: no method named adopt_scrub_upgrade found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_
- `cosign_canonical_impl`: no method named adopt_scrub_upgrade found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_
- `cosign_ci_key_impl`: no method named adopt_scrub_upgrade found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_
- `cosign_family_impl`: expected function, found module co_sign_accord_family: not a function
- `genesis_remint_source`: no method named iter found for unit type () in the current scope: method not found in ()
- `piv_preflight_matches_holder`: no method named iter found for unit type () in the current scope: method not found in ()
- `supersede_canonical`: no method named supersede_canonical found for struct Arc<ciris_persist::Engine> in the current scope
- `withdraw_canonical`: no method named withdraw_canonical_role found for struct Arc<ciris_persist::Engine> in the current scope

### `src/accord_reactivate.rs` (1)

- `reactivate_accord`: mismatched types: expected &str, found ()

### `src/accord_release.rs` (5)

- `baked_release_authority`: expected function, found module accord_holder_genesis_records: not a function
- `build_release_invocation`: no associated function or constant named LifecycleActive found for struct InvocationKind in the current scope: associated function o
- `build_release_request`: no method named canonical_bytes found for struct humanity_accord::Invocation in the current scope: method not found in humanity_acco
- `journal_rejection`: no field invocation_id on type humanity_accord::Invocation: unknown field
- `verify_release_token`: no field invocation_kind on type humanity_accord::Invocation: unknown field

### `src/accord_sign_bytes.rs` (2)

- `holder_pubkeys`: no method named iter found for unit type () in the current scope: method not found in ()
- `verify`: expected function, found module verify_bound_hybrid: not a function

### `src/add_device.rs` (9)

- `answer`: no field payload on type OpaqueRequestContext: unknown field
- `await_owner_route`: mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>
- `cancel`: no method named send_opaque_request_introducing found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge:
- `canonical_nodes_of`: mismatched types: expected Vec<(String, TransportHint)>, found Vec<(String, Hint)>
- `opaque`: struct OpaqueResponse has no field named kind: OpaqueResponse does not have this field
- `poll_until_answered`: no method named send_opaque_request_introducing found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge:
- `register_answerer`: no method named register_opaque_answerer found for reference &edge::Edge in the current scope: method not found in &edge::Edge
- `sign_and_record`: this function takes 0 arguments but 2 arguments were supplied
- `start`: the associated function or constant new exists for struct PersistLens, but its trait bounds were not satisfied: associated function 

### `src/attest.rs` (2)

- `assemble`: this function takes 3 arguments but 4 arguments were supplied
- `sign_hybrid`: no method named sign_hybrid found for reference &&ciris_persist::Engine in the current scope: method not found in &&ciris_persist::E

### `src/auth/attestation.rs` (1)

- `attestation`: 0.6: the v39 tier crossing (attestation_crossing::enter_mesh_at) is gone; port promotion to edition2 statements

### `src/auth/consent.rs` (1)

- `consent`: 0.6: the v39 tier crossing (attestation_crossing::enter_mesh_at) is gone; port promotion to edition2 statements

### `src/auth/portable_occurrence.rs` (1)

- `record_signed_roster_occurrence`: this function takes 0 arguments but 2 arguments were supplied

### `src/auth/self_login.rs` (1)

- `from`: missing fields identity_key_id, occurrence_signer and transport in initializer of SelfAtLoginOccurrence: missing identity_key_id, oc

### `src/auth/verify.rs` (1)

- `verify_request`: expected function, found module verify_hybrid_via_directory: not a function

### `src/backend.rs` (1)

- `provision_with`: this function takes 0 arguments but 5 arguments were supplied

### `src/communities.rs` (17)

- `answer_decision`: no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan
- `apply_change`: no field key_id on type &Arc<edge::identity::LocalSigner>: unknown field
- `cosign_seat`: no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan
- `create_community`: this function takes 0 arguments but 5 arguments were supplied
- `escape_founder_only_rooms`: this function takes 0 arguments but 2 arguments were supplied
- `group_scope`: no associated function or constant named Community found for struct GroupScope in the current scope: associated function or constant
- `invite`: this function takes 0 arguments but 7 arguments were supplied
- `is_pair`: the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ()
- `kind_of`: the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ()
- `list_invites`: no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan
- `put_revocation`: this function takes 0 arguments but 6 arguments were supplied
- `put_widening`: this function takes 0 arguments but 6 arguments were supplied
- `require_contact`: can't compare &std::string::String with (): no implementation for &std::string::String == ()
- `room_json`: this function takes 4 arguments but 3 arguments were supplied
- `sign_change`: this function takes 0 arguments but 3 arguments were supplied
- `sign_rows`: this function takes 0 arguments but 6 arguments were supplied
- `tally`: this function takes 4 arguments but 3 arguments were supplied

### `src/compose.rs` (4)

- `build_replication_peers`: struct ReplicationPeer has no field named peer_key_id: ReplicationPeer does not have this field
- `new`: no method named sign_hybrid found for reference &Arc<ciris_persist::Engine> in the current scope: method not found in &Arc<ciris_per
- `own_key_ids`: no method named signer_key_id found for reference &edge::Edge in the current scope: method not found in &edge::Edge
- `sign_bound`: no method named sign_hybrid found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_persist:

### `src/conformance.rs` (1)

- `wire_vocabulary_sha256`: the trait bound (): AsRef<[u8]> is not satisfied: the trait AsRef<[u8]> is not implemented for ()

### `src/contacts_chat.rs` (41)

- `add_contact_for_owner`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `advance_pair_join`: no associated function or constant named Community found for struct GroupScope in the current scope: associated function or constant
- `apply_creator_commits`: this function takes 0 arguments but 4 arguments were supplied
- `author_facts`: no associated function or constant named from_identity_type found for struct IdentityKind in the current scope: associated function 
- `author_kind_str`: no associated function or constant named Person found for struct IdentityKind in the current scope: associated function or constant 
- `authors_revisions`: this function takes 0 arguments but 2 arguments were supplied
- `carry_reproposals`: no method named welcome found for reference &mls::CohortCommit in the current scope: method not found in &mls::CohortCommit
- `chain_root`: this function takes 0 arguments but 2 arguments were supplied
- `collect_messages`: no field key_id on type Arc<edge::identity::LocalSigner>: unknown field
- `contact_persons`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `contact_requests_split`: cannot find contact_trace in crate: could not find contact_trace in the crate root
- `contact_stall_refusal`: ambiguous associated type
- `direct_contact`: no method named allow_direct_contact found for reference &Arc<ReticulumTransport> in the current scope: method not found in &Arc<Ret
- `drive_pair_rooms`: no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan
- `duties_of`: this function takes 5 arguments but 4 arguments were supplied
- `ensure_room_addresses`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `inbound_chat_grants`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `list_contacts`: this function takes 0 arguments but 2 arguments were supplied
- `list_messages`: the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ()
- `message_history`: no associated function or constant named from_row found for struct chat::ChatMessage in the current scope: associated function or co
- `of`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `other_member`: the trait bound (): std::str::pattern::Pattern is not satisfied: the trait FnMut(char) is not implemented for ()
- `place_commit`: struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field
- `place_unplaced`: no field key_id on type Arc<edge::identity::LocalSigner>: unknown field
- `pull_key_from_peers`: cannot find receive_axis in crate: could not find receive_axis in the crate root
- `pull_person_records`: cannot find receive_axis in crate: could not find receive_axis in the crate root
- `reconcile_room_group`: struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field
- `report_stall`: no method named bridge found for reference &Arc<ReplicationRuntime> in the current scope: method not found in &Arc<ReplicationRuntim
- `request_key_body`: no associated function or constant named new found for struct PersistLens in the current scope: associated function or constant not 
- `resolve_pass`: cannot find contact_trace in crate: could not find contact_trace in the crate root
- `revise_message`: no associated function or constant named from_row found for struct chat::ChatMessage in the current scope: associated function or co
- `room_has_pending_member`: no method named member_key_ids found for struct Arc<mls::CohortGroup> in the current scope: method not found in Arc<mls::CohortGroup
- `room_key`: this function takes 0 arguments but 2 arguments were supplied
- `room_key_room`: no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant 
- `send_message`: no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant 
- `share_in`: the method to_string exists for reference &ScopeRoom, but its trait bounds were not satisfied: method cannot be called on &ScopeRoom
- `share_in_room`: no associated function or constant named community found for struct ScopeRoom in the current scope: associated function or constant 
- `start_chat`: cannot find contact_trace in crate: could not find contact_trace in the crate root
- `transcript_pending`: struct contacts_chat::ChatMessage has no field named moderation: contacts_chat::ChatMessage does not have this field
- `unopened_token`: no method named kind found for reference &UnopenedReason in the current scope: method not found in &UnopenedReason
- `welcomed_for_current_add`: no method named member_added_at found for reference &mls::CohortGroup in the current scope: method not found in &mls::CohortGroup

### `src/drive.rs` (37)

- `aad_for`: no field pointer on type &FileRow: unknown field
- `addressed_or_warn`: no method named table found for reference &Arc<ScopeLifecycle> in the current scope: method not found in &Arc<ScopeLifecycle>
- `describe`: no method named describe found for reference &FileRow in the current scope: method not found in &FileRow
- `describe_here`: no field filename on type &FileRow: unknown field
- `everything_reachable`: this function takes 0 arguments but 1 argument was supplied
- `file_custody`: no method named custody found for struct FileRow in the current scope: method not found in FileRow
- `file_error`: ambiguous associated type
- `file_meta`: no method named row_scope_token found for struct ScopeRoom in the current scope: method not found in ScopeRoom
- `find_file`: ScopeRoom doesn't implement std::fmt::Display: ScopeRoom cannot be formatted with the default formatter
- `find_own_note`: this function takes 0 arguments but 1 argument was supplied
- `lifecycle_in_room`: cannot find function in_room_with in module files: not found in files
- `move_file`: cannot find function canonicalizes in this scope: not found in this scope
- `personal_room`: ambiguous associated type
- `placed_or`: ambiguous associated type
- `probe`: no field pointer on type &FileRow: unknown field
- `publish_gated`: cannot find function publish_stream in module files: not found in files
- `publish_note`: this function takes 0 arguments but 1 argument was supplied
- `read_drive`: this function takes 0 arguments but 1 argument was supplied
- `read_file`: no field attestation_id on type FileRow: unknown field
- `read_notes`: this function takes 0 arguments but 1 argument was supplied
- `read_refusal`: no associated function or constant named Unopened found for struct FileError in the current scope: associated function or constant n
- `read_whole`: no method named open found for struct FileRow in the current scope: method not found in FileRow
- `readable_id`: no field shared on type &PublishedFile: unknown field
- `rename_file`: cannot find function rename in module files: not found in files
- `renamed_from`: cannot find function in_room_with in module files: not found in files
- `require_author`: no field key_id on type Arc<edge::identity::LocalSigner>: unknown field
- `require_cohort_member`: no method named content_group_id found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom
- `room_for`: this function takes 0 arguments but 1 argument was supplied
- `room_key`: no method named row_scope_token found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom
- `sha_of`: no field pointer on type &FileRow: unknown field
- `store`: no associated function or constant named new found for struct PersistGroupContentStore in the current scope: associated function or 
- `unopened`: no method named kind found for reference &UnopenedReason in the current scope: method not found in &UnopenedReason
- `update_note`: ScopeRoom doesn't implement std::fmt::Display: method cannot be called on ScopeRoom due to unsatisfied trait bounds
- `withdraw_rows`: no field key_id on type Arc<edge::identity::LocalSigner>: unknown field
- `withdrawn_in_room`: cannot find function in_room_with in module files: not found in files
- `write_note`: ScopeRoom doesn't implement std::fmt::Display: method cannot be called on ScopeRoom due to unsatisfied trait bounds
- `write_response`: no method named row_scope_token found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom

### `src/drive/streaming.rs` (6)

- `body`: FileError doesn't implement std::fmt::Display: unsatisfied trait bound
- `grant_pending`: no associated function or constant named Unopened found for struct FileError in the current scope: associated function or constant n
- `poll_read`: the method to_string exists for reference &FileError, but its trait bounds were not satisfied: method cannot be called on &FileError
- `spawn_chunks`: no field pointer on type FileRow: unknown field
- `store`: no associated function or constant named new found for struct PersistGroupContentStore in the current scope: associated function or 
- `walk_range`: no method named open_range found for reference &FileRow in the current scope: method not found in &FileRow

### `src/family_api.rs` (7)

- `assemble`: ambiguous associated type
- `cosign`: this method takes 3 arguments but 4 arguments were supplied
- `invite`: this function takes 0 arguments but 7 arguments were supplied
- `leave_inner`: mismatched types: expected Vec<RetiredMemberPairSignature>, found Vec<ThresholdSignature>
- `list_invites`: no associated function or constant named Family found for struct GroupScope in the current scope: associated function or constant no
- `quorum_terminal_dissolve`: mismatched types: expected Vec<RetiredMemberPairSignature>, found Vec<ThresholdSignature>
- `withdraw_invite`: no associated function or constant named Family found for struct GroupScope in the current scope: associated function or constant no

### `src/federation_admin.rs` (1)

- `adopt_scrubbed`: no method named adopt_scrub_upgrade found for struct Arc<ciris_persist::Engine> in the current scope: method not found in Arc<ciris_

### `src/federation_delivery.rs` (4)

- `prime_canonicals`: mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>
- `rooting_report`: expected function, found module root_binding: not a function
- `round_diagnostics_json`: cannot find operator_surface in crate: could not find operator_surface in the crate root
- `run_federation_delivery`: no method named signer_key_id found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>

### `src/federation_peers.rs` (1)

- `get_peer_sas`: this function takes 0 arguments but 3 arguments were supplied

### `src/federation_surface.rs` (6)

- `events_stream`: no method named events found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>
- `fetch_content`: no method named fetch_content found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>
- `get_identity`: no method named signer_key_id found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>
- `get_metrics`: no method named reachability_tracker found for struct Arc<edge::Edge> in the current scope: method not found in Arc<edge::Edge>
- `network_event_payload`: no field severity on type &NetworkEvent: unknown field
- `recv`: no field kind on type NetworkEvent: unknown field

### `src/file_custody.rs` (4)

- `compact`: no field node_key_id on type &edge::receipts::Received: unknown field
- `device_half`: no field node_key_id on type &edge::receipts::Received: unknown field
- `receipts_of`: no method named received_by found for reference &FileRow in the current scope: method not found in &FileRow
- `received_view`: no field epoch on type &edge::receipts::Received: unknown field

### `src/final_genesis.rs` (17)

- `amend_finish`: no method named finish found for struct AmendState in the current scope: method not found in AmendState
- `amend_plan`: mismatched types: expected &_, found ()
- `amend_refusal`: cannot find value AMEND_CARRIED_BYTES_CHANGED in module a: not found in a
- `amend_sign`: no method named authz_bytes found for struct AmendState in the current scope: method not found in AmendState
- `amend_state`: no associated function or constant named plan found for struct AmendState in the current scope: associated function or constant not 
- `amend_status_body`: no field authorizations on type &AmendState: unknown field
- `ceremony_refusal`: no method named as_str found for reference &CeremonyError in the current scope: method not found in &CeremonyError
- `finish`: no method named finish found for struct CeremonyState in the current scope: method not found in CeremonyState
- `load`: no associated function or constant named from_json found for struct CeremonyState in the current scope: associated function or const
- `plan`: no method named iter found for unit type () in the current scope: method not found in ()
- `record_recovery_key_impl`: no method named iter found for unit type () in the current scope: method not found in ()
- `recovery_keys`: no method named iter found for unit type () in the current scope: method not found in ()
- `require_dial_hint`: no field registration_envelope on type ServeNodeInput: unknown field
- `serve_node_input`: no field registration_envelope on type ServeNodeInput: unknown field
- `sign_impl`: no method named next_items found for struct CeremonyState in the current scope: method not found in CeremonyState
- `status_body`: no method named status found for reference &CeremonyState in the current scope: method not found in &CeremonyState
- `store`: no method named to_json found for reference &CeremonyState in the current scope: method not found in &CeremonyState

### `src/graph_config.rs` (1)

- `set_config`: ciris_persist::federation::edition2::second_signer_voice::VoiceOutcome doesn't implement std::fmt::Display: the trait std::fmt::Disp

### `src/hardware_attestation.rs` (1)

- `admit_hardware_class_against_root`: this function takes 0 arguments but 3 arguments were supplied

### `src/identity.rs` (1)

- `edge_signer_from`: no associated function or constant named new found for struct edge::identity::LocalSigner in the current scope: associated function 

### `src/membership_invites.rs` (16)

- `answer`: no associated function or constant named of_row found for struct GroupScope in the current scope: associated function or constant no
- `dimension_of`: this function takes 0 arguments but 1 argument was supplied
- `expiry`: cannot find value MEMBERSHIP_PROPOSAL_MAX_TTL_SECS in module em: not found in em
- `group_name`: no associated function or constant named Family found for struct GroupScope in the current scope: associated function or constant no
- `group_of`: no method named target_member found for struct GroupScope in the current scope: method not found in GroupScope
- `inbox`: cannot find function pending_proposals_for in module em: not found in em
- `kind_token`: no associated function or constant named Family found for struct GroupScope in the current scope: associated function or constant no
- `log_hidden_proposals`: mismatched types: expected &str, found ()
- `pending_pair_invitee`: no associated function or constant named Community found for struct GroupScope in the current scope: associated function or constant
- `persist_refusal`: ambiguous associated type
- `proposals_into`: mismatched types: expected &str, found ()
- `refused`: cannot find unit struct, unit variant or constant RULE_ACCEPTANCE_UNRESOLVED in module em: not found in em
- `replies_to`: mismatched types: expected &str, found (), ACCEPTANCE_DIMENSION is interpreted as a constant, not a new binding
- `widen_held_acceptances`: this function takes 0 arguments but 3 arguments were supplied
- `widen_own_accepted_proposals`: no associated function or constant named new found for struct MembershipWidener in the current scope: associated function or constan
- `withdraw`: mismatched types: expected &str, found ()

### `src/mesh_genesis.rs` (13)

- `authorizations_needed`: no field consensus_protocol on type &persist::federation::genesis::GenesisBundle: unknown field
- `baked_halt_fuse_secs`: mismatched types: expected &GenesisBundle, found ()
- `charter_of`: no field attestations on type &persist::federation::genesis::GenesisBundle: unknown field
- `fingerprint`: expected function, found module authorization_digest
- `install_baked_trust_root`: mismatched types: expected &GenesisBundle, found ()
- `install_trust_root_records`: no field holders on type &persist::federation::genesis::GenesisBundle: unknown field
- `lifecycle_of`: no field attestations on type &'a persist::federation::genesis::GenesisBundle: unknown field
- `produce_genesis`: no method named into_owned found for unit type () in the current scope
- `produce_genesis_from_baked`: no field serve_nodes on type (): unknown field
- `roots_this_node_accepts`: mismatched types: expected &GenesisBundle, found ()
- `unlabelled_trust_row`: no field serve_nodes on type &persist::federation::genesis::GenesisBundle: unknown field
- `verify_bundle`: no field authorizations on type &persist::federation::genesis::GenesisBundle: unknown field
- `verify_bundle_structure`: expected function, found module authorization_digest

### `src/mls_guard.rs` (1)

- `add_member_guarded`: expected function, found module key_package_from_bytes

### `src/mls_state.rs` (11)

- `clear_pending`: no method named pending_join_delete found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStatePro
- `evict`: no method named evict found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>
- `forget`: no method named forget_room found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStateProvider
- `groups_for`: no associated function or constant named with_retention found for struct CohortGroups in the current scope: associated function or c
- `load`: no associated function or constant named load found for struct mls::CohortGroup in the current scope: associated function or constan
- `load_shared`: no method named open_existing found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>
- `open_for_node`: expected function, found module open_mls_state: not a function
- `restore_pending`: no method named pending_join_get found for reference &ScopeStateProvider in the current scope: method not found in &ScopeStateProvid
- `share`: no method named evict found for struct Arc<CohortGroups> in the current scope: method not found in Arc<CohortGroups>
- `stash_pending`: this function takes 0 arguments but 1 argument was supplied
- `store_for`: no associated function or constant named ephemeral found for struct ScopeStateProvider in the current scope: associated function or 

### `src/node_key.rs` (6)

- `anchor_agent_to_owner_inner`: missing fields identity_key_id, occurrence_signer and transport in initializer of SelfAtLoginOccurrence: missing identity_key_id, oc
- `held_node_edge_signer`: no associated function or constant named new found for struct edge::identity::LocalSigner in the current scope: associated function 
- `move_owner_binding_to_node_key`: no associated function or constant named Strict found for struct persist::prelude::HybridPolicy in the current scope: associated fun
- `node_engine`: no associated function or constant named from_shared_with_local found for struct ciris_persist::Engine in the current scope: associa
- `publish_agent_occurrence`: this method takes 4 arguments but 3 arguments were supplied
- `publish_node_occurrence`: this function takes 6 arguments but 5 arguments were supplied

### `src/owner_signer_capsule.rs` (1)

- `sign_hybrid`: no method named sign_hybrid found for struct Arc<ciris_persist::prelude::LocalSigner> in the current scope: method not found in Arc<

### `src/pair_intents.rs` (1)

- `advance`: this function takes 0 arguments but 2 arguments were supplied

### `src/peer.rs` (5)

- `consent_for_canonicals`: mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>
- `emit_analyze_consent`: match arms have incompatible types: expected VoiceOutcome, found String
- `emit_grant_row`: match arms have incompatible types: expected VoiceOutcome, found String
- `emit_grant_supersedes`: mismatched types: expected Result<String, Error>, found Result<VoiceOutcome, Error>
- `traces_turned_off`: mismatched types: expected &[(String, TransportHint)], found &Vec<(String, Hint)>

### `src/room_seat.rs` (1)

- `start`: no method named bridge found for reference &Arc<ReplicationRuntime> in the current scope: method not found in &Arc<ReplicationRuntim

### `src/scrub.rs` (1)

- `scrub_batch`: pattern does not mention field statement: missing field statement

### `src/self_room_drive.rs` (14)

- `add_members`: the size for values of type [u8] cannot be known at compilation time: doesn't have a size known at compile-time
- `apply_remote_commits`: this function takes 0 arguments but 3 arguments were supplied
- `claim_of`: this function takes 0 arguments but 3 arguments were supplied
- `create_room`: no associated function or constant named new found for struct mls::CommitClaim in the current scope: associated function or constant
- `cross`: struct attestation_bind::Signers has no field named node: attestation_bind::Signers does not have this field
- `first_rival`: this function takes 0 arguments but 3 arguments were supplied
- `install_or_advance`: ScopeRoom doesn't implement std::fmt::Display: unsatisfied trait bound
- `join_if_welcomed`: no method named content_group_id found for reference &ScopeRoom in the current scope: method not found in &ScopeRoom
- `note_unmatched_key_packages`: mismatched types: expected &str, found ()
- `publish_key_package`: expected function, found module mint_cohort_key_material
- `reloaded_claim`: no method named member_joins found for reference &mls::CohortGroup in the current scope: method not found in &mls::CohortGroup
- `remove_members`: no method named remove_member found for struct Arc<mls::CohortGroup> in the current scope: method not found in Arc<mls::CohortGroup>
- `rollback_add`: no method named remove_member found for reference &Arc<mls::CohortGroup> in the current scope: method not found in &Arc<mls::CohortG
- `store`: no field key_id on type Arc<edge::identity::LocalSigner>: unknown field

### `src/session_claims.rs` (1)

- `self_community`: this function takes 0 arguments but 1 argument was supplied

### `src/sign_object.rs` (2)

- `sign_object_bytes`: no method named sign_hybrid found for reference &ciris_persist::Engine in the current scope: method not found in &ciris_persist::Eng
- `verify_object_bytes`: this function takes 0 arguments but 7 arguments were supplied

### `src/trust_root_api.rs` (5)

- `baked_bundle`: mismatched types: expected &GenesisBundle, found ()
- `import_root`: no field version on type persist::federation::genesis::GenesisBundle: unknown field
- `list_roots`: this function takes 4 arguments but 3 arguments were supplied
- `serve_bundle`: mismatched types: expected &GenesisBundle, found ()
- `serve_transit_row`: no field serve_nodes on type (): unknown field
