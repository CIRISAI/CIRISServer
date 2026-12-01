# Server 0.6 rev 18: green lib, the full integration run, localization, contacts by code

Branch `feat/0.6-v62-47`, pins unchanged (edge v47.0.0, persist v62.0.2, Verify v23.9.0).
Commits: `38f3ddb9` (lib tests), `0fbb4438` (mesh_request_v62), `283ac3d0` (localization
English, contacts), then the MLS retirement, the ratchet and this file (§7 names the build sha).

## 1. `cargo test --lib`

Builds and passes: **367 passed, 0 failed, 0 ignored**, including rev 17's
`identity::tests::login_and_claim_open_a_software_owner_home_without_backend` (pass).

The 31 compile errors (rev 17's FSD said 32) were all unit tests of code rev 17 deleted:
- deleted (their subject is gone): `backend::durability_interval_tests`,
  `compose::self_occurrence_instant_tests` (`ms_exact`), `contacts_chat::contact_reach_tests`,
  `identity_gate::tests` (`IdentityFacts`/`check`), `add_device::ask_every_node_tests`,
  `peer::announce_consent_tests::the_announce_grant_follows_the_live_roster`
  (`canonicals_to_consent`);
- fixed: `vocabulary_surface` tests read the union of the three `delegation_scope` axes
  (persist 62 dropped `delegation_scope::ALL`; the route already served that union).

Six then failed at run time, all on 0.5 assumptions, none a rev 17 code defect:
- `accord_sign_bytes`: two tests of the 0.5 holder roster and `verify_bound_hybrid` replaced by
  one that pins rev 17's named refusal (`accord_sign_bytes.awaits_persist`) on both halves;
- `loop_cadence`: the day-walk and #575 tests named 0.5 loops; they now walk the four loops 0.6
  runs (`config_reconcile` 30 s, `self_room` 30 s, `session_claims` 30 s,
  `announce_consent` 300 s) and check every pair of the 30 s loops;
- `compose::own_key_ids_tests`: dropped the scrape of `federation_delivery.rs`'s runtime
  re-prime loop (rev 17 deleted it); the three compose functions are still checked;
- `accord_provision`: a fresh node lists **no** canonical server on persist 62 (canonical only
  by verified co-scrub conferral, CIRISPersist#1274; no 0.5 baked row). The test now asserts
  200 with an empty list.

## 2. Integration suite

Every row ran on this tree. "Final code" = the tree of §7 (after the localization, contacts and
MLS changes); the two-node rows marked ¹ ran after the localization and contacts changes and
before the MLS retirement (which deletes an unused module and one boot call).

| test | result |
|---|---|
| claim_v62 | pass (2/2), final code |
| claimed_node_restarts | pass (1/1), final code |
| owner_login_v62 | pass (1/1), final code |
| rooms_public_v62 | pass (2/2) ¹ |
| rooms_v62_rev9 | pass (6/6) ¹ |
| rooms_private_two_node_v62 | pass (4/4) ¹ |
| rooms_private_binding_v62 ×3 | pass, pass, pass ¹ |
| calls_two_node_v62 ×2 | pass (2/2), pass (2/2) ¹ |
| room_mail_loop_v62 | pass (2/2) ¹ |
| traces_local | 29 pass, **1 fail**: `a_replay_keeps_no_llm_call_rows`, the known persist defect (rev 15 P1: `insert_trace_llm_calls_batch` re-inserts on replay; left red on purpose, owner persist). Not a rev 17 regression |
| setup_first_run | pass (10/10), final code |
| files_shaped_v62 | pass (3/3), final code (the offering-pair case is its `should_panic` expected-fail, as in rev 16) |
| routes_897_v62 | pass (1/1), final code |
| every_route_answers (fresh + claimed) | pass (2/2), final code: fresh 187 routes / 211 calls, claimed 211 calls; **0** backstop answers on both |
| deferral_v62 | pass (2/2), final code |
| amendment_profile | pass (8/8), final code |
| localization_gate | 8 pass, **1 fail**: `localization_bundles_pass_the_guard` (`--strict` coverage only: the 79 ids of §3.2/§3.3 are not in client 0.5.244, rev 15 C1, owner CLIENT). `server_emitted_message_id_coverage_does_not_regress` passes at 83. Run with the 0.5.244 client (scratch venv on `PATH`) |
| loop_cadence_gate | pass (4/4), final code |
| release_gates | 37 pass, **2 fail**, 4 ignored (by design): `gate0_the_unproven_gaps_are_still_gaps` and `gate_erasure_noise_floor` (`tests/noise_floor.rs` was deleted in rev 5; erasure returns with persist 62.x). Same 2 as rev 16; not a rev 17 regression |
| mesh_request_v62 (new, §5) | pass (1/1), final code |
| contacts_v62 (new, §4) | pass (1/1), final code |

No regression caused by rev 17 was found by these runs.

## 3. Localization

### 3.1 What changed in the source

The guard (`tools/check_server_localization.py`) reads an id with its English only as a literal
pair, `"id", "English text"`, in the source. Rev 16/17's refusals mostly passed a computed text
(`e.to_string()`, `format!(..)`) or wrote `{"error", "reason_id"}` JSON by hand, so the guard saw
no English for them, and three ids were emitted with several different sentences.

- New `auth::refusal::refuse_detail(code, id, text, detail)`: `error` is the fixed English
  (a literal beside the id), the run-time cause goes in `detail` and the log line.
- Every rev 16/17 id with a computed or hand-written text now has fixed English beside it:
  `auth.owner_login.*`, `auth.signed_request_awaits_persist` (was a const id the guard could
  not read), `config.set_awaits_persist`, `config.write_failed`, `self_identity.alias_held`,
  `self.portable_occurrence_awaits_persist`, `self.portable_occurrence_failed`,
  `self.portable_occurrence.not_the_owner`, `node_key.split_engine_awaits_persist`,
  `server.not_in_0_6` (the backstop: fixed English, the method/path/panic in `detail`),
  `files.not_found`, `files.custody_awaits_persist`, `files.custody_read_failed`,
  `federation.people_nodes_not_in_62`, `federation.people_nodes_unavailable`,
  `trust_root.import_refused`, `trust_root.malformed_body`.
- One sentence per id: `accord.coscrub_awaits_persist` (3 texts → 1),
  `families.awaits_persist_family_scope` (5 → 1), `auth.owner_login.no_key_record` (2 → 1),
  `auth.owner_login.bad_request` (2 → 1), `trust_root.malformed_body` (3 → 1).
- Ids whose bundle English no longer fit the 0.6 answer got their own id instead of a wrong
  sentence: `trust_root.genesis_unreadable` (was `trust_root.store_unavailable`, whose bundle
  English is about route rows), `accord.remint_retired` (was `accord.genesis_superseded`, whose
  bundle English points at the retired `/v1/accord/final-genesis` routes).
- `trust_root.bundle_not_in_force` now emits the bundle's own English exactly
  ("This node isn't running on the bundle it carries yet, so it serves none."); rev 17's
  "this node holds no genesis" diverged from it (a guard ERROR).
- `accord_sign_bytes.awaits_persist` is a CLI error (`anyhow`), never an HTTP reason; not listed.

Guard, against the pinned client floor (`ciris-client>=0.5.244`; installed in a scratch venv:
this box's user-site client is 0.5.243, below the floor, and PEP 668 refuses `--install`):

```
OK    json-validity            0 findings over 30 file(s)
OK    server-id-reachable      0 findings over 279 emitted id(s)
WARN  server-id-coverage       79 of 279 emitted ids have no en.json entry
OK    server-id-text           0 findings over 189 emitted id(s)
OK    server-id-single-valued  0 findings over 189 emitted id(s)
OK    unlocalized-debt-current 0 findings over 4 known id(s)
```

Before this rev the same guard had 2 ERRORS (`server-id-text`: `trust_root.bundle_not_in_force`
diverged; `server-id-single-valued`: three ids with conflicting English). `--strict` still fails
on coverage alone, as in rev 15 (C1): the client bundle has not taken these ids yet. The
`server_emitted_message_id_coverage_does_not_regress` ratchet (`tests/localization_gate.rs`,
which also counts the 4 `KNOWN_UNLOCALIZED` ids) moves 51 → 83 with a comment naming this list.

### 3.2 Ids the client's en.json (0.5.244) lacks, added by rev 16/17/18, with the server's exact English

| id | file | server English (exact) |
|---|---|---|
| `accord.canonical_supersede_awaits_persist` | `src/accord_provision.rs` | `persist 62 has no supersede_canonical producer (a seat changes by the genesis ceremony's amend)` |
| `accord.canonical_withdraw_awaits_persist` | `src/accord_provision.rs` | `persist 62 has no withdraw_canonical_role producer (a seat leaves by the genesis ceremony's amend)` |
| `accord.coscrub_awaits_persist` | `src/accord_provision.rs` | `A co-scrub upgrades a key record's roles, and persist 62 has no edition-2 co-scrub producer (adopt_scrub_upgrade) yet.` |
| `accord.family_cosign_awaits_persist` | `src/accord_provision.rs` | `persist 62 has no co_sign_accord_family producer` |
| `accord.remint_retired` | `src/accord_provision.rs` | `The 2-of-3 propose/cosign re-mint is retired; the genesis is signed.` |
| `auth.owner_login.bad_request` | `src/auth/owner_login.rs` | `The sign-in request is malformed.` |
| `auth.owner_login.bad_signature` | `src/auth/owner_login.rs` | `the signature does not verify under the owner's key` |
| `auth.owner_login.challenge_unknown` | `src/auth/owner_login.rs` | `the challenge was not issued here, was used, or expired` |
| `auth.owner_login.no_key_record` | `src/auth/owner_login.rs` | `this node does not hold a usable key:record for its owner` |
| `auth.owner_login.no_owner_account` | `src/auth/owner_login.rs` | `the owner's root account is absent or inactive` |
| `auth.owner_login.node_unresolved` | `src/auth/owner_login.rs` | `this node cannot name itself` |
| `auth.owner_login.not_the_owner` | `src/auth/owner_login.rs` | `that key is not this node's owner` |
| `auth.owner_login.owner_unreadable` | `src/auth/owner_login.rs` | `This node could not read who owns it.` |
| `auth.owner_login.store_unavailable` | `src/auth/owner_login.rs` | `This node could not read its owner's account.` |
| `auth.owner_login.unowned` | `src/auth/owner_login.rs` | `this node has no owner` |
| `auth.self_login_awaits_persist` | `src/auth/self_login.rs` | `persist 62 has no self_at_login ceremony` |
| `auth.signed_request_awaits_persist` | `src/auth/verify.rs` | `This node can't verify a signed request yet: persist 62 does not verify a signature against a directory key.` |
| `config.set_awaits_persist` | `src/config_api.rs` | `This node can't change its settings yet: persist 62 has no config-plane producer.` |
| `config.write_failed` | `src/config_api.rs` | `This node could not save that setting.` |
| `contacts.code_names_no_node` | `src/contacts_chat.rs` | `That code names no device to reach them on. Ask them to share a contact code that includes one of their devices.` |
| `contacts.no_contact_record` | `src/contacts_chat.rs` | `They are not a contact here: this node holds no contact record for them.` |
| `drive.delegated_session` | `src/communities.rs` | `a delegated session does not read the drive or notes` |
| `families.awaits_persist_family_scope` | `src/family_api.rs` | `Family invitations and membership changes await persist: persist 62 has no family group scope or membership producer.` |
| `federation.adopt_scrubbed_awaits_persist` | `src/federation_admin.rs` | `persist 62 has no adopt_scrub_upgrade (no edition-2 co-scrub producer)` |
| `federation.people_nodes_not_in_62` | `src/federation_peers.rs` | `This node can't list a person's announced nodes yet: persist 62 has no owner-to-nodes read.` |
| `federation.people_nodes_unavailable` | `src/federation_peers.rs` | `This node could not read that person's announced nodes.` |
| `files.blob_plane_failed` | `src/communities.rs` | `File storage isn't available on this node.` |
| `files.custody_awaits_persist` | `src/communities.rs` | `This node can't read who keeps copies of a file yet: persist 62 does not serve that read here.` |
| `files.custody_of_a_stream` | `src/communities.rs` | `a chunked file has no single blob digest; its custody is per chunk` |
| `files.custody_read_failed` | `src/communities.rs` | `This node could not read who keeps copies of this file.` |
| `files.not_found` | `src/communities.rs` | `That file isn't in any of your rooms.` |
| `files.not_yours` | `src/communities.rs` | `only the author withdraws a row` |
| `files.revision_awaits_persist` | `src/communities.rs` | `renaming, moving or replacing a file row awaits a file-row revision form in persist` |
| `node_key.split_engine_awaits_persist` | `src/auth/erasure.rs` | `This node's own signing engine on a split home awaits persist (Engine::from_shared_with_local).` |
| `notes.no_self_room` | `src/communities.rs` | `notes live in a room of your own; found a private room with no one else in it first` |
| `notes.not_yours` | `src/communities.rs` | `only the author edits a note` |
| `self.portable_occurrence.not_the_owner` | `src/auth/portable_occurrence.rs` | `This device's signer is not the owner this node is bound to, so it can't bind a portable key.` |
| `self.portable_occurrence_awaits_persist` | `src/auth/portable_occurrence.rs` | `Binding a portable key to your identity awaits persist (hardware-class admission).` |
| `self.portable_occurrence_failed` | `src/auth/portable_occurrence.rs` | `This node could not bind that portable key to your identity.` |
| `self_identity.alias_held` | `src/identity.rs` | `This home already holds a key under that name; choose another label.` |
| `server.not_in_0_6` | `src/panic_refusal.rs` | `This route is not in 0.6 yet.` |
| `setup.add_device_awaits_edge` | `src/add_device.rs` | `edge 47 has no opaque request to the owner's node (send_opaque_request_introducing is gone); adding a device by code awaits it` |
| `trust_root.genesis_unreadable` | `src/trust_root_api.rs` | `This node could not read its genesis rows.` |
| `trust_root.import_refused` | `src/trust_root_api.rs` | `This node did not admit those genesis statements.` |
| `trust_root.malformed_body` | `src/trust_root_api.rs` | `The body must list the genesis statements, each in base64.` |
| `trust_root.not_a_seat` | `src/trust_root_api.rs` | `this node holds no counted re-bind as a seat of the bundle in force` |

Two edge tokens the server answers as `reason_id` (dotless, so a top-level key in en.json; the
guard scans dotted ids only and does not read them). `{size}` is the byte count:

| id | server English (exact) |
|---|---|
| `mesh_shape_file_too_large` (413) | `Shaped links don't carry files of this size ({size} bytes).` |
| `mesh_wire_shape_never_shaped` (409) | `This node runs shaped only: shaped links carry rows, not file bytes, and a small file inside a row is not built yet ({size} bytes).` |

### 3.3 Older uncovered ids (before rev 16), for completeness

Also missing from en.json 0.5.244; not added by rev 16/17 and not changed here. Fourteen of them
pass a computed text (the guard reads no English for them); they need the same treatment as §3.1
before the client can carry them.

| id | file | server English (exact) |
|---|---|---|
| `binding.challenge_malformed` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `binding.flows_malformed` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `call.already_in_a_call` | `src/call_routes.rs` | `This device is already in a call in another room.` |
| `call.no_room_key` | `src/call_routes.rs` | `This device doesn't have the room's key yet, so it can't start the call.` |
| `call.room_not_found` | `src/call_routes.rs` | `That room isn't on this device.` |
| `chat.file_too_large_inline` | `src/communities.rs` | (computed in the source; no fixed English, see below) |
| `chat.message_size` | `src/communities.rs` | (computed in the source; no fixed English, see below) |
| `chat.room_keys_unavailable` | `src/rooms.rs` | `This node has no room keys right now.` |
| `chat.write_failed` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `community.already_voiced` | `src/rooms.rs` | `You have already signed this change.` |
| `community.malformed` | `src/communities.rs` | (computed in the source; no fixed English, see below) |
| `community.not_pending` | `src/communities.rs` | `That change is not waiting on anyone.` |
| `community.private_room` | `src/communities.rs` | `A private room is joined by invitation only.` |
| `community.subject_may_not_voice` | `src/rooms.rs` | `You can't sign a change about yourself.` |
| `community.tier_unknown` | `src/communities.rs` | `Only community rooms can be created.` |
| `community.undecided` | `src/rooms.rs` | `The room has no member list yet.` |
| `files.bytes_not_held` | `src/communities.rs` | (computed in the source; no fixed English, see below) |
| `files.bytes_not_kept` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `files.empty` | `src/rooms.rs` | `A file can't be empty.` |
| `files.withdrawn` | `src/communities.rs` | (computed in the source; no fixed English, see below) |
| `membership.acceptance_answers_no_proposal_of_ours` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `membership.acceptance_not_by_joiner` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `membership.answer_carries_no_acceptance` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `membership.author_signer_unavailable` | `src/membership_invites.rs` | `This node can't sign for you right now.` |
| `membership.invitee_has_no_binding_key` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `membership.invitee_malformed` | `src/rooms.rs` | `That person's identity couldn't be read.` |
| `membership.join_by_vouch_only` | `src/rooms.rs` | `A member has to vouch for you before you can join this room.` |
| `membership.no_mesh` | `src/rooms.rs` | `The mesh isn't running on this node, so nothing can be sent.` |
| `membership.proposal_expired` | `src/rooms.rs` | (computed in the source; no fixed English, see below) |
| `traces.delegated_session` | `src/traces/routes.rs` | `a delegated session does not read the owner's agent traces` |
| `traces.not_held` | `src/traces/routes.rs` | (computed in the source; no fixed English, see below) |
| `traces.owner_session_required` | `src/traces/routes.rs` | `the node's owner, signed in, reads its agent's traces` |
| `traces.read_failed` | `src/traces/routes.rs` | (computed in the source; no fixed English, see below) |

## 4. Contacts by node or user code

`POST /v1/contacts` and `DELETE /v1/contacts/{key_id}` are ported over persist 62's contact rows
(`federation::edition2::contact`, local and unsigned, never served). `GET /v1/contacts` (rev 17)
lists them.

- `POST /v1/contacts {"code" | "key_id" | "contact": "<CIRIS-V4 code>"}` (owner session; a
  delegate needs the `peer` verb): Verify's `FedCodeE2::decode`; one `DialHints` record per node
  the code names (a node code: its own endpoint; a user code: each embedded node), with the
  64-byte transport identity, the hints in the code's order (`hint_parts`; an unknown hint type
  is kept as written), the code's identity and kind; written with
  `FederationDirectory::put_dial_hints` (a second paste replaces the node's record). Answers 200
  `{key_id, identity, kind, nodes:[{node, dial_hints}], recorded_at, contact: true}`.
- `DELETE /v1/contacts/{key_id}`: removes every record whose node or identity is `key_id` (a
  person removes all their nodes) with `remove_dial_hints`; 200 `{key_id, removed}`; none held:
  404 `contacts.no_contact_record`.
- Named refusals, nothing written: `contacts.malformed_body` (empty), `contacts.malformed_code`
  (`detail` = Verify's token), `contacts.code_without_pqc_commitment` (a V1–V3 code),
  `contacts.unknown_fed_id` (a bare id: 0.6 has no directory to find a stranger by id),
  `contacts.unresolvable` (agent/family/community code), `contacts.code_names_no_node`,
  `contacts.self_contact` (the owner's or this node's own code). The ids that already exist in
  en.json emit its English exactly.
- What is not there: persist 62.0.2 has no `record_dial_hints` / `admit_pre_seal_answer` /
  `admit_contact_owner_rows` functions (its module docs name them; the code has only the
  dial-hint store), so the server applies no bounds of its own beyond Verify's decoder, and
  Verify's `check_transport_keys` (transport key ≠ federation key) is not run: the server holds
  no key for a stranger. Dialling a recorded contact is edge's `wire::anchor` code dial, which
  edge 47.0.0 does not wire into `MeshHandle` and whose store-port verbs the persist adapter
  answers `Unavailable`. A recorded contact is therefore listed, not yet dialled.
- The 0.5 consent-grant add (`contacts.add_awaits_persist`) is gone with it.

`tests/contacts_v62.rs` (binary, claimed node): node code add / list / re-add (one record) /
remove / second remove 404; user code with two nodes, remove by person removes both; the seven
refusals above plus 401 without a session; no refusal wrote a record. **pass**.

## 5. Mesh request signer and verifier (coordinator check for edge 47.0.1's bulk sender)

`mesh_runtime` sets both `MeshConfig` members to real implementations, not stubs:
- `signer: EngineSigner(engine)`: `Engine::composite_signer("mesh_request").sign_composite`
  over edge's preimage (the node's own composite key);
- `verifier: RecordVerifier`: decodes the sender's `key:record` from the request, Verify's
  `check_key_record`, requires it self-signed (`rec.kid == row.kid`) and `verify_row_statement`
  Valid, then the record key's composite `verify` over the preimage; returns the sender's
  identity-ref.
- Neither depends on persist's `verify_composite_via_directory` (the `Unsupported` read rev 17
  found); the verifier needs only the key record the request carries.

The device-join door and every other request kind go through the same two members (edge
`node.rs`: `door.on_request(.., &*sh.verifier)`, `pending.start(.., sh.signer.sign)`).

New `tests/mesh_request_v62.rs`: two in-process nodes on loopback (edge v47.0.0); B registers a
handler for an unused request kind that echoes the verified sender; A's `MeshHandle::request`
is answered `Ok`, the sender B's door verified is A's node key, and B counts no
`mesh_request_bad_proof`. **pass** (twice). Edge 47.0.1 is not tagged (only v47.0.0 exists on
the remote), so its bulk sender itself was not exercised.

## 6. MLS state retired

Standing ruling "no MLS on day one". `src/mls_state.rs` (every function answered
`mls_state.awaits_edge` or an ephemeral posture) is deleted with its boot open in `compose.rs`
and the source gate `tests/one_mls_store_per_node.rs`. No HTTP route answered
`mls_state.awaits_edge` (none was registered), so `every_route_answers` had no expectation to
drop and still covers 187 routes. Room keys are edge's room-key store (`RoomsWire`, installed
grants). Add-device is untouched (next rev).

## 7. Wheel and binary

Built from `da4fc297` (the code of this rev; the commit after it adds only this section) through
the build scheduler: the binary `cargo build --release --offline --bin ciris-server` (267 s,
memory peak 5.89 GB), the wheel `maturin build --release --strip --offline --auditwheel skip -i
python3` (267 s, peak 6.58 GB). Each replaced rev 16's copy at the same path. Checksums are also
in `/tmp/claude-1000/ciris06-wheel/SHA256SUMS.rev18`.

| | path | sha256 | size |
|---|---|---|---|
| release wheel | `/tmp/claude-1000/ciris06-wheel/ciris_server-0.5.255-cp310-abi3-linux_x86_64.whl` | `c52ecc131c2f8f9def909ac956c42de79781ec19e585295f276eef3c9b633263` | 33,226,115 |
| release binary | `/tmp/claude-1000/ciris06-wheel/bin/ciris-server` | `e438968cc27675642527702856fcbc4c65e069f9a60199ba8f7bcc803ef4773f` | 73,965,864 |

Smoke, fresh venv, `pip install --no-deps`, `python -I`: `tests/python_module_smoke.py`
**SMOKE OK** (`smoke_rel_module.txt` beside the wheel: a fresh `--home` answers `/health` in
1.0 s, SIGTERM exits -15 with every teardown step logged) and
`harness/traces_pairing/smoke_traces.py <home>` **SMOKE OK** (`smoke_rel_traces.txt`). The
binary by hand on a fresh home: `--version` names persist 62.0.2 (54d0c9ab), edge 47.0.0
(ad0b2103), verify 23.9.0 (5deb3b44); `/health` in 2 s; `GET /v1/contacts` without a session
401; the start log reads `mesh started (edge 47)`; SIGTERM stops it. The version string is
still 0.5.255 (no bump; Cargo.toml unchanged).

## 8. Left

- Client: the en.json entries of §3.2 (and §3.3), in the client release after 0.5.244.
- Persist: `trace_llm_calls` replay dedup (traces_local P1); the contact pre-seal / owner-row
  doors its contact module documents; the rev 17 asks stand.
- Edge: wire the code dial (`wire::anchor`) into `MeshHandle` so a recorded contact is dialled;
  tag 47.0.1 (bulk sender) to exercise offering-pair files on the signer/verifier of §5.
- Server, next rev: add-device (coordinator: wireable on 47.0.0); the 14 older ids of §3.3 that
  still pass computed text.
