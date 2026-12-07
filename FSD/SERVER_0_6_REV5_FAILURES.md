# Server 0.6 rev 5: test failures

Tree: `feat/0.6-v62-47`, rev 5. Pins: ciris-edge ae8f53ac (edge 47 rev 4, crate 47.0.0),
ciris-persist 38155d63 (v62/present, the new door), CIRISVerify v23.8.2.
Run 2026-11-30 through the build guard (`CARGO_BUILD_JOBS=2`, debug info off), two batches,
`cargo test --no-fail-fast`, under `timeout 1500`.

| | count |
|---|---|
| test targets in `tests/` | 147 (37 deleted in rev 5, see section 4) |
| targets that compile and ran (+ the lib's unit tests) | 87 + lib |
| targets that do not compile | 60 (section 3) |
| tests passed | 595 |
| tests failed | 106 (1 persist, 105 server-side) |

## 1. Failures whose cause is in persist

Ordered by the day-one flow they block. Only the targets that compile can reach persist; the 60
that do not compile (section 3) never got that far, so this list is short and is a floor, not
the whole of it.

| flow | call | first line of the error | test |
|---|---|---|---|
| claim | none failed: the person's `key:record` (`ceremony::key_record_draft` + `Engine::put_edition2_statement`) was admitted and `/v1/self/identity` answered | | `claim_v62::a_node_is_claimed_and_owned_on_v62` (passes this step) |
| own | `Engine::submit_owner_binding` (owner's statement, then the node's voice by `voice_held_row`) | `persist owner-binding: the owner binding is held, not seated: Waiting { row_id: "4aee1619…", reason: "", detail: "" }` | `claim_v62::a_node_is_claimed_and_owned_on_v62` |
| trust | not reached (accept-root is still skipped at claim, rev 2) | | |
| announce / first contact | none failed. The node's own `key:record` (`register_self_federation_key`) and route row (`occurrence::publish_bind`) are admitted, `PersistStore::node_route` reads both nodes' routes in force, the hello set crosses | | `mesh_two_node::two_nodes_key_a_link_and_read_each_others_route` (passes) |
| rooms, chat, calls, erasure | not reached: every test of these flows is in section 3 (does not compile) | | |

What the own failure says: both statements of the ownership row are held, but the new door
answers `Admitted::Held` (`statement_outcome` -> `Pending`), which `submit_owner_binding`
returns as `VoiceOutcome::Waiting` with an empty reason and detail. Rev 3 (persist 76ec0c57)
answered `Seated` for the same input. Persist owes either the conclusion of the
`ownership:{relation}:{target_kind}:{version}` row under the new door, or a reason naming what
it waits on.

## 2. Server-side failures

### Fixed in rev 5

- `src/degradation.rs`: `report_edge_metrics*` read edge's `RoundOutcome` / round counters,
  gone in edge 47 rev 4 (the lib did not compile). Deleted with its tests (no production caller).
- Mesh start: Reticulum refuses dots in an app name (`ciris.federation`). The route uses the
  server's 0.5.100 app `ciris`, aspects `["edge"]`.
- `GET /v1/mesh/status` already existed (cached counts, `federation_admin`); the new route is
  `GET /v1/mesh/node`.
- Python `key_record` / `public_keys` / `verify` read `lookup_public_key` (no table rows under the
  new door): now `crate::held_key::held` over the held `key:record` statements.
- The lib's unit tests: 13 `#[cfg(test)]` modules written against gone APIs removed (section 4).

### Not fixed (105 failing tests, every one listed)

| target | test | cause | first line |
|---|---|---|---|
| lib (unit) | `accord_sign_bytes::tests::a_key_that_is_not_a_baked_holder_is_refused` | `todo!` stub `holder_pubkeys` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: holder_pubkeys used a substrate API that is gone ([E0599] no method named iter found for unit type () in the current scope: metho |
| lib (unit) | `conformance::tests::consumer_only_node_refuses_peering_and_announce` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::empty_declaration_refuses_every_wire_op` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::full_declaration_claims_every_op` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::negotiate_accepts_our_own_wire_and_the_omitted_default` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `compose::own_key_ids_tests::every_prime_skips_the_nodes_own_keys` | source/gate test reads code that 0.6 deleted or moved | the runtime re-prime loop |
| lib (unit) | `conformance::tests::negotiate_refuses_incompatible_and_malformed_wires` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::the_capability_field_is_on_the_public_declaration` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::unknown_capabilities_are_null_not_an_empty_list` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `accord_sign_bytes::tests::verify_accepts_only_the_bound_signature_over_the_exact_bytes` | `todo!` stub `verify` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: verify used a substrate API that is gone ([E0423] expected function, found module verify_bound_hybrid: not a function) |
| lib (unit) | `sign_object::tests::arbitrary_bytes_never_have_to_satisfy_a_canonicalization_rule` | source/gate test reads code that 0.6 deleted or moved | the MANIFEST is canonicalized, never the artifact |
| lib (unit) | `accord_provision::tests::list_canonical_servers_returns_the_baked_genesis_on_a_fresh_node` | expects the v39 key id `ciris-canonical-1`; v62 names the seat by identity-ref | assertion `left == right` failed: the baked genesis canonical server is ciris-canonical-1: {"servers":[{"identity_type":"node","key_id":"urn:ietf:params:oauth:c |
| a_claimed_node_reads_its_own_config | `a_claimed_node_reads_and_renews_its_own_config` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| a_partial_reset_starts_a_new_node | `registering_a_second_pair_under_a_held_id_is_refused` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-qckddzchou: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| an_unlabelled_bundle_is_refused_at_import | `the_baked_pre_v53_bundle_verifies_but_is_refused_as_unlabelled` | `GenesisBundle` is a `gone` placeholder (unit struct); the v39 bundle import is not ported | the July bundle parses: Error("invalid type: map, expected unit struct GenesisBundle", line: 1, column: 0) |
| audit_chain | `audit_chain_verifies_clean_and_fails_on_tamper` | test fixture signs Ed25519 only; v62 takes one composite signature | record_entry: Signature("verify_component_signature: a 64-byte signature is a lone Ed25519 half, not the one composite (ML-DSA-65-Ed25519, 3373 bytes); the comp |
| backend_parity | `every_exemption_still_names_a_real_file` | source/gate test reads code that 0.6 deleted or moved | EXEMPT names `src/memory_api.rs` (SqliteGraphBackend is built over a raw rusqlite `conn_handle()`; there is no postgres graph backend to dispatch to yet. TRACKE |
| blob_puller_uses_compose_edge | `the_puller_shim_never_resolves_the_process_global_edge` | source/gate test reads code that 0.6 deleted or moved | spawn_blob_puller is where the puller is built |
| blob_puller_uses_compose_edge | `compose_hands_its_own_edge_to_the_puller` | source/gate test reads code that 0.6 deleted or moved | compose spawns the puller from start_replication_runtime |
| blocked_upstream_gate | `blocked_upstream_predicates_still_hold` | source/gate test reads code that 0.6 deleted or moved | Cargo.lock has no git dependency on CIRISPersist — did the pin move? |
| boot_error_names_its_cause | `no_pyo3_boundary_converts_an_error_by_display_alone` | source/gate test reads code that 0.6 deleted or moved | the chain-preserving conversion helper is gone; #586 will recur |
| capacity_read_route | `the_capacity_route_is_mounted_and_does_not_404` | route deleted with `capacity_read` (not day one) | assertion `left != right` failed: the capacity read route is missing again — this is CIRISServer#580 |
| capacity_read_route | `a_node_with_no_registered_key_answers_with_a_reason_not_an_error` | route deleted with `capacity_read` (not day one) | answered 404 Not Found |
| claim_v62 | `a_node_is_claimed_and_owned_on_v62` | PERSIST (see section 1) | assertion `left == right` failed: claim: {"error":"owner-binding rejected: persist owner-binding: the owner binding is held, not seated: Waiting { row_id: \"4ae |
| config_cohort_scope | `every_config_key_is_self_scoped` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_empty_corpus_is_baked_defaults` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `a_floor_at_or_above_the_target_falls_back_to_both_defaults` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_falls_back_on_bad_value_per_key` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_reflects_overrides_per_key` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| coscrub_binds_its_subject | `both_caller_supplied_coscrub_paths_call_the_gate` | source/gate test reads code that 0.6 deleted or moved | expected the binding gate at BOTH caller-supplied co-scrub sites (cosign_canonical_impl and the batch partials loop); found 0. A caller-supplied SignedKeyRecord |
| diagnostics_surface | `the_listener_binds_before_the_loops_start` | source/gate test reads code that 0.6 deleted or moved | compose.rs stamps phase "edge_run" |
| egress_scrub | `generic_passes_through_untouched` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub | `detailed_content_is_redacted_before_it_can_federate` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub | `the_level_a_row_claims_matches_the_scrub_it_received` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_is_not_at_rest | `the_record_keeps_its_content_and_only_the_attestation_is_scrubbed` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | cross-register the agent key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed o |
| egress_scrub_python_door | `no_relay_path_reaches_persist_through_python` | source/gate test reads code that 0.6 deleted or moved | no sources under /home/emoore/CIRISServer-06/crates/ciris-lens-core/src/role — the relay moved, so this gate is measuring nothing. A zero denominator is the err |
| egress_scrub_python_door | `detailed_actually_redacts_where_nullscrubber_passed_content_through` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `ner_ran_tracks_the_model_not_the_edit_count` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `the_declared_level_never_exceeds_the_label` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `the_level_is_never_relabelled_on_the_python_path` | `todo!` stub `scrub_batch` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| every_act_passes_the_session_gate | `every_gated_act_calls_the_session_gate_first` | source/gate test reads code that 0.6 deleted or moved | src/self_room_drive.rs::drive_once: the act `add_members(` is not called here any more — update the FSD row |
| federation_peers_announced | `an_admitted_key_supersedes_its_own_announce_bookmark` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | put_public_key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS im |
| federation_tier_admission_witness | `hybrid_pending_federation_tier_row_is_refused` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | register hybrid key in the federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| federation_tier_admission_witness | `server_consent_grant_emit_admits_at_federation_tier` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | register hybrid key in the federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| fold_consent_surface | `declining_to_be_scored_states_what_it_costs` | source/gate test reads code that 0.6 deleted or moved | the no-analyze WARN must exist — silence is how 240 peers got here |
| fold_consent_surface | `author_federation_consent_is_exported_to_the_fold` | source/gate test reads code that 0.6 deleted or moved | the fold's only consent path must stay exported from the pymodule — without it an embedded agent has no way to author consent at all, because start_and_hold mou |
| fold_consent_surface | `the_docstring_does_not_point_the_fold_at_a_route_the_fold_cannot_serve` | source/gate test reads code that 0.6 deleted or moved | signature present |
| fold_consent_surface | `the_fold_can_author_the_cc46_analyze_grant` | source/gate test reads code that 0.6 deleted or moved | the pyo3 signature line must exist |
| fold_consent_surface | `prefixes_are_optional_so_the_default_is_exercised_not_restated` | source/gate test reads code that 0.6 deleted or moved | the pyo3 signature line must exist |
| graph_config | `a_key_that_cannot_name_a_leaf_is_refused_with_the_reason` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `an_expired_snapshot_rescans` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `recanted_key_reads_as_absent` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_legacy_single_leaf_row_still_reads_and_is_shadowed_by_the_next_write` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `each_value_variant_round_trips` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `list_configs_returns_latest_per_key_filtered_by_prefix` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `fifty_reads_are_one_scan_and_a_write_invalidates` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `set_twice_increments_version_and_chains_previous` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_renewal_supersedes_the_row_it_replaces_on_the_keys_own_leaf` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_recanted_key_can_be_written_again` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| hardware_class_admission | `no_attestation_evidence_is_admitted_as_software_class` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `explicit_software_attestation_is_not_a_hardware_class` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `valid_yubikey_attestation_admits_at_the_claimed_class` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `attestation_bound_to_another_key_is_refused` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `hardware_class_claim_with_no_attestation_is_refused` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `stale_attestation_nonce_is_refused` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `forged_attestation_under_an_attacker_root_is_refused` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `unverifiable_hardware_class_is_refused` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `unclaimed_key_still_registers_through_the_chokepoint` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `refused_claim_leaves_no_federation_key_row` | `todo!` stub `admit_hardware_class_against_root` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| health_contract_hashes | `v1_health_serves_contract_hashes` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| health_contract_hashes | `system_health_serves_contract_hashes` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| health_contract_hashes | `plain_health_serves_contract_hashes` | `todo!` stub `wire_vocabulary_sha256` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| localization_gate | `localization_guard_self_test_proves_it_can_fail` | localization bundle / guard out of step with the 0.6 deletions (refusal copy) | the localization guard can no longer detect one of the breaks it claims to detect — every green run of it is therefore worthless: |
| localization_gate | `localization_bundles_pass_the_guard` | localization bundle / guard out of step with the 0.6 deletions (refusal copy) | tools/check_server_localization.py --strict failed on the committed tree: |
| loop_cadence_gate | `the_registry_and_the_call_sites_name_the_same_loops` | source/gate test reads code that 0.6 deleted or moved | these names are in loop_cadence::LOOPS but no loop uses them — they hold a slot          that spreads the real loops no further apart than they need: ["equivoca |
| no_key_material_is_copied | `associate_enrols_an_occurrence` | source/gate test reads code that 0.6 deleted or moved | associate must BIND the device as an occurrence — that is what gives it the identity's privileges without holding the identity's key: |
| no_raw_roster_reads | `every_allow_list_entry_still_matches_code` | source/gate test reads code that 0.6 deleted or moved | allow-list entries that match nothing (remove them — an exemption that outlives its code silently covers the next raw read): ["src/family_api.rs fn leave_inner  |
| one_mls_store_per_node | `compose_opens_the_store_once_and_readdresses_at_boot` | source/gate test reads code that 0.6 deleted or moved | persisted rooms must be re-addressed at boot (CIRISEdge#676 §5) |
| one_mls_store_per_node | `no_room_opens_a_store_keyed_by_its_room_id` | source/gate test reads code that 0.6 deleted or moved | src/contacts_chat.rs no longer takes the node's store from crate::mls_state |
| peer_replication | `peer_b_registered_admits_b_liveness_and_a_emits_directed_consent` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `consent_grant_states_its_whole_tuple` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `unregistered_peer_liveness_is_rejected` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `forged_peer_record_is_rejected_and_not_stored` | `todo!` stub `sign_hybrid` (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| portable_occurrence | `portable_software_keyset_becomes_a_primary_authorized_occurrence_of_the_self` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | register self key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS |
| portable_occurrence | `portable_keyset_derives_self_enc_pubkeys_and_enters_the_dek_cascade` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | register self key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS |
| replication | `signed_batch_replicates_and_verifies_across_independent_nodes` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | cross-register peer key in federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| resolve_bearer_binding | `a_missing_engine_or_runtime_is_not_a_verdict` | source/gate test reads code that 0.6 deleted or moved | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `a_store_outage_raises_rather_than_returning_none` | source/gate test reads code that 0.6 deleted or moved | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `the_binding_is_exported_to_python` | source/gate test reads code that 0.6 deleted or moved | resolve_bearer must be added to the pyo3 module — an unregistered #[pyfunction] compiles fine and is simply absent at runtime, which reads to the caller as 'the |
| resolve_bearer_binding | `the_attribution_axis_is_returned` | source/gate test reads code that 0.6 deleted or moved | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `scopes_use_the_wire_spelling_not_a_second_one` | source/gate test reads code that 0.6 deleted or moved | the resolve_bearer binding must exist — CIRISServer#396 |
| runtime_worker_cap_gate | `both_python_entry_points_accept_worker_threads` | source/gate test reads code that 0.6 deleted or moved | serve_with_python_adapter not found in src/lib.rs |
| shutdown_signals | `every_teardown_step_after_the_drain_is_bounded_and_named` | source/gate test reads code that 0.6 deleted or moved | missing named teardown step stop_step("retention loop" |
| split_keeps_the_registered_node_pair | `a_home_the_broken_split_already_re_keyed_heals_on_its_next_boot` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-mp7qxraueh: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `a_registered_pair_no_seed_here_matches_is_refused_not_re_minted` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-lhayjpuqlf: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `without_the_store_the_old_path_mints_a_second_pqc_half` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-22hhlkpmxv: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `the_agent_boot_keeps_the_pair_the_bare_boot_registered` | test/server writes a v39 JSON key record or bound-hybrid registration; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-mgr6jshv7z: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| the_drive_reads_need_a_session | `every_drive_route_goes_through_the_guard` | source/gate test reads code that 0.6 deleted or moved | async fn read_drive( must call `drive_auth::owner` before doing anything with the person's content — a route that answers on its own is how the READ side drifte |
| the_kick_carries_the_rows | `both_reconcile_loops_route_through_one_decision` | source/gate test reads code that 0.6 deleted or moved | read src/replication_reconcile.rs: No such file or directory (os error 2) |
| the_kick_carries_the_rows | `the_dek_binding_is_read_from_both_backends` | source/gate test reads code that 0.6 deleted or moved | ServerBlobChunkSource must resolve the community-DEK binding in one place |
| the_kick_carries_the_rows | `the_publish_own_poll_carries_a_gain_and_retries_a_lost_kick` | source/gate test reads code that 0.6 deleted or moved | a GAIN must record a debt — an unconditional kick every 30s is a round per tick forever, and no kick at all leaves the owner's rows unadvertised |
| the_kick_carries_the_rows | `the_kick_admits_the_owner_before_it_rounds` | source/gate test reads code that 0.6 deleted or moved | kick_replication must refresh the publish-own set itself — a round publishes a self-plane row only if its attester is in that set, and the owner is resolvable o |
| the_self_room_handshake_is_node_attested | `every_handshake_row_is_built_from_the_node_signer` | source/gate test reads code that 0.6 deleted or moved | no call to key_package_attestation_in( found — did it move? |
| the_self_room_handshake_is_node_attested | `the_owner_pen_remains_the_crossing_actor` | source/gate test reads code that 0.6 deleted or moved | a self-room row crosses as the OWNER even though the NODE attests it — the attester says which device produced it, the actor says whose authority places it (CC  |
| the_self_room_handshake_is_node_attested | `the_handshake_rows_are_room_keyed_and_the_joiner_reads_its_own_welcome` | source/gate test reads code that 0.6 deleted or moved | src/self_room_drive.rs no longer calls `chat::key_package_attestation_in(` — did the handshake move? |
| the_write_returns_a_readable_id | `readable_id_takes_the_id_from_the_crossing` | source/gate test reads code that 0.6 deleted or moved | readable_id must handle Shared::Placed explicitly — a crossing has three outcomes and only two of them placed anything |

## 3. Targets that do not compile (60)

Each one is a day-one area whose test is written against an API that is gone (persist
`HybridPolicy`, `LocalSigner::sign_hybrid`, `Engine::sign_hybrid`, `genesis::canonical_genesis_bundle`,
`effective_accord_holder_records`, `rooting::*`, `LocalSelfSigner`; edge `replication`, `identity`,
`self_room`, `blob_swarm`, `sas`, `transport::reticulum`, `WIRE_VOCABULARY_HASH`; verify
`humanity_accord`, `transport_binding::TransportBinding`; the support fixtures
`tests/support/{owned_node,drive_fixture,revocation}.rs`). Not ported in rev 5; they are the
next port list (claim/own: `ownership`, `claim_remote`, `staged_owner_binding`, `root_bootstrap`,
`owner_*`; trust: `accord*`, `genesis_*`, `trust_root_bundle_is_served`; first contact:
`contact_flow`, `occurrence*`, `federation_admin`; rooms/chat: `community_crud`,
`contacts_chat`, `split_home_pair_room`; files: `drive_crud`, `file_custody`).

`accord`, `accord_admit_node`, `accord_ceremony_keys`, `a_consent_rides_scores`, `a_node_carries_its_allegiance_facts`, `an_owner_accepts_the_roots_the_node_accepted`, `a_persons_grant_names_the_machine`, `a_second_device_joins`, `authorization_digest_is_stable_under_co_scrub`, `canonical_relays_announced`, `ceremony_preflight`, `claim_remote`, `community_crud`, `conformance_gate`, `consent_is_authored_by_the_owner`, `consent_survives_the_key_split`, `contact_flow`, `contacts_chat`, `drive_crud`, `drive_split_viewer_key`, `every_emitted_dimension_is_versioned`, `family_crud`, `federation_admin`, `federation_peers_sideband`, `file_custody`, `genesis_bundle_validate`, `genesis_seed_save`, `halt_gate`, `identity_states_its_kind`, `identity_ttl`, `mesh_seed_keyplane_e2e`, `node_crash`, `node_key_is_not_the_actor_key`, `occurrence`, `occurrence_kex_e2e`, `one_author_per_row`, `one_device_handles_each_exchange`, `owner_key_record_rebind`, `owner_lockout_recovery`, `owner_requests`, `ownership`, `piv_preflight_fails_open`, `release_gates`, `replication_policy_gate`, `root_bootstrap`, `sealing_engine_is_the_node`, `seed_digest_probe`, `self_identity_fold`, `self_node_release`, `self_occurrence_envelope`, `self_room_key_package_is_found`, `self_roster_key`, `split_home_pair_room`, `split_keeps_announce`, `split_node_authors_consent_as_itself`, `staged_owner_binding`, `substrate_contract_gate`, `trust_root_bundle_is_served`, `wire_vocabulary_gate`, `withdrawing_a_root_withdraws_every_acceptance`

## 4. Deleted in rev 5 (not day one)

Integration tests whose module was deleted in 0.6 or whose edge-45 transport is gone:
abuse_surface, admin_ops, agent_deferral, alm_chain, av_spine_e2e, capacity_scorer,
capacity_self_revocation_pin, ceg_graph_projection, chaos_mesh, commons_surface, compliance_map,
crossing_plan_is_edges, decisions_deferral, delivery_round_diagnostics, device_grant,
equivocation, federation_key_id, federation_session_kex, field_conformance,
health_reports_degradation, ingest_http, mesh_config_consumers, mesh_config_surface,
mesh_seed_e2e, nat_traversal (replaced by mesh_two_node), noise_floor, operator_gate,
operator_surface, receive_axis_finds_owner_consent_peers, replication_reconcile, retention_loop,
revoked_after_enforcement, safety, scope_native_addressing_armed, trace_plane_release_gate,
trace_receipt, withdraws_arbitrage.

Unit-test modules: accord, accord_custody, accord_reactivate, accord_release, compose
(bootstrap_hint, ret_identity, routed_kinds, direct_link), contacts_chat (tests, refusal_copy),
federation_delivery, file_custody, membership_invites, mesh_genesis (tests, v2_tests), mls_state,
operations_catalogue, peer (default_prefix_gate).
