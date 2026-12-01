# Server 0.6 → Persist 62: the asks (minimal)

Target: chat, files and video calls between real nodes (Eric). Each item names what fails today and the smallest fix. They're ordered by what each one unblocks.

| # | Ask | Fails today | Unblocks |
|---|---|---|---|
| 1 | `ask::audience::may_receive` answers from the room's roster for room rows (`chat:*`, `file:*`, `key_grant:epoch:v1`, membership rows) | Answers `Undecided`, so edge sends no room row to a member's node | private-room chat, shaped chat, the call ring, the client's two-instance test |
| 2 | Owner binding seats (`submit_owner_binding`); a `Waiting` carries its `lacks` | `held, not seated: Waiting { reason: "" }`, so no claim and no HTTP route reachable | every owner-gated route; all HTTP tests |
| 3 | Blob plane for files: edge's 14 store-port blob verbs (`blob_plan`, `plan_chunks`, `holders_of`, `has_blobs`, `may_serve_blob`, `get_blob`, `adopt_blobs`, `owed_blobs`, `read_plain`, `begin_blob`, `write_part`, `finish_blob`, `abort_blob`, `received_by`; signatures in edge `src/store_port.rs`). Bytes placed by the `file:v1` row's audience. A withdrawal cuts the bytes. | Every blob verb `Unavailable` | files of any size |
| 4 | `file:v1` producer (draft to sign). Body per CC: private `{epoch, minter, sealed, digest\|stream_id, size}`, public `{digest\|stream_id, size, format, name, codec}`. Exactly one of `digest` (`sha256:<hex>` over stored bytes) or `stream_id`. No bytes member. | no producer | file rows |
| 5 | `room_binding_xwing_pubkey` (1216 B) input on the occurrence producers (`publish_bind`, `ask::produce::occurrence`), with the two reuse refusals | no input | invitations sealed to the invitee's device, and calls (node ↔ room key goes through the binding) |
| 6 | ~~`found_room` `admission: open` + standing-proposal producer~~ **WITHDRAWN**: Eric cut open:self_admit for 1.0 (CC 3.2 / 3.1.3.2 / 4.5.13). A public room admits by invitation: a member vouches. | - | - |
| 7 | `ask::produce` drafts for the membership **proposal** and a **decline** | the proposal goes through `proposal_input` + `produce_row`; a decline is an envelope only | clean invite and decline |
| 8 | Each feed item's class, for edge (shaped vs bulk) | not given | chat and files between shaping nodes on the right link |

Already fine, nothing to do: `room_member` (calls between offering peers), `accept_invitation`, `owner_binding(BindingScope::Community)`, key-grant and content-row producers, `register_self_federation_key`, `publish_bind`.

Not asked: `may_show_address` (edge uses `room_member` instead), consent reads, an ignore row.
