//! **One federation identity per node, hybrid on both halves** — checked at boot,
//! refused if not (CIRISServer#380).
//!
//! # Why this is a boot error and not a warning
//!
//! Everything downstream assumes the persist Engine's signer and this process's
//! federation signer ARE the same key. On the standalone binary that is true by
//! construction — `build_engine` is handed the same `signer`. In the **embedded
//! fold** the Engine arrives from the host process, and until this gate nothing
//! ever checked it.
//!
//! When they differ the node boots, looks healthy, and cannot federate:
//! `cfg.key_id` names the ENGINE's identity (CIRISServer#315) while
//! `publish_self_identity_occurrence` signs with the COMPOSE seed. The occurrence
//! fails its own scrub-signature, never publishes, so no peer can seal to this
//! node, KEX never becomes authoritative, and every announce is admitted as
//! advisory routing-hint only. Traces are produced perfectly and delivered
//! nowhere.
//!
//! The upstream signature of this is the part worth internalising: **zero arrivals
//! and zero rejections.** Nothing is refused because nothing is ever attributable.
//! There is no error to grep for on either side — which is why it cost 71 hours as
//! CIRISAgent#1009 and a second full investigation as CIRISServer#380, both ending
//! at the same sentence: *a second identity was minted locally alongside the one
//! the fabric verifies against.*
//!
//! A node with two identities is misconfigured. There is no reading under which
//! continuing is better than a boot error that names both seeds.
//!
//! # Why public keys, not key_ids
//!
//! The derived `key_id` is `derive_key_id(alias, ed25519_pubkey)` — it folds in the
//! keystore alias. Two *names* for one key would read as a fork and this gate would
//! block a correct node. Two *keys* is the defect; two labels is not. So the
//! comparison is on raw public-key bytes.

use std::path::Path;

