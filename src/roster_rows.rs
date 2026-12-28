//! **Co-signed roster rows** (persist v49.0.0, CIRISPersist#908/#910, FSD
//! `ROOM_ROSTER_AUTHORITY.md` §3) — the signature shape both roster flows use.
//!
//! A multi-signature room or household changes its roster through ROWS (a
//! widening, a revocation), and persist admits each row by the group's
//! `consensus_protocol` over the row's OWN signatures: the primary plus
//! `cosignatures`, each a hybrid scrub over the same `signing_envelope()`. So
//! a signer of a change signs two things: the change envelope (what the
//! threshold tally and persist's quorum doors count) and every row the change
//! writes (what the roster doors count). [`ChangeSignature`] carries both,
//! flattened over the threshold signature, so a client that passes the
//! `signature` objects from `…/cosign` straight to `…/assemble` carries the
//! row signatures without knowing they exist.
//!
//! One module, because the community flow (`communities.rs`) and the family
//! flow (`family_api.rs`) are the same idea on two planes; a copy in each would
//! be the mirrored rule this repo keeps paying for.

use std::collections::BTreeSet;

use crate::gone::verify::threshold::ThresholdSignature;
use serde::{Deserialize, Serialize};




