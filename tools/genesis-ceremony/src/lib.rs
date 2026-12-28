//! The CIRIS genesis ceremony tool: mints the edition-2 genesis bundle of a
//! federation trust root and every object it cites, as `ceg-row/2` /
//! `ceg-genesis-bundle/2` COSE_Sign1 statements that CIRISVerify v23.8.0's
//! readers accept (`formal/ceremony/CEREMONY.md` section 3, steps 1 to 4).
//!
//! See `README.md` beside this crate for each step against CEREMONY.md.

pub mod ceremony;
pub mod check;
pub mod cose;
pub mod draft;
#[cfg(feature = "dry-run")]
pub mod dry_run;
pub mod amend;
pub mod package;
pub mod signer;
pub mod successor;
