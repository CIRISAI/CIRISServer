//! **One log line per contact transition** (0.6 rev 20, CIRISServer#912;
//! 0.5's `contact_trace`).
//!
//! A contact that "doesn't work" is diagnosed from the log: every transition
//! of a contact on this node writes exactly one `CONTACT <transition>` line at
//! target `ciris_server::contact_trace`, naming the owner, the contact and
//! what the transition recorded. 0.5's line also read the consent send set
//! (`consent_peers_by_principals`); persist 62 keeps contacts as local dial
//! hints (`edition2::contact`) with no send set, so the line carries what 0.6
//! knows: the nodes and dial-hint counts recorded, or the nodes removed.

/// The transitions (the word after `CONTACT`).
pub const ADDED: &str = "added";
/// See [`ADDED`].
pub const REMOVED: &str = "removed";
/// The owner added back a person who had asked (the request is accepted).
pub const ACCEPT: &str = "accept";
/// A person this owner added has added the owner back.
pub const MUTUAL: &str = "mutual";
/// See [`ADDED`].
pub const REQUEST_IGNORED: &str = "request_ignored";
/// See [`ADDED`].
pub const REQUEST_UNIGNORED: &str = "request_unignored";

/// The line, without the log's own prefix.
#[must_use]
pub fn line(transition: &str, owner: &str, contact: &str, detail: &str) -> String {
    format!("CONTACT {transition} owner={owner} contact={contact} {detail}")
}

/// Write the transition's one line.
pub fn contact(transition: &str, owner: &str, contact: &str, detail: &str) {
    tracing::info!(target: "ciris_server::contact_trace", "{}", line(transition, owner, contact, detail));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_names_the_transition_the_owner_and_the_contact() {
        let l = line(ADDED, "urn:o", "urn:p", "nodes=[n1:2]");
        assert_eq!(l, "CONTACT added owner=urn:o contact=urn:p nodes=[n1:2]");
        assert!(!l.contains('\n'));
    }
}
