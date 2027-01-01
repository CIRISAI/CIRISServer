//! 0.7.7: **`held` is not `delivered`.** Mail that a mail node took is sent
//! again, in a fresh envelope, until something comes of it.
//!
//! A mail node (edge `Mailbox::on_sealed`) that has a link which answers for the
//! recipient passes an envelope on, says `Held` and keeps no copy. The link of a
//! node that was just killed is still there: it closes only when it goes stale,
//! some 17 s later. An envelope handed over in that time goes into it and is
//! gone (harness run h637, `connect_inviter_away`: a yes said while the
//! inviter's node was down never reached it, though that node was back 11 s
//! later). What a mail node does keep, it keeps in memory for two hours, and a
//! restart of it loses that. The sender is told `Held` in every one of these
//! cases, and also when the recipient has long read it.
//!
//! No other address of the same node helps: its links answer for all of them.
//! So the envelope is kept in the outbox past `held` and sent again
//! ([`next_repeat`]), the same sealed bytes under a new id, since a mail node
//! passes one id on once. It stops as soon as its effect is seen here
//! ([`RoomsHost::still_wanted`]). A mail node keeps 32 envelopes and 256 KiB for
//! one recipient, so there are few of them.
//!
//! Every reader takes a second copy as the same: an invitation by its proposal,
//! a yes by the proposal already made for its key ([`RoomsHost::proposed_before`]),
//! a proposal and an acceptance by their rows, carried rows by the store.

use std::time::Duration;

use anyhow::{anyhow, Result};

use super::{bytes_of, cde, now_ms, row_hex, text_of, Outgoing, RoomsHost, RowId, Value, Voices, INVITE_TTL_S};

/// The first repeat: past the time a killed node's links still stand.
const FIRST_REPEAT: Duration = Duration::from_secs(30);
/// The next: past the minute in which a recipient before 0.7.10 takes no more
/// than 20 letters. What a mail node passed on to it above that is gone, and the
/// first repeat falls into the same minute (CIRISServer#1130).
const NEXT_REPEAT: Duration = Duration::from_secs(75);
/// A later one, for a mail node that restarted meanwhile.
const LATER_REPEAT: Duration = Duration::from_secs(1_800);
/// As long as a mail node keeps an envelope: one that lives longer (a leave to
/// the person's own device that is off for days) goes again when that is over.
const MAIL_NODE_KEEPS: Duration = Duration::from_secs(INVITE_TTL_S as u64);
/// A yes that is read again so soon after its key was proposed is a second copy
/// of the same; later, the proposal did not get there, and goes again.
const SECOND_COPY_MS: u64 = 20_000;

/// How long after `held` an envelope goes again, given how often it did;
/// `None`: not again.
pub(super) fn next_repeat(e: &Outgoing, left_s: u64) -> Option<Duration> {
    let wait = match (e.kind.as_str(), e.repeats) {
        ("answer" | "propose" | "invite", 0) => FIRST_REPEAT,
        ("propose" | "invite", 1) => NEXT_REPEAT,
        ("propose", 2) => LATER_REPEAT,
        // A no has no effect to wait for: once more, and that is all.
        ("answer", 1) if e.yes => NEXT_REPEAT,
        ("answer", 2) if e.yes => LATER_REPEAT,
        // This person's rows for a contact they added; no room is named.
        ("rows", 0) if e.room.is_empty() => FIRST_REPEAT,
        // Kept for days on purpose (a leave; how to wake a device).
        (_, 0) if left_s > MAIL_NODE_KEEPS.as_secs() => FIRST_REPEAT,
        (_, _) if left_s > MAIL_NODE_KEEPS.as_secs() => MAIL_NODE_KEEPS,
        _ => return None,
    };
    (left_s > wait.as_secs()).then_some(wait)
}

/// What an envelope's text says it is about: the room, the room key of the one
/// it is for or from, and whether it is a yes.
pub(super) fn about(v: &Value) -> (String, String, bool) {
    let room = text_of(v, "room").unwrap_or_default();
    let key = match text_of(v, "t").as_deref() {
        // The key it proposes.
        Some("propose") => bytes_of(v, "proposal")
            .and_then(|p| super::rows::decode_statement(&p).ok())
            .map(|r| r.sub)
            .unwrap_or_default(),
        _ => text_of(v, "joiner").unwrap_or_default(),
    };
    (room, key, matches!(v.get_text("accept"), Some(Value::Bool(true))))
}

/// The proposal of a joiner's room key, as it was sent.
#[derive(serde::Serialize, serde::Deserialize)]
struct SentProposal {
    /// The envelope's text, hex.
    text: String,
    sent_ms: u64,
}

/// What a yes whose key was proposed before gets.
pub(super) enum ProposedBefore {
    /// It was not, or that proposal is over: a new one.
    No,
    /// A moment ago: the yes is a second copy, and gets nothing.
    JustNow,
    /// The same proposal again: its row, and the text to send.
    Again(RowId, Vec<u8>),
}

impl Voices {
    async fn put_sent_proposal(&self, room: &str, key: &str, p: &SentProposal) -> Result<()> {
        self.kv
            .put(format!("proposed_to/{room}/{key}").as_bytes(), &serde_json::to_vec(p)?)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn sent_proposal(&self, room: &str, key: &str) -> Result<Option<SentProposal>> {
        let v = self.kv.get(format!("proposed_to/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(v.and_then(|v| serde_json::from_slice(&v).ok()))
    }

    /// The key is let in, or will be proposed anew.
    pub(super) async fn drop_sent_proposal(&self, room: &str, key: &str) -> Result<()> {
        self.kv.delete(format!("proposed_to/{room}/{key}").as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    /// Mail of `kind` about `room` (and `key`, when given) waits here no longer.
    pub(super) async fn forget_sent(&self, kind: &str, room: &str, key: Option<&str>) {
        for e in self.outbox().await.unwrap_or_default() {
            if e.kind == kind && e.room == room && key.is_none_or(|k| k == e.key) {
                let _ = self.drop_outbox(&e.id).await;
            }
        }
    }
}

impl RoomsHost {
    /// Whether a held envelope is still waited for: nothing here says that it
    /// arrived. Anything that does not read is a yes.
    pub(super) async fn still_wanted(&self, e: &Outgoing) -> bool {
        let Ok(voices) = self.voices().await else { return true };
        match e.kind.as_str() {
            // Until the one who said yes reads themselves in the room, or the
            // yes had its time. (`on_propose` forgets the yes when the proposal
            // came; what goes again after that is the acceptance.)
            "answer" if e.yes => match voices.get(&e.room).await {
                Ok(Some(v)) => self.seating(&e.room, &v.person).await.unwrap_or(true),
                Ok(None) => false,
                Err(_) => true,
            },
            // Until the key is let in, or its yes is let go.
            "propose" => !matches!(voices.offer(&e.room, &e.key).await, Ok(None)),
            _ => true,
        }
    }

    /// Whether the key `joiner` was proposed for `room` already: a yes that comes
    /// twice is one answer, with one proposal.
    pub(super) async fn proposed_before(&self, room: &str, joiner: &str) -> ProposedBefore {
        let Ok(voices) = self.voices().await else { return ProposedBefore::No };
        let Ok(Some(p)) = voices.sent_proposal(room, joiner).await else { return ProposedBefore::No };
        let text = hex::decode(&p.text).unwrap_or_default();
        let row = cde::decode(&text).ok().and_then(|v| bytes_of(&v, "proposal")).and_then(|st| RowId::of_statement(&st));
        let Some(row) = row else { return ProposedBefore::No };
        // As long as it can still be answered by the time it arrives.
        let stands = matches!(voices.proposal(&row_hex(&row)).await, Ok(Some(k))
            if k.expires_at_ms > now_ms() + u64::from(INVITE_TTL_S) * 1000);
        if !stands {
            return ProposedBefore::No;
        }
        if now_ms().saturating_sub(p.sent_ms) < SECOND_COPY_MS {
            return ProposedBefore::JustNow;
        }
        ProposedBefore::Again(row, text)
    }

    /// The proposal of `joiner` for `room` is being sent as `text`: earlier copies
    /// of it need not go again.
    pub(super) async fn proposing(&self, room: &str, joiner: &str, text: &[u8]) {
        let Ok(voices) = self.voices().await else { return };
        voices.forget_sent("propose", room, Some(joiner)).await;
        let p = SentProposal { text: hex::encode(text), sent_ms: now_ms() };
        if let Err(e) = voices.put_sent_proposal(room, joiner, &p).await {
            tracing::info!(error = %e, key = %crate::connect_requests::short(joiner), "rooms: that a key was proposed is not kept; a second copy of its yes makes a second proposal");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(kind: &str, room: &str, repeats: u32) -> Outgoing {
        Outgoing {
            id: String::new(),
            rcpt: String::new(),
            sealed: String::new(),
            kind: kind.into(),
            expires_ms: 0,
            room: room.into(),
            key: String::new(),
            yes: false,
            held_ms: None,
            repeats,
            sent_as: None,
        }
    }

    /// Few repeats, and only of mail somebody waits for; never one that could
    /// not arrive in its life.
    #[test]
    fn what_goes_again_and_when() {
        let life = u64::from(INVITE_TTL_S);
        let of = |kind: &str, room: &str, yes: bool| -> Vec<u64> {
            (0..6).map_while(|n| next_repeat(&Outgoing { yes, ..sent(kind, room, n) }, life)).map(|d| d.as_secs()).collect()
        };
        let waits = |kind: &str, room: &str| of(kind, room, false);
        assert_eq!(of("answer", "room-1", true), [30, 75, 1_800]);
        assert_eq!(waits("answer", "room-1"), [30], "a no");
        assert_eq!(waits("propose", "room-1"), [30, 75, 1_800]);
        assert_eq!(waits("invite", "room-1"), [30, 75]);
        assert_eq!(waits("rows", ""), [30], "a contact's rows");
        assert!(waits("rows", "room-1").is_empty() && waits("binding", "room-1").is_empty());
        assert_eq!(next_repeat(&sent("propose", "room-1", 2), 1_000), None, "its life ends before");
        // A leave to an own device lives for days: again whenever a mail node
        // has let go of it.
        let days = 14 * 86_400;
        assert_eq!(next_repeat(&sent("rows", "room-1", 0), days), Some(FIRST_REPEAT));
        assert_eq!(next_repeat(&sent("rows", "room-1", 7), days), Some(MAIL_NODE_KEEPS));
        assert_eq!(next_repeat(&sent("rows", "room-1", 7), life), None);
    }

    /// An entry kept by a build before this one reads back.
    #[test]
    fn an_older_outbox_entry_reads() {
        let e: Outgoing = serde_json::from_str(r#"{"id":"a","rcpt":"b","sealed":"c","kind":"answer","expires_ms":1}"#).unwrap();
        assert!(e.room.is_empty() && e.sent_as.is_none() && e.repeats == 0 && !e.yes);
    }
}
