//! Where the notification settings of this device lie ([`crate::notifications`]):
//! one document per owner in the node's sealed local store (`notify/{owner}`),
//! read once and held in memory. It is no row and goes to nobody.
//!
//! And what comes in for the person of this device, said once
//! ([`RoomsHost::news`]): that there is a message and where, never what it says.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use ciris_persist::federation::edition2::door::AdmittedRow;

use super::{first_statement, row_of_hex, rows, store, Refusal, RoomsHost, RowId, CHAT_DIMENSION, FILE_DIMENSION};
use crate::notifications::{Moment, Settings};

/// Something came in for `owner`.
#[derive(Clone, Debug)]
pub(crate) enum News {
    Message {
        owner: String,
        /// The room it lies in.
        room: String,
        /// Who wrote it, where this device knows whose key it is.
        person: Option<String>,
        at_ms: u64,
        group: bool,
    },
    /// Somebody may have asked for something: a row about who has whose device
    /// (a contact request is one) or an invitation was taken in.
    Asked,
    /// What a push spoke of is waited for, or is here now.
    Waiting,
}

/// A message as its row states it, before it is asked whose it is.
#[derive(Clone, Debug)]
pub(super) struct Came {
    /// The row itself, to see whether it is a reaction.
    said: Option<Arc<AdmittedRow>>,
    row: RowId,
    pub(super) room: String,
    pub(super) author: String,
    at_ms: u64,
}

impl Came {
    /// `r` as a new message or file of a room; an edit, a name or a withdrawal
    /// is none.
    pub(super) fn read(row: RowId, r: AdmittedRow) -> Option<Self> {
        use ciris_persist::federation::envelope::paths::DIMENSION;
        let dimension = super::text_of(&r.payload, DIMENSION)?;
        if r.row_type != "scores" || !(dimension == CHAT_DIMENSION || dimension == FILE_DIMENSION) {
            return None;
        }
        Some(Self {
            row,
            room: super::text_of(&r.payload, "community_id")?,
            author: r.author.clone().unwrap_or_else(|| r.iss.clone()),
            at_ms: r.asserted_at_ms,
            said: Some(Arc::new(r)),
        })
    }
}

/// The newest of each writer in each room: a hundred messages fetched at once
/// after a night are told once.
fn newest(came: Vec<Came>) -> Vec<Came> {
    let mut by: BTreeMap<(String, String), Came> = BTreeMap::new();
    for c in came {
        let k = (c.room.clone(), c.author.clone());
        if by.get(&k).is_none_or(|o| o.at_ms <= c.at_ms) {
            by.insert(k, c);
        }
    }
    by.into_values().collect()
}

/// Who hears the news, and what was told: a pass that fails later on reads the
/// same rows again.
pub(super) struct Teller {
    bus: tokio::sync::broadcast::Sender<News>,
    told: Mutex<VecDeque<RowId>>,
}

/// So many rows are remembered as told.
const TOLD: usize = 1_024;

impl Default for Teller {
    fn default() -> Self {
        Self { bus: tokio::sync::broadcast::channel(256).0, told: Mutex::default() }
    }
}

impl Teller {
    fn first_time(&self, row: &RowId) -> bool {
        let mut q = self.told.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.contains(row) {
            return false;
        }
        q.push_back(*row);
        if q.len() > TOLD {
            q.pop_front();
        }
        true
    }
}

/// The settings read so far, by owner.
pub(super) type Kept = tokio::sync::Mutex<BTreeMap<String, Arc<Settings>>>;

/// What became of a change.
pub(crate) enum Changed {
    Kept(Arc<Settings>),
    /// It was made from an older document than this one.
    Outdated(Arc<Settings>),
}

fn key(owner: &str) -> String {
    format!("notify/{owner}")
}

impl RoomsHost {
    /// The notification settings of `owner` on this device; the defaults where
    /// none were made.
    pub(crate) async fn notify_settings(&self, owner: &str) -> Result<Arc<Settings>, Refusal> {
        let mut kept = self.notify.lock().await;
        self.notify_read(&mut kept, owner).await
    }

    async fn notify_read(&self, kept: &mut BTreeMap<String, Arc<Settings>>, owner: &str) -> Result<Arc<Settings>, Refusal> {
        if let Some(s) = kept.get(owner) {
            return Ok(Arc::clone(s));
        }
        let s = match self.voices().await?.name_get(&key(owner)).await.map_err(store)? {
            None => Settings::default(),
            // A document this version does not read (a newer one wrote it) is
            // not thrown away: the answer is an error, and it stays.
            Some(text) => Settings::parse(text.as_bytes()).map_err(|e| store(anyhow::anyhow!("the notification settings: {e}")))?,
        };
        let s = Arc::new(s);
        kept.insert(owner.to_owned(), Arc::clone(&s));
        Ok(s)
    }

    /// Keep `new`, if it was made from the document that is kept now.
    pub(crate) async fn set_notify_settings(&self, owner: &str, mut new: Settings) -> Result<Changed, Refusal> {
        let mut kept = self.notify.lock().await;
        let old = self.notify_read(&mut kept, owner).await?;
        if new.revision != old.revision {
            return Ok(Changed::Outdated(old));
        }
        new.revision += 1;
        let text = serde_json::to_string(&new).map_err(|e| store(anyhow::anyhow!("{e}")))?;
        self.voices().await?.name_put(&key(owner), &text).await.map_err(store)?;
        let new = Arc::new(new);
        kept.insert(owner.to_owned(), Arc::clone(&new));
        Ok(Changed::Kept(new))
    }
}

impl RoomsHost {
    /// What comes in from here on.
    pub(crate) fn news(&self) -> tokio::sync::broadcast::Receiver<News> {
        self.teller.bus.subscribe()
    }

    pub(super) fn tell(&self, news: News) {
        let _ = self.teller.bus.send(news);
    }

    /// A row about whose device is whose, or an invitation, was taken in.
    pub(super) fn tell_asked(&self) {
        let _ = self.teller.bus.send(News::Asked);
    }

    /// A thumbs-up is no message. One that does not open here yet counts as one.
    async fn is_a_reaction(&self, c: &Came) -> bool {
        let (Some(said), Ok(Some(view))) = (&c.said, self.view(&c.room).await) else { return false };
        let inner = self.open(&view, &super::Held { row: (**said).clone() }).await.ok().and_then(|o| o.0);
        inner.and_then(|i| super::text_of(&i, "t")).as_deref() == Some("reaction")
    }

    /// Say what came in for the person of this device. Not told: their own words
    /// from another of their devices, those of somebody they block, and what was
    /// written before this device was in the room (a new device fetches the whole
    /// chat, and nobody wants to be told of last year).
    pub(super) async fn tell_messages(&self, came: Vec<Came>) {
        let came: Vec<Came> = came.into_iter().filter(|c| self.teller.first_time(&c.row)).collect();
        if came.is_empty() || self.teller.bus.receiver_count() == 0 {
            return;
        }
        let blocked = crate::peer_block::refused_here(&self.engine).await;
        let mut words = Vec::with_capacity(came.len());
        for c in came {
            if !self.is_a_reaction(&c).await {
                words.push(c);
            }
        }
        for c in newest(words) {
            let Ok(voices) = self.voices().await else { return };
            let Ok(Some(voice)) = voices.get(&c.room).await else { continue };
            let here_since = match row_of_hex(&voice.record_row) {
                Some(row) => match first_statement(&self.engine, &row).await {
                    Ok(Some(st)) => rows::decode_statement(&st).map_or(0, |r| r.asserted_at_ms),
                    _ => 0,
                },
                None => 0,
            };
            if c.at_ms < here_since {
                continue;
            }
            if voice.iss().await.is_ok_and(|own| own == c.author) {
                continue;
            }
            self.know_the_people_in(&c.room).await;
            let person = self.person_behind(&c.room, &c.author);
            if person.as_ref().is_some_and(|p| *p == voice.person || blocked.contains(p)) {
                continue;
            }
            let group = matches!(self.view(&c.room).await, Ok(Some(v)) if v.roster.len() > 2);
            let _ = self.teller.bus.send(News::Message { owner: voice.person, room: c.room, person, at_ms: c.at_ms, group });
        }
    }
}

/// The zone the app stated, else this node's own.
pub(crate) fn moment_offset(s: &Settings) -> i32 {
    s.dnd.utc_offset_min.unwrap_or_else(|| chrono::Local::now().offset().local_minus_utc() / 60)
}

/// Now, by this device's clock and zone.
pub(crate) fn moment(s: &Settings) -> Moment {
    Moment::at(super::now_ms() as i64, moment_offset(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn came(row: u8, room: &str, author: &str, at_ms: u64) -> Came {
        Came { said: None, row: RowId([row; 32]), room: room.into(), author: author.into(), at_ms }
    }
    fn rows(l: &[Came]) -> Vec<u8> {
        l.iter().map(|c| c.row.0[0]).collect()
    }

    #[test]
    fn many_at_once_are_told_once_for_each_writer_and_room() {
        let told = newest(vec![came(1, "a", "x", 5), came(2, "a", "x", 9), came(3, "a", "x", 7), came(4, "a", "y", 1), came(5, "b", "x", 2)]);
        assert_eq!(rows(&told), [2, 4, 5]);
    }

    #[test]
    fn a_row_read_again_is_not_told_again() {
        let t = Teller::default();
        assert!(t.first_time(&RowId([1; 32])));
        assert!(!t.first_time(&RowId([1; 32])));
        for n in 0..TOLD {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(n as u64 + 7).to_be_bytes());
            assert!(t.first_time(&RowId(id)));
        }
        assert!(t.told.lock().unwrap().len() <= TOLD);
    }
}
