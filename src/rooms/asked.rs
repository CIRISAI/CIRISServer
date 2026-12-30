//! **Who addressed an owner binding to the person of this device**: their
//! contacts, and whoever asks to be one.
//!
//! WHAT WAS WRONG (until 0.7.11). Each reading took one page of 512 rows
//! addressed to the person, in the order of their ids, which is no order at all.
//! Past that a request could stay unseen for good, and "added you back" and the
//! acceptance of a request were read from the same page. Anybody can address rows
//! to somebody whose code they have, so this is where a flood arrives.
//!
//! WHAT IS DONE. Every such row is read once ([`Index`]) and then only what
//! changed in the store since. They stand in the order they came to THIS device
//! ([`Place`]): the sender's own date can be anything. What a device put away
//! ([`Ignored`]) is a mark in its sealed store, never a row.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::store::Generation;

use super::{first_statement, now_ms, ref_of, row_hex, row_of_hex, rows, store, text_of, Refusal, RoomsHost, RowId, Voices};

/// Rows read from the store in one go.
const PAGE: usize = 512;

/// When a row came to this device, and which: the order of the list, and the
/// cursor an app is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place {
    pub(crate) came: Came,
    pub(crate) row: [u8; 32],
}

/// When a row came here: the time it was first seen, and its place among those
/// seen with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Came {
    pub(crate) ms: u64,
    pub(crate) n: u32,
}

impl std::fmt::Display for Came {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.ms, self.n)
    }
}

impl std::str::FromStr for Came {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (ms, n) = s.split_once('.').ok_or(())?;
        Ok(Self { ms: ms.parse().map_err(|_| ())?, n: n.parse().map_err(|_| ())? })
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.came, hex::encode(self.row))
    }
}

impl std::str::FromStr for Place {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (came, row) = s.split_once('-').ok_or(())?;
        Ok(Self { came: came.parse()?, row: row_of_hex(row).ok_or(())?.0 })
    }
}

/// One person who addressed a binding here: the newest of theirs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) who: Arc<str>,
    pub(crate) node: Arc<str>,
    /// By the sender's word.
    pub(crate) at_ms: u64,
    pub(crate) place: Place,
}

impl Asked {
    /// The request's own name (`grant_attestation_id`).
    pub(crate) fn row(&self) -> String {
        row_hex(&RowId(self.place.row))
    }
}

/// What a row addressed to the person is.
#[derive(Clone, Debug)]
enum Said {
    Binding(Asked),
    /// The end of a binding, and who says so.
    End { of: Vec<RowId>, by: String },
}

/// `r` as one of the two, for `owner`. Rows of other kinds are addressed too.
fn read(row: RowId, r: &AdmittedRow, owner: &str, came: Came) -> Option<Said> {
    if !r.family.starts_with("ownership:") {
        return None;
    }
    if text_of(&r.payload, "for_key_id").as_deref() != Some(owner) {
        return None;
    }
    let by = r.author.clone().unwrap_or_else(|| r.iss.clone());
    // An end carries the binding's `for_key_id` too: it is no binding.
    if matches!(r.row_type.as_str(), "withdraws" | "recants") {
        return Some(Said::End { of: ref_of(&r.payload, "target").into_iter().collect(), by });
    }
    if by == owner || by == r.sub {
        return None;
    }
    Some(Said::Binding(Asked {
        who: by.into(),
        node: r.sub.as_str().into(),
        at_ms: r.asserted_at_ms,
        place: Place { came, row: row.0 },
    }))
}

/// Every row addressed to one person, as read so far.
#[derive(Default)]
pub(super) struct Index {
    /// The state of the store it was read at.
    at: Option<Generation>,
    said: HashMap<RowId, Said>,
    /// Addressed rows that are neither: not read again.
    other: HashSet<RowId>,
    /// The people, the newest arrival first, while nothing changes.
    list: Option<Arc<Vec<Asked>>>,
}

impl Index {
    fn knows(&self, row: &RowId) -> bool {
        self.said.contains_key(row) || self.other.contains(row)
    }

    fn put(&mut self, row: RowId, said: Option<Said>) {
        self.list = None;
        match said {
            Some(s) => {
                self.other.remove(&row);
                self.said.insert(row, s);
            }
            None => {
                self.said.remove(&row);
                self.other.insert(row);
            }
        }
    }

    fn forget(&mut self, row: &RowId) {
        if self.said.remove(row).is_some() {
            self.list = None;
        }
        self.other.remove(row);
    }

    /// The people whose binding stands, one entry each, the newest arrival
    /// first; and the bindings that somebody other than their author ended:
    /// whether such an end counts is not said by the rows alone.
    fn people(&self) -> (Vec<Asked>, Vec<Asked>) {
        let mut ended: HashMap<RowId, Vec<&str>> = HashMap::new();
        for s in self.said.values() {
            if let Said::End { of, by } = s {
                for t in of {
                    ended.entry(*t).or_default().push(by);
                }
            }
        }
        let mut newest: HashMap<&str, &Asked> = HashMap::new();
        let mut doubted = Vec::new();
        for s in self.said.values() {
            let Said::Binding(a) = s else { continue };
            match ended.get(&RowId(a.place.row)) {
                Some(by) if by.iter().any(|b| *b == &*a.who || *b == &*a.node) => continue,
                Some(_) => {
                    doubted.push(a.clone());
                    continue;
                }
                None => {}
            }
            let better = newest.get(&*a.who).is_none_or(|o| (o.at_ms, o.place) < (a.at_ms, a.place));
            if better {
                newest.insert(&a.who, a);
            }
        }
        let mut out: Vec<Asked> = newest.into_values().cloned().collect();
        out.sort_unstable_by(|a, b| b.place.cmp(&a.place));
        (out, doubted)
    }
}

/// What the person put away on this device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ignored {
    /// One by one: the request's row.
    one: BTreeSet<String>,
    /// All up to here.
    to: Option<Place>,
    /// Brought back one by one from under `to`.
    but: BTreeSet<String>,
}

impl Ignored {
    /// Whether this one was put away by itself, not with all the others.
    pub(crate) fn by_itself(&self, a: &Asked) -> bool {
        self.one.contains(&a.row())
    }

    pub(crate) fn holds(&self, a: &Asked) -> bool {
        let row = a.row();
        self.by_itself(a) || (self.to.is_some_and(|t| a.place <= t) && !self.but.contains(&row))
    }
}

/// Who may ask to be a contact of the person of this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WhoMayAsk {
    #[default]
    Anyone,
    /// Nobody for now: requests are not shown and not told, and whoever sends
    /// one learns nothing of it.
    Nobody,
}

impl Voices {
    /// When each addressed row came here.
    async fn came(&self, owner: &str) -> Result<HashMap<RowId, Came>> {
        let prefix = format!("asked_at/{owner}/");
        let kept = self.kv.list(prefix.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(kept
            .into_iter()
            .filter_map(|(k, v)| {
                let row = row_of_hex(std::str::from_utf8(&k).ok()?.strip_prefix(&prefix)?)?;
                Some((row, std::str::from_utf8(&v).ok()?.parse().ok()?))
            })
            .collect())
    }

    async fn note_came(&self, owner: &str, row: &RowId, came: Came) -> Result<()> {
        let k = format!("asked_at/{owner}/{}", row_hex(row));
        self.kv.put(k.as_bytes(), came.to_string().as_bytes()).await.map_err(|e| anyhow!("{e}"))
    }

    async fn drop_came(&self, owner: &str, row: &RowId) {
        let _ = self.kv.delete(format!("asked_at/{owner}/{}", row_hex(row)).as_bytes()).await;
    }

    async fn rows_under(&self, prefix: &str) -> Result<BTreeSet<String>> {
        let kept = self.kv.list(prefix.as_bytes()).await.map_err(|e| anyhow!("{e}"))?;
        Ok(kept.into_iter().filter_map(|(k, _)| Some(String::from_utf8(k).ok()?.strip_prefix(prefix)?.to_owned())).collect())
    }
}

fn under_the_mark(owner: &str) -> String {
    format!("contact_unignored/{owner}/")
}

impl RoomsHost {
    /// The people who addressed an owner binding to `owner`, the newest arrival
    /// here first: their contacts, and those who ask to be one. One whose rows
    /// ended it is not among them.
    ///
    /// # Errors
    /// The store's.
    pub(crate) async fn asked(&self, owner: &str) -> Result<Arc<Vec<Asked>>, Refusal> {
        let mut all = self.asked.lock().await;
        let index = all.entry(owner.to_owned()).or_default();
        self.read_on(index, owner).await?;
        if let Some(l) = &index.list {
            return Ok(Arc::clone(l));
        }
        let (mut people, doubted) = index.people();
        // Ended by a key that is neither the person's nor their device's:
        // persist says whether the binding stands all the same.
        let dir = self.engine.federation_directory();
        let mut certain = true;
        for a in doubted {
            match crate::shared_read::contacts_of(dir.as_ref(), &a.who).await {
                Ok(live) if !live.iter().any(|c| c.contact == owner && c.binding.0 == a.place.row) => continue,
                Ok(_) => {}
                Err(e) => {
                    certain = false;
                    tracing::debug!(requester = %a.who, error = %e, "rooms: whether a requester's binding ended cannot be read yet; listed as written");
                }
            }
            match people.iter_mut().find(|p| p.who == a.who) {
                Some(p) if (p.at_ms, p.place) < (a.at_ms, a.place) => *p = a,
                Some(_) => {}
                None => people.push(a),
            }
        }
        people.sort_unstable_by(|a, b| b.place.cmp(&a.place));
        let people = Arc::new(people);
        if certain {
            index.list = Some(Arc::clone(&people));
        }
        Ok(people)
    }

    /// Bring `index` up to the store as it is now.
    async fn read_on(&self, index: &mut Index, owner: &str) -> Result<(), Refusal> {
        let dir = self.engine.federation_directory();
        let voices = self.voices().await?;
        if let Some(from) = index.at {
            if let Some((now, changed)) = dir.edition2_changed_since(&from).await.map_err(store)? {
                let ms = now_ms();
                // In the order the store took them.
                for (row, n) in changed.into_iter().zip(0..) {
                    let first_seen = Came { ms, n };
                    let known = match index.said.get(&row) {
                        Some(Said::Binding(a)) => Some(a.place.came),
                        _ => None,
                    };
                    match first_statement(&self.engine, &row).await? {
                        Some(st) => {
                            let Ok(r) = rows::decode_statement(&st) else { continue };
                            let said = read(row, &r, owner, known.unwrap_or(first_seen));
                            // A row of another kind that is not addressed here is
                            // none of this list's business.
                            if said.is_none() && !index.knows(&row) {
                                continue;
                            }
                            if known.is_none() && matches!(said, Some(Said::Binding(_))) {
                                voices.note_came(owner, &row, first_seen).await.map_err(store)?;
                            }
                            index.put(row, said);
                        }
                        None => {
                            index.forget(&row);
                            if known.is_some() {
                                voices.drop_came(owner, &row).await;
                            }
                        }
                    }
                }
                index.at = Some(now);
                return Ok(());
            }
        }
        // The first time, or more changed than the store's log reaches back.
        // Its state is read before its rows: what changes meanwhile is read again.
        let at = dir.edition2_generation().await.map_err(store)?;
        let first_time = index.said.is_empty() && index.other.is_empty();
        let came = voices.came(owner).await.map_err(store)?;
        let mut held = HashSet::new();
        let mut after = None;
        loop {
            let page = dir.edition2_rows_addressed_to(owner, after.as_ref(), PAGE).await.map_err(store)?;
            for row in &page {
                held.insert(*row);
                if index.knows(row) {
                    continue;
                }
                let said = match first_statement(&self.engine, row).await? {
                    Some(st) => rows::decode_statement(&st).ok().and_then(|r| {
                        // From before this was noted: the sender's date, and not
                        // one that is still to come.
                        let ms = if first_time { r.asserted_at_ms.min(now_ms()) } else { now_ms() };
                        let unnoted = Came { ms, n: 0 };
                        read(*row, &r, owner, came.get(row).copied().unwrap_or(unnoted))
                    }),
                    None => None,
                };
                if let Some(Said::Binding(a)) = &said {
                    if !came.contains_key(row) {
                        voices.note_came(owner, row, a.place.came).await.map_err(store)?;
                    }
                }
                index.put(*row, said);
            }
            if page.len() < PAGE {
                break;
            }
            after = page.last().copied();
        }
        let gone: Vec<RowId> = index.said.keys().chain(&index.other).filter(|r| !held.contains(*r)).copied().collect();
        for row in gone {
            index.forget(&row);
        }
        for row in came.keys().filter(|r| !held.contains(*r)) {
            voices.drop_came(owner, row).await;
        }
        index.at = at;
        Ok(())
    }

    /// What `owner` put away on this device.
    pub(crate) async fn ignored(&self, owner: &str) -> Result<Ignored, Refusal> {
        let v = self.voices().await?;
        let to = v.name_get(&format!("contact_ignored_to/{owner}")).await.map_err(store)?;
        Ok(Ignored {
            one: v.rows_under(&format!("contact_ignored/{owner}/")).await.map_err(store)?,
            to: to.and_then(|t| t.parse().ok()),
            but: v.rows_under(&under_the_mark(owner)).await.map_err(store)?,
        })
    }

    /// Put away every request up to `to`, never less than before.
    pub(crate) async fn ignore_all(&self, owner: &str, to: Place) -> Result<(), Refusal> {
        let v = self.voices().await?;
        let before = self.ignored(owner).await?;
        for row in &before.but {
            v.name_del(&format!("{}{row}", under_the_mark(owner))).await.map_err(store)?;
        }
        let to = before.to.map_or(to, |b| b.max(to));
        v.name_put(&format!("contact_ignored_to/{owner}"), &to.to_string()).await.map_err(store)
    }

    /// Bring back what [`Self::ignore_all`] put away. What was ignored one by
    /// one stays so.
    pub(crate) async fn unignore_all(&self, owner: &str) -> Result<(), Refusal> {
        let v = self.voices().await?;
        v.name_del(&format!("contact_ignored_to/{owner}")).await.map_err(store)?;
        for row in v.rows_under(&under_the_mark(owner)).await.map_err(store)? {
            v.name_del(&format!("{}{row}", under_the_mark(owner))).await.map_err(store)?;
        }
        Ok(())
    }

    /// Whether the request `row`, put away with all the others, was brought
    /// back by itself.
    pub(crate) async fn keep_out_of_the_mark(&self, owner: &str, row: &str, out: bool) -> Result<(), Refusal> {
        let (v, k) = (self.voices().await?, format!("{}{row}", under_the_mark(owner)));
        if out { v.name_put(&k, "1").await } else { v.name_del(&k).await }.map_err(store)
    }

    /// Who may ask.
    pub(crate) async fn who_may_ask(&self, owner: &str) -> Result<WhoMayAsk, Refusal> {
        let kept = self.voices().await?.name_get(&format!("contact_who_may_ask/{owner}")).await.map_err(store)?;
        Ok(if kept.as_deref() == Some("nobody") { WhoMayAsk::Nobody } else { WhoMayAsk::Anyone })
    }

    /// Set who may ask.
    pub(crate) async fn set_who_may_ask(&self, owner: &str, who: WhoMayAsk) -> Result<(), Refusal> {
        let (v, k) = (self.voices().await?, format!("contact_who_may_ask/{owner}"));
        match who {
            WhoMayAsk::Nobody => v.name_put(&k, "nobody").await,
            WhoMayAsk::Anyone => v.name_del(&k).await,
        }
        .map_err(store)
    }
}

/// Most invitations kept from people who are no contacts, all together. Each
/// costs several rows and several looks at the store whenever the list is read,
/// and nobody answers more.
const FROM_OTHERS_MOST: usize = 100;
/// Most that name one contact without its being proven that they are from them:
/// anybody can write a contact's name on an invitation.
const NAMING_A_CONTACT_MOST: usize = 5;

/// Whether one more invitation is kept that says it is from `says`, beside
/// `held`: who each of those says it is from, and whether that is proven.
fn one_more_fits(held: &[(Option<String>, bool)], says: Option<&str>, contacts: &BTreeSet<String>) -> bool {
    let is_contact = |w: Option<&str>| w.is_some_and(|w| contacts.contains(w));
    if is_contact(says) {
        held.iter().filter(|(w, proven)| w.as_deref() == says && !proven).count() < NAMING_A_CONTACT_MOST
    } else {
        held.iter().filter(|(w, _)| !is_contact(w.as_deref())).count() < FROM_OTHERS_MOST
    }
}

/// How many invitations were not kept for want of room, since the start.
static TURNED_AWAY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl RoomsHost {
    /// The people this device has as contacts.
    pub(crate) async fn contact_ids(&self) -> Result<BTreeSet<String>, Refusal> {
        let dir = self.engine.federation_directory();
        let hints = ciris_persist::federation::edition2::contact::list_dial_hints(dir.as_ref()).await.map_err(store)?;
        Ok(hints.into_iter().filter_map(|h| h.identity).collect())
    }

    /// Whether an invitation into `room` that says it is from `says` is kept. The
    /// same invitation again always is. One that is not is no loss for good: its
    /// sender sends it again, and those that wait here run out after a week.
    pub(super) async fn has_room_for_an_invitation(&self, room: &str, says: Option<&str>) -> Result<bool, Refusal> {
        let invitations = self.invitations().await?;
        if invitations.len() < NAMING_A_CONTACT_MOST || invitations.iter().any(|i| i.room == room) {
            return Ok(true);
        }
        let mut held = Vec::with_capacity(invitations.len());
        for i in &invitations {
            let who = i.pair_with.clone().or_else(|| i.inviter_person.clone());
            held.push((who, self.inviter_proven_lately(i).await.told() == Some(true)));
        }
        let fits = one_more_fits(&held, says, &self.contact_ids().await?);
        if !fits {
            let n = 1 + TURNED_AWAY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // The first, then ever more seldom: a flood is not one of the log too.
            if n.is_power_of_two() {
                tracing::warn!(turned_away = n, held = held.len(), "rooms: more invitations wait than are kept; new ones from people who are no contacts are not taken for now");
            }
        }
        Ok(fits)
    }
}

/// One page of `all` (newest first): what comes after `before`, at most `limit`,
/// and whether more follows.
pub(crate) fn page<T>(all: &[T], before: Option<Place>, limit: usize, place: impl Fn(&T) -> Place) -> (&[T], bool) {
    let from = before.map_or(0, |b| all.partition_point(|a| place(a) >= b));
    let to = (from + limit).min(all.len());
    (&all[from..to], to < all.len())
}

/// The people of [`RoomsHost::asked`] by what the person did with them.
pub(crate) fn split(all: &[Asked], shown: impl Fn(&Asked) -> bool, ignored: &Ignored) -> (Vec<Asked>, Vec<Asked>) {
    all.iter().filter(|a| shown(a)).cloned().partition(|a| !ignored.holds(a))
}

/// What a caller wants of a list: `limit` and `before`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Wanted {
    pub(crate) limit: usize,
    pub(crate) before: Option<Place>,
}

/// So many where the caller names no number: an app from before there were pages
/// takes what it is given.
pub(crate) const NEWEST: usize = 100;
/// The most in one answer.
pub(crate) const MOST: usize = 200;

impl Wanted {
    /// From the query of a request.
    pub(crate) fn of(q: &BTreeMap<String, String>) -> Result<Self, &'static str> {
        let limit = match q.get("limit") {
            None => NEWEST,
            Some(l) => l.parse::<usize>().ok().filter(|l| (1..=MOST).contains(l)).ok_or("limit is 1 to 200")?,
        };
        let before = match q.get("before") {
            None => None,
            Some(b) => Some(b.parse().map_err(|()| "before is a cursor of this list")?),
        };
        Ok(Self { limit, before })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> [u8; 32] {
        let mut b = [0; 32];
        // Ids lie in no order of time.
        b[..8].copy_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
        b[8..16].copy_from_slice(&n.to_be_bytes());
        b
    }
    fn binding(n: u64, who: &str, at_ms: u64, came: u64) -> (RowId, Option<Said>) {
        let a = Asked { who: who.into(), node: format!("node-{who}").into(), at_ms, place: Place { came: Came { ms: came, n: 0 }, row: id(n) } };
        (RowId(id(n)), Some(Said::Binding(a)))
    }
    fn end(n: u64, of: u64, by: &str) -> (RowId, Option<Said>) {
        (RowId(id(n)), Some(Said::End { of: vec![RowId(id(of))], by: by.into() }))
    }
    fn index(rows: impl IntoIterator<Item = (RowId, Option<Said>)>) -> Index {
        let mut i = Index::default();
        for (row, said) in rows {
            i.put(row, said);
        }
        i
    }
    fn names(l: &[Asked]) -> Vec<&str> {
        l.iter().map(|a| &*a.who).collect()
    }

    #[test]
    fn the_newest_arrival_is_first_whatever_date_the_sender_states() {
        let i = index([binding(1, "ada", 9_999_999, 10), binding(2, "bob", 5, 30), binding(3, "cyd", 7, 20)]);
        assert_eq!(names(&i.people().0), ["bob", "cyd", "ada"]);
    }

    #[test]
    fn a_person_is_one_entry_and_an_ended_binding_none() {
        let mut i = index([binding(1, "ada", 1, 10), binding(2, "ada", 2, 20), binding(3, "bob", 1, 30)]);
        assert_eq!(names(&i.people().0), ["bob", "ada"]);
        i.put(end(4, 3, "bob").0, end(4, 3, "bob").1);
        i.put(end(5, 2, "node-ada").0, end(5, 2, "node-ada").1);
        let (people, doubted) = i.people();
        assert_eq!((names(&people), people[0].place.came.ms, doubted.len()), (vec!["ada"], 10, 0), "her other device still asks");
        i.put(end(6, 1, "eve").0, end(6, 1, "eve").1);
        let (people, doubted) = i.people();
        assert_eq!((people.len(), names(&doubted)), (0, vec!["ada"]), "whether a stranger may end it is asked of persist");
        i.forget(&RowId(id(6)));
        assert_eq!(names(&i.people().0), ["ada"], "a row that is gone says nothing any more");
    }

    #[test]
    fn a_hundred_thousand_are_paged_through_without_a_gap() {
        const N: u64 = 100_000;
        let i = index((0..N).map(|n| binding(n, &format!("p{n}"), 1, 1_000 + n / 3)));
        let began = std::time::Instant::now();
        let all = i.people().0;
        let took = began.elapsed();
        assert_eq!(all.len() as u64, N);
        let (mut seen, mut before) = (HashSet::new(), None);
        loop {
            let (p, more) = page(&all, before, 200, |a| a.place);
            assert!(p.iter().all(|a| seen.insert(a.who.clone())), "nobody twice");
            before = p.last().map(|a| a.place);
            if !more {
                break;
            }
        }
        assert_eq!(seen.len() as u64, N);
        // A wide bound, for a busy machine: it is one pass and one sort.
        assert!(took.as_secs() < 10, "{took:?}");
    }

    #[test]
    fn all_up_to_a_point_are_put_away_and_one_that_comes_later_is_not() {
        let all = index((1..=5).map(|n| binding(n, &format!("p{n}"), 1, n * 10))).people().0;
        let mut ig = Ignored { to: Some(all[2].place), ..Ignored::default() };
        let (pending, away) = split(&all, |_| true, &ig);
        assert_eq!((names(&pending), names(&away)), (vec!["p5", "p4"], vec!["p3", "p2", "p1"]));
        ig.but.insert(all[3].row());
        ig.one.insert(all[0].row());
        assert_eq!(names(&split(&all, |_| true, &ig).0), ["p4", "p2"], "one brought back, one put away by itself");
        ig.to = None;
        assert_eq!(names(&split(&all, |_| true, &ig).0), ["p4", "p3", "p2", "p1"]);
        assert_eq!(names(&split(&all, |a| &*a.who != "p4", &ig).0), ["p3", "p2", "p1"], "a contact is no request");
    }

    #[test]
    fn invitations_of_strangers_are_capped_and_a_contacts_are_not_pushed_out() {
        let contacts = BTreeSet::from(["ada".to_owned()]);
        // Proven or not: a stranger can prove to be themselves.
        let flood: Vec<_> = (0..FROM_OTHERS_MOST).map(|n| (Some(format!("s{n}")), n % 2 == 0)).collect();
        assert!(!one_more_fits(&flood, Some("s-more"), &contacts));
        assert!(!one_more_fits(&flood, None, &contacts), "one that names nobody neither");
        assert!(one_more_fits(&flood[1..], Some("s-more"), &contacts));
        assert!(one_more_fits(&flood, Some("ada"), &contacts));
        let mut hers = vec![(Some("ada".to_owned()), true); 50];
        assert!(one_more_fits(&hers, Some("ada"), &contacts), "what is proven to be hers does not count");
        assert!(one_more_fits(&hers, Some("bob"), &contacts), "and takes nobody's place");
        hers.extend(vec![(Some("ada".to_owned()), false); NAMING_A_CONTACT_MOST]);
        assert!(!one_more_fits(&hers, Some("ada"), &contacts), "her name on many unproven ones");
    }

    #[test]
    fn a_cursor_reads_back_and_a_query_has_bounds() {
        let p = Place { came: Came { ms: 1_798_664_806_216, n: 3 }, row: id(7) };
        assert_eq!(p.to_string().parse(), Ok(p));
        let q = |s: &[(&str, &str)]| Wanted::of(&s.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect());
        assert_eq!(q(&[]).unwrap().limit, NEWEST);
        assert_eq!(q(&[("limit", "50"), ("before", &p.to_string())]).unwrap().before, Some(p));
        for bad in [("limit", "0"), ("limit", "201"), ("limit", "x"), ("before", "x"), ("before", "5-zz")] {
            assert!(q(&[bad]).is_err(), "{bad:?}");
        }
    }
}
