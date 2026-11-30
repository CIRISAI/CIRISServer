//! **Reading a file without holding it** (0.5.218, edge v36.1.0
//! CIRISEdge#737 / #744) — the drive's side of edge's two streaming read
//! doors, `FileRow::chunks()` and `FileRow::open_range`, and the reader that
//! feeds one file's chunks into another seal (`move`).
//!
//! # Why a task and a channel, not a borrowed stream
//!
//! `FileRow::chunks()` borrows the row, the content store and the viewer key
//! for its whole walk, and an HTTP body must be `'static` — it outlives the
//! handler that built it. A self-referential struct would square that; a
//! producer task that OWNS all three and hands chunks through a bounded
//! channel squares it with nothing clever. The bound is the memory claim:
//! [`IN_FLIGHT`] chunks queued plus the one in the producer's hand plus the
//! one hyper is writing — each at most persist's 1 MiB inline cap (edge:
//! "every `Ok` item is at most persist's inline cap long"), so a 2 GiB file
//! costs a few MiB to serve. A client that disconnects drops the receiver;
//! the producer's next `send` fails and the walk stops there, so an abandoned
//! download does not keep decrypting.
//!
//! # The first item is awaited BEFORE the status line
//!
//! Once headers are sent, a refusal can only be a torn connection. So the
//! handler awaits the first item itself ([`first_item`]) and maps a refusal on
//! it to a status (`not_granted`, `range_not_satisfiable`, …) — the byte-state
//! probe has already vouched for the rest, and a failure after the first
//! chunk is a substrate fault mid-transfer, which a torn body reports
//! honestly (a client comparing `Content-Length` sees the short read).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use crate::gone::edge::files::{self, FileError, FileRow};
use crate::gone::persist::prelude::Engine;
use tokio::sync::mpsc;

/// How many chunks may be queued ahead of the writer — the whole of this
/// module's buffering. Two keeps the decrypt one step ahead of the socket
/// without letting it run away from a slow client.
pub const IN_FLIGHT: usize = 2;

/// The window a RANGE is walked in: edge's [`files::STREAM_WINDOW_BYTES`]
/// (persist's 1 MiB inline cap), a multiple of edge's 256 KiB producer
/// chunk, so windows aligned to it open whole chunks and never the same
/// chunk twice. The first window runs from the range's start to the next
/// multiple, every later one is aligned.
pub const RANGE_WINDOW: u64 = files::STREAM_WINDOW_BYTES;

type Item = Result<Vec<u8>, FileError>;

fn store(engine: &Arc<Engine>) -> crate::gone::edge::group_content::PersistGroupContentStore {
    todo!("0.6 rev1: store used a substrate API that is gone ([E0599] no associated function or constant named new found for struct PersistGroupContentStore in the current scope: associated function or )")
}

/// How long a streamed read waits, without progress, for a chunk whose key
/// grant has not arrived yet before it gives up.
///
/// A pulled chunk DAG is PROMOTED when every chunk's bytes are held, but each
/// chunk's key grant replicates on its own afterwards, in seq order, at about
/// 2.4 chunks/s (CIRISEdge#779, measured on the 256 MiB native run: chunk
/// 781's wrap arrived 18 s before the read that died on chunk 782). A
/// `NotGranted` on a just-pulled DAG is therefore usually "not yet", not "no":
/// CIRISEdge#772 records that NotGranted is not terminal. So the walk waits and
/// retries the same offset — progress resets the clock — and only a grant that
/// stays missing this long ends the stream (the client sees a body shorter than
/// its Content-Length, never wrong bytes). Edge's #779 gates the reported state
/// on grants; this is the reader's belt until then.
pub const GRANT_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Between retries of a chunk whose grant has not arrived.
const GRANT_RETRY: std::time::Duration = std::time::Duration::from_secs(2);

fn grant_pending(e: &FileError) -> bool {
    todo!("0.6 rev1: grant_pending used a substrate API that is gone ([E0599] no associated function or constant named Unopened found for struct FileError in the current scope: associated function or constant n)")
}

/// The whole file, one chunk per item, through `FileRow::chunks()`. A chunk
/// refused `NotGranted` hands the rest of the walk to the range reader from
/// the first byte not yet sent, which waits for the grant ([`GRANT_WAIT`]).
pub fn spawn_chunks(engine: Arc<Engine>, file: FileRow, viewer: String) -> mpsc::Receiver<Item> {
    todo!("0.6 rev1: spawn_chunks used a substrate API that is gone ([E0609] no field pointer on type FileRow: unknown field)")
}

/// `[start, end]` in [`RANGE_WINDOW`] windows, each retried while its grant is
/// pending (up to [`GRANT_WAIT`] without progress).
async fn walk_range(
    content: &crate::gone::edge::group_content::PersistGroupContentStore,
    file: &FileRow,
    viewer: &str,
    start: u64,
    end: u64,
    tx: &mpsc::Sender<Item>,
) {
    todo!("0.6 rev1: walk_range used a substrate API that is gone ([E0599] no method named open_range found for reference &FileRow in the current scope: method not found in &FileRow)")
}

/// `[start, end]` inclusive, in [`RANGE_WINDOW`] windows through
/// `FileRow::open_range` — no cap on the range's length, because no window
/// is longer than one.
///
/// Edge's `open_range` refuses a window above the 64 MiB whole-read cap
/// (`AboveWholeReadCap`, "the bound on what one call materializes"); that is
/// a bound on ONE CALL, and this walk never makes a call anywhere near it.
pub fn spawn_range(
    engine: Arc<Engine>,
    file: FileRow,
    viewer: String,
    start: u64,
    end: u64,
) -> mpsc::Receiver<Item> {
    let (tx, rx) = mpsc::channel(IN_FLIGHT);
    tokio::spawn(async move {
        let content = store(&engine);
        walk_range(&content, &file, &viewer, start, end, &tx).await;
    });
    rx
}

/// The first item, or `None` for a file that yielded nothing.
pub async fn first_item(rx: &mut mpsc::Receiver<Item>) -> Option<Item> {
    rx.recv().await
}

/// The rest of the walk as a response body, `first` in front. If `expect`
/// is given (the size a `Content-Length` promised) a walk that ends at any
/// other count is an ERROR on the body, never a clean short end: the same
/// "row and bytes disagree" the whole read refuses as `seal_mismatch`,
/// surfaced the only way it can be once the status line is out.
pub fn body(first: Vec<u8>, rx: mpsc::Receiver<Item>, expect: Option<u64>) -> Body {
    todo!("0.6 rev1: body used a substrate API that is gone ([E0277] FileError doesn't implement std::fmt::Display: unsatisfied trait bound)")
}

/// One file's chunks as an `AsyncRead` — `move`'s source for
/// `files::publish_stream` above the whole-read cap: the walk of the source
/// room's seal feeding the seal of the target room, one chunk in hand.
///
/// [`Self::peek`] fills the write gate's head window without consuming it;
/// a walk refusal is kept ([`Self::failure`]) so the handler answers the
/// typed read refusal rather than edge's `FileError::Read` prose.
pub struct ChunkReader {
    rx: mpsc::Receiver<Item>,
    pending: Vec<u8>,
    at: usize,
    done: bool,
    failure: Option<FileError>,
}

impl ChunkReader {
    /// Over a walk from [`spawn_chunks`].
    pub fn new(rx: mpsc::Receiver<Item>) -> Self {
        Self {
            rx,
            pending: Vec::new(),
            at: 0,
            done: false,
            failure: None,
        }
    }

    /// The walk's refusal, if it stopped on one.
    pub fn failure(&self) -> Option<&FileError> {
        self.failure.as_ref()
    }

    /// Up to `n` leading bytes, not consumed — fewer only for a shorter
    /// file. At most `n` plus one chunk is held.
    pub async fn peek(&mut self, n: usize) -> Result<&[u8], FileError> {
        while self.pending.len() - self.at < n && !self.done {
            match self.rx.recv().await {
                Some(Ok(b)) => {
                    self.pending.drain(..self.at);
                    self.at = 0;
                    self.pending.extend_from_slice(&b);
                }
                Some(Err(e)) => {
                    self.done = true;
                    self.failure = Some(e.clone());
                    return Err(e);
                }
                None => self.done = true,
            }
        }
        let end = (self.at + n).min(self.pending.len());
        Ok(&self.pending[self.at..end])
    }
}

impl tokio::io::AsyncRead for ChunkReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
    todo!("0.6 rev1: poll_read used a substrate API that is gone ([E0599] the method to_string exists for reference &FileError, but its trait bounds were not satisfied: method cannot be called on &FileError)")
}
}
