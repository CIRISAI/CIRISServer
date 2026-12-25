//! `GET /v1/chat/{room}/files/{id}/rendition` — **this node's own copy of an
//! image, for its reader** (CIRISServer#1004, #614; CC 5.3.2.12).
//!
//! An app must not decode an image somebody else sent: that runs a decoder on
//! bytes a stranger chose. So the reader's own node decodes it, in memory-safe
//! Rust ([`crate::media_render`]), and the app draws only what is encoded here.
//! The original stays as it was sent (the owner's ruling, CIRISClient#486).
//!
//! | query | what |
//! |---|---|
//! | `size=thumb` | at most 320 px on the long edge |
//! | `size=chat` | at most 1080 px |
//! | `size=display` (default) | at most 2048 px |
//! | `size=info` | `{width, height, placeholder, animation}`: room for the picture before it is here |
//! | `play=loop` (default), `once`, `still` | how an animation plays |
//!
//! The gate is the original's own ([`crate::communities::open_file`]): a
//! session, a seat in the room, the row live, and no moderator's withhold. It
//! is asked on EVERY request, before the cache: the cache names bytes, not who
//! may see them.
//!
//! The ids and sentences are the ones 0.5.255 had, which every app carries.
#![allow(clippy::result_large_err)]

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;

use crate::auth::refusal::refuse_detail;
use crate::communities::{open_file, FileRead};
use crate::contacts_chat::ChatState;
use crate::media_gate as gate;
use crate::media_render::{self as mr, Cached, Play, RenderRefusal, Size};

#[derive(Debug, Deserialize)]
struct Asked {
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    play: Option<String>,
}

fn key(size: Size, play: Play) -> String {
    format!("{}:{}", size.as_str(), play.as_str())
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// Each id is spelled at its call, so the localization guard reads the pair.
fn refused(r: &RenderRefusal) -> Response {
    match r {
        RenderRefusal::NotRenderable(_) => refuse_detail(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "drive.no_rendition",
            "No preview can be made for this file.",
            r.detail(),
        ),
        RenderRefusal::TooLarge { .. } => refuse_detail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "drive.image_too_large",
            "This image is too large to make a preview of.",
            r.detail(),
        ),
        RenderRefusal::Undecodable(_) => refuse_detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "drive.image_undecodable",
            "This image couldn't be read to make a preview.",
            r.detail(),
        ),
    }
}

fn unknown(what: String) -> Response {
    refuse_detail(
        StatusCode::BAD_REQUEST,
        "drive.unknown_rendition",
        "The app asked for a kind of preview this device doesn't make.",
        what,
    )
}

/// `size` and `play` as asked. `None`: `size=info`.
fn asked(q: &Asked) -> Result<(Option<Size>, Play), Response> {
    let size = match q.size.as_deref().unwrap_or("display") {
        "info" => None,
        s => Some(Size::parse(s).ok_or_else(|| unknown(format!("size={s:?}: a rendition is display, chat, thumb or info")))?),
    };
    let play = match q.play.as_deref() {
        None => Play::Loop,
        Some(p) => Play::parse(p).ok_or_else(|| unknown(format!("play={p:?}: an animation plays loop, once or still")))?,
    };
    Ok((size, play))
}

/// How long a request for a copy waits for a picture that is not here yet. A
/// page shows many, and one whose sender is away kept each of them for 20 s
/// (Client, 2026-12-25). The picture is fetched on behind the answer.
const PATIENCE: std::time::Duration = std::time::Duration::from_millis(1_200);

/// The largest copy handed out. An app holds it in memory, and takes no more
/// (the app of 0.8: 16 MB). Only a long animation comes near it.
const COPY_MAX: usize = 16 << 20;

/// What is known of the picture in the row `row` (its id, hex) without looking
/// at it: the same members as `size=info`, or null while nobody has looked at it
/// on this device. Kept under the ROW: a room file's digest is of its sealed
/// bytes, and whatever a row says of itself is its sender's word.
pub(crate) fn known(row: &str, declared: Option<&str>) -> serde_json::Value {
    let Some(kind) = declared.filter(|d| mr::Kind::of(d).is_some()) else {
        return serde_json::Value::Null;
    };
    match mr::CACHE.get(row, OF_ROW) {
        Some(Cached::Info(i)) => info_json(&i, kind),
        _ => serde_json::Value::Null,
    }
}

/// Under which name [`known`] finds what `size=info` made for a row.
const OF_ROW: &str = "info of the row";

fn info_json(i: &mr::Info, kind: &str) -> serde_json::Value {
    serde_json::json!({
        "media_type": kind,
        "width": i.width,
        "height": i.height,
        "placeholder": i.placeholder,
        "placeholder_alg": "thumbhash",
        "animation": i.animation,
    })
}

/// The copy; a moving one that would be too large comes as its first frame.
fn copy_of(bytes: &[u8], essence: &str, size: Size, play: Play, most: usize) -> Result<mr::Encoded, RenderRefusal> {
    let e = mr::render(bytes, essence, size, play)?;
    if e.animated && e.bytes.len() > most {
        return mr::render(bytes, essence, size, Play::Still);
    }
    Ok(e)
}

/// The image type the bytes ARE. A declared type they are not is no picture
/// (CC 5.3.2.6); a row that declares none is taken for what its bytes are.
fn essence(declared: Option<&str>, bytes: &[u8]) -> Result<String, RenderRefusal> {
    let e = match declared {
        Some(d) => gate::check_format(d, bytes).map_err(|r| {
            RenderRefusal::NotRenderable(match r {
                gate::TypeRefusal::Mismatch { declared, sniffed } => format!("a file declared {declared} whose bytes are {sniffed}"),
                gate::TypeRefusal::BadEssence(d) => d,
            })
        })?,
        None => gate::sniff(bytes).ok_or_else(|| RenderRefusal::NotRenderable("an unrecognised type".into()))?.to_owned(),
    };
    if mr::Kind::of(&e).is_none() {
        return Err(RenderRefusal::NotRenderable(e));
    }
    Ok(e)
}

async fn made(bytes: Vec<u8>, essence: String, sha: &str, size: Option<Size>, play: Play) -> Result<Cached, RenderRefusal> {
    let what = size.map_or_else(|| "info".to_owned(), |s| key(s, play));
    if let Some(hit) = mr::CACHE.get(sha, &what) {
        return Ok(hit);
    }
    let c = mr::decode_bounded(move || match size {
        Some(s) => copy_of(&bytes, &essence, s, play, COPY_MAX).map(|e| Cached::Image(Arc::new(e))),
        None => mr::info(&bytes, &essence).map(|i| Cached::Info(Arc::new(i))),
    })
    .await?;
    mr::CACHE.put(sha, &what, c.clone());
    // A still picture plays one way: found under every way of playing it.
    if let (Some(s), Cached::Image(e)) = (size, &c) {
        if !e.animated {
            for p in [Play::Loop, Play::Once, Play::Still].into_iter().filter(|p| *p != play) {
                mr::CACHE.put(sha, &key(s, p), c.clone());
            }
        }
    }
    Ok(c)
}

async fn rendition(
    State(st): State<ChatState>,
    headers: HeaderMap,
    Path((id, row)): Path<(String, String)>,
    Query(q): Query<Asked>,
) -> Response {
    // The gate first, before even the query is read.
    let file = match open_file(&st, &headers, &id, &row, Some(PATIENCE)).await {
        Ok(FileRead::Open(f)) => f,
        Ok(FileRead::Withheld { hold, .. }) => {
            return refuse_detail(
                StatusCode::FORBIDDEN,
                "drive.withheld_by_moderation",
                "A moderator of this room flagged this file, so it stays hidden until you choose to see it.",
                format!("{hold:?}"),
            )
        }
        Err(r) => return r,
    };
    let (size, play) = match asked(&q) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let kind = match essence(file.declared.as_deref(), &file.bytes) {
        Ok(e) => e,
        Err(r) => return refused(&r),
    };
    let sha = digest(&file.bytes);
    match made(file.bytes, kind.clone(), &sha, size, play).await {
        Err(r) => refused(&r),
        Ok(Cached::Info(i)) => {
            let row = crate::rooms::hex_of(&file.id);
            mr::CACHE.put(&row, OF_ROW, Cached::Info(Arc::clone(&i)));
            let mut v = info_json(&i, &kind);
            v["attestation_id"] = serde_json::json!(row);
            Json(v).into_response()
        }
        Ok(Cached::Image(e)) => handed(&e, play),
    }
}

/// The answer that carries a copy. `x-ciris-rendition-sha256` is the digest of
/// exactly the bytes in the body: the app draws nothing without it.
fn handed(e: &mr::Encoded, play: Play) -> Response {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(e.media_type));
    // The reader's own device, and not for long: a withdrawn or flagged picture
    // must not be drawn from a store of the app's.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert("x-ciris-width", HeaderValue::from(e.width));
    h.insert("x-ciris-height", HeaderValue::from(e.height));
    h.insert("x-ciris-play", HeaderValue::from_static(if e.animated { play } else { Play::Still }.as_str()));
    if let Ok(v) = HeaderValue::from_str(&digest(&e.bytes)) {
        h.insert("x-ciris-rendition-sha256", v);
    }
    (StatusCode::OK, h, e.bytes.clone()).into_response()
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/v1/chat/{community_id}/files/{attestation_id}/rendition", axum::routing::get(rendition))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(w, h).write_to(&mut out, image::ImageFormat::Png).expect("a png");
        out.into_inner()
    }

    #[test]
    fn the_query_is_read_as_the_app_sends_it() {
        let q = |s: Option<&str>, p: Option<&str>| Asked { size: s.map(str::to_owned), play: p.map(str::to_owned) };
        assert_eq!(asked(&q(None, None)).ok(), Some((Some(Size::Display), Play::Loop)));
        assert_eq!(asked(&q(Some("thumb"), Some("still"))).ok(), Some((Some(Size::Thumb), Play::Still)));
        assert_eq!(asked(&q(Some("info"), None)).ok(), Some((None, Play::Loop)));
        assert_eq!(asked(&q(Some("huge"), None)).expect_err("no such size").status(), 400);
        assert_eq!(asked(&q(None, Some("backwards"))).expect_err("no such play").status(), 400);
    }

    /// A side longer than is ever decoded is "too large", not "unreadable".
    #[test]
    fn a_picture_with_a_very_long_side_is_too_large() {
        let mut p = png(4, 4);
        p[16..20].copy_from_slice(&40_000u32.to_be_bytes());
        // The header's own check sum, over its name and its 13 bytes.
        let mut c = 0xFFFF_FFFFu32;
        for b in &p[12..29] {
            c ^= u32::from(*b);
            for _ in 0..8 {
                c = if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        p[29..33].copy_from_slice(&(!c).to_be_bytes());
        let r = mr::info(&p, "image/png").expect_err("too long a side");
        assert_eq!(refused(&r).status(), 413, "{r:?}");
    }

    /// What a file says it is counts only where its bytes agree.
    #[test]
    fn only_a_picture_that_is_one_gets_a_copy() {
        let p = png(4, 4);
        assert_eq!(essence(Some("image/png"), &p).as_deref(), Ok("image/png"));
        assert_eq!(essence(None, &p).as_deref(), Ok("image/png"), "no declared type: what the bytes are");
        for (declared, bytes) in [
            (Some("image/jpeg"), p.as_slice()),
            (Some("image/png"), b"<svg onload=alert(1)>".as_slice()),
            (Some("application/pdf"), b"%PDF-1.7".as_slice()),
            (None, b"no picture".as_slice()),
        ] {
            let r = essence(declared, bytes).expect_err("no picture");
            assert_eq!(refused(&r).status(), 415, "{declared:?}: {r:?}");
        }
    }

    #[tokio::test]
    async fn a_copy_is_made_once_and_never_larger_than_asked() {
        let p = png(1000, 500);
        let sha = digest(&p);
        let Ok(Cached::Image(t)) = made(p.clone(), "image/png".into(), &sha, Some(Size::Thumb), Play::Loop).await else { panic!("a thumb") };
        assert_eq!((t.width, t.height, t.animated), (320, 160, false));
        assert_ne!(digest(&t.bytes), sha, "the original's own bytes were handed on");
        // A still picture asked for in another way of playing is the same copy.
        let Ok(Cached::Image(s)) = made(Vec::new(), "image/png".into(), &sha, Some(Size::Thumb), Play::Still).await else { panic!("kept") };
        assert!(Arc::ptr_eq(&t, &s), "made twice");
        let Ok(Cached::Info(i)) = made(p, "image/png".into(), &sha, None, Play::Loop).await else { panic!("info") };
        assert_eq!((i.width, i.height, i.animation.is_none()), (1000, 500, true));
    }

    /// The app of 0.8 draws a copy only with the digest of exactly its bytes,
    /// for every size.
    #[tokio::test]
    async fn every_copy_carries_the_digest_of_its_bytes() {
        let p = png(600, 300);
        for size in [Size::Thumb, Size::Chat, Size::Display] {
            let e = copy_of(&p, "image/png", size, Play::Loop, COPY_MAX).expect("a copy");
            let r = handed(&e, Play::Loop);
            let said = r.headers()["x-ciris-rendition-sha256"].to_str().expect("text").to_owned();
            assert_eq!(r.headers()["cache-control"], "private, no-store");
            assert_eq!(r.headers()["x-ciris-play"], "still", "one frame doesn't play");
            let body = axum::body::to_bytes(r.into_body(), COPY_MAX).await.expect("the body");
            assert_eq!(said, digest(&body));
        }
    }

    fn moving(frames: u8) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut g = image::codecs::gif::GifEncoder::new(&mut out);
            for f in 0..frames {
                let img = image::RgbaImage::from_fn(40, 40, |x, y| image::Rgba([(x as u8) ^ f, (y as u8).wrapping_mul(f), f, 255]));
                g.encode_frame(image::Frame::from_parts(img, 0, 0, image::Delay::from_numer_denom_ms(80, 1))).expect("a frame");
            }
        }
        out
    }

    #[test]
    fn a_moving_copy_that_is_too_large_comes_as_its_first_frame() {
        let g = moving(6);
        let whole = copy_of(&g, "image/gif", Size::Display, Play::Loop, COPY_MAX).expect("a copy");
        assert!(whole.animated, "premise: it moves");
        let still = copy_of(&g, "image/gif", Size::Display, Play::Loop, whole.bytes.len() - 1).expect("a copy");
        assert!(!still.animated && (still.width, still.height) == (40, 40));
    }

    /// A list says what is known of a row and makes nothing.
    #[tokio::test]
    async fn a_list_knows_a_picture_only_after_somebody_looked() {
        let p = png(90, 30);
        let (sha, row) = (digest(&p), "ab".repeat(32));
        let Ok(Cached::Info(i)) = made(p, "image/png".into(), &sha, None, Play::Loop).await else { panic!("info") };
        assert!(known(&row, Some("image/png")).is_null() && known(&sha, Some("image/png")).is_null(), "nobody has looked at that row");
        mr::CACHE.put(&row, OF_ROW, Cached::Info(i));
        let k = known(&row, Some("image/png"));
        assert_eq!((k["width"].as_u64(), k["height"].as_u64()), (Some(90), Some(30)), "{k}");
        assert!(known(&row, Some("application/pdf")).is_null() && known(&row, None).is_null());
    }
}
