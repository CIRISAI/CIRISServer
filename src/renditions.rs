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
        s => Some(Size::parse(s).ok_or_else(|| unknown(format!("size={s:?}: a rendition is display, thumb or info")))?),
    };
    let play = match q.play.as_deref() {
        None => Play::Loop,
        Some(p) => Play::parse(p).ok_or_else(|| unknown(format!("play={p:?}: an animation plays loop, once or still")))?,
    };
    Ok((size, play))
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
        Some(s) => mr::render(&bytes, &essence, s, play).map(|e| Cached::Image(Arc::new(e))),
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
    let file = match open_file(&st, &headers, &id, &row).await {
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
        Ok(Cached::Info(i)) => Json(serde_json::json!({
            "attestation_id": crate::rooms::hex_of(&file.id),
            "media_type": kind,
            "width": i.width,
            "height": i.height,
            "placeholder": i.placeholder,
            "placeholder_alg": "thumbhash",
            "animation": i.animation,
        }))
        .into_response(),
        Ok(Cached::Image(e)) => {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(e.media_type));
            // The reader's own device, and not for long: a withdrawn or
            // flagged picture must not be drawn from a store of the app's.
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
    }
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
}
