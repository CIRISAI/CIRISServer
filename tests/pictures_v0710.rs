//! 0.7.10: **a picture somebody sent is looked at through this node's own
//! copy** (CIRISServer#1004, #614; CC 5.3.2.12), end to end over the real
//! router: who may look, what is made, what a list says before and after, and
//! that nothing is left of a picture that was taken back, on its author's
//! device as on the other's.

mod rooms_support;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn sha(b: &[u8]) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b))
}

fn picture(w: u32, h: u32, format: image::ImageFormat) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    let img = image::RgbImage::from_fn(w, h, |x, y| image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x + y) % 239) as u8]));
    image::DynamicImage::ImageRgb8(img).write_to(&mut out, format).expect("a picture");
    out.into_inner()
}

/// `GET` with or without a session, answered whole.
async fn ask(n: &rooms_support::Node, path: &str, session: bool) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::get(path);
    if session {
        b = b.header("authorization", format!("Bearer {}", n.token));
    }
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let r = n.chat.clone().oneshot(req).await.expect("route");
    let (st, h) = (r.status(), r.headers().clone());
    (st, h, r.into_body().collect().await.unwrap().to_bytes().to_vec())
}

fn reason(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body).ok().and_then(|v| v["reason_id"].as_str().map(str::to_owned)).unwrap_or_default()
}

/// A copy as the app takes it: only with the digest of exactly its bytes.
fn is_a_copy_of(h: &HeaderMap, body: &[u8], original: &[u8], w: u32, hgt: u32) {
    assert_eq!(h["x-ciris-rendition-sha256"].to_str().unwrap(), sha(body));
    assert_ne!(sha(body), sha(original), "the original's own bytes were handed on");
    assert_eq!(h["cache-control"], "private, no-store");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!((h["x-ciris-width"].to_str().unwrap(), h["x-ciris-height"].to_str().unwrap()), (&*w.to_string(), &*hgt.to_string()));
    let seen = image::load_from_memory(body).expect("the copy is a picture");
    assert_eq!((seen.width(), seen.height()), (w, hgt));
}

async fn row_of(n: &rooms_support::Node, room: &str, row: &str) -> Value {
    let (st, t) = n.get(&format!("/v1/chat/{room}/messages")).await;
    assert_eq!(st.as_u16(), 200, "{t}");
    t["messages"].as_array().into_iter().flatten().find(|m| m["attestation_id"] == json!(row)).cloned().unwrap_or(Value::Null)
}

/// The row of a photo: a file of the room is in the room's file list, not among
/// the messages. The app shows both in one chat.
async fn photo_of(n: &rooms_support::Node, room: &str, row: &str) -> Value {
    let (st, l) = n.get(&format!("/v1/chat/{room}/files")).await;
    assert_eq!(st.as_u16(), 200, "{l}");
    l["files"].as_array().into_iter().flatten().find(|f| f["attestation_id"] == json!(row)).cloned().unwrap_or(Value::Null)
}

/// As the app sends it: in the message itself up to 12 KB, and a photo, which is
/// larger, as a file of the room.
async fn send(n: &rooms_support::Node, room: &str, name: &str, mime: &str, bytes: &[u8]) -> String {
    let (st, r) = if bytes.len() <= 12_288 {
        n.post(&format!("/v1/chat/{room}/messages"), json!({ "file": { "name": name, "mime": mime, "data_base64": b64(bytes) } })).await
    } else {
        n.post(&format!("/v1/chat/{room}/files"), json!({ "name": name, "format": mime, "data_base64": b64(bytes) })).await
    };
    assert!(st.is_success(), "send {name}: {st} {r}");
    r["attestation_id"].as_str().expect("the row").to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_picture_is_shown_as_a_copy_and_only_to_who_may_see_it() {
    let _serial = ONE_AT_A_TIME.lock().await;
    // With a mesh: a private room's keys are kept by its service.
    let a = rooms_support::node("pics", 0x91, Some((([127, 0, 0, 1], free_port()).into(), Vec::new()))).await;
    if let Err(e) = &a.claimed {
        panic!("claim: {e}");
    }
    let (st, room) = a.post("/v1/communities", json!({ "name": "pictures" })).await;
    assert_eq!(st.as_u16(), 201, "{room}");
    let id = room["community_id"].as_str().unwrap().to_owned();
    let png = picture(1200, 600, image::ImageFormat::Png);
    let row = send(&a, &id, "p.png", "image/png", &png).await;
    let at = format!("/v1/chat/{id}/files/{row}/rendition");

    // Nobody has looked: the list says nothing, and makes nothing.
    let f = photo_of(&a, &id, &row).await;
    assert_eq!((f["name"].as_str(), f["picture"].is_null()), (Some("p.png"), true), "{f}");

    // Who may look: the same gate as the original's, before the query is read.
    for q in ["", "?size=info", "?size=nonsense"] {
        let (st, _, b) = ask(&a, &format!("{at}{q}"), false).await;
        assert_eq!(st.as_u16(), 401, "no session, {q}: {}", String::from_utf8_lossy(&b));
    }

    let (st, _, b) = ask(&a, &format!("{at}?size=info"), true).await;
    let info: Value = serde_json::from_slice(&b).expect("json");
    assert_eq!(st.as_u16(), 200, "{info}");
    assert_eq!((info["width"].as_u64(), info["height"].as_u64(), info["media_type"].as_str()), (Some(1200), Some(600), Some("image/png")), "{info}");
    assert_eq!(info["placeholder_alg"], json!("thumbhash"));

    let (st, h, b) = ask(&a, &format!("{at}?size=thumb&play=still"), true).await;
    assert_eq!(st.as_u16(), 200, "{}", String::from_utf8_lossy(&b));
    is_a_copy_of(&h, &b, &png, 320, 160);
    let (st, h, b) = ask(&a, &format!("{at}?size=chat"), true).await;
    assert_eq!(st.as_u16(), 200, "{}", String::from_utf8_lossy(&b));
    is_a_copy_of(&h, &b, &png, 1080, 540);
    let (st, h, b) = ask(&a, &at, true).await;
    assert_eq!(st.as_u16(), 200);
    is_a_copy_of(&h, &b, &png, 1200, 600);

    // Now the list knows how large it is.
    let f = photo_of(&a, &id, &row).await;
    assert_eq!((f["picture"]["width"].as_u64(), f["picture"]["height"].as_u64()), (Some(1200), Some(600)), "{f}");

    // A small one that rides in a message is shown the same way, and its
    // message says how large it is.
    let small = picture(60, 40, image::ImageFormat::Png);
    assert!(small.len() <= 12_288, "premise: it fits into a message");
    let r = send(&a, &id, "small.png", "image/png", &small).await;
    let m = row_of(&a, &id, &r).await;
    assert_eq!((m["file"]["name"].as_str(), m["file"]["picture"].is_null()), (Some("small.png"), true), "{m}");
    let (st, h, b) = ask(&a, &format!("/v1/chat/{id}/files/{r}/rendition?size=thumb"), true).await;
    assert_eq!(st.as_u16(), 200, "{}", String::from_utf8_lossy(&b));
    is_a_copy_of(&h, &b, &small, 60, 40);
    let (st, _, _) = ask(&a, &format!("/v1/chat/{id}/files/{r}/rendition?size=info"), true).await;
    assert_eq!(st.as_u16(), 200);
    let m = row_of(&a, &id, &r).await;
    assert_eq!((m["file"]["picture"]["width"].as_u64(), m["file"]["picture"]["height"].as_u64()), (Some(60), Some(40)), "{m}");

    // The original stays what was sent.
    let (_, f) = a.get(&format!("/v1/chat/{id}/files/{row}")).await;
    assert_eq!(f["sha256"], json!(sha(&png)));

    // What is no picture gets none, whatever it says of itself.
    for (name, mime, bytes, status, why) in [
        ("a.txt", "text/plain", b"words".to_vec(), 415, "drive.no_rendition"),
        ("evil.png", "image/png", b"<svg onload=alert(1)></svg>".to_vec(), 415, "drive.no_rendition"),
        ("cut.png", "image/png", png[..png.len() / 2].to_vec(), 422, "drive.image_undecodable"),
        ("photo.heic", "image/heic", b"\0\0\0\x18ftypheic\0\0\0\0heicmif1".to_vec(), 415, "drive.no_rendition"),
    ] {
        let r = send(&a, &id, name, mime, &bytes).await;
        for q in ["?size=thumb", "?size=info"] {
            let (st, _, b) = ask(&a, &format!("/v1/chat/{id}/files/{r}/rendition{q}"), true).await;
            assert_eq!((st.as_u16(), reason(&b).as_str()), (status, why), "{name} {q}: {}", String::from_utf8_lossy(&b));
        }
    }
    // Named wrongly, or not at all, by the app that sends it: written down as
    // what it is by the sender's own device, and so shown to everybody.
    let jpeg = picture(500, 400, image::ImageFormat::Jpeg);
    for (name, declared) in [("wrong.png", json!("image/png")), ("none.jpg", Value::Null)] {
        let (st, r) = a.post(&format!("/v1/chat/{id}/files"), json!({ "name": name, "format": declared, "data_base64": b64(&jpeg) })).await;
        assert!(st.is_success(), "{name}: {st} {r}");
        let r = r["attestation_id"].as_str().expect("the row").to_owned();
        assert_eq!(photo_of(&a, &id, &r).await["format"], json!("image/jpeg"), "{name}");
        let (st, h, b) = ask(&a, &format!("/v1/chat/{id}/files/{r}/rendition?size=thumb"), true).await;
        assert_eq!(st.as_u16(), 200, "{name}: {}", String::from_utf8_lossy(&b));
        is_a_copy_of(&h, &b, &jpeg, 320, 256);
    }
    let (st, _, b) = ask(&a, &format!("{at}?size=huge"), true).await;
    assert_eq!((st.as_u16(), reason(&b).as_str()), (400, "drive.unknown_rendition"));
    let (st, _, _) = ask(&a, &format!("/v1/chat/{id}/files/{}/rendition", "0".repeat(64)), true).await;
    assert_eq!(st.as_u16(), 404);

    let _ = std::fs::remove_dir_all(&a.home);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A photo sent to somebody: they see a copy made on their own device. Taken
/// back, its row names no file on either side, and no copy is handed out any
/// more, though both devices had one in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_picture_taken_back_is_gone_on_both_sides() {
    let _serial = ONE_AT_A_TIME.lock().await;
    let (la, lb): (SocketAddr, SocketAddr) = (([127, 0, 0, 1], free_port()).into(), ([127, 0, 0, 1], free_port()).into());
    let a = rooms_support::node("pica", 0x92, Some((la, Vec::new()))).await;
    let b = rooms_support::node("picb", 0x93, Some((lb, vec![la]))).await;
    for n in [&a, &b] {
        if let Err(e) = &n.claimed {
            panic!("claim of node {}: {e}", n.name);
        }
        ciris_server::auth::ownership::promote_owner_binding_to_federation(&n.engine, n.pen.signer(), &n.node_key)
            .await
            .expect("the node is announced");
    }
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    let linked = rooms_support::until(120, || {
        let (ma, mb, ak, bk) = (ma.clone(), mb.clone(), a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await;
    assert!(linked.is_some(), "no attributed link between A and B within 120 s");

    let (_, kb) = b.get("/v1/self/device-rows").await;
    let (st, first) = a.post("/v1/chat", json!({ "key_id": b.person, "introduction": kb["rows_hex"] })).await;
    assert_eq!(st.as_u16(), 200, "{first}");
    let find = |n: &rooms_support::Node, other: String| {
        let chat = n.chat.clone();
        let token = n.token.clone();
        async move { rooms_support::call(&chat, "POST", "/v1/chat", Some(&token), Some(json!({ "key_id": other, "create": false }))).await.1 }
    };
    let invited = rooms_support::until(120, || async {
        let _ = b.get("/v1/self/invites").await;
        let v = find(&b, a.person.clone()).await;
        matches!(v["state"].as_str(), Some("invited_by_them" | "accepted" | "chat")).then_some(())
    })
    .await;
    assert!(invited.is_some(), "the invitation never came");
    let (st, open) = b.post("/v1/chat", json!({ "key_id": a.person })).await;
    assert!(st.is_success(), "{open}");
    let room = rooms_support::until(120, || async {
        for n in [&a, &b] {
            let _ = n.get("/v1/self/invites").await;
        }
        let (va, vb) = (find(&a, b.person.clone()).await, find(&b, a.person.clone()).await);
        (va["state"] == json!("chat") && vb["state"] == json!("chat")).then(|| va["community_id"].as_str().unwrap_or_default().to_owned())
    })
    .await
    .expect("both sit in the chat");

    let jpeg = picture(900, 1200, image::ImageFormat::Jpeg);
    let small = picture(48, 64, image::ImageFormat::Png);
    // As a phone takes it: larger than one blob, so it comes in pieces.
    let large = {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let img = image::RgbImage::from_fn(1280, 960, |_, _| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            image::Rgb([x as u8, (x >> 8) as u8, (x >> 16) as u8])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img).write_to(&mut out, image::ImageFormat::Png).expect("a picture");
        out.into_inner()
    };
    assert!(large.len() > 2 << 20, "premise: it comes in pieces");
    assert!(jpeg.len() > 12_288 && small.len() <= 12_288, "premise: a photo of the room and one that rides in a message");
    for (bytes, name, mime, w, h, in_message) in [
        (&jpeg, "photo.jpg", "image/jpeg", 240, 320, false),
        (&small, "small.png", "image/png", 48, 64, true),
        (&large, "large.png", "image/png", 320, 240, false),
    ] {
        let row = send(&a, &room, name, mime, bytes).await;
        let at = format!("/v1/chat/{room}/files/{row}/rendition?size=thumb");
        // The row comes first and its bytes after it: until then the app is
        // told so, never handed something else. Between the last piece and the
        // whole file there is a moment; it is not to last.
        let whole_since = std::sync::Mutex::new(None::<std::time::Instant>);
        let came = rooms_support::until(120, || async {
            let (st, _, body) = ask(&b, &at, true).await;
            assert!(st.as_u16() == 200 || !reason(&body).is_empty(), "{name}: {st}: {}", String::from_utf8_lossy(&body));
            let said: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            if let Some(received) = said["received"].as_u64() {
                println!("{name}: {} {received} of {}", reason(&body), said["size"]);
                assert_eq!(said["size"].as_u64(), Some(bytes.len() as u64), "{name}: {said}");
                assert!(received <= bytes.len() as u64, "{name}: more than there is: {said}");
                if received == bytes.len() as u64 {
                    let since = *whole_since.lock().unwrap().get_or_insert_with(std::time::Instant::now);
                    assert!(since.elapsed().as_secs() < 5, "{name}: all of it is here for {:?}, and it is not shown: {said}", since.elapsed());
                }
            }
            (st.as_u16() == 200).then_some(())
        })
        .await;
        assert!(came.is_some(), "{name} never reached B");
        if let Some(since) = *whole_since.lock().unwrap() {
            println!("{name}: shown {:.1} s after the last piece was seen", since.elapsed().as_secs_f32());
        }
        for n in [&a, &b] {
            let (st, hd, copy) = ask(n, &at, true).await;
            assert_eq!(st.as_u16(), 200, "{} {name}: {}", n.name, String::from_utf8_lossy(&copy));
            is_a_copy_of(&hd, &copy, bytes, w, h);
            let (st, _, _) = ask(n, &format!("/v1/chat/{room}/files/{row}/rendition?size=info"), true).await;
            assert_eq!(st.as_u16(), 200, "{} {name}: info", n.name);
        }

        let (st, w) = if in_message {
            a.post(&format!("/v1/chat/{room}/messages/{row}/withdraw"), json!({})).await
        } else {
            a.delete(&format!("/v1/files/{row}")).await
        };
        assert!(st.is_success(), "{name}: {st} {w}");
        for n in [&a, &b] {
            let gone = rooms_support::until(120, || async {
                let m = if in_message { row_of(n, &room, &row).await } else { photo_of(n, &room, &row).await };
                (m.is_null() || m["status"] != json!("live")).then_some(m)
            })
            .await
            .unwrap_or_else(|| panic!("{} never heard that {name} was taken back", n.name));
            assert!(gone["file"].is_null() && gone["picture"].is_null(), "{}: the row of a picture that was taken back still names it: {gone}", n.name);
            let (st, _, body) = ask(n, &at, true).await;
            assert_eq!((st.as_u16(), reason(&body).as_str()), (410, "files.withdrawn"), "{}: {name} after it was taken back: {}", n.name, String::from_utf8_lossy(&body));
            let (st, v) = n.get(&format!("/v1/chat/{room}/files/{row}")).await;
            assert_eq!((st.as_u16(), v["reason_id"].as_str()), (410, Some("files.withdrawn")), "{}: the original of {name}: {v}", n.name);
        }
    }
    for n in [&a, &b] {
        let _ = std::fs::remove_dir_all(&n.home);
    }
}
