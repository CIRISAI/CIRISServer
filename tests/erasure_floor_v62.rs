//! **The erasure floor, as 0.6 erases** (persist 62, CC 2.6.1.10 / 2.7.10).
//!
//! 0.5's noise-floor proof measured the fountain tier; 0.6 writes none. In 0.6
//! a person's word is erased by their withdrawal, three ways:
//!
//! - a chat row keeps its statement and loses its disclosures (the blinded text);
//! - a small file (bytes in the row) is dropped whole;
//! - a large file keeps its row and loses its blob and its disclosures.
//!
//! The claim is MEASURED, not read off the code: after the withdrawals, every
//! file under the node's home (the store, its WAL, the blob plane, anything
//! else the node wrote) is scanned for the withdrawn content's bytes. Nothing
//! the author withdrew may be found, by any read and on disk. Each payload
//! carries a unique marker that appears nowhere else.
//!
//! The 0.5 sub-claims about fountain storage (the measured noise floor below
//! the information floor, N→1 aggregation) are declared gaps in
//! `tests/release_gates/ladder.rs`: 0.6 writes no fountain content.

mod rooms_support;

use std::path::Path;

use ciris_server::rooms;

fn markers(tag: &str) -> [Vec<u8>; 5] {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let m = |what: &str| format!("ERASED-{tag}-{what}-{n:x}").into_bytes();
    [m("chat"), m("small"), m("small-name"), m("large"), m("large-name")]
}

/// Every place under `root` a marker's bytes still stand, as (file, marker).
fn found_on_disk(root: &Path, marks: &[Vec<u8>]) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else { continue };
            for m in marks {
                if bytes.windows(m.len()).any(|w| w == m.as_slice()) {
                    hits.push((p.display().to_string(), String::from_utf8_lossy(m).into_owned()));
                }
            }
        }
    }
    hits
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_leaves_nothing_of_the_withdrawn_on_any_read_or_on_disk() {
    let a = rooms_support::node("erasefloor", 0x71, None).await;
    let r = &a.rooms;
    let room = r.found(&a.pen, "erasure floor", false).await.expect("found");
    let [chat_m, small_m, small_name, large_m, large_name] = markers("v62");

    // The words, each carrying its marker.
    let chat_text = String::from_utf8(chat_m.clone()).unwrap();
    let chat = r.send(&room, &a.pen, &rooms::text_inner(&chat_text), None).await.expect("chat").id;
    let mut small = small_m.clone();
    small.extend_from_slice(b" a small file");
    let small_row = r
        .put_file(&room, &a.pen, std::str::from_utf8(&small_name).unwrap(), "text/plain", &small)
        .await
        .expect("a small file (bytes in its row)");
    let mut large = large_m.clone();
    large.resize(64 * 1024, b'.');
    let large_row = r
        .put_file(&room, &a.pen, std::str::from_utf8(&large_name).unwrap(), "application/octet-stream", &large)
        .await
        .expect("a large file (bytes on the blob plane)");
    assert_eq!(r.file_bytes(&room, &large_row).await.expect("read back"), large);

    // Before: the scan sees what it is looking for (the measurement is live).
    let all = [chat_m.clone(), small_m.clone(), small_name.clone(), large_m.clone(), large_name.clone()];
    let before = found_on_disk(&a.home, &all);
    for m in &all {
        assert!(
            before.iter().any(|(_, s)| s.as_bytes() == m.as_slice()),
            "the scan finds {} before the withdrawal, or it measures nothing: {before:?}",
            String::from_utf8_lossy(m)
        );
    }

    // The author withdraws each.
    for id in [&chat, &small_row, &large_row] {
        r.retract(&room, &a.pen, id, false).await.expect("withdraw");
    }

    // Every read: nothing of the withdrawn.
    let ms = r.messages(&room, a.pen.iss()).await.expect("messages");
    let shown = format!("{ms:?}");
    for m in &all {
        assert!(!shown.contains(&*String::from_utf8_lossy(m)), "a read still shows {}: {shown}", String::from_utf8_lossy(m));
    }
    for id in [&chat, &small_row, &large_row] {
        let entry = ms.iter().find(|m| m.original == *id || m.id == *id).expect("the withdrawn entry stays listed");
        assert_eq!(entry.status, "withdrawn", "{entry:?}");
    }
    for id in [&small_row, &large_row] {
        let e = r.file_bytes(&room, id).await.expect_err("a withdrawn file's bytes are cut");
        assert_eq!(e.reason, "files.bytes_not_held", "{e}");
    }

    // On disk: nothing of the withdrawn, in any file the node wrote.
    let after = found_on_disk(&a.home, &all);
    assert!(after.is_empty(), "withdrawn content still stands on disk: {after:#?}");
    let _ = std::fs::remove_dir_all(&a.home);
}

/// Declared gap (tests/release_gates/ladder.rs `UNPROVEN`): 0.6 writes no
/// fountain tier, so there is no noise floor to measure.
#[test]
#[ignore = "0.6 writes no fountain tier; declared in the release ladder's UNPROVEN"]
fn fountain_noise_floor_below_the_information_floor() {
    unimplemented!("0.6 writes no fountain tier");
}

/// Declared gap (tests/release_gates/ladder.rs `UNPROVEN`): N→1 aggregation
/// has never been measured and 0.6 writes no aggregated tier.
#[test]
#[ignore = "0.6 writes no aggregated tier; declared in the release ladder's UNPROVEN"]
fn aggregation_collapse_erases_the_individual() {
    unimplemented!("0.6 writes no aggregated tier");
}
