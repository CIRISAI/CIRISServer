//! What a node keeps for itself lies in its store, and the files of earlier versions
//! are taken in once.
//!
//! `cargo test --features test-anchor --test own_facts`

mod rooms_support;

use std::path::Path;
use std::sync::Arc;

use ciris_persist::prelude::Engine;
use ciris_server::own_facts::kept::{Kept, ALL, CALLS_OVER, DEVICE_REMOVALS, LAST_OWNERS, PHONE};
use ciris_server::own_facts::OwnFacts;
use serde_json::{json, Value};

async fn kept(dir: &Path) -> Kept {
    let dsn = format!("sqlite:///{}", dir.join("data/ciris.db").display());
    let engine = Engine::with_signer(rooms_support::signer_of(0x72, "qa-facts-node"), &dsn).await.expect("engine");
    Kept::open(OwnFacts::of(Arc::new(engine), &dir.join("data"))).await.expect("its facts")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_of_earlier_versions_are_taken_in_once_and_facts_outlive_the_process() {
    let home = rooms_support::temp_home("own-facts");
    std::fs::create_dir_all(home.join("data")).unwrap();
    std::fs::create_dir_all(home.join("modules/notify/phones")).unwrap();
    let put = |p: &str, v: Value| std::fs::write(home.join(p), v.to_string()).unwrap();
    put("calls_over.json", json!(["aa"]));
    put("owner_last_confirmed.json", json!({ "node": "ada" }));
    put("device_removals.json", json!([["ada", "phone"]]));
    put("modules/notify/phones/1.json", json!({ "node": "n1", "phone": { "platform": "fcm" } }));
    std::fs::write(home.join("modules/notify/phones/2.json"), b"cut of").unwrap();
    {
        let k = kept(&home).await;
        k.take_in_files(&home, &home.join("data")).await;
        assert_eq!(k.get::<Vec<String>>(CALLS_OVER, ALL).unwrap(), ["aa"]);
        k.put(CALLS_OVER, ALL, &["aa", "bb"]);
        k.written().await;
    }
    for gone in ["calls_over.json", "owner_last_confirmed.json", "device_removals.json", "modules/notify/phones/1.json"] {
        assert!(!home.join(gone).exists(), "{gone} is still there");
    }
    assert!(home.join("modules/notify/phones/2.json").exists(), "one that does not read is left");
    // An old file that comes back takes nothing back.
    put("calls_over.json", json!(["old"]));
    let k = kept(&home).await;
    k.take_in_files(&home, &home.join("data")).await;
    assert_eq!(k.get::<Vec<String>>(CALLS_OVER, ALL).unwrap(), ["aa", "bb"]);
    assert_eq!(k.get::<Value>(LAST_OWNERS, ALL).unwrap(), json!({ "node": "ada" }));
    assert_eq!(k.get::<Value>(DEVICE_REMOVALS, ALL).unwrap(), json!([["ada", "phone"]]));
    assert_eq!(k.all::<Value>(PHONE), [("n1".to_owned(), json!({ "platform": "fcm" }))]);
    k.delete(PHONE, "n1");
    k.written().await;
    drop(k);
    assert!(kept(&home).await.all::<Value>(PHONE).is_empty());
    let _ = std::fs::remove_dir_all(&home);
}
