//! `config set` and `config get` while the node runs (CIRISServer#1163): the
//! command asks the node and opens no store of its own.
//!
//! `cargo test --features test-anchor --test config_beside_a_running_node`

mod rooms_support;

use std::net::SocketAddr;
use std::sync::Arc;

use ciris_server::console_door::{self, ROUTE};
use ciris_server::graph_config::ConfigValue;
use ciris_server::{serve_marker, ServerConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_asks_the_node_that_runs_on_the_home() {
    let n = rooms_support::node("console", 0x61, None).await;
    let cfg = ServerConfig::from_home(n.home.clone(), "qa-console-node".to_owned()).expect("the home's settings");
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    assert!(console_door::running(&cfg).is_none(), "nothing runs on it");

    let told = Arc::new(tokio::sync::Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let app = console_door::router(Arc::clone(&n.engine), Arc::clone(&told)).into_make_service_with_connect_info::<SocketAddr>();
    let serving = tokio::spawn(async move { axum::serve(listener, app).await });
    // It listens on every address, as a server does.
    serve_marker::write(&cfg.data_dir, SocketAddr::from(([0, 0, 0, 0], at.port())), &n.node_key).expect("its marker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(serve_marker::path(&cfg.data_dir)).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "others can read the key of this run");
    }

    // The marker of one's own process is what an earlier run of the same number left.
    // The command is another process than the node, so the marker names one that lives.
    assert!(console_door::running(&cfg).is_none(), "a command found itself");
    let mut other = std::process::Command::new("sleep").arg("600").spawn().expect("another process");
    let marker = serve_marker::path(&cfg.data_dir);
    let mut of: serde_json::Value = serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    of["pid"] = other.id().into();
    of["proc_start"] = serde_json::Value::Null;
    std::fs::write(&marker, serde_json::to_vec(&of).unwrap()).unwrap();

    let node = console_door::running(&cfg).expect("it runs");
    assert!(node.get("scorer.window").await.expect("read").expect("it answers").is_none());
    let set = node.set("scorer.window", ConfigValue::I64(77), "a test").await.expect("set").expect("it answers");
    assert_eq!((set.key.as_str(), &set.value), ("scorer.window", &ConfigValue::I64(77)));
    tokio::time::timeout(std::time::Duration::from_secs(5), told.notified()).await.expect("the node was not told to look");
    // The commands themselves, and what the node's own store says.
    assert_eq!(ciris_server::run_config_get(cfg.clone(), "scorer.window").await.unwrap().unwrap().value, ConfigValue::I64(77));
    assert!(ciris_server::graph_config::get_config(&n.engine, "scorer.window").await.unwrap().is_some());
    assert!(!cfg.db_path().exists(), "the command opened a store of its own beside the node");

    // Without the key of this run nothing is told and nothing is set.
    let http = reqwest::Client::new();
    for key in [None, Some("0".repeat(64))] {
        let mut ask = http.get(format!("http://{at}{ROUTE}?key=scorer.window"));
        if let Some(k) = key {
            ask = ask.header("x-ciris-console", k);
        }
        assert_eq!(ask.send().await.unwrap().status().as_u16(), 403);
    }

    let _ = (other.kill(), other.wait());
    // The node is gone without having said so: nobody answers.
    serving.abort();
    let _ = serving.await;
    assert!(node.get("scorer.window").await.expect("no answer is no error").is_none());
    let _ = std::fs::remove_dir_all(&n.home);
}
