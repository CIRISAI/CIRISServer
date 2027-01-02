//! 0.6 rev 6 test support: one claimed node on a temp home, in process,
//! with an owner session and the chat router (rooms on persist's producers).

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

const PIN: &str = "424242";

pub struct Node {
    pub name: &'static str,
    pub home: PathBuf,
    pub engine: Arc<Engine>,
    pub node_key: String,
    pub person: String,
    pub token: String,
    pub chat: axum::Router,
    pub mesh: Option<Arc<ciris_server::mesh_runtime::MeshRuntime>>,
    pub inbox: Arc<ciris_server::rooms::Inbox>,
    /// The room verbs below the HTTP owner gate.
    pub rooms: ciris_server::rooms::RoomsHost,
    /// The person's pen (their minted software key).
    pub pen: ciris_server::rooms::Writer,
    /// The claim's answer: `Err` names why the node has no owner.
    pub claimed: Result<(), String>,
    /// The engine that signs as the agent, on a home that runs one
    /// ([`node_with_agent`]). `engine` signs as the node either way.
    pub agent: Option<Arc<Engine>>,
}

/// A composite signer from seeds, as a home's key files hold one.
#[allow(dead_code)]
pub fn signer_of(seed: u8, alias: &str) -> Arc<LocalSigner> {
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let pqc = MlDsa65SoftwareSigner::from_seed_bytes(&[seed ^ 0x55; 32], format!("{alias}-pqc")).expect("pqc seed");
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        alias.to_owned(),
        Some(Arc::new(pqc)),
        Some(format!("{alias}-pqc")),
    ))
}

pub fn temp_home(tag: &str) -> PathBuf {
    let dir = PathBuf::from("/tmp/claude-1000").join(format!(
        "rooms-v62-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp home");
    dir
}

pub async fn call(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut req = b
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, json)
}

pub async fn call_raw(router: &axum::Router, path: &str, token: &str) -> (StatusCode, Vec<u8>) {
    let mut req = Request::get(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = router.clone().oneshot(req).await.expect("route");
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

impl Node {
    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        call(&self.chat, "GET", path, Some(&self.token), None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        call(&self.chat, "POST", path, Some(&self.token), Some(body)).await
    }
    /// The node of somebody's, whose mesh has been shut down, started again on
    /// its home.
    pub async fn started_again(mut self, listen: SocketAddr, bootstrap: Vec<SocketAddr>) -> Node {
        let at = (listen, bootstrap);
        let mesh =
            start_mesh(self.name, &self.engine, &self.home, &self.node_key, at, true, &self.inbox, None, None).await;
        (self.rooms, self.chat) = rooms_and_chat(&self.engine, &self.home, Some(&mesh), &self.inbox);
        self.mesh = Some(mesh);
        self
    }
    /// The node of somebody's, whose mesh has been shut down, after "Start over":
    /// the store is gone, every key of the home is kept, and the same person
    /// claims it once more. `seed`, `agent`: the seeds it was made with.
    #[allow(dead_code)]
    pub async fn started_over(self, seed: u8, agent: u8, listen: SocketAddr, bootstrap: Vec<SocketAddr>) -> Node {
        let Node { name, home, engine, agent: brain, .. } = self;
        drop((engine, brain));
        for file in ["ciris.db", "ciris.db-wal", "ciris.db-shm"] {
            let _ = std::fs::remove_file(home.join(file));
        }
        let _ = std::fs::remove_dir_all(home.join("data"));
        node_in(home, name, seed, Some((listen, bootstrap)), None, None, true, Some(agent)).await
    }
    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        call(&self.chat, "DELETE", path, Some(&self.token), None).await
    }
}

/// A node on a fresh home, claimed by a person minted on it, with an owner
/// session. `mesh`: `(listen, bootstrap)` starts edge 47's mesh in process.
pub async fn node(name: &'static str, seed: u8, mesh: Option<(SocketAddr, Vec<SocketAddr>)>) -> Node {
    node_with(name, seed, mesh, None).await
}

/// [`node`], with the call wire's ports handed in (0.6 rev 7 tests).
pub async fn node_with(
    name: &'static str,
    seed: u8,
    mesh: Option<(SocketAddr, Vec<SocketAddr>)>,
    call_ports: Option<ciris_server::call_wire::CallPorts>,
) -> Node {
    node_full(name, seed, mesh, call_ports, None).await
}

/// [`node_with`], with the first-run choices the mesh starts under (0.6 rev 16:
/// the shaped file leg).
#[allow(dead_code)]
pub async fn node_full(
    name: &'static str,
    seed: u8,
    mesh: Option<(SocketAddr, Vec<SocketAddr>)>,
    call_ports: Option<ciris_server::call_wire::CallPorts>,
    choices: Option<(ciris_server::setup_options::SetupChoices, ciris_server::setup_options::NodeClass)>,
) -> Node {
    // `RUST_LOG=...` shows what the nodes say, and nothing does without it.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    node_inner(name, seed, mesh, call_ports, choices, true, None).await
}

/// 0.6 rev 20: a node whose person is minted but which nobody claimed (a new
/// device at first run): no owner binding, `claimed` is `Err`.
#[allow(dead_code)]
pub async fn node_unclaimed(name: &'static str, seed: u8, mesh: Option<(SocketAddr, Vec<SocketAddr>)>) -> Node {
    node_inner(name, seed, mesh, None, None, false, None).await
}

/// A home that runs an agent, as an install with one is: the agent's engine
/// opened the store and registered its key (`agent` its seed), and the node
/// signs with its own. `claim`: whether its person has claimed it.
#[allow(dead_code)]
pub async fn node_with_agent(
    name: &'static str,
    seed: u8,
    agent: u8,
    mesh: Option<(SocketAddr, Vec<SocketAddr>)>,
    claim: bool,
) -> Node {
    node_inner(name, seed, mesh, None, None, claim, Some(agent)).await
}

/// The engine an agent opens at a start: its key's record is in the store.
#[allow(dead_code)]
pub async fn agent_engine(name: &str, seed: u8, dsn: &str) -> Arc<Engine> {
    let agent = Engine::with_signer(signer_of(seed, &format!("qa-{name}-agent")), dsn).await.expect("engine");
    agent.register_self_federation_key("agent", None, None).await.expect("the agent registers its key");
    Arc::new(agent)
}

#[allow(clippy::too_many_arguments)]
async fn start_mesh(
    name: &str,
    engine: &Arc<Engine>,
    home: &std::path::Path,
    node_key: &str,
    (listen, bootstrap): (SocketAddr, Vec<SocketAddr>),
    owned: bool,
    inbox: &Arc<ciris_server::rooms::Inbox>,
    call_ports: Option<ciris_server::call_wire::CallPorts>,
    choices: Option<(ciris_server::setup_options::SetupChoices, ciris_server::setup_options::NodeClass)>,
) -> Arc<ciris_server::mesh_runtime::MeshRuntime> {
    let start = ciris_server::mesh_runtime::MeshStart {
        identity_dir: home.join("identity"),
        data_dir: home.join("data"),
        key_id: node_key.to_owned(),
        listen: Some(listen),
        bootstrap,
        ws: Default::default(),
        serve_nodes: Vec::new(),
        announced: true,
        owned,
        mail_host: Some(Arc::clone(inbox) as Arc<dyn ciris_edge::mesh::wire::mailbox::MailHost>),
        call_ports,
        choices,
        interfaces: Vec::new(),
        transport: false,
        port_mapping: false,
    };
    ciris_server::mesh_runtime::MeshRuntime::start(Arc::clone(engine), start)
        .await
        .expect("mesh start step")
        .unwrap_or_else(|| panic!("{name}: edge refused the mesh start (see the log)"))
}

fn rooms_and_chat(
    engine: &Arc<Engine>,
    home: &std::path::Path,
    mesh: Option<&Arc<ciris_server::mesh_runtime::MeshRuntime>>,
    inbox: &Arc<ciris_server::rooms::Inbox>,
) -> (ciris_server::rooms::RoomsHost, axum::Router) {
    let seed_dir = home.join("user_seeds");
    let rooms =
        ciris_server::rooms::RoomsHost::new(Arc::clone(engine), home.join("data"), mesh.cloned(), Arc::clone(inbox));
    // Off on every real node; the suites keep the code of public rooms tested.
    rooms.public_rooms_for_tests();
    let chat = ciris_server::contacts_chat::router(
        Arc::clone(engine),
        Arc::new(ciris_server::gone::edge::identity::LocalSigner),
        seed_dir.clone(),
        rooms.clone(),
    )
    // The person's contact code (#921: a contact is added by code).
    .merge(ciris_server::self_devices::router(Arc::clone(engine), seed_dir));
    (rooms, chat)
}

async fn node_inner(
    name: &'static str,
    seed: u8,
    mesh: Option<(SocketAddr, Vec<SocketAddr>)>,
    call_ports: Option<ciris_server::call_wire::CallPorts>,
    choices: Option<(ciris_server::setup_options::SetupChoices, ciris_server::setup_options::NodeClass)>,
    claim: bool,
    agent: Option<u8>,
) -> Node {
    node_in(temp_home(name), name, seed, mesh, call_ports, choices, claim, agent).await
}

/// [`node_inner`] in `home`, which may hold its person's key already.
#[allow(clippy::too_many_arguments)]
async fn node_in(
    home: PathBuf,
    name: &'static str,
    seed: u8,
    mesh: Option<(SocketAddr, Vec<SocketAddr>)>,
    call_ports: Option<ciris_server::call_wire::CallPorts>,
    choices: Option<(ciris_server::setup_options::SetupChoices, ciris_server::setup_options::NodeClass)>,
    claim: bool,
    agent: Option<u8>,
) -> Node {
    std::env::set_var("CIRIS_HOME", &home);
    let seed_dir = home.join("user_seeds");
    std::fs::create_dir_all(&seed_dir).unwrap();

    let node_ed = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let node_ed_b64 = base64::engine::general_purpose::STANDARD.encode(node_ed.verifying_key().to_bytes());
    let alias = format!("qa-{name}-node");
    let signer = signer_of(seed, &alias);
    let dsn = format!("sqlite:///{}", home.join("ciris.db").display());
    let (engine, agent) = match agent {
        None => (Arc::new(Engine::with_signer(signer, &dsn).await.expect("engine")), None),
        Some(seed) => {
            let agent = agent_engine(name, seed, &dsn).await;
            let engine = agent.try_split_node_engine(signer).expect("the node's own engine on the store");
            (Arc::new(engine), Some(agent))
        }
    };
    let node_key = engine.local_derived_key_id().await.expect("node id");
    let mut cfg = ciris_server::ServerConfig::defaults().expect("cfg");
    cfg.key_id = node_key.clone();
    ciris_server::register_self_key(&engine, &cfg)
        .await
        .expect("register_self_key");

    let setup = ciris_server::identity::router(Arc::clone(&engine), alias.clone(), seed_dir.clone())
        .merge(ciris_server::auth::bootstrap::router(
            Arc::clone(&engine),
            Default::default(),
            node_key.clone(),
            node_ed_b64.clone(),
            Some(PIN.into()),
            None,
        ));
    let owner_alias = format!("qa-{name}-owner");
    let kept = ciris_server::identity::read_carried_key_record(&seed_dir, &owner_alias).expect("the home's keys");
    if kept.is_none() {
        let (st, minted) = call(
            &setup,
            "POST",
            "/v1/self/identity",
            None,
            Some(json!({ "backend": "software", "key_id": owner_alias })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{name}: mint the person: {minted}");
    }
    let person_signer = ciris_server::identity::hardware_user_local_signer(
        ciris_server::identity::UserIdentityBackend::Software,
        &owner_alias,
        seed_dir.clone(),
    )
    .await
    .expect("re-open the person's key");
    let (person, _) = ciris_server::auth::ownership::person_key_record(&engine, &person_signer, kept.as_deref())
        .await
        .expect("the person's own record is in the store");
    let scopes: Vec<String> = ciris_server::auth::ownership::OWNER_BINDING_INFRA_SCOPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    let binding = ciris_server::auth::ownership::build_signed_owner_binding(
        &engine,
        &person_signer,
        &node_key,
        &scopes,
        "self",
    )
    .await
    .expect("owner binding");
    let (st, claimed) = if !claim {
        (StatusCode::NOT_FOUND, json!("not claimed (node_unclaimed)"))
    } else {
        call(
        &setup,
        "POST",
        "/v1/setup/root",
        None,
        Some(json!({
            "key_id": node_key,
            "pubkey_ed25519_base64": node_ed_b64,
            "cohort_scope": "self",
            "claim_pin": PIN,
            "owner_binding": binding,
        })),
    )
    .await
    };
    let claimed = if st == StatusCode::CREATED {
        Ok(())
    } else {
        Err(format!("POST /v1/setup/root answered {st}: {claimed}"))
    };
    let pen = ciris_server::rooms::Writer::of(Arc::new(person_signer))
        .await
        .expect("the person's pen");

    // The owner session.
    let wa = format!("wa-{name}");
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: wa.clone(),
        name: wa.clone(),
        role: WaRole::Root,
        pubkey: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
        jwt_kid: format!("kid-{wa}"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: None,
        oauth_external_id: None,
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        parent_wa_id: None,
        parent_signature: None,
        scopes: json!([]),
        custom_permissions: None,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        token_type: TokenType::Session,
        created: now,
        last_login: None,
        active: true,
    };
    ciris_server::auth::store::upsert(&engine, cert)
        .await
        .expect("wa cert");
    let token = ciris_server::auth::session::test_support_issue_session_token(&wa);

    let inbox = ciris_server::rooms::Inbox::new();
    let mesh = match mesh {
        None => None,
        Some(at) => Some(start_mesh(name, &engine, &home, &node_key, at, claim, &inbox, call_ports, choices).await),
    };
    let (rooms, chat) = rooms_and_chat(&engine, &home, mesh.as_ref(), &inbox);
    Node {
        name,
        home,
        engine,
        node_key,
        person,
        token,
        chat,
        mesh,
        inbox,
        rooms,
        pen,
        claimed,
        agent,
    }
}

/// Poll `f` until it answers `Some`, up to `secs`.
pub async fn until<T, F, Fut>(secs: u64, mut f: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let t0 = std::time::Instant::now();
    loop {
        if let Some(v) = f().await {
            return Some(v);
        }
        if t0.elapsed().as_secs() >= secs {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// A free port that no other test of this program gets and the system gives to nobody: it
/// takes those of outgoing connections from 32768 up, and one that it named as free was
/// given to a second test, or to a connection, before the node had it.
pub fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    for _ in 0..12_000 {
        let n = std::process::id().wrapping_mul(97).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let p = 20_000 + u16::try_from(n % 12_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() && std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    panic!("no free port between 20000 and 32000")
}

/// `n` free addresses on this machine.
pub fn addrs(n: usize) -> Vec<SocketAddr> {
    let mut ports: Vec<u16> = Vec::new();
    while ports.len() < n {
        let p = free_port();
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports.into_iter().map(|p| format!("127.0.0.1:{p}").parse().unwrap()).collect()
}

/// Whether the two nodes know each other within two minutes.
pub async fn linked(a: &Node, b: &Node) -> bool {
    let (ma, mb) = (a.mesh.clone().unwrap(), b.mesh.clone().unwrap());
    until(120, || {
        let (ma, mb) = (ma.clone(), mb.clone());
        let (ak, bk) = (a.node_key.clone(), b.node_key.clone());
        async move { (ma.knows_peer(&bk) && mb.knows_peer(&ak)).then_some(()) }
    })
    .await
    .is_some()
}

/// A invites B into `room`; B accepts and is seated on A's roster.
pub async fn seat_b(a: &Node, b: &Node, room: &ciris_server::rooms::RoomView) -> ciris_server::rooms::RoomView {
    let intro = b.rooms.device_rows(&b.pen).await.expect("B's device rows");
    if let Err(r) = a.rooms.invite(room, &a.pen, b.pen.iss(), &intro).await {
        panic!("invite: {r:?}; A's notes: {:?}", a.rooms.notes());
    }
    let got = until(90, || async {
        b.rooms.read_mail(&b.pen).await.ok()?;
        b.rooms.invitations().await.ok()?.into_iter().find(|i| i.room == room.group)
    })
    .await;
    assert!(got.is_some(), "B never held the invitation; A's notes: {:?}", a.rooms.notes());
    b.rooms.answer(&b.pen, &room.group, true).await.expect("accept");
    until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        a.rooms.read_mail(&a.pen).await.ok()?;
        let v = a.rooms.view(&room.group).await.ok()??;
        (v.roster.len() == 2).then_some(v)
    })
    .await
    .unwrap_or_else(|| panic!("A never seated B; A's notes: {:?}", a.rooms.notes()))
}

/// A and B, linked, with B in the private room that A founded, as each of them sees it.
pub async fn pair() -> (Node, Node, ciris_server::rooms::RoomView, ciris_server::rooms::RoomView) {
    let at = addrs(2);
    let a = node("decide-a", 0x71, Some((at[0], Vec::new()))).await;
    let b = node("decide-b", 0x72, Some((at[1], vec![at[0]]))).await;
    assert!(linked(&a, &b).await, "A and B never linked");
    let room = a.rooms.found(&a.pen, "decides", true).await.expect("found");
    let room = seat_b(&a, &b, &room).await;
    let on_b = until(90, || async {
        let _ = b.rooms.read_mail(&b.pen).await;
        b.rooms.view(&room.group).await.ok().flatten().filter(|v| v.roster.len() == 2)
    })
    .await
    .expect("B never saw the room with both in it");
    (a, b, room, on_b)
}

/// The open reports as `n` sees them, once `ok` holds.
pub async fn reports(n: &Node, room: &ciris_server::rooms::RoomView, ok: impl Fn(&ciris_server::rooms::members_check::RoomReports) -> bool) -> ciris_server::rooms::members_check::RoomReports {
    let got = until(120, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        n.rooms.reports(room, n.pen.iss()).await.ok().filter(|r| ok(r))
    })
    .await;
    match got {
        Some(r) => r,
        None => panic!("never so: {:?}", n.rooms.reports(room, n.pen.iss()).await),
    }
}

/// Whether `n` has the message `id` within two minutes, edited since or not.
pub async fn text_on(n: &Node, room: &ciris_server::rooms::RoomView, id: &ciris_persist::federation::edition2::names::RowId) -> bool {
    until(120, || async {
        let _ = n.rooms.read_mail(&n.pen).await;
        n.rooms.messages(room, n.pen.iss()).await.ok()?.iter().any(|m| m.original == *id || m.id == *id).then_some(())
    })
    .await
    .is_some()
}

/// What the Kernel says of each acceptance of an election in `group`, for a failure's words:
/// whether it counts, and which of its rules stops it over its own past.
pub async fn acceptances(n: &Node, group: &str) -> String {
    use ciris_persist::ask::{elections, seats};
    use ciris_persist::present::k5::seat::{self as law_of, Obj, SeatKind, SeatRow as _};
    let dir = n.engine.federation_directory();
    let gid = seats::group_id32(group).expect("a group id");
    let cr = match seats::concluded_room(dir.as_ref(), &gid).await {
        Ok(cr) => cr,
        Err(e) => return format!("the room does not read: {e}"),
    };
    let obj = Obj::Row(cr.room());
    let none = std::collections::BTreeSet::new();
    let mut said = cr.ask(|c, spec, law| {
        let mut said = vec![format!("now: {:?}", law_of::election_now(c, law, spec, &obj))];
        for i in 0..c.g.len() {
            let r = c.g.row(i);
            if r.seat_kind() != SeatKind::Offer || r.election_id().is_none() {
                continue;
            }
            let past: Vec<usize> = c.cs().iter().copied().filter(|&q| c.g.in_past(q, i)).collect();
            said.push(format!(
                "acceptance {:?}: concluded {}, counts {}, stands {}, stopped by {:?}, heads {:?}, set {:?}, of its past not there: {:?}",
                r.id,
                c.concluded(i),
                law_of::election_counts(c, law, spec, i, &past, &none),
                law_of::election_stands(c, law, spec, &std::collections::BTreeSet::new(), &none).contains(&i),
                law_of::election_view_stop(c, law, spec, i, &past),
                r.head(),
                r.set(),
                c.cs().iter().filter(|q| !past.contains(q) && **q != i).map(|&q| (c.g.row(q).seat_kind(), c.g.row(q).id)).collect::<Vec<_>>(),
            ));
        }
        said
    });
    said.push(format!("persist's: {:?}", elections::election_now(dir.as_ref(), &gid).await));
    // Each change of the room, and whether the seats leave it out.
    let (stale, rows) = cr.read(|st, c| {
        let stale: std::collections::BTreeSet<usize> = st.stale().clone();
        let rows: Vec<String> = (0..c.g.len())
            .filter(|&i| {
                let r = c.g.row(i);
                stale.contains(&i) || (r.obj().as_ref() == Some(&obj) || r.target().is_some()) && !matches!(r.seat_kind(), SeatKind::Other)
            })
            .map(|i| {
                let r = c.g.row(i);
                format!(
                    "{:?} {:?} scope {:?} conf {:?} policy {:?} by {} to {:?} heads {:?} of {:?} target {:?} concluded {} counts {} left out {}",
                    r.id, r.seat_kind(), r.scope(), r.conf(), r.policy(), r.signer, r.to(), r.head(), r.of(), r.target(),
                    c.concluded(i), st.cut().counts(i), stale.contains(&i),
                )
            })
            .collect();
        (stale, rows)
    });
    said.extend(rows);
    said.extend(cr.ask(|c, spec, law| {
        (0..c.g.len())
            .filter(|&i| c.g.row(i).seat_kind() == SeatKind::Offer && c.g.row(i).election_id().is_some())
            .map(|i| {
                let past: Vec<usize> = c.cs().iter().copied().filter(|&q| c.g.in_past(q, i) && !stale.contains(&q)).collect();
                format!(
                    "{:?} without those left out: stopped by {:?}, stands {}, names the election {:?}",
                    c.g.row(i).id,
                    law_of::election_view_stop(c, law, spec, i, &past),
                    law_of::election_stands(c, law, spec, &stale, &none).contains(&i),
                    c.g.row(i).election_id(),
                )
            })
            .collect::<Vec<_>>()
    }));
    said.push(cr.read(|st, c| {
        let row = |i: &usize| (c.g.row(*i).seat_kind(), c.g.row(*i).id, c.g.row(*i).head().len());
        let of = |w: &str| format!("{w}: holders {:?}, fold {:?}", st.holders(w, &obj, None), st.tips_fold(w, &obj));
        format!(
            "tips {:?}\n{}\nseats {:?}",
            st.tips(&obj).iter().map(row).collect::<Vec<_>>(),
            ["member", "moderate", "takedown", "review", "duty"].map(of).join("\n"),
            st.recs().iter().filter(|r| r.obj == obj).map(|r| (&r.scope, &r.k, &r.offer)).collect::<Vec<_>>(),
        )
    }));
    said.join("\n")
}

/// Every statement `from` holds, put into `to`, as replication carries them.
#[allow(dead_code)]
pub async fn carry(from: &Engine, to: &Engine) {
    let dir = from.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("statement index");
    for _ in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
            let Some(s) = dir.edition2_statement(&raw).await.expect("read") else { continue };
            if to.put_edition2_statement(&s, None).await.is_err() {
                let _ = to.submit_voice(&s).await;
            }
        }
    }
}
