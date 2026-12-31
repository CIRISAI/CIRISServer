//! The node's command line, shared by the `ciris-server` binary (`src/main.rs`)
//! and the wheel's `ciris_server._native.main` (`src/python.rs`): one dispatch,
//! so the two entry points cannot drift on a verb or a flag. `argv` is the
//! arguments AFTER the program name (the binary passes `std::env::args()[1..]`,
//! the wheel `sys.argv[1:]`).

use anyhow::Result;

/// What `ciris-server --help` prints.
pub const USAGE: &str = "\
usage: ciris-server [--home <path>] [--key-id <name>] [--listen <host:port>]
                    [--api-listen <ip>] [--bootstrap <host:port>[,...]|none] [--diagnostics]
       ciris-server --version
       ciris-server identity-paths [--home <path>] [--key-id <name>]
       ciris-server identity create [--backend pkcs11|platform-sealed|software] [--label <name>]
                                    [--piv-slot 9c] [--seed-dir <dir>]
       ciris-server identity create --portable <folder> [--alias <name>]
       ciris-server claim ...
       ciris-server config set <key> <json-value> [--home <path>] [--key-id <name>] [--reason <text>]
       ciris-server config get <key> [--home <path>] [--key-id <name>]
       ciris-server accord reactivate|release-request|release|sign-bytes ...

With no verb the node serves: --home is the data root, --key-id the federation
key label (default: the key the home already holds).";

/// The key:record `iref` issued for itself, as the node at `target_url` holds
/// it (`GET /v1/federation/key-record/{iref}`). `None` when it holds none or
/// cannot be asked.
async fn fetch_key_record(http: &reqwest::Client, target_url: &str, iref: &str) -> Option<Vec<u8>> {
    let url = format!("{}/v1/federation/key-record/{iref}", target_url.trim_end_matches('/'));
    let resp = http.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: serde_json::Value = resp.json().await.ok()?;
    hex::decode(v.get("statement_hex")?.as_str()?).ok()
}

/// What `ciris-server claim --help` prints.
pub const CLAIM_USAGE: &str = "\
usage: ciris-server claim --node-code <CIRIS-V1-...> (--claim-pin-file <path>|- | --claim-pin <pin>)
                          --target-url <http://host:port>
                          [--home <owner home>] [--key-id <name>]
                          [--backend software|platform-sealed|pkcs11] [--piv-slot 9c] [--pkcs11-module <path>]
                          [--cohort-scope self] [--owner-username <name>] [--owner-password <password>]
                          [--owner-key-dir <dir> [--owner-key-alias <alias>]]

--owner-key-dir signs with a portable keyset read in place (<alias>.ed25519.seed
and <alias>.mldsa65.seed, 32 bytes each, e.g. on removable media). Nothing is
written there or copied; no owner home is opened or made. --owner-key-alias
picks the keyset when the folder holds more than one.

Claims a node for the owner identity this home holds (`ciris-server identity
create --home <owner home> --backend software` mints one; its seed never goes
on a command line). --node-code and the target's read-API URL come from the
node's GET /v1/setup/status; the PIN is in the file it names (claim_pin_file,
0600 in the node's home). The owner binding is drafted and signed here and
posted to the target's POST /v1/setup/root.";

/// What `ciris-server login --help` prints.
pub const LOGIN_USAGE: &str = "\
usage: ciris-server login --target-url <http://host:port> [--home <owner home>] [--key-id <name>]
                          [--backend software|platform-sealed|pkcs11] [--piv-slot 9c] [--pkcs11-module <path>]

The owner's key (the identity this home holds) signs the node's challenge
(POST /v1/auth/owner/challenge, then POST /v1/auth/owner/login). Prints the
session JSON (access_token, expires_in, role). Only the node's owner is let in.";

/// `--help` / `-h` as the only argument.
#[must_use]
pub fn is_help_request(args: &[String]) -> bool {
    matches!(args, [one] if one == "--help" || one == "-h" || one == "help")
}

pub async fn run_cli(argv: Vec<String>, worker_threads: usize) -> Result<()> {
    // File logging to <home>/logs (resolved from --home, else the default data
    // root) so a node logs reliably to disk; stdout stays on for CLI subcommands.
    // `ciris-server --version`: print the version and exit, before ANYTHING else
    // — no log directory, no home, no port (the client probes it before launch to
    // choose its flags; CIRISClient, 0.5.246).
    if crate::is_version_request(&argv) {
        println!("{}", crate::version_line());
        println!("{}", crate::substrate_line());
        return Ok(());
    }
    // `ciris-server --help`: the usage, exit 0, before any home or log dir.
    if is_help_request(&argv) {
        println!("{USAGE}");
        return Ok(());
    }
    // `accord sign-bytes` prints exactly one JSON object on stdout for a wrapper to
    // parse, and the tracing sink writes to stdout, so that verb runs with no
    // subscriber at all. Its prompts and errors go to stderr.
    if argv.first().map(String::as_str) == Some("accord")
        && argv.get(1).map(String::as_str) == Some("sign-bytes")
    {
        return crate::accord_sign_bytes::run_cli(argv.into_iter().skip(2)).await;
    }
    crate::init_tracing_with(Some(&crate::log_dir_from_args(&argv)));
    tracing::info!(
        worker_threads,
        available_parallelism = ?std::thread::available_parallelism().map(std::num::NonZeroUsize::get),
        min_worker_threads = crate::node_runtime::MIN_WORKER_THREADS,
        "node runtime sized (floored so a small host keeps scheduling headroom — CIRISServer#446)"
    );
    let mut args = argv.into_iter();
    match args.next().as_deref() {
        // `ciris-server identity-paths` — print the node's ONE federation identity
        // (both seed paths) as JSON, so an embedding host can ASK instead of guess.
        // Guessing is what produced CIRISAgent#1009 and CIRISServer#380.
        Some("identity-paths") => crate::identity_paths_cli(args),
        // `ciris-server identity create [--backend pkcs11|platform-sealed|software]
        //  [--label ...] [--piv-slot 9c] [--seed-dir ...]` — MINT a hardware-rooted
        // USER federation identity (CIRISServer#21). THIS is what the founder runs
        // to mint their YubiKey-backed federation ID. Prints the fedcode + key_id.
        Some("identity") => match args.next().as_deref() {
            Some("create") => run_identity_create(args).await,
            Some("key-record") => run_identity_key_record(args).await,
            Some("add-device") => crate::device_by_keyset::run_cli(args).await,
            other => Err(anyhow::anyhow!(
                "usage: ciris-server identity create [--backend pkcs11|platform-sealed|software] \
                 [--label <name>] [--piv-slot 9c] [--seed-dir <dir>]\n       \
                 ciris-server identity create --portable <folder> [--alias <name>]\n       \
                 ciris-server identity key-record --owner-key-dir <dir> [--owner-key-alias <alias>] \
                 --from-url <node read-API URL>\n       \
                 ciris-server identity add-device --owner-key-dir <dir> [--owner-key-alias <alias>] \
                 --target-url <this device's node> [--device-class laptop|phone] (got {:?})",
                other
            )),
        },
        Some("accord") => match args.next().as_deref() {
            // 0.5's ways to clear a latch that kept a node from starting. No
            // latch does that now: a halt pauses agents and the node serves.
            Some(old @ ("reactivate" | "release-request" | "release")) => Err(anyhow::anyhow!(
                "`accord {old}` is retired: a halt no longer stops a node. It ends when a \
                 majority of the accord's seats sign `accord:lifecycle:active` for it (POST \
                 /v1/accord/rows), or lapses when its fuse passes"
            )),
            // `ciris-server accord sign-bytes --key-id <holder> --usb <dir> --in <file>`
            // is dispatched before tracing starts (see the top of `async_main`); this
            // arm only exists so the usage text names it.
            other => Err(anyhow::anyhow!(
                "usage: ciris-server accord sign-bytes --key-id <holder> --usb <dir> \
                 --in <file> [--pin-stdin] [--piv-slot 9c] [--module <libykcs11>] (got {:?})",
                other
            )),
        },
        // `ciris-server claim --home <path> --key-id <alias> --backend platform-sealed \
        //  --node-code <CIRIS-V1-...> --claim-pin <PIN> --target-url <node read-API URL> \
        //  [--cohort-scope self] [--owner-password ...] [--owner-username ...]`
        // — claim ROOT ownership of a REMOTE node FOR your fed-ID. Opens your local
        // user fed-ID (TPM-sealed / YubiKey / software), builds + hybrid-signs the
        // owner-binding, and POSTs the 1-phase claim to the target's /v1/setup/root
        // (v0.5.37: that route is PIN + signed-binding gated, no loopback — so this
        // works against a remote node's public read-API). The "local client" that
        // claims a node with just its NodeCode + PIN.
        Some("claim") => run_claim(args).await,
        // 0.7.0: `ciris-server ceremony sign-draft|whoami` (src/ceremony_sign.rs).
        Some("ceremony") => crate::ceremony_sign::run_cli(args).await,
        // 0.6 rev 16: `ciris-server login --home <owner home> --target-url <url>`
        // — the owner's key signs the node's challenge; prints the session.
        Some("login") => run_login(args).await,
        // `ciris-server config set <key> <json-value> [--home <path>] [--key-id <alias>]
        //  [--reason <text>]` / `ciris-server config get <key> [--home <path>]
        //  [--key-id <alias>]` — read/write the node's signed `config:*` CEG objects
        // from the CONSOLE (console = trusted; uses the node's own on-disk signer, no
        // session). Lets a HEADLESS node set knobs (e.g. `net.bootstrap_peers`) that
        // otherwise only the app/owner-session `/v1/config` surface could reach.
        Some("config") => match args.next().as_deref() {
            Some("set") => crate::run_config_set_cli(args).await,
            Some("get") => crate::run_config_get_cli(args).await,
            other => Err(anyhow::anyhow!(
                "usage: ciris-server config set <key> <json-value> [--home <path>] \
                 [--key-id <alias>] [--reason <text>]\n       ciris-server config get <key> \
                 [--home <path>] [--key-id <alias>] (got {:?})",
                other
            )),
        },
        // `ciris-server identity create ...` consumed the first arg already; the
        // default arm boots the fabric node. The default-serve path takes the ONLY
        // two bootstrap inputs (Server 0.5 zero-env): `--home <path>` (the data
        // root; default DEFAULT_CIRIS_HOME) and `--key-id <name>` (the federation
        // key label; with none, the key the home already holds — `home_key_id`,
        // 0.5.246 — so the status-node deploy still passes `--key-id ciris-status`). Everything else is baked constants or config:*
        // CEG resolved at boot.
        first => {
            // `first` is the already-consumed first token (Some for the default
            // serve path with a leading flag, None for a bare `ciris-server`).
            let leading = first.map(|s| s.to_string());
            let (home, key_id, diagnostics) = crate::parse_serve_flags(leading, args)?;
            crate::host_kind::note_served_by_itself(&home);
            let _ours = match crate::home_lock::take(&home, crate::home_lock::WAIT) {
                crate::home_lock::Home::Ours(f) => Some(f),
                crate::home_lock::Home::InUse => {
                    eprintln!(
                        "ciris-server: another ciris-server is already running on {}. This one stops and changed nothing.",
                        home.display()
                    );
                    std::process::exit(crate::home_lock::EXIT_HOME_IN_USE);
                }
                crate::home_lock::Home::NoLock(e) => {
                    tracing::warn!(error = %e, "this home could not be locked; a second node on it would not be noticed");
                    None
                }
            };
            crate::run(home, key_id, diagnostics).await
        }
    }
}

/// Parse the `identity create` flags and mint the USER federation identity.
async fn run_identity_create(mut args: impl Iterator<Item = String>) -> Result<()> {
    use crate::identity::{Pkcs11Options, UserIdentityBackend};

    let mut backend_name = "software".to_string();
    let mut label: Option<String> = None;
    let mut piv_slot = crate::identity::DEFAULT_PIV_SLOT.to_string();
    let mut seed_dir: Option<String> = None;
    let mut pkcs11_module: Option<String> = None;
    let mut provision = false;
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut portable: Option<String> = None;
    let mut alias: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--portable" => {
                portable = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--portable needs a folder"))?,
                );
            }
            "--alias" => {
                alias = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--alias needs a value"))?,
                );
            }
            "--home" => {
                home = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--home needs a value"))?,
                );
            }
            "--key-id" => {
                key_id = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--key-id needs a value"))?,
                );
            }
            "--backend" => {
                backend_name = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--backend needs a value"))?;
            }
            "--label" => {
                label = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--label needs a value"))?,
                );
            }
            "--piv-slot" => {
                piv_slot = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--piv-slot needs a value"))?;
            }
            "--seed-dir" => {
                seed_dir = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--seed-dir needs a value"))?,
                );
            }
            "--pkcs11-module" => {
                pkcs11_module = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--pkcs11-module needs a value"))?,
                );
            }
            "--provision" => provision = true,
            other => return Err(anyhow::anyhow!("unknown identity-create arg: {other}")),
        }
    }

    // `--portable DIR [--alias NAME]`: a keyset on a medium the person keeps,
    // made with its first record (CIRISServer#1037). No home is read or made.
    if let Some(dir) = portable {
        if backend_name != "software" || seed_dir.is_some() || pkcs11_module.is_some() || provision || label.is_some() {
            anyhow::bail!("--portable takes only --alias: it makes a software keyset of two seed files in that folder");
        }
        let alias = alias.unwrap_or_else(|| "owner".to_owned());
        let dir = std::path::PathBuf::from(dir);
        let iref = crate::identity::mint_portable_identity(&dir, &alias).await?;
        println!("A portable keyset was created in {}", dir.display());
        println!();
        println!("  identity : {iref}");
        println!("  files    : {alias}.ed25519.seed, {alias}.mldsa65.seed (the key; keep them offline)");
        println!("             {alias}.key_record (the key's first record; public, and it must stay beside the seeds)");
        println!();
        println!("  Claim a node with it:  ciris-server claim --owner-key-dir {} --owner-key-alias {alias} ...", dir.display());
        return Ok(());
    }
    if alias.is_some() {
        anyhow::bail!("--alias goes with --portable");
    }
    let backend = match backend_name.as_str() {
        "software" => UserIdentityBackend::Software,
        "platform-sealed" | "platform_sealed" => UserIdentityBackend::PlatformSealed,
        "pkcs11" | "yubikey" => {
            let mut opts = Pkcs11Options {
                piv_slot: piv_slot.clone(),
                provision,
                ..Pkcs11Options::default()
            };
            if let Some(m) = pkcs11_module {
                opts.module_path = m.into();
            }
            UserIdentityBackend::Pkcs11(opts)
        }
        other => {
            return Err(anyhow::anyhow!(
                "unknown --backend {other:?} — use pkcs11 | platform-sealed | software"
            ))
        }
    };

    // Build the node config from the conventions + flags (Server 0.5 zero-env).
    let home = std::path::PathBuf::from(
        home.unwrap_or_else(|| crate::config::DEFAULT_CIRIS_HOME.to_string()),
    );
    let key_id = key_id.unwrap_or_else(|| crate::home_key_id(&home));
    let cfg = crate::ServerConfig::from_home(home, key_id)?;
    let seed_dir_override = seed_dir.map(std::path::PathBuf::from);
    let minted =
        crate::provision_user_identity(&cfg, backend, label, seed_dir_override).await?;

    println!("✅ Your YubiKey-backed federation USER identity is minted.");
    println!();
    println!("  identity_type : {}", minted.identity_type);
    println!("  key_id        : {}", minted.key_id);
    println!("  fedcode       : {}", minted.fedcode);
    println!("                  (this is your usercode — share it / drop it into a node");
    println!("                   config to claim ownership)");
    println!("  hardware      : {}", minted.hardware_type);
    println!("  ed25519 pub   : {}", minted.pubkey_ed25519_base64);
    println!("  ml-dsa-65 pub : {}", minted.pubkey_ml_dsa_65_base64);
    println!();
    println!("  The ML-DSA-65 PQC half is sealed at rest under your CIRIS keys dir.");
    println!("  This local node now holds your USER identity — POST /v1/setup/claim-remote");
    println!("  will sign owner-bindings with this key.");
    Ok(())
}

/// `ciris-server identity key-record --owner-key-dir DIR --from-url URL` — put
/// the key's OWN first `key:record` beside a portable keyset that predates
/// `<alias>.key_record` (keysets made before 0.7.3). The record is read from a
/// node that holds it (`GET /v1/federation/key-record/{key}`), checked to be
/// this key's own record (sub, author and signer all the key), and written to
/// `DIR/<alias>.key_record` (0600). This is the one command that writes into
/// a keyset folder, and only that file; an existing file is left as it is.
/// Nothing is minted: a key whose record no node holds is refused.
async fn run_identity_key_record(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut dir: Option<String> = None;
    let mut alias: Option<String> = None;
    let mut from_url: Option<String> = None;
    while let Some(arg) = args.next() {
        let mut need = |what: &str| args.next().ok_or_else(|| anyhow::anyhow!("{what} needs a value"));
        match arg.as_str() {
            "--owner-key-dir" => dir = Some(need("--owner-key-dir")?),
            "--owner-key-alias" => alias = Some(need("--owner-key-alias")?),
            "--from-url" => from_url = Some(need("--from-url")?),
            other => return Err(anyhow::anyhow!("unknown identity key-record arg: {other}")),
        }
    }
    let dir = std::path::PathBuf::from(dir.ok_or_else(|| anyhow::anyhow!("--owner-key-dir required"))?);
    let from_url = from_url.ok_or_else(|| anyhow::anyhow!("--from-url required (a node's read API that holds the record)"))?;
    let alias = match alias {
        Some(a) => a,
        None => crate::identity::find_portable_alias(&dir)?,
    };
    if let Some(_held) = crate::identity::read_carried_key_record(&dir, &alias)? {
        println!("{} already carries {}; nothing written", dir.display(), crate::identity::key_record_file_name(&alias));
        return Ok(());
    }
    let signer = std::sync::Arc::new(crate::identity::portable_owner_local_signer(&dir, &alias).await?);
    let iref = crate::auth::ownership::person_iref(&signer).await.map_err(|e| anyhow::anyhow!("{e}"))?;
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30)).build()?;
    let record = fetch_key_record(&http, &from_url, &iref)
        .await
        .ok_or_else(|| anyhow::anyhow!("{from_url} holds no key:record that {iref} issued for itself; nothing written"))?;
    // Checked as the claim checks it: this key's own record, through a store.
    let scratch = ciris_persist::prelude::Engine::with_signer_pre_genesis(std::sync::Arc::clone(&signer), "sqlite::memory:")
        .await
        .map_err(|e| anyhow::anyhow!("open the checking engine: {e}"))?;
    crate::auth::ownership::person_key_record(&scratch, &signer, Some(&record))
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    crate::identity::write_carried_key_record(&dir, &alias, &record)?;
    println!(
        "wrote {} beside the keyset {alias} in {} ({iref})",
        crate::identity::key_record_file_name(&alias),
        dir.display()
    );
    Ok(())
}

/// `ciris-server claim ...` — claim ROOT ownership of a REMOTE node FOR your local
/// user fed-ID. Opens your fed-ID signer (the SAME alias/path the node resolves:
/// `<keystore_alias>-user` at the conventional user-seed dir), builds + hybrid-signs
/// the `delegates_to(you → node, infra:*)` owner-binding, and POSTs the 1-phase
/// claim to the target's `/v1/setup/root` (gated by PIN + the signed binding;
/// network-reachable since v0.5.37). The "local client that claims a node with just
/// its NodeCode + PIN."
async fn run_claim(mut args: impl Iterator<Item = String>) -> Result<()> {
    // 0.6 rev 17: no `--backend` → the backend the owner home was minted with.
    let mut backend_name: Option<String> = None;
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut piv_slot = crate::identity::DEFAULT_PIV_SLOT.to_string();
    let mut pkcs11_module: Option<String> = None;
    let mut node_code: Option<String> = None;
    let mut claim_pin: Option<String> = None;
    let mut cohort_scope = "self".to_string();
    let mut target_url: Option<String> = None;
    let mut owner_password: Option<String> = None;
    let mut owner_username: Option<String> = None;
    let mut owner_key_dir: Option<String> = None;
    let mut owner_key_alias: Option<String> = None;

    while let Some(arg) = args.next() {
        let need = |a: &mut dyn Iterator<Item = String>, f: &str| -> Result<String> {
            a.next().ok_or_else(|| anyhow::anyhow!("{f} needs a value"))
        };
        match arg.as_str() {
            "--home" => home = Some(need(&mut args, "--home")?),
            "--key-id" => key_id = Some(need(&mut args, "--key-id")?),
            "--backend" => backend_name = Some(need(&mut args, "--backend")?),
            "--piv-slot" => piv_slot = need(&mut args, "--piv-slot")?,
            "--pkcs11-module" => pkcs11_module = Some(need(&mut args, "--pkcs11-module")?),
            "--owner-key-dir" => owner_key_dir = Some(need(&mut args, "--owner-key-dir")?),
            "--owner-key-alias" => owner_key_alias = Some(need(&mut args, "--owner-key-alias")?),
            "--node-code" => node_code = Some(need(&mut args, "--node-code")?),
            "--claim-pin" => claim_pin = Some(need(&mut args, "--claim-pin")?),
            // 0.6 rev 16: the PIN from a file, or `-` for stdin, so it stays
            // out of argv.
            "--claim-pin-file" => {
                let f = need(&mut args, "--claim-pin-file")?;
                let raw = if f == "-" {
                    let mut s = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                    s
                } else {
                    std::fs::read_to_string(&f).map_err(|e| anyhow::anyhow!("--claim-pin-file {f}: {e}"))?
                };
                claim_pin = Some(raw.trim().to_owned());
            }
            "--cohort-scope" => cohort_scope = need(&mut args, "--cohort-scope")?,
            "--target-url" => target_url = Some(need(&mut args, "--target-url")?),
            "--owner-password" => owner_password = Some(need(&mut args, "--owner-password")?),
            "--owner-username" => owner_username = Some(need(&mut args, "--owner-username")?),
            "--help" | "-h" => {
                println!("{CLAIM_USAGE}");
                return Ok(());
            }
            other => return Err(anyhow::anyhow!("unknown claim arg: {other} (see `ciris-server claim --help`)")),
        }
    }

    let node_code = node_code
        .ok_or_else(|| anyhow::anyhow!("--node-code required (the target's CIRIS-V1-... code)"))?;
    let claim_pin = claim_pin
        .ok_or_else(|| anyhow::anyhow!("--claim-pin required (the target's one-time PIN)"))?;
    let target_url = target_url.ok_or_else(|| {
        anyhow::anyhow!("--target-url required (the target read-API URL, e.g. http://1.2.3.4:4243)")
    })?;

    // Where the person's key lives: its own first key:record is carried beside
    // it (`<alias>.key_record`), so the claim reuses it and never mints another.
    let mut record_dir: Option<(std::path::PathBuf, String)> = None;
    let signer = if let Some(dir) = owner_key_dir {
        // A portable keyset read in place: no owner home is opened or made.
        if home.is_some() || key_id.is_some() || backend_name.is_some() {
            return Err(anyhow::anyhow!(
                "--owner-key-dir reads the key from that folder; it does not go with --home, --key-id or --backend"
            ));
        }
        let dir = std::path::PathBuf::from(dir);
        let alias = match owner_key_alias {
            Some(a) => a,
            None => crate::identity::find_portable_alias(&dir)?,
        };
        eprintln!("signing with the portable keyset {alias} in {} (read in place, nothing kept)", dir.display());
        let s = crate::identity::portable_owner_local_signer(&dir, &alias).await?;
        record_dir = Some((dir, alias));
        s
    } else {
        if owner_key_alias.is_some() {
            return Err(anyhow::anyhow!("--owner-key-alias goes with --owner-key-dir"));
        }
        // Open YOUR local user fed-ID exactly as the node resolves it: alias
        // `<keystore_alias>-user` at the conventional user-seed path.
        let home = std::path::PathBuf::from(
            home.unwrap_or_else(|| crate::config::DEFAULT_CIRIS_HOME.to_string()),
        );
        let key_id = key_id.unwrap_or_else(|| crate::home_key_id(&home));
        let cfg = crate::ServerConfig::from_home(home, key_id)?;
        let seed_dir = crate::user_seed_dir(&cfg);
        // The owner key this home holds: the mint's pointer, else the names the home
        // used before (`active_user_alias` is read-only).
        let user_key_id =
            crate::active_user_alias(&seed_dir, &format!("{}-user", cfg.keystore_alias));
        record_dir = Some((seed_dir.clone(), user_key_id.clone()));
        open_owner_signer_for_cli(
            backend_name.as_deref(),
            &piv_slot,
            pkcs11_module,
            &user_key_id,
            seed_dir,
        )
        .await?
    };

    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()?;
    // 0.6: persist drafts the owner binding (`Engine::owner_binding_draft`).
    // The CLI is not a node, so it drafts in an in-memory engine of the
    // owner's own key; nothing it holds outlives the call.
    let signer = std::sync::Arc::new(signer);
    let scratch = ciris_persist::prelude::Engine::with_signer_pre_genesis(
        std::sync::Arc::clone(&signer),
        "sqlite::memory:",
    )
    .await
    .map_err(|e| anyhow::anyhow!("open the drafting engine: {e}"))?;
    // The person's OWN key:record goes into the drafting store first, so the
    // claim reuses it: the one carried beside the key, else the target's copy.
    // A claim never mints a first record (2026-12-18: a claim drafting in this
    // empty store minted a second first record of the owner's key, and the
    // owner's self roster read as undecided on every node that held both).
    let carried = match &record_dir {
        Some((dir, alias)) => crate::identity::read_carried_key_record(dir, alias)?,
        None => None,
    };
    let carried = match carried {
        Some(c) => Some(c),
        None => {
            let iref = crate::auth::ownership::person_iref(&signer)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            fetch_key_record(&http, &target_url, &iref).await
        }
    };
    crate::auth::ownership::person_key_record(&scratch, &signer, carried.as_deref())
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let result = crate::claim_remote::claim_remote(
        &scratch,
        &http,
        &signer,
        &node_code,
        &claim_pin,
        &cohort_scope,
        Some(target_url.as_str()),
        owner_password.as_deref(),
        owner_username.as_deref(),
        // No OAuth identity from the CLI: this surface claims with an explicit
        // `--owner-password`, and an operator at a terminal has no provider
        // sign-in to bind. The OAuth pair is the WIZARD's path (CIRISServer#384),
        // where the owner has just completed a Google/Apple sign-in and has no
        // password to fall back on.
        None,
        // The CLI is not a node: it has no key record of its own to introduce.
        None,
        // Nor a directory to read a roster proof from (CIRISServer#806).
        None,
    )
    .await?;
    println!("✅ claim accepted by {target_url}");
    // The answer carries the owner's live session on the claimed node, good for
    // a day. A terminal is scrolled back, recorded and copied, so it is left out
    // there (CIRISServer#1042). A program that reads this output still gets it.
    let shown = if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        crate::claim_remote::without_session(result)
    } else {
        result
    };
    println!("{}", serde_json::to_string_pretty(&shown)?);
    Ok(())
}

/// `ciris-server login` (0.6 rev 16): see [`LOGIN_USAGE`].
async fn run_login(mut args: impl Iterator<Item = String>) -> Result<()> {
    // 0.6 rev 17: no `--backend` → the backend the owner home was minted with.
    let mut backend_name: Option<String> = None;
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut piv_slot = crate::identity::DEFAULT_PIV_SLOT.to_string();
    let mut pkcs11_module: Option<String> = None;
    let mut target_url: Option<String> = None;
    while let Some(arg) = args.next() {
        let mut need = |f: &str| args.next().ok_or_else(|| anyhow::anyhow!("{f} needs a value"));
        match arg.as_str() {
            "--home" => home = Some(need("--home")?),
            "--key-id" => key_id = Some(need("--key-id")?),
            "--backend" => backend_name = Some(need("--backend")?),
            "--piv-slot" => piv_slot = need("--piv-slot")?,
            "--pkcs11-module" => pkcs11_module = Some(need("--pkcs11-module")?),
            "--target-url" => target_url = Some(need("--target-url")?),
            "--help" | "-h" => {
                println!("{LOGIN_USAGE}");
                return Ok(());
            }
            other => return Err(anyhow::anyhow!("unknown login arg: {other} (see `ciris-server login --help`)")),
        }
    }
    let target_url = target_url.ok_or_else(|| anyhow::anyhow!("--target-url required (the node's read-API URL)"))?;
    let home = std::path::PathBuf::from(home.unwrap_or_else(|| crate::config::DEFAULT_CIRIS_HOME.to_string()));
    let key_id = key_id.unwrap_or_else(|| crate::home_key_id(&home));
    let cfg = crate::ServerConfig::from_home(home, key_id)?;
    let seed_dir = crate::user_seed_dir(&cfg);
    let alias = crate::active_user_alias(&seed_dir, &format!("{}-user", cfg.keystore_alias));
    let signer =
        open_owner_signer_for_cli(backend_name.as_deref(), &piv_slot, pkcs11_module, &alias, seed_dir).await?;
    // The owner's identity-ref (RFC 9679 thumbprint of the composite key),
    // derived from the key, never taken from a label.
    let (_, owner) = ciris_persist::federation::edition2::produce::signer_identity(&signer)
        .await
        .map_err(|e| anyhow::anyhow!("the owner key's identity: {e}"))?;
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60)).build()?;
    let body = crate::auth::owner_login::login_remote(&http, &target_url, &signer, &owner).await?;
    println!("{}", serde_json::to_string_pretty(&body)?);
    Ok(())
}

/// The refusal `login` / `claim` give when no `--backend` was passed, the home
/// records none, and the default (platform-sealed) open found no key while the
/// home holds a software key store.
pub(crate) const SOFTWARE_HOME_NEEDS_FLAG: &str =
    "this owner home uses the software backend; pass --backend software";

/// 0.6 rev 17: the custody backend an owner home was minted with, read from the
/// home: the mint's `<alias>.backend` marker, else a software seed
/// (`<alias>.ed25519.seed`) at rest. `None` when the home says nothing.
pub(crate) fn detect_owner_backend(seed_dir: &std::path::Path, alias: &str) -> Option<&'static str> {
    if let Some(label) = crate::identity::read_user_backend_marker(seed_dir, alias) {
        return Some(match crate::identity::user_backend_from_label(&label) {
            crate::identity::UserIdentityBackend::Software => "software",
            crate::identity::UserIdentityBackend::Pkcs11(_) => "pkcs11",
            crate::identity::UserIdentityBackend::PlatformSealed => "platform-sealed",
        });
    }
    if seed_dir.join(format!("{alias}.ed25519.seed")).exists() {
        return Some("software");
    }
    None
}

/// Parse a `--backend` name the way `login` and `claim` accept it.
fn parse_cli_backend(
    name: &str,
    piv_slot: &str,
    pkcs11_module: Option<String>,
) -> Result<crate::identity::UserIdentityBackend> {
    use crate::identity::{Pkcs11Options, UserIdentityBackend};
    Ok(match name {
        "software" => UserIdentityBackend::Software,
        "platform-sealed" | "platform_sealed" | "tpm" => UserIdentityBackend::PlatformSealed,
        "pkcs11" | "yubikey" => {
            let mut opts = Pkcs11Options { piv_slot: piv_slot.to_owned(), ..Pkcs11Options::default() };
            if let Some(m) = pkcs11_module {
                opts.module_path = m.into();
            }
            UserIdentityBackend::Pkcs11(opts)
        }
        other => return Err(anyhow::anyhow!("unknown --backend {other:?} — use tpm | yubikey | software")),
    })
}

/// Open the owner's key for `login` / `claim`: `--backend` when given, else the
/// backend the home records ([`detect_owner_backend`]), else platform-sealed. A
/// defaulted open that finds no key while the home holds a software key store
/// ends with [`SOFTWARE_HOME_NEEDS_FLAG`].
pub(crate) async fn open_owner_signer_for_cli(
    explicit: Option<&str>,
    piv_slot: &str,
    pkcs11_module: Option<String>,
    alias: &str,
    seed_dir: std::path::PathBuf,
) -> Result<crate::gone::persist::prelude::LocalSigner> {
    let (name, defaulted) = match explicit {
        Some(n) => (n.to_owned(), false),
        None => match detect_owner_backend(&seed_dir, alias) {
            Some(d) => (d.to_owned(), false),
            None => ("platform-sealed".to_owned(), true),
        },
    };
    let backend = parse_cli_backend(&name, piv_slot, pkcs11_module)?;
    eprintln!("opening user fed-ID {alias} ({name}) — touch your token if prompted…");
    match crate::identity::hardware_user_local_signer(backend, alias, seed_dir).await {
        Ok(s) => Ok(s),
        Err(e) if defaulted && format!("{e:#}").contains("ed25519.seed") => {
            Err(anyhow::anyhow!("{SOFTWARE_HOME_NEEDS_FLAG} ({e:#})"))
        }
        Err(e) => Err(e),
    }
}
