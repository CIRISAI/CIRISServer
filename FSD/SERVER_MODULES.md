# FSD — Server modules: the manifest, the interface, and what a node may load

Status: **proposed. Nothing here is built.** Written 2026-12-23 from source, at the
versions in §11. The owner asked for it the same day, after a push gateway was wired
into the mesh start by an environment switch: "I hate having any logic that is
special", and "we need a manifest standard and adapter interface".
Card: CIRISClient `FSD/CSD/CSD-151-modules.md` (the screen an owner uses).
Open questions, with who decides each: §12.

## 1. The problem

A node does several things that are not part of being a node. Each is switched on in
its own way, and none of them by the node's owner:

| What | How it is switched on today | Where |
|---|---|---|
| Device integrity (Play Integrity, App Attest) | six routes, mounted only where `PLAY_INTEGRITY_SERVICE_ACCOUNT` or `IOS_APP_ID` is in the process's environment | `src/registry_integrity.rs:25-29`, `src/compose.rs:1225` (`router_if_configured`), `tools/gen_routes.py:34-38` |
| The push gateway (not merged) | one request handler, registered only where `CIRIS_WAKE_*` names a key | `src/wake.rs` and `src/mesh_runtime.rs` on the branch `feat/push-to-wake-gateway` |
| CIRISStatus | its own binary: `serve_with_adapter(cfg, StatusAdapter)` | CIRISStatus `src/main.rs:168` |
| CIRISStudy | its own binary: `serve_with_adapter(cfg, Study)` | CIRISStudy `rust/node/module/src/main.rs:8-17` |

What follows from that:

1. **The owner cannot see what their device runs, or change it.** The first two are
   decided by whoever sets the environment of the process, the last two by which
   binary was installed. No route lists any of them.
2. **Two cannot share a node.** `serve_with_adapter` takes one adapter
   (`src/compose.rs:152`), so a node is Status or Study, never both.
3. **Nothing says what one of them does.** Which routes it opens, which hosts it
   calls, which rows it writes and which files it keeps are found by reading its
   source.
4. **A collision is a crash.** An adapter's routers are merged into the node's
   (`src/compose.rs:1684`), and axum panics on a route mounted twice. CIRISStatus#7
   was that: a second `GET /health`, and a restart loop.

The push gateway did not invent its switch. It copied device integrity's. This
document replaces both with one way in.

## 2. Words

**Module.** Code a node runs that it does not need in order to be a node: it opens a
door between the node and something outside the mesh, or it offers a service some
nodes offer and others do not. A module is a Rust crate that implements `Module`
(§5) and carries a manifest (§4).

**Not a module: mesh protocol.** What every node does the same way, with no
credential and no door to anything outside the mesh, is the node. Asking a seat to
wake a peer, and registering a push token with a seat, are that (CIRISEdge#1193).
Holding Apple's and Google's keys and calling them is not, and is the module.

**Adapter** means three things in this project, so this document avoids it:
CIRISHarness's host adapters (a repo's Python implementations of the engine's
ports), CIRISAgent's adapters (`ciris_adapters/<name>/` with a `manifest.json`), and
this crate's `Adapter` trait (`src/adapter.rs`, "a Rust mirror of CIRISAgent's
`BaseAdapterProtocol`"). The trait today serves two unlike things: a Rust crate with
routers and a loop (Status, Study), and the AI assistant folded in by proxy
(`src/py_adapter.rs`: `brain_upstream`, `proxy_prefixes`). §5 gives the first its own
trait and leaves `Adapter` to the second.

**Door.** One of the seven ways a module touches anything: routes, requests, hosts,
rows, files, settings, secrets. A manifest states all seven, and an empty one is
stated as empty.

## 3. What a node may run (CC 2.7.11)

The rule is the Constitution's, read at the client's pin (CIRISConstitution
`6fb9daef`, rc24-pre3):

> A host MUST NOT execute a unit outside its attested build, in any mode, unless it
> holds a live `admission:unit` row naming that exact digest.

> A unit inside an attested build runs under the build's own attestation: the build's
> manifest names it, and the host holds the counted grant of the pipeline that signed
> it (CC 3.1.2.1). An `admission:unit` row admits what a host loads beyond that
> build, such as an imported skill, a discovered adapter or a tool added at run time.

So there are two lanes, and "load" means a different thing in each:

| | Lane 1: in the build | Lane 2: beyond the build |
|---|---|---|
| The module is | compiled into the node's binary | bytes that arrive after the build |
| Authority to run | the build's attestation | a live `admission:unit` row naming the unit's digest and its capabilities, signed by a person, never by a node's or an agent's key |
| How long | as long as the build runs | at most `unit_lease_max_secs` (86,400 s in the agent's schema), then a new row |
| Also needed | nothing | a receipt from a Transparency Service the host trusts, held before the unit runs |
| "Load" means | the owner turns it on | the owner admits it, then turns it on |
| Works on an iPhone | yes | no: iOS loads no native code from outside the app's bundle |
| A third party's module | needs a build of its own, signed by a pipeline the host accepts | this is what the lane is for |

**What exists for lane 2 at these versions.** The rule (CC 2.7.11), the family in the
registry (`admission:unit`, reserved), and the agent's schema types
(`ciris_engine/schemas/runtime/unit_admission.py`). In persist 63.4.2 the row's
shape and the answer type are there (`src/federation/edition2/admission_unit.rs`).
The function that file's own header names, `admission_unit_runnable`, is not in the
crate, its standing check answers `Unsupported` ("v62: re-sourced on ask::* (was
deleted code)", the same file), and `src/ask/` has no read for it. `ciris-server` refers to
none of it (no match for `admission_unit` in `src/`). And nothing can load Rust that
is not linked in: Rust has no stable ABI, the trait passes `Arc<Engine>` and
`axum::Router` across the boundary, and CIRISStudy records that parted pins stop its
build with a type error (`design/briefs/NODE.md`, choice 13). A lane 2 for Rust is a
WebAssembly component or a separate process, each with an API that does not exist.

**Proposed: lane 1 now, for every module this project writes.** Status, Study and
the push gateway are this project's own crates and can be linked into one binary. The
manifest is written so that lane 2 can use it unchanged (§4, `unit_capabilities` and
the reserved member `unit`). **Decides: the owner** (§12, 1).

**What lane 1 does not give.** No one outside the project can add a module to a
released node. What a build carries is decided when it is built.

## 4. The manifest

A file `ciris-module.json` at the root of the module's crate. The crate embeds it
(`include_str!`) and hands the same bytes to the node, so what the owner is shown is
what was built.

Its habits are the ones this project already has. From CIRISHarness's
`ciris-harness.json` (`harness_config.py`): a version key named after the format, an
unknown member refused by name, `$comment` allowed, and facts that can be read
without running the code. From CIRISAgent's `manifest.json`
(`ciris_engine/schemas/runtime/manifest.py`, `ServiceManifest`): the member names,
wherever the meaning is the same.

```json
{
  "ciris_module": 1,
  "module": {
    "name": "notify",
    "version": "0.1.0",
    "description": "Wakes a phone through Apple's and Google's push services. Sends no message content.",
    "author": "CIRIS",
    "license": "AGPL-3.0-or-later",
    "homepage": "https://github.com/CIRISAI/CIRISServer"
  },
  "unit_capabilities": ["compute", "net_send"],
  "routes": [],
  "requests": [
    {"kind": "0x00000A03", "name": "wake", "who": "any_peer"}
  ],
  "hosts": [
    {"host": "api.push.apple.com", "sends": "a device's push token, the app's id and a fixed alert; no message content and no sender"},
    {"host": "api.sandbox.push.apple.com", "sends": "the same, for a development build of the app"},
    {"host": "fcm.googleapis.com", "sends": "a device's push token and the fixed data {ciris: wake}"},
    {"host": "oauth2.googleapis.com", "sends": "a token request signed with the Google service account"}
  ],
  "rows": {"reads": [], "writes": []},
  "files": [
    {"path": "wake_registry.json", "holds": "the push token each device registered, by key id"}
  ],
  "configuration": {
    "apns_key_id":  {"type": "string", "description": "The id of the APNs key", "required": false},
    "apns_team_id": {"type": "string", "description": "The Apple team the key belongs to", "required": false},
    "apns_topic":   {"type": "string", "description": "The app's bundle id", "required": false}
  },
  "secrets": {
    "apns_key":            {"description": "Apple's APNs signing key (.p8)", "required": false},
    "fcm_service_account": {"description": "The Google service account (JSON)", "required": false}
  },
  "background": false
}
```

Every member below is required unless marked optional. A door with nothing behind it
is written empty (`[]`, `{}`), so a reader never has to decide whether the author
forgot it.

| Member | What it says | Who holds the module to it |
|---|---|---|
| `ciris_module` | the format's version, the integer `1` | the reader refuses any other number, and any member this table lacks, by name |
| `$comment` (optional) | a note | nobody; it is ignored |
| `module.name` | the module's id: lower-case letters, digits and `_`, starting with a letter | the set. It is the settings namespace (`<name>.`), the home (`<home>/modules/<name>/`) and the owner of the module's routes and request kinds. A name the node's own settings use as a namespace is refused |
| `module.version`, `description`, `author`, `license`, `homepage` | what it is, in the author's English | shown to the owner as the author's words (§7) |
| `unit_capabilities` | what it does, in the closed seven of CC 2.7.11: `compute`, `read`, `net_send`, `submit`, `sign`, `store_write`, `actuate` | shown to the owner; the conformance test (§8); in lane 2 the admission row must name them |
| `routes` | each HTTP path it serves: `path`, `match` (`exact` or `prefix`), `methods`, and `who` may call it (`anyone`, `loopback`, `session`, `owner`) | **the set, by construction** (§6): no other path reaches the module, and the set applies `who` before the module sees the request |
| `requests` | each mesh request kind it answers: `kind`, `name`, and `who` may ask (`any_peer`, `owner`) | **the set, by construction**: it registers these kinds and no others |
| `hosts` | each host outside the mesh it calls, and in `sends` what leaves this device for it | the HTTP door (§5) refuses any other host; the conformance test |
| `rows` | the families it `reads` and `writes` | the conformance test. Persist's door, not the manifest, decides what a row may be |
| `files` | what it keeps under its home, and what each file `holds` | the conformance test |
| `configuration` | its settings: `type` (`string`, `integer`, `float`, `boolean`, `array`), `default`, `description`, `required`, `enum` | the set: a required one that is not set keeps the module waiting (§6). Each is a `config:{scope}` row `<name>.<setting>` |
| `secrets` | what it needs that must never be a row: `description`, `required` | the set: held under the module's home, never in a row, never returned by a route |
| `background` | whether it runs when nobody calls it | shown to the owner |

**Reserved: `unit`.** In lane 2 a unit's digest is "SHA-256 over its bytes, or over
its manifest where it is several files" (CC 2.7.11), so a lane 2 manifest will name
each file with its digest under `unit`. Version 1 has no such member and refuses it
by name, like any other it does not know.

**The seven capability words have no definitions.** CC 2.7.11 lists them and says the
last five are effects; neither it nor the agent's `UnitCapability` says what each
covers. This document reads them as: `compute`, runs; `read`, reads rows the node
holds; `net_send`, sends to a host other than this node; `submit`, hands a unit to
another host to run; `sign`, has the node's key sign; `store_write`, puts a row in
the node's store; `actuate`, changes something that is neither the node nor a
network peer. That is a reading, not a ruling (§12, 6).

### 4.1 Against the agent's manifest

| CIRISAgent `manifest.json` | Here | Why it differs |
|---|---|---|
| `module.name`, `version`, `description`, `author`, `license`, `homepage` | the same | |
| `module.MOCK`, `reference`, `for_qa` | none | test code is kept out of a release by a Cargo feature (`test-anchor`), not by a flag a reader must notice |
| `module.auto_load`, `opt_in_required`, `requires_consent` | none | one rule instead of three flags: every module is off until its owner turns it on |
| `module.internal_only` | none | every module in the build is listed |
| `services[]` (bus type, class, priority) | `routes`, `requests`, `background` | an agent has buses; a node has doors |
| `capabilities` (free words) | none | CC's seven are the only capability words |
| `unit_capabilities` (optional; absent means every effect) | `unit_capabilities`, required | absent must not mean everything |
| `configuration` (`type`, `default`, `description`, `env`, `sensitivity`, `required`, `enum`) | `configuration` without `env` and `sensitivity`; `secrets` | a setting is a signed row and is never read from the environment; a secret is never a row, so it is a member of its own and not a `sensitivity` |
| `interactive_config` (wizard steps) | none in version 1 | the card has no wizard. When one is needed this member is taken as it is, not reinvented |
| `dependencies`, `requirements`, `cli_dependencies` | none | a module is linked into the build; Cargo holds what it depends on |
| `exports`, `metadata`, `prohibited_sensors`, `prohibited_capabilities`, `platform_requirements` | none | no module here needs one yet |
| none | `routes`, `requests`, `hosts`, `rows`, `files` | the agent's manifest does not say what an adapter opens, reaches, writes or keeps |

## 5. The interface

Today (`src/adapter.rs`):

```rust
pub struct AdapterContext { pub engine: Arc<Engine>, pub key_id: String, pub cfg: ServerConfig }

#[async_trait::async_trait]
pub trait Adapter: Send + Sync {
    fn adapter_config(&self) -> AdapterConfig;            // {adapter_type, enabled}
    fn status(&self) -> AdapterStatus;                    // {adapter_id, running}
    fn routers(&self, ctx: &AdapterContext) -> Vec<axum::Router>;
    fn brain_upstream(&self) -> Option<String>;           // the AI assistant only
    fn proxy_prefixes(&self) -> Vec<String>;              // the AI assistant only
    async fn start(&self, ctx: &AdapterContext) -> anyhow::Result<()>;
    async fn run_lifecycle(&self, ctx: &AdapterContext, shutdown: watch::Receiver<bool>) -> anyhow::Result<()>;
    async fn stop(&self) -> anyhow::Result<()>;
}
```

Proposed, beside it. The method names a module already implements are kept, so Status
and Study change little:

```rust
#[async_trait::async_trait]
pub trait Module: Send + Sync {
    /// The bytes of the crate's `ciris-module.json`.
    fn manifest(&self) -> &'static str;
    /// Routers for the paths the manifest's `routes` names. A path it does not name never arrives.
    fn routers(&self, ctx: &ModuleContext) -> Vec<axum::Router> { Vec::new() }
    /// One handler for each kind the manifest's `requests` names.
    fn requests(&self, ctx: &ModuleContext) -> Vec<(u32, Arc<dyn RequestHandler>)> { Vec::new() }
    /// Called when the owner's switch is on. `Err` is this module's state, never the node's.
    async fn start(&self, ctx: &ModuleContext) -> Result<(), Refused> { Ok(()) }
    /// Runs until `shutdown`. The channel is this module's own.
    async fn run_lifecycle(&self, ctx: &ModuleContext, shutdown: watch::Receiver<bool>) -> anyhow::Result<()> { Ok(()) }
    async fn stop(&self) -> anyhow::Result<()> { Ok(()) }
}

#[derive(Clone)]
pub struct ModuleContext {
    pub engine: Arc<Engine>,   // rows: read through `ask::*`, written through `ask::produce::*`, as the node's own are
    pub key_id: String,
    pub cfg: ServerConfig,
    pub home: PathBuf,         // <home>/modules/<name>/, mode 0700: the only place the module keeps a file
    pub settings: Settings,    // its own settings, read live from the `<name>.` config rows
    pub secrets: Secrets,      // its own named secrets
    pub http: HttpDoor,        // a client that refuses a host the manifest does not name
}

/// Why a module is not running, by id.
pub struct Refused { pub reason_id: &'static str, pub needs: Vec<Need> }
```

What changes for a module, and why:

| Change | Why |
|---|---|
| `manifest()` is required, with no default | a module with no manifest cannot be listed, so it is not loaded. An old adapter stops compiling at its next re-pin, which is the safe way to find out |
| `adapter_config()` and `status()` go | the id is the manifest's name; whether it is on is the owner's row, not the module's own word (Study answers `enabled: true` always, `rust/node/module/src/lib.rs:216-220`); the state is the set's (§6) |
| `requests()` is new | a module reaches the mesh through the set, so nothing registers a handler behind its back. The gateway's block in `mesh_runtime.rs` goes |
| `start` answers `Refused`, with an id and what it needs | `AdapterStatus` is `{adapter_id, running}`: Study's refusals show only in a report file and the log |
| the context gains `home`, `settings`, `secrets`, `http` | each is a door the manifest states, so the manifest can be held to it |
| `brain_upstream` and `proxy_prefixes` stay on `Adapter` | they are the AI assistant's fold, which is not a module (§12, 8) |

**What this does not make true.** A module is Rust linked into the node. It can open
a socket or a file without asking. The doors make the manifest checkable (the set
mounts only what is named, the HTTP door calls only what is named, the conformance
test watches the rest); they are not a sandbox. In lane 1 the build's attestation,
not the manifest, is why the code is trusted.

**One pin.** A module depends on `ciris-server` and reaches persist, verify and edge
types only through its re-exports. `pub use ciris_persist` exists
(`src/lib.rs:561`); `ciris_verify_core` and the edge request types are to be added
(CIRISServer#1105 asks for the first).

### 5.1 Composition

```rust
pub async fn serve_with_modules(cfg: ServerConfig, modules: Vec<Arc<dyn Module>>) -> Result<()>;
pub fn stock_modules() -> Vec<Arc<dyn Module>>;     // the modules that live in this crate
```

`ciris-server`'s own `main` serves `stock_modules()`. A module in another repo keeps
a `main` of its own, as now, and serves the stock set plus itself. A deployment that
wants two such modules on one node has a `main` that names both.

Every arrangement shares one cost: because persist's types cross the boundary, every
module is rebuilt against each server release. Moving the trait into a small crate of
its own would not remove that, so it is not proposed (§12, 7).

## 6. The set

The set is the one place that knows the modules. It replaces the single adapter in
`compose.rs` and the handler block in `mesh_runtime.rs`.

**At start, for every module in the build**, in the order given:

1. Read its manifest. Refused: `modules.manifest_refused`, with the member's name.
2. Check its name against the node's own setting namespaces and the modules before
   it: `modules.name_taken`.
3. Check each route against the node's own route table (`routes.tsv`, which the
   build already generates and checks against a booted node) and against the
   modules before it: `modules.route_taken`. The same for request kinds:
   `modules.request_kind_taken`.

A module refused here is listed as `rejected`, with its reason, and never runs,
whatever its switch says. A released build should have none: the conformance test
(§8) runs the same three steps.

**Routes are dispatched, not merged.** The node's own router answers first. A path it
does not serve goes to the module whose manifest names it, then to the AI assistant's
fold if there is one, then 404. So a module can never shadow a route of the node, a
path a manifest does not name never reaches a module, and a collision is a refusal by
name at start and never a panic. Before the module sees a request the set applies the
module's switch, then the route's `who`, with the node's own guards:
`auth::loopback::require_loopback` for `loopback`, and the owner gate for `owner`.
Neither guard is made public, which answers CIRISServer#1105's first ask and the
complaint in CIRISStatus's source (§9.2, 2).

**The switch is the owner's row.** `modules.<name>` is a boolean `config:{scope}`
row at `self`, written by the node on the owner's session through
`graph_config::set_config`, exactly as `transport.port_mapping` is
(`src/self_network.rs`). Every module is off until that row says on, on every kind of
install. Port mapping is "on by default on server installs" by the owner's ruling of
2026-12-23; nothing here proposes a default of on for any module, and one would be a
ruling of its own. A headless node's operator has the command that exists already:
`ciris-server config set modules.notify true` (`src/compose.rs`, `run_config_set`).

**A module's state**, as the set reports it:

| State | Means |
|---|---|
| `off` | the switch is off, or was never set |
| `waiting` | the switch is on and a required setting or secret is missing, or `start` named what it needs. `needs` lists each: `setting:<name>`, `secret:<name>` |
| `starting` | `start` has not answered yet |
| `running` | `start` answered `Ok` and the loop, if any, runs |
| `failed` | the switch is on, and `start` refused for a cause that is not a missing need, or the loop ended with an error. `reason_id` says which |
| `rejected` | the set did not accept the module when the node started (steps 1 to 3). `reason_id` says why. It cannot run in this build, and its switch can still be turned off |

A waiting module is looked at again when one of its settings changes, every 30 s
while it waits (a secret is a file, and nothing announces a file), and when the node
starts.

**While a module is not `running`,** each of its routes answers
`404 {error, reason_id: "modules.off"}` and each of its request kinds answers
`Refused("modules.off")`. So "this build has the module and it is off" is an answer
with an id, and a bare 404 keeps its one meaning: this build has no such route.

**Turning a module off** signals its own shutdown channel, calls `stop`, and leaves
its files, settings and secrets where they are. No other module and nothing of the
node stops. A module's failure is that module's state: the node starts and runs
whatever its modules do (Study's `start` already promises this for itself,
`rust/node/module/src/lib.rs`).

## 7. The node's routes for it

Both are the node's own and owner-only; a delegate may not write config (as for the
port-mapping switch).

| Route | Answers |
|---|---|
| `GET /v1/modules` | `{modules: [{name, version, manifest_sha256, held_by, enabled, state, reason_id?, needs, secrets: {<name>: held\|missing}, manifest}]}`. `held_by` is `build`; `admission` is reserved for lane 2. `manifest` is the whole manifest, so the owner's screen shows what was built |
| `PUT /v1/modules/{name}` `{"enabled": true\|false}` | stores `modules.<name>`, starts or stops the module in the running node, and answers that module's entry |

The body and the member are `enabled`, as the port-mapping switch's are
(`src/self_network.rs`, `SetBody`), so one kind of switch has one shape.

Refusals. Three are the ones the port-mapping switch gives today, with their ids and
sentences as they are: the owner gate's (`auth.owner_gate.*`, 401, 403 or 503),
`config.bad_request` (400) and `config.write_failed` (503). The delegation gate's 403
is today's too, and carries its id in `error`, not `reason_id`
(`delegation_denied`, `src/auth/gate.rs`, `deny_response`). One is new:
`modules.unknown` (404: this build has no module of that name). Every new id, the
state reasons of §6 among them, needs its entry for
`tools/check_server_localization.py`.

**No secret crosses a route in version 1.** A secret is a file the operator places
under `<home>/modules/<name>/secrets/`, mode 0600. The list says only whether each is
held. Whether an owner can hand one over from the app is §12, 4.

**The module list is not public.** Every config row is written at `self`
(`CONFIG_COHORT_SCOPE`, `src/graph_config.rs`, CIRISServer#324), which is not
replicated and not advertised. CC 3.1.9 calls `config:{scope}` "A node's declared
operating configuration, published as an auditable record rather than inferred from
behaviour"; for a canonical that record reaches nobody but its owner today. Whether
what a canonical runs should be readable by the federation is §12, 5.

## 8. Tests

A module declares nothing about tests in its manifest. The three layers already
exist, and each takes the manifest as its input.

**1. Conformance, in the module's own repo** (`cargo test`). One helper in
`ciris-server`, `module::conformance(module)`, which any module calls. It runs the
set's three start checks, then drives the module with a hand-built context:

| It checks | How |
|---|---|
| the manifest parses and every door is stated | the reader |
| no route or request kind is the node's or another stock module's | the set's own checks |
| `routers()` answers only under the named paths | tower `oneshot` on a path the manifest names and on one it does not |
| `requests()` returns exactly the named kinds | compare |
| it calls only the named hosts | an `HttpDoor` that records and answers nothing |
| it keeps files only under its home | list the temp home and everything beside it, before and after |

CIRISStudy's gate step N10 already drives its adapter this way
(`rust/node/gate/src/main.rs`, a hand-built `AdapterContext` and `oneshot`); this
makes it one function for all modules. A check added here is shown to fail on a
planted break before it is believed.

**2. One harness scenario for every module**, in CIRISHarness
(`src/ciris_harness/server/ext/modules_scenarios.py`; while unreleased, a local
folder run with `--scenarios DIR`, as `CLAUDE.md` says). It reads what
`GET /v1/modules` lists and holds every module to the same contract, so a new module
needs no new stage. Its steps, in the harness's own step language:

| Step | Proves | Fails as |
|---|---|---|
| `modules:listed` | a node lists what its build carries | `modules:listed_NOT` |
| `modules:owner_only` | nobody but the owner is told | `modules:owner_only_NOT` |
| `modules:unknown` | an unknown name is refused by name | `modules:unknown_NOT` |
| `modules:<name>:off` | off until its owner turns it on, and every route it names says `modules.off` | `modules:<name>:off_NOT` |
| `modules:<name>:on` | turned on, it runs or says what it waits for | `modules:<name>:on_NOT` |
| `modules:<name>:restart` | the switch is a row, so it holds across a restart | `modules:<name>:restart_NOT` |
| `modules:<name>:off_again` | turned off without stopping the node (`same_process`) | `modules:<name>:off_again_NOT` |
| | a build carries no module its own node rejects | `modules:<name>:rejected` |

The scenario is `("pair", ["boot", "claim", "modules"])`: an existing topology and two
existing stages. It turns modules on the way an owner does, so a node has no start
flag for this and a topology gains no `modules:` key. It sends no mesh request (the
harness has no call for one), so a module's request kinds are held by its conformance
test, and it does not try a delegate's session.

The file is Appendix A. **It has not been run on a node**, because no node has the
routes. It was loaded by CIRISHarness v0.14.4's own loader (`load_scenarios_from`)
and run with the harness's own `Steps` and `Ctx` against a stand-in written from §6
and §7: 11 steps and no failure on a stand-in that keeps the contract, and each of
nine planted breaks caught by the step above that names it. That shows the stage
reads the contract as written; a stand-in that plays the other side proves nothing
about a server. The first such run found a fault in the stage itself (it waited 60 s
for a module that was off to change), which is mended.

**3. The card's cases.** CSD-151's reads and writes give its cases
(`check_csd5.py --cases`) once its screen is built; a client test claims one with a
`csd-case:` marker. Until then the card is a whole-card draft and has none.

A module's own behaviour (that a wake reaches a phone, that a Study record is
served) is the module's own scenarios, in its own repo's `ciris-harness.json` and run
specs. `--binary` already takes any executable with the server's flags.

## 9. The candidates

Each manifest was filled in from source. Where a module does not fit, the row says
whether the module or the standard should move.

| | Routes in | Hosts out | Rows | Files | Secrets | Loop | Fits |
|---|---|---|---|---|---|---|---|
| **notify** (the push gateway) | none; one request kind | Apple, Google | none | the token registry | two | no | yes, after §9.1 |
| **integrity** (in the tree now) | six under `/v1/integrity` | Google | none | the attested iOS keys | one | no | yes (§9.1) |
| **status** | thirteen under no one prefix, and one more with diagnostics on | many | writes `observation:reachability` | `status.db` | not read for this | yes | yes, after §9.2 |
| **study** | `/study/v1` | none | four `study:*` families | `<home>/study/` | none | yes | yes; the cleanest (§9.3) |
| **depot** | a package index and downloads | none | reads build rows | the files it serves | none | no | the function yes; the separate program goes (§9.4) |
| **proxy** | `/v1/chat/completions`, search | LLM and search providers | credits | none | many | no | the shape yes, the code no (§9.5) |

### 9.1 notify

The gateway on `feat/push-to-wake-gateway` (`src/wake.rs`, 10 unit tests pass, never
run against Apple or Google) becomes the module whose manifest is §4. Applying the
standard to it finds three faults in what was written:

1. **It calls a host its manifest could not name.** The Google token request goes to
   the `token_uri` inside the service-account file (`src/wake.rs:528-533`, `:618`).
   A file decides where a signed token request is sent. Under the manifest it goes to
   `oauth2.googleapis.com`, and a file that names another host is refused.
2. **Its settings are environment variables** (`CIRIS_WAKE_APNS_KEY_ID`,
   `_TEAM_ID`, `_TOPIC`, and two file paths). They become three `notify.*` settings
   and two secrets.
3. **Its file is in the node's data directory** (`wake_registry.json`). It moves
   under the module's home.

The environment switch in `mesh_runtime.rs` is not merged in any form. Until the set
exists the gateway is not wired, which costs nothing: there are no keys yet.

**integrity** is the same shape and is in every node today
(`src/registry_integrity.rs`): six routes under `/v1/integrity`, calls to Google
(`oauth2.googleapis.com`, `playintegrity.googleapis.com`; Apple's root certificate is
in the binary, so no Apple host), one file (`app_attest_keys.sqlite`), and five
environment variables, one of which holds the Google service account itself. As a
module that is four settings and one secret. One hazard is particular to it: released
CIRISVerify builds call these routes on the hosts that serve them now, and "without
them an Android or iOS device drops from attestation level 2 to 1" (the file's own
header). On those hosts the switch must be on from the first start of the release
that makes it a module, so the operator sets `modules.integrity` with the upgrade.

Not part of notify: a phone registering its token and a sender asking for a
wake. Those are mesh protocol (§2), and whether a phone registers at all stays its
owner's setting (CIRISAgent#1495). The fault recorded on CIRISServer#1106 stands
whatever the packaging: any node may make a registered phone buzz.

### 9.2 status

CIRISStatus is the first adapter and the furthest behind: it pins `ciris-server`
v0.5.206 (`Cargo.toml:315`). Its settings are already signed `config:*` rows under
`status.`, read live, with no environment variable: the standard takes that from it.
Three things stand between it and a manifest:

1. **Its thirteen routes do not sit under one prefix**: `/`, `/v1/status`,
   `/api/status`, `/api/v1/status` and five under it (two of them event streams, one
   a WebSocket), `/api/v1/history`, `/api/v1/scoring` and `/api/v1/scoring/live`,
   and `/api/v1/ci`. The manifest can name each one, and the set refuses any the
   node already serves. Whether the public paths may move under `/status/` is
   CIRISStatus's call, since existing readers use them.
2. **A fourteenth route is one more switch of the kind §1 lists.**
   `/api/v1/debug/memory` is mounted only where the node runs with diagnostics on
   (CIRISStatus#73), and the source says why that is not enough: an adapter cannot
   limit a route to callers on the same machine, because "the guard is not exported
   and the read-API listener does not hand us `ConnectInfo`" (`src/adapter.rs`). So
   with diagnostics on, the allocator report answers whoever reaches the port. In a
   manifest the route is named with `who: loopback`, and the set applies the guard.
   The standard gained that value from this route.
3. **Whether it compiles against 0.7.x was not checked.** The port from 0.5 crosses
   the persist 62 change in how rows are written (`CLAUDE.md`, "Writing rows on
   persist 62").

### 9.3 study

CIRISStudy's module (`rust/node/module`, pinned to v0.7.7) fits with the least
change: one prefix, read-only public routes, no host, no secret, and a loop that
honours shutdown. What the standard changes:

1. **Its configuration is a file read once at start** (`<home>/study/stores.json`),
   and "whoever can write it, or a named store, can have the node sign study rows"
   (`design/briefs/NODE.md` §3, choice 7). As settings, the authority to sign becomes
   the owner's signed row. That is a change of who decides, so it is the research
   lead's to accept, not a formatting matter.
2. **It reads folders the operator names, which may be outside the node's home.** The
   manifest's `files` covers the module's home only. A folder named in a setting is
   shown to the owner as that setting's value.
3. **Its four families (`study:statement`, `study:comparison`, `study:link`,
   `study:use`) are in neither the client's pinned registry nor persist 63.4.2's.**
   The set does not refuse a family it does not know (persist's door decides), and
   the owner's screen shows the names as written. Registering them is CIRISStudy's and
   CIRISConstitution's.
4. Both asks of CIRISServer#1105 are met by §5 and §6: an owner-only route by
   declaring `who: owner`, and one pin by the re-exports.

### 9.4 depot

CIRISDepot is a specification with no code (`SPEC.md`, draft 0.2). It describes a
separate program: "a thin, stateless, read-only shim" at the web edge, which fetches
over HTTP from a canonical and serves a file only if its signature chains to a root
compiled into the shim.

**Its function is a module. The separate program is not needed.**

The specification's trust model is the node's own. Nothing trusts a host: "A seized
canonical yields denial or staleness — never a forged blessing" (§4), and a
canonical's key is no authority on what a build is (§3.2 refuses `is_trust_root`
because it "makes every canonical server an artifact-signing authority"). The owner,
2026-12-23: "it does not trust the canonical, it trusts the record and kernel." That
holds for whatever process reads the record through the Kernel, a module inside a
canonical as much as a shim in front of one. Being linked into a node takes nothing
from it. (The first draft of this section answered no. It read "untrusted carrier"
as a reason to keep the check out of the canonical's process, which it is not.)

Why the specification made a separate program has nothing to do with trust:

* **It was to run where a node cannot.** "Cloudflare Workers cannot speak Reticulum"
  (§5.3).
* **It has no identity on the mesh** ("Depot has no subject. No fed-ID, no
  owner-binding, no rows about it", §5.2), so it must fetch what it needs from a
  node. Two of its three blockers are that fetch: CIRISPersist#662 ("remote form of
  `is_load_bearing`, evaluated for a caller-supplied root policy") and CIRISEdge#469
  (its carriage). Its open item on compiling `ciris-server` thin, or for wasm32
  (§2.1), has the same cause.
* **It predates the build registry.** It is written against persist 30, and the
  reads it names (`is_infra_attest_effective`, `canonical_seed.json`) are that
  era's. On persist 63 its question, whether a pipeline's key holds `infra:attest`,
  is a grant (`src/ceremony_pipeline.rs`), every node serves the registry (0.7.0),
  and every serve node holds every build's blob (0.7.7, `src/registry_blobs.rs`).

A node needs none of that. It holds the rows, it reads the verdict on them the way
its own registry routes do (`src/registry_builds.rs`: "Verify's verdict", through
persist), and it is a seat the record names, where the record says nothing about a
shim. The specification's first requirement, "Build on ciris-server; do not
re-implement it" (§2), is met by being in it.

**The module:** a package index and downloads (`who: anyone`), no host out, no
secret, no row written, no loop. A file is served only while the row that names its
digest stands. Of the candidates it has the fewest doors.

**What is not established:**

1. **Where the installable files are.** The registry holds what a build's files hash
   to: build manifests, file trees and approvals. No wheel or installer was found in
   it (`src/registry_builds.rs`, `src/registry_legacy.rs`), nor a row that names a
   wheel's digest. A package index needs both. That is the work, and it is not
   designed here.
2. **Which of the specification's freshness rules a node still needs** (the
   anti-rollback pin, §6.2; the staleness ceiling, §6.3). They are written for a
   shim that holds a snapshot. A node holds the record as it stands.
3. **Another root.** The specification lets a person run Depot against a root of
   their own (§3.3). A node is built on one root.
4. **The public site**, which the specification also has Depot serve (§1.1). Not
   looked at.

**What a module cannot give, and the shim could not either.** `pip` has no Kernel
and reads no record. It believes the program that answered its URL, whichever
program that is; the specification sets this aside for itself ("Out of scope: a
compromised Depot binary", §4). A caller has what the record and the Kernel give
only if the check runs on the machine that installs, which is the specification's
`depot-cli` profile. That is a client, not a module, and whether to build it is
§12, 12.

The specification's blockers were read only as it describes them. The issues
themselves were not opened.

### 9.5 proxy

CIRISProxy is Python: LiteLLM plus about 3,800 lines of its own (`server.py` and
`hooks/`: billing, sign-in, search, status, model audit), signed in by a Google token
and paid for through CIRISBilling. Its README calls it "temporary bridging
infrastructure" that "is designed to be retired", and names Veilid as what replaces
it. The node's mesh is Reticulum, so that plan predates the node.

* **As a door it is the same shape as notify:** a node holds a credential of the
  legacy internet (a provider's key; Apple's key), spends it for those who ask, and
  limits each asker. Its manifest would be a few routes in, the providers out, the
  provider keys as secrets, `net_send`.
* **As code it is not a Rust module, and should not be ported whole.** What a node
  would need is far less than LiteLLM: an OpenAI-shaped pass-through to the handful
  of providers in `litellm_config.yaml`, a credit check, and search. That is a new,
  small module, and it would let an agent ask over a mesh request, with its key as
  its identity, where today it needs HTTPS and a Google account.
* **Until that module exists, the Python service is not a module.** A node could
  forward a prefix to it, as it does for the AI assistant, but that is a forward to a
  separate program the operator runs, not code the node runs, and the manifest
  standard says nothing about it.
* **Two questions come before any of that**, and neither is technical: who pays for
  a request that arrives over the mesh, and whether a canonical should hold provider
  keys at all (§12, 9).

**What the pair shows.** Notify and proxy are one pattern: a request kind in, named
hosts out, a secret held, a limit per asker. `src/wake.rs` has its own limiter. When
a second module of this shape is written, the limiter moves into the interface, and
not before.

## 10. What a phone needs, which version 1 does not have

A node on a phone pauses its loops when the host says the app went to the background
(`CLAUDE.md`, "The node on a phone"). A module's loop is its own task and would not
pause. No module here targets a phone, so version 1 says: a build for a phone carries
no module whose `background` is true. An interface with a pause comes with the first
module that needs one.

## 11. What was read

Read from source, not run: `ciris-server` at `next/0.7.8` (`7d7fee6`) and the branch
`feat/push-to-wake-gateway` (`617c4cd`); CIRISStudy `6a705c29`; CIRISStatus v0.3.76;
CIRISDepot `README.md` and `SPEC.md` draft 0.2; CIRISProxy `23204b8`; CIRISAgent
`32756ce`; CIRISHarness v0.14.4 (`882e450`); persist 63.4.2 and edge 47.7.0 as
Cargo fetched them; CIRISConstitution at `6fb9daef`.

Nothing proposed here is built. No manifest here has been read by a reader, because
there is none. Two things were run: the card's draft, by the client's own walker
(`check_csd5_drafts.py`: 817 states, and eight planted breaks each caught), and the
harness stage, against a stand-in (§8). The evaluations of §9 are from each
repository's source and its own documents; CIRISStatus and CIRISStudy were not
compiled, and CIRISStatus was read least.

## 12. Open, and who decides

1. **Lane 1 only, for now** (§3). **Decides: the owner.** It rules out modules from
   outside the project until a lane 2 exists.
2. **Which modules the released `ciris-server` carries.** Proposed: those that live
   in this repo (notify, integrity). Status and Study keep a `main` of their own
   until someone needs both on one node. **Decides: the owner.**
3. **Whether CIRISStatus's public paths may move** (§9.2), and **whether CIRISStudy's
   authority to sign may become a row** (§9.3). **Decide: their leads.**
4. **Handing a secret over from the app.** Version 1 has none; the agent's
   `interactive_config` is the model. **Decides: the owner**, with the client lead.
5. **Whether what a canonical runs is a public record** (§7). A `config:{scope}` row
   at `self` is not one. **Decides: the owner; CIRISConstitution if it needs a row.**
6. **What each of the seven capability words covers** (§4), and whether making a
   phone sound is `net_send` or `actuate`. **Decides: CIRISConstitution.**
7. **Whether the trait moves to a crate of its own.** Not proposed. **Decides: the
   server lead**, when a second repository's module makes the release order hurt.
8. **Whether the AI assistant's fold becomes a module too.** It is the one remaining
   thing loaded its own way. Not proposed here: it is proxied, not linked, and a node
   has at most one. **Decides: the owner.**
9. **Proxy** (§9.5): who pays for a request over the mesh, and whether a canonical
   holds provider keys. **Decides: the owner.**
10. **Whether a halted node's modules stop sending and signing** as an admitted
    unit's effects do (CC 2.7.11, "The halt reaches every unit", which speaks of
    admitted units). The doors make it one check. **Decides: CIRISConstitution.**
11. **Who allocates request kinds.** This crate's are constants (`SEAT_KIND`,
    `0x0A02`, in `src/add_device.rs`; `0x0A03` on the gateway branch) and nothing
    lists them. **Decides: CIRISEdge.**
12. **Depot** (§9.4): whether CIRISDepot's separate program is retired for a
    module; where the installable files are held and which row names each one's
    digest; and whether a checking client is built for a caller that has no Kernel.
    **Decides: the owner.**

## 13. Order of work

1. The owner rules on §12, 1 and 2.
2. `ciris-server`: the manifest reader, `Module`, the set, the two routes and their
   refusal ids, `module::conformance`. The route table and the localization guard
   are regenerated and compared, as for any route.
3. notify, as the first module, with §9.1's three faults mended; then integrity,
   which removes `router_if_configured`, with its switch set on the hosts that serve
   it today (§9.1).
4. CIRISHarness: the `modules` scenario.
5. CIRISClient: CSD-151's screen, then its fences become the gated ones.
6. CIRISStudy and CIRISStatus re-pin and add their manifests, each when its lead
   takes §12, 3.

## Appendix A. The harness scenario

`modules_scenarios.py`, as described in §8. Written for CIRISHarness v0.14.4; run
against a stand-in only.

```python
"""Every module a build carries keeps one contract (CIRISServer FSD/SERVER_MODULES.md section 6).

`modules` reads what `GET /v1/modules` lists and, for each module: it is off until its owner turns it on, and
says so by name on every route it declares; turned on, it runs or names what it waits for; it is still on after
a restart, because the switch is a row; turned off, it stops and the node does not.

It turns modules on the way an owner does, so a node needs no start flag for it and a new module needs no new
stage. It does not test what a module is for, and it does not send a mesh request: a module's request kinds
are held by its conformance test.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

from ciris_harness.server.mesh import MeshError, Node
from ciris_harness.server.scenarios import Ctx

PATTERNS = r"modules?[.:]|module set"


def _entry(n: Node, name: str) -> Dict[str, Any]:
    st, body = n.api("GET", "/v1/modules")
    mods = body.get("modules", []) if st == 200 and isinstance(body, dict) else []
    return next((m for m in mods if m.get("name") == name), {"state": f"status {st}"})


def _settled(n: Node, name: str, secs: int = 60) -> Dict[str, Any]:
    """The module's entry once it is no longer `starting`, the one state that passes by itself."""
    t0 = time.monotonic()
    while True:
        m = _entry(n, name)
        if m.get("state") != "starting" or time.monotonic() - t0 > secs:
            return m
        time.sleep(2)


def _not_off(n: Node, m: Dict[str, Any]) -> List[str]:
    """The routes the manifest names that do NOT answer 404 `modules.off`."""
    wrong = []
    for r in (m.get("manifest") or {}).get("routes", []):
        st, body = n.api(r["methods"][0], r["path"])
        if st != 404 or not isinstance(body, dict) or body.get("reason_id") != "modules.off":
            wrong.append(f"{r['methods'][0]} {r['path']} answered {st}")
    return wrong


def stage_modules(ctx: Ctx) -> None:
    a = next((p for p in ctx.mesh.people if p.token), None)
    if a is None:
        raise MeshError("modules follows a claim")
    st, body = a.api("GET", "/v1/modules")
    mods = body.get("modules") if st == 200 and isinstance(body, dict) else None
    ctx.step("modules:listed", proves="a node lists what its build carries", status=st,
             names=[m.get("name") for m in mods or []])
    if mods is None:
        ctx.step.fail("modules:listed_NOT", "an owner must be able to list this node's modules", [a], PATTERNS)
        return
    st, said = a.api("GET", "/v1/modules", token=None)
    ctx.step("modules:owner_only", proves="nobody but the owner is told", status=st, answer=str(said)[:160])
    if st == 200:
        ctx.step.fail("modules:owner_only_NOT", "the list must be refused without the owner's session", [a], PATTERNS)
    st, said = a.api("PUT", "/v1/modules/no_such_module", {"enabled": True})
    ctx.step("modules:unknown", proves="an unknown name is refused by name", status=st, answer=str(said)[:160])
    if st != 404 or not isinstance(said, dict) or said.get("reason_id") != "modules.unknown":
        ctx.step.fail("modules:unknown_NOT", "a module this build does not carry must be refused as "
                      "modules.unknown", [a], PATTERNS)
    for m in mods:
        name = m["name"]
        if m.get("state") == "rejected":
            ctx.step.fail(f"modules:{name}:rejected", "a build must carry no module its own node rejects",
                          [a], PATTERNS, reason=m.get("reason_id"))
            continue
        wrong = _not_off(a, m)
        ctx.step(f"modules:{name}:off", proves="off until its owner turns it on", state=m.get("state"),
                 enabled=m.get("enabled"), routes=len(m["manifest"]["routes"]))
        if m.get("enabled") or m.get("state") != "off" or wrong:
            ctx.step.fail(f"modules:{name}:off_NOT", "a module nobody turned on must be off, and say so on every "
                          "route it names", [a], PATTERNS, wrong=wrong)
        st_on, _ = a.api("PUT", f"/v1/modules/{name}", {"enabled": True})
        now = _settled(a, name)
        ctx.step(f"modules:{name}:on", proves="turned on, it runs or says what it waits for", status=st_on,
                 state=now.get("state"), needs=now.get("needs"), reason=now.get("reason_id"))
        if st_on != 200 or now.get("state") not in ("running", "waiting") \
                or (now.get("state") == "waiting" and not now.get("needs")):
            ctx.step.fail(f"modules:{name}:on_NOT", "a module its owner turned on must run, or name what it "
                          "waits for", [a], PATTERNS)
        code = a.stop()
        secs = a.start(health_timeout=ctx.args.ready_wait)
        if a.api("GET", "/v1/auth/me")[0] != 200:
            a.login()
        again = _settled(a, name)
        ctx.step(f"modules:{name}:restart", proves="the switch is a row, so it holds across a restart",
                 exit_code=code, health_secs=secs, state=again.get("state"))
        if not again.get("enabled") or again.get("state") != now.get("state"):
            ctx.step.fail(f"modules:{name}:restart_NOT", "a module that was on must be on after a restart",
                          [a], PATTERNS)
        pid = a.proc.pid
        st_off, _ = a.api("PUT", f"/v1/modules/{name}", {"enabled": False})
        gone = _entry(a, name)
        wrong = _not_off(a, gone)
        ctx.step(f"modules:{name}:off_again", proves="turned off without stopping the node", status=st_off,
                 state=gone.get("state"), same_process=a.proc.pid == pid)
        if st_off != 200 or gone.get("state") != "off" or wrong or a.proc.pid != pid:
            ctx.step.fail(f"modules:{name}:off_again_NOT", "turning a module off must stop it and nothing else",
                          [a], PATTERNS, wrong=wrong)


STAGES = {"modules": stage_modules}
SCENARIOS: Dict[str, Tuple[str, List[str]]] = {"modules": ("pair", ["boot", "claim", "modules"])}
PLANS = {"modules": "every module the build carries: off, on by its owner, on across a restart, off again"}
```
