# CIRISAgent Adoption Notes — `agent = fabric node + brain`

> **Thesis.** CIRISAgent stops being a self-contained Python monolith and becomes
> *exactly* **the `ciris-server` abi3 wheel (the Rust fabric node) + the agent
> "brain" (LLM cognition) mounted on the Adapter seam, and nothing else.** The
> fabric node already owns the entire substrate + everything that is not LLM
> cognition. This doc is the file-level migration map proving that out.
>
> **Scope of this doc.** Analysis only. Written from an isolated CIRISServer
> worktree (branch at the foot of this file). It does **not** modify any
> CIRISAgent file; the deletion map is the *plan*, executed in the agent repo by
> the agent team against the release-gate `stage7`/`stage8` (agent-adoption →
> cut 0.6).
>
> **Repos compared**
> - `/home/emoore/CIRISServer` — the Rust fabric node (`src/`, ~20.5k LOC of
>   Rust) + the vendored KMP UI under `client/`. Ships as the `ciris-server`
>   binary **and** a PyO3 abi3 wheel (`pip install ciris-server`,
>   `from ciris_server import …`). Pins persist `v10.0.0` / edge `v7.0.0` /
>   verify-family `v7.2.0` (see `Cargo.toml` lines 126-141).
> - `/home/emoore/CIRISAgent` — the Python agent. `ciris_engine/logic/` is
>   **~182,000 LOC** of Python today; `main.py` (944 LOC) is the entrypoint.

---

## 1. Rust-now-covers inventory (`CIRISServer/src/`)

What the fabric node provides today, with the `src/` location and the CIRISAgent
Python it displaces. Substrate crates (persist/edge/verify/lens-core) are consumed
as the same wheel; everything below is ciris-server's *own* Rust on top.

| Fabric capability | CIRISServer Rust (`src/…`) | Wheel / endpoint surface | Displaces (CIRISAgent Python) |
|---|---|---|---|
| **Composition root / boot** | `compose.rs` (1384), `lib.rs` (543) `serve`/`serve_with_adapter`, `main.rs` (339) | `from ciris_server import main`; `ciris-server` console-script (`py_main`, `lib.rs:377`) | `main.py` boot, `logic/runtime/` (11,570) — service construction, lifecycle |
| **Graph / storage / migrations** | substrate: `ciris_persist::Engine` (re-hosted, `lib.rs:446` `register_persist`) | `from ciris_server import Engine, NotFound` (top-level alias, `lib.rs:530`); `ciris_server.persist` submodule | `logic/persistence/` (8,445) — db/core.py sqlite, models/, stores |
| **Transport / replication / Reticulum-RNS** | substrate: `ciris_edge::Edge` (re-hosted, `lib.rs:476` `register_edge`); `replication_reconcile.rs` (172), `peer.rs` (340) | `ciris_server.edge` submodule; `/v1/federation/peers` (`federation_peers.rs`) | `logic/runtime/edge_runtime.py`, `logic/adapters/edge_communication/`, RNS/Reticulum bridges |
| **Attestation / crypto / fedcode / NodeCode / audit hash-chain** | substrate: `ciris_verify_core`; `nodecode.rs` (701), `federation_nodecode.rs` (124), `auth/attestation.rs` (153) | `/v1/federation/node-code`, `/v1/auth/attestation` | `services/infrastructure/authentication/attestation/tree_verify.py`, `logic/audit/` (1,344) chain_bridge.py |
| **Federation peering + identity** | `federation_admin.rs` (292), `federation_peers.rs` (191), `identity.rs` (909) | `/v1/federation/peering`, `/v1/federation/peers*`, `/v1/federation/identity`, `/v1/self/identity` | `logic/adapters/api/routes/federation/` (1,027), `ciris_adapters/cirisnode/` |
| **Config-as-CEG (ZERO env vars)** | `config.rs` (321), `graph_config.rs` (455), `config_api.rs` (239), `config_reconcile.rs` (388) | `/v1/config/{key}` (owner-gated), `/v1/setup/config` | `logic/config/` (794) env_utils.py, `os.environ`/`getenv` reads everywhere; `routes/setup/config.py` |
| **Auth subsystem (absorbed from agent — single authority)** | `auth/` dir (~6.7k LOC): `session.rs` (630), `roles.rs` (523), `oauth.rs` (1054), `api_keys.rs` (313), `ownership.rs` (1012), `store.rs`, `gate.rs`, `verify.rs`, `consent.rs`, `bootstrap.rs` (1152), `self_login.rs`, `erasure.rs` | `/v1/auth/login,logout,me,refresh`, `/v1/auth/native/google,apple`, `/v1/auth/consent`, `/v1/auth/erasure` | `logic/services/infrastructure/authentication/` (subset of 6,865), `routes/auth.py`, `services/governance/` WiseAuthority/consent (9,194 partial) |
| **WaCert + ownership / owner-binding** | `auth/ownership.rs` (1012), `auth/bootstrap.rs` (1152), `auth/roles.rs` | `/v1/setup/root`, `/v1/setup/owned-nodes`, `/v1/self/upgrade-owner` | WiseAuthority cert tables (`cirislens_wa_cert` persist feature, `Cargo.toml:126`), `routes/setup/complete.py` |
| **Device-grant (on-behalf-of, RFC-8628)** | `auth/device_grant.rs` (1198), `auth/device_auth.rs` (414) | `/v1/auth/device/{code,delegate,claim,approve,deny,token,grants,revoke}` | agent device-auth in `routes/setup/device_auth.py` |
| **NodeCode claim + first-run root claim** | `claim_remote.rs` (636), `nodecode.rs` (701), `auth/bootstrap.rs`, `main.rs` `run_claim` | `/v1/setup/claim-remote`, `/v1/setup/status`, `ciris-server claim` CLI | `logic/setup/` (802) wizard claim, `routes/setup/` claim paths |
| **Self-occurrence enrollment (multi-device self)** | `auth/occurrence.rs` (504) | `/v1/self/occurrence`, `/v1/self/occurrences`, `/v1/self/occurrence/revoke` | *new — no agent equivalent* |
| **Accord kill-switch (HUMANITY_ACCORD)** | `accord.rs` (1714), `accord_halt.rs` (126), `accord_custody.rs` (205), `accord_provision.rs` (1169), `accord_reactivate.rs` (256), `accord_pki/`, `quorum.rs` (137), `family.rs` (161) | `/v1/accord/holder`, `/v1/accord-holders`, `/v1/accord/message`, `/v1/accord/family*`, `/v1/accord/genesis/*`, `/v1/accord/invocation*`, `/v1/accord/provision-holder`, `/v1/accord/yubikey-status`; `ciris-server accord reactivate` CLI | `logic/accord/` (1,480) — the Python accord execution/verification |
| **Holonomic / FountainSwarm + capacity scoring** | `holonomic.rs` (228), `scorer.rs` (292) | capacity `n_eff` / `sustained_coherence` CEG emit; `/v1/my-data/capacity` data | agent telemetry/scoring (`logic/telemetry/` 694 partial) |
| **consent:replication** | `auth/consent.rs` (155), `replication_reconcile.rs` (172) | `/v1/auth/consent`, `/v1/federation/peering` | `services/governance/consent/service.py` (~1,800) |
| **Secrets / keystore** | substrate: `ciris_keyring` (software + pqc-ml-dsa + pkcs11; `Cargo.toml:141`); custody in `identity.rs`, `accord_custody.rs` | `ciris-server identity create --backend {tpm,yubikey,software}` | `logic/secrets/` (1,992) keystore/encryption, `secrets.db` |
| **Node read-API + health (port 4243)** | `health.rs` (122), `memory_api.rs` (615), `import.rs`/`ingest_http.rs` | `/health`, `/v1/health`, `/v1/system/health`, `/v1/memory/*` | agent's own health route; memory read surface |
| **Safety / moderation / age-assurance** | `safety/` (moderation.rs, watchlist.rs, age.rs) | `/v1/safety/{moderation,watchlist,age-assurance}` | `routes/` safety (CIRISServer#20-origin) |
| **Adapter seam (mirror of `BaseAdapterProtocol`)** | `adapter.rs` (131) — `Adapter` trait + `AdapterContext` + `serve_with_adapter` | the mount point for the brain | the agent's own adapter-orchestration plumbing in `logic/runtime/` |

**The defining identity** (Cargo.toml line 9 / MISSION.md): *"the fabric node …
packaged without a reasoning brain. `agent = fabric node + brain`."* The Rust
tree is the "without a reasoning brain" half, complete.

---

## 2. CIRISAgent Python deletion map

Per subsystem: the disposition and the specific Rust/wheel symbol that replaces
it. LOC are `wc -l` over each dir's `*.py` (measured 2026-06-23).

### 2a. The big deletions (substrate + fabric, ~covered today)

| Python module/dir | LOC | Disposition | Replaced by |
|---|---|---|---|
| `logic/persistence/` (db/core.py sqlite, models/, stores) | 8,445 | **DELETE** | `from ciris_server import Engine, NotFound` (`lib.rs:446/530`); persist `v10.0.0` Engine. db/core.py already late-imports `ciris_persist.Engine` (core.py:931) — flip to `ciris_server`. |
| `logic/audit/` (chain_bridge.py hash-chain) | 1,344 | **DELETE** | verify hash-chain + persist attestation rows; `auth/attestation.rs`. chain_bridge.py already imports `ciris_persist.Engine`. |
| `logic/secrets/` (keystore, encryption, secret store) | 1,992 | **DELETE** | `ciris_keyring` (software/pqc-ml-dsa/pkcs11, `Cargo.toml:141`); custody via `identity.rs`. Retire `secrets.db`. |
| `logic/config/` (env_utils.py, db paths, bootstrap) | 794 | **DELETE** | config-as-CEG: `config.rs`/`graph_config.rs`/`config_reconcile.rs`, `/v1/config`. **Kills env-var handling.** |
| `logic/registries/` (service/status registry) | 1,298 | **DELETE/SHRINK** | The fabric composition root *is* the registry; only a thin brain-service registry remains (see KEEP). |
| `logic/accord/` (Python accord exec/verify) | 1,480 | **DELETE** | `accord.rs` (+ halt/custody/provision/reactivate); kill-switch is now substrate-enforced (disk halt latch + `exit 42`), never Python-trusted. |
| `services/governance/` (WiseAuthority, consent, delegation) | 9,194 | **MOSTLY DELETE** | `auth/ownership.rs`, `auth/consent.rs`, `auth/roles.rs`, `replication_reconcile.rs`. WA-cert table is the `cirislens_wa_cert` persist feature. |
| `services/infrastructure/` (authn, attestation, tree_verify, db-maint) | 6,865 | **MOSTLY DELETE** | `auth/` subsystem + `ciris_verify_core`. tree_verify.py already imports `ciris_verify`. |
| `services/graph/` (graph memory, TSDB, metrics) | 14,682 | **DELETE → thin client** | persist Engine graph DX + `memory_api.rs` `/v1/memory/*`. The graph *store* is substrate; the brain keeps only a typed read client. |
| `logic/runtime/` (boot, lifecycle, edge_runtime.py, service init) | 11,570 | **DELETE → thin wrapper** | `compose.rs::serve_with_adapter` + `adapter.rs`. edge_runtime.py → `ciris_server.edge`. Only a brain-mount shim survives. |
| `routes/federation/` | 1,027 | **DELETE** | `federation_admin.rs`/`federation_peers.rs`/`federation_nodecode.rs` (`/v1/federation/*`). |
| `routes/setup/` (claim/attestation/device_auth/complete/config) | 7,150 | **DELETE** | `auth/bootstrap.rs`, `claim_remote.rs`, `auth/device_grant.rs`, `graph_config.rs` (`/v1/setup/*`, `/v1/auth/device/*`). |
| `routes/system/` (auth/identity/data-mgmt subset) | 7,579 | **SPLIT** | identity/key/data-mgmt → fabric (`identity.rs`, `auth/erasure.rs`); LLM/adapter/runtime status → KEEP (brain). |
| `routes/auth.py`, `routes/consent.py`, `routes/audit.py` | (in api 49,089) | **DELETE** | `auth/session.rs`/`oauth.rs`/`api_keys.rs`, `auth/consent.rs`; audit = verify chain. |
| `ciris_adapters/cirisnode/` (fabric node bridge) | 2,248 | **DELETE** | the node *is* ciris-server now; bridge is redundant. |
| `ciris_adapters/ciris_verify/` (FFI bindings) | 7,717 | **DELETE/SHRINK** | verify is re-hosted in the one wheel; raw FFI bindings collapse to the wheel import. |
| `ciris_adapters/a2a/`, `external_data_sql/` | ~1,300 | **REVIEW** | a2a federation comms → edge; SQL connector is a brain tool — KEEP if used for cognition. |

**Headline deletion total:** the substrate + fabric rows above are roughly
**80,000–95,000 LOC** of Python that dies or collapses to a wheel import (the
monsters alone — `services/graph` 14.7k, `logic/runtime` 11.6k,
`services/governance` 9.2k, `persistence` 8.4k, `services/infrastructure` 6.9k,
`routes/setup` 7.2k, `routes/federation` 1.0k, `accord` 1.5k, `secrets` 2.0k,
`audit` 1.3k, `config` 0.8k, plus the `cirisnode`+`ciris_verify` adapters ~10k).

### 2b. The KEEP-list — the real brain (cognition, stays Python)

| Python module/dir | LOC | Disposition | Why |
|---|---|---|---|
| `logic/processors/` | 12,910 | **KEEP** | the agent's state machine / cognitive loop |
| `logic/dma/` | 6,649 | **KEEP** | Decision-Making Algorithms (LLM calls + prompt loading) |
| `logic/handlers/` | 2,344 | **KEEP** | action handlers (speak/memorize/tool/…) |
| `logic/conscience/` | 1,893 | **KEEP** | guardrails / action validation |
| `logic/context/` | 3,475 | **KEEP** | context assembly for prompts |
| `logic/formatters/` | 756 | **KEEP** | LLM output formatting |
| `logic/buses/llm_bus.py` | (in 6,436) | **KEEP** | LLM provider abstraction (faculties/wise_bus reviewed) |
| `services/runtime/llm_service/` | (in 5,724) | **KEEP** | LLM provider selection / token handling |
| `services/tool/`, `services/tools/` | 1,411 + 1,011 | **KEEP** | tool discovery + execution (cognition tooling) |
| `services/skill_import/` | 1,941 | **KEEP** | skill authoring/import (agent feature) |
| `ciris_engine/ciris_templates/`, prompts | — | **KEEP** | agent templates / prompts |
| cognitive `ciris_adapters/*` (discord, slack, mcp_client/server, mock_llm, github, …) | ~46,000 | **KEEP** | genuinely *agent* I/O + tool connectors (NOT fabric transport) |

The brain that survives is roughly **~30k LOC of core cognition** (`processors`
+ `dma` + `conscience` + `context` + `handlers` + llm/tool services) **plus the
cognitive adapter connectors** (~46k, mostly optional integrations).

### 2c. The seams that confirm the deletions (grep findings)

- **Env vars (die under config-as-CEG):** primary gateway `logic/config/env_utils.py`;
  hotspots `main.py`, `routes/setup/config.py` (21 hits), `routes/auth.py` (11).
  All replaced by signed `config:*` CEG (`graph_config.rs`).
- **SQLite (dies under persist Engine):** `logic/persistence/db/core.py` (1,210 LOC,
  81 sqlite hits) — already late-imports `ciris_persist.Engine`; `routes/audit.py`
  (39 hits) → verify chain.
- **WA-cert / attestation (dies under auth subsystem):** `routes/setup/complete.py`
  (40 hits), `routes/setup/attestation.py` (45), `tree_verify.py` (imports
  `ciris_verify`). → `auth/ownership.rs`, `auth/attestation.rs`, persist
  `cirislens_wa_cert`.
- **Transport/RNS (dies under edge):** `logic/runtime/edge_runtime.py` (imports
  `ciris_edge`), `routes/federation/peers.py` (28). → `ciris_server.edge`, `peer.rs`.
- **Crypto/keystore (dies under keyring):** `routes/setup/device_auth.py` (13),
  `routes/system/data_management.py` (31). → `ciris_keyring` / `identity.rs`.

**Already-substrate imports today** (the wheel boundary is *already* threaded —
these flip from `ciris_persist`/`ciris_verify`/`ciris_edge` to `ciris_server`):
`persistence/models/graph.py:30`, `persistence/db/core.py:931/1003/1101`,
`audit/chain_bridge.py:201`, `authentication/attestation/tree_verify.py:156`,
`runtime/edge_runtime.py:79`.

---

## 3. The "literally just CIRISServer + brain" assembly

### Today (CIRISAgent `main.py`, 944 LOC)
`main.py` reads `.env` from 5+ paths → resolves `CIRIS_HOME` → click CLI →
`is_first_run()` → first-run wizard → validates LLM API keys → discovers modular
services → `load_config()` → constructs **`CIRISRuntime`** (which builds
GraphService, WiseAuthorityService, ConsentService, LLMService, AgentProcessor,
ActionDispatcher, all adapters) → `runtime.initialize()` → `runtime.run()`.
*Almost all of that (env, home, config, graph, WA, consent, federation, setup) is
fabric and dies.*

### Target — pip-depend on the wheel, boot the node, mount the brain

```toml
# pyproject.toml — the agent's ONLY substrate dependency becomes the one wheel
dependencies = [
    "ciris-server==0.5.x",   # the fabric node: persist+edge+verify+lens re-hosted
    # ... brain-only deps: the LLM SDKs, prompt libs, adapter connectors ...
]
```

```python
# main.py (target shape) — the agent is the node + a brain adapter
import ciris_server                      # the wheel: Engine, Edge, main, ...
from ciris_brain import BrainAdapter     # the surviving cognition (processors/dma/...)

def main():
    # No .env parsing, no CIRIS_HOME juggling, no load_config():
    # config is signed config:* CEG resolved by the node at boot (ZERO env vars).
    # The node owns home/key-id via --home/--key-id (lib.rs parse_serve_flags).
    ciris_server.main()      # boots compose::serve_with_adapter under the hood
                             # → one persist Engine + one Edge + the read-API (4243)
```

The brain is the **Adapter** (Rust `adapter.rs` mirrors the agent's
`BaseAdapterProtocol`: `get_config`/`get_status`/`get_services_to_register`/
`start`/`run_lifecycle`/`stop`). Concretely the agent provides an adapter whose
`run_lifecycle` *is* the cognitive loop (`processors`), receiving the shared
`Engine` via `AdapterContext`. The node contributes port 4243 (substrate read-API)
and the auth/federation/identity/accord/config surface; the brain contributes the
cognition endpoints (`/v1/chat/*`, memory writes via the loop, `/v1/system/*`
LLM status) on its own listener (8080).

> **Note on the Rust↔Python adapter bridge.** `serve_with_adapter` takes a Rust
> `Adapter`. The agent's brain is Python. The crisp boundary that exists *today*
> is the wheel: the agent boots the node via `ciris_server.main()` and runs its
> loop against the re-hosted `Engine`. A first-class **PyO3 adapter-registration
> hook** (so a Python object satisfies the `Adapter` trait and folds its routes
> into the node's router) is the one piece of the seam not yet exposed across the
> wheel — see Gap #2.

### What CIRISAgent's `setup.py` becomes
`setup.py` (10.6 KB) currently packages the whole engine. Target: package only
`ciris_brain` (processors/dma/conscience/context/handlers/llm+tool services +
templates) and the cognitive adapters; declare `ciris-server` as the runtime dep.
The fabric modules are removed from the wheel manifest entirely.

---

## 4. UI adoption + read-direct rewiring

### 4a. Adopt CIRISServer/`client` as the base (purely additive)
The two KMP clients are **identical at the directory level** — CIRISServer's
`client/` was vendored from CIRISAgent's and is a superset. Adopting it is
additive: same `shared/src/commonMain/kotlin/ai/ciris/mobile/shared/` tree, with
**+6 Screen/ViewModel pairs** the agent client lacks (the new substrate surfaces):

- `IdentityManagementScreen` + `…ViewModel` — self-identity + device roster
  (self-occurrence)
- `ContactsScreen` — federation peer contacts
- `DelegationsScreen` — device on-behalf-of grants (list/approve/revoke)
- `AccordScreen` — accord family + holder registry
- `AccordCeremonyScreen` — guided genesis ceremony
- `ProvisionAccordHolderScreen` — on-device YubiKey NFC fed-ID custody

Conversely the agent client's agent-cards (WiseAuthority/skill-studio/runtime
reasoning-stream surfaces) stay agent-side and read the brain API.

### 4b. The split-port wiring — the load-bearing latent bug
**API client:** `client/shared/src/commonMain/kotlin/ai/ciris/mobile/shared/api/CIRISApiClient.kt`.

The base URL is **hardcoded to a single port 4243**:
- `CIRISApiClient.kt:195` — constructor default `baseUrl: String = "http://127.0.0.1:4243"`
- `CIRISApiClient.kt:324` — `const val LOCAL_NODE_URL = "http://127.0.0.1:4243"`

`LOCAL_NODE_URL` is then used as the default-parameter for many methods
(`CIRISApiClient.kt:1352,1468,1507,1555,1590`), so it cannot be switched
per-endpoint without refactoring. Scattered 8080 references exist outside the
client (`ServerConnectionViewModel.kt`, `AdaptersViewModel.kt`) — i.e. the split
is *ad hoc*, not modeled.

**Where the split-port wiring must land:** introduce two base URLs in
`CIRISApiClient` —
- **4243 (substrate read-API, ciris-server Rust)** for node/health, federation,
  identity/occurrences, accord, trust/attestation, config, capacity scores;
- **8080 (brain API, agent Python)** for chat/cognition, memory writes via the
  loop, LLM/adapter/runtime status, skills.

`ServerConnectionViewModel` must probe **both** ports and degrade gracefully (a
ciris-server node with no brain still answers on 4243 — exactly the
`/v1/system/health` "CONNECTED on SERVER status:ok" posture shipped in 0.5.32).

### 4c. Read-direct mapping (move these reads from 8080 → 4243)

| UI area | Endpoint(s) | Move to | ViewModels |
|---|---|---|---|
| Node health | `/v1/health`, `/v1/system/health` | 4243 (`health.rs`) | `StartupViewModel`, `ServerConnectionViewModel` |
| Federation / peering | `/v1/federation/peering`, `/v1/federation/peers*`, `/v1/federation/identity`, `/v1/federation/self-key-record`, `/v1/federation/node-code`, `/v1/federation/metrics` | 4243 (`federation_*.rs`) | `NetworkPeersViewModel`, `NetworkPeerDetailViewModel`, `NetworkTrustGraphViewModel`, `NodeSwitcherViewModel` |
| Identity / occurrences | `/v1/self/identity`, `/v1/self/occurrence(s)`, `/v1/self/age`, `/v1/self/login`, `/v1/self/upgrade-owner` | 4243 (`identity.rs`, `auth/occurrence.rs`) | `IdentityManagementViewModel` |
| Trust / attestation | `/v1/federation/peers/{id}/{trust,sas,appearance}`, `/v1/auth/attestation` | 4243 | `NetworkPeerDetailViewModel`, `NetworkTrustGraphViewModel` |
| Accord | `/v1/accord/*`, `/v1/accord-holders`, `/v1/accord/yubikey-status` | 4243 (`accord*.rs`) | `AccordViewModel`, `AccordCeremonyViewModel`, `ProvisionAccordHolderViewModel` |
| Delegations / device-grant | `/v1/auth/device/*`, `/v1/auth/{login,me,owner-hint}` | 4243 (`auth/*.rs`) | `DelegationsViewModel`, `LoginScreen` |
| Config | `/v1/config/{key}`, `/v1/setup/config` | 4243 (`config_api.rs`/`graph_config.rs`) | `ConfigViewModel` |
| Capacity scores | `/v1/my-data/capacity` (substrate `n_eff`/`sustained_coherence` half) | 4243 (`scorer.rs`) | `HealthReputationScreen` |
| Setup / owned-nodes | `/v1/setup/{status,owned-nodes,root,claim-remote}` | 4243 (`auth/bootstrap.rs`, `claim_remote.rs`) | `SetupViewModel`, `NodeSwitcherViewModel` |
| Contacts / chat (person-to-person, **node chat — not the brain's `/v1/chat/completions`**) | `GET/POST /v1/contacts`, `POST /v1/chat`, `GET/POST /v1/chat/{community_id}/messages` | 4243 (`contacts_chat.rs`) | `ContactsScreen`, chat room screens — see §6 |
| Safety | `/v1/safety/{moderation,watchlist,age-assurance}` | 4243 (`safety/*.rs`) | `SafetyViewModel`, `ModerationScreen` |

**Stays on 8080 (brain):** `/v1/memory/*` (loop-written), `/v1/system/{llm,adapters,
runtime,fabric}`, `/v1/chat/completions`, reasoning-stream, `/v1/users`,
`/v1/wallet/*`, skills, telemetry/logs (agent half).

---

## 5. Phased migration plan (each phase independently shippable)

Ordered low-risk-first. The wheel boundary is **sharp** where the agent already
imports `ciris_persist`/`ciris_verify`/`ciris_edge` (those flip to `ciris_server`
mechanically); it is **leaky** at the Python-adapter mount (Gap #2) and at any
free `#[pyfunction]` not re-hosted (Gap #1). Verification per phase below.

**Phase 0 — Single-wheel swap (no behavior change).**
Replace the agent's standalone `ciris_persist` / `ciris_edge` / `ciris_verify`
wheels with the one `ciris-server` wheel; flip the import sites
(`graph.py:30`, `db/core.py:931`, `chain_bridge.py:201`, `tree_verify.py:156`,
`edge_runtime.py:79`) from `ciris_persist`→`ciris_server`. *Verify:* agent boots,
existing test suite green, one PyO3 type registry (no CIRISPersist#109).
*Load-bearing:* this is the cut `stage7` checks ("agent adoption evidence").

**Phase 1 — Delete persistence + audit + secrets (storage layer).**
Remove `logic/persistence/` (8.4k), `logic/audit/` (1.3k), `logic/secrets/`
(2.0k); route all graph/audit/keystore through the wheel `Engine` + keyring.
*Verify:* memory read/write through `/v1/memory/*`; audit chain verifies via
verify; no `secrets.db` created. *Risk:* db/core.py's iOS-compat + query-builder
shims — confirm persist Engine DX covers every call site before deleting.

**Phase 2 — Delete config + env-var handling (config-as-CEG).**
Remove `logic/config/` (0.8k) + every `os.environ`/`getenv`; the node resolves
all config from signed `config:*` CEG. *Verify:* agent boots with **zero env
vars** set (only `--home`/`--key-id`). *Risk:* find every stray getenv (LLM keys
included — those become brain config, not fabric env).

**Phase 3 — Delete auth + identity + federation + accord.**
Remove `services/governance/` (9.2k), `services/infrastructure/authentication/`,
`routes/{auth,setup,federation}` (8k+), `logic/accord/` (1.5k),
`ciris_adapters/cirisnode/` (2.2k). All auth/identity/federation/accord traffic
goes to the node's 4243 surface. *Verify:* login, OAuth, claim, peering,
device-grant, accord kill-switch end-to-end against ciris-server; the disk halt
latch gates the agent too (`compose.rs::check_halt_gate`). *Risk:* the **biggest
deletion**; stage behind a feature flag, ship the auth cut alone first.

**Phase 4 — Collapse runtime to a brain adapter.**
Reduce `logic/runtime/` (11.6k) to a thin shim that boots
`ciris_server.main()` and mounts the cognitive loop on the Adapter seam.
*Verify:* node + brain run as one process; brain receives the shared `Engine`;
ctrl-c stops both. *Risk:* **the leaky seam (Gap #2)** — until a PyO3
adapter-registration hook lands, the brain runs alongside the node rather than
*inside* its router; acceptable interim, tracked.

**Phase 5 — UI split-port + adopt the superset client.**
Refactor `CIRISApiClient` to dual base URLs (4243 substrate / 8080 brain), adopt
CIRISServer's `client/` as the base (+6 surfaces), move the §4c reads to 4243.
*Verify:* client connects to a brain-less ciris-server (4243 only) and to the
full agent (both ports); the 6 new screens function.

**Phase 6 — Cut agent 2.9.x adoption → unblock Server 0.6.**
With the above green, the agent is `node + brain`. This is `stage8` (agent 2.9.7
+ registry present → cut 0.6). *Verify:* the release-gate suite
(`tests/release_gates.rs`) stage7/stage8 flip green.

---

## 6. Chat on the node — adopting 0.5.209 (added 2026-09-16)

Everything above is the June inventory. This section is the one the agent
team needs for the 0.5.207 → 0.5.209 train: **person-to-person chat is a node
surface on 4243**, distinct from the brain's `/v1/chat/completions` on 8080.
Floor for this section: **ciris-server 0.5.209 = persist v44.4.0 / edge
v24.2.0 / verify v15.1.0** (CIRISServer#596). Do not land on 0.5.205
(CIRISServer#586).

### 6a. The surface (five routes, five capability verbs)

| route | verb | the CEG object it moves |
|---|---|---|
| `GET /v1/contacts` | `ChatRead` | live `consent:replication:v1` grants whose scope covers `chat:` |
| `POST /v1/contacts` | `Peer` | one `consent:replication:v1` grant (emitted, or a narrower standing one widened) |
| `POST /v1/chat` | `ChatCreate` | a 2-member `Community` row, id **derived** as `chat:pair:v1:<sha256(lo ‖ "\n" ‖ hi)>` from the two sorted key_ids — both ends compute it, nobody mints it |
| `POST /v1/chat/{community_id}/messages` | `ChatAuthor` | a `chat:message:v1` attestation in the community cohort; the **body is a sealed blob** under the room's community DEK and the attestation carries only the pointer |
| `GET /v1/chat/{community_id}/messages` | `ChatRead` | the same rows read back, hamburger-folded |

A contact **is** a replication-consent grant covering `chat:`; un-contacting is
the ordinary CEG withdraw of that grant. There is no contacts table.

### 6b. Preconditions the agent must satisfy once

1. **Owner claimed** (`POST /v1/setup/root` or claim-remote) — every chat route
   is an owner door (`dgrant:` delegates need the verb; an announce-only
   delegate reaches none of them).
2. **Announced** (`POST /v1/federation/announce`, loopback-only). An
   un-announced node is P2P-only: its owner→node binding is not federation
   visible, so no peer can put it in a room's audience and every room row is
   withheld both ways. The chat ladder's `bound` stage names exactly this.
3. **Both sides contacts of each other** — the grant is what carries the
   message to the other side.

### 6c. What the node does for you (and what changed at 0.5.209)

- **The reader is provisioned by the node; the agent provisions nothing.** At
  every owner door the node ensures its owner has a *content-only identity
  occurrence* carrying content-KEM pubkeys (x25519 + ML-KEM-768). Since
  0.5.209 this runs through edge's `provision_engine_occurrence` on persist's
  content-KEM identity; a 0.5.207 row is migrated in place (CIRISServer#596 §1).
- **The node's own boot self-occurrence is admitted again.** persist v44.4.0
  requires the typed `asserted_at` to be millisecond-exact and to match the
  signed envelope; 0.5.209 stamps it that way. (Under 0.5.207/0.5.208 on this
  persist the row would have been refused every boot.)
- **Grants are per identity occurrence.** The DEK is wrapped for every active
  occurrence of every member; the send response carries `fully_readable` and
  `excluded_key_ids` so the sender knows who cannot read.
- **A transcript row is either `body` or `unopened_reason`, never `""`.** A body
  sealed to the contact stays shut on your node by design; `status` is
  `live | superseded | withdrawn | recanted` from the same hamburger the memory
  projection uses. From 0.5.218 `unopened_reason` is a TOKEN (edge's
  `UnopenedReason::kind()`: `not_fetched | not_granted | evicted |
  seal_mismatch | malformed_row | not_text | substrate`) and the sentence
  moved to `unopened_detail`; branch on the token, show the detail
  (CIRISServer#602).
- **Delivery of traces** (unrelated to chat, same train): `ciris_server.delivery_receipt(agent_id_hash=…)`
  / `GET /v1/node/delivery-receipt` — the canonical's own signed answer to
  "did my newest trace arrive" (0.5.208, CIRISServer#369).

### 6c′. Consent is by humans — live in 0.5.211, tied to THIS agent

Your wizard is correct and always was: the human's "Send traces" opt-in is
what authors the `consent:replication` grant, replayed by the fold
(`author_federation_consent`) and, in-band, by the setup-complete path. What
was wrong sat in the server (CIRISServer#599): from 0.5.203 to 0.5.209 the
node signed that grant with a machine key and read consent back under a
different machine key, so every desktop/Android node converged to zero
consent peers and shipped nothing.

**0.5.211 (floor for this section; edge v25.0.0 / persist v44.6.0 / verify v15.2.0).**
Nothing changes in what you call. What changes underneath:
- **The grant is signed by the owner's fedID and names THIS agent.** The
  human's row carries `for_key_id = <agent key>` (persist v44.6.0's grammar
  member). A grant a person gave in one agent's wizard is consent for that
  agent only — never for every agent they steward. A machine key holds
  topology, not consent.
- **Reads are persist's by-principals fold.** A machine key resolves to the
  humans standing behind it, on rows that name it, plus its own legacy rows.
  Edge computes its per-plane send set the same way (CIRISEdge#609 shipped in
  v24.3.0), which is what made owner-signed consent shippable.
- **On a split home the node anchors the agent to the human.** The engine
  signs as the AGENT on a desktop/Android install; the human's claim names the
  NODE. At claim and after your fold's author door, the server runs the login
  ceremony for the agent with the human's own pen (`self_at_login`, the agent
  as an occurrence of the human, the node as the `server` device), so the fold
  finds the person behind the agent. No second owner-binding is written.
  (Since 0.7.11 the agent is nobody's occurrence: its key has an owner binding
  of its own, see §7.)
- **Earlier machine-authored grants are re-signed by the owner** at boot and
  after your author door, each new row naming the agent, policy carried off
  the live row. The machine-signed rows stay until the machine withdraws them.
- Your `stance='unspecified' … ship=MISSING` was the old read-side mismatch;
  it reads `granted` now. `delivery_status` reports `consent_grantor_key_ids`
  (the machine plus its stewards).
- A **hardware-custodied owner** (no software seed on the node) is refused,
  not downgraded to a machine key; the 2-phase client-signed door is not wired.

**0.5.213 (edge v29.1.0 / persist v46.1.0 / verify v15.2.0) — the round finally
serves.** Still nothing changes in what you call. What changed underneath, and
what to expect on a fleet that crosses it:
- **Why every agent read `held 0` through 0.5.212.** Four layers, found in
  order and each real: the canonical primed its own key as a peer
  (CIRISServer#607, 0.5.212); edge attributed a dialed-to-us link to self
  (CIRISEdge#623, v25.2.0); the first-contact carve-out keyed on that
  attribution (CIRISServer#609 / CIRISEdge#624, v25.3.0); and the replication
  registry keyed coordinators by `(peer, kind)` with no role, so a peer's
  round-open on a plane we also initiate to queued into our initiator's
  undrained channel and no responder was ever built (CIRISServer#612 /
  CIRISEdge#634, v26.0.0). The last one is why `responder served` stayed at 0
  on the real canonical after the first three fixes.
- **Version floor.** CRPL frames now carry the round id + direction (wire v3,
  `0x03`), which a pre-v26 edge refuses. A v26 node *initiates* only to v26
  peers (an older peer shows as `timed_out`) and still *answers* every older
  initiator on the legacy path. Nothing is isolated, but a mixed fleet shows
  one-directional `timed_out` until it crosses — ship every agent on the same
  server cut, and read the canonical's version before reading your receipt.
- **Five layers, not four.** Edge v26.0.0's first ladder run (CIRISServer#612)
  found the fifth: since v25.3.0 the bootstrap door compared a peer's
  *federation key* against the link's *transport identity* — different keypairs
  on every node, bound by the SignedTransportDestination row — so a node's own
  record was refused on its own link, the link never attributed, and no
  Attestation/Community frame from it was ever admitted (CIRISEdge#636, fixed
  in v26.1.0).
- **Rows cross on a round-trip, not a cadence tick.** The server now kicks a
  coalesced round toward every peer right after it authors rows the
  federation should see — the claim, the announce, each consent grant, the
  fold's author door, and every chat row placed in a room
  (`compose::kick_replication`). The +30 s / +61 s crossings measured on
  v26.0.0 were cadence ticks; expect seconds. Nothing for you to call.
- **New counters** in `metrics_snapshot()`, folded into
  `GET /v1/federation/metrics` as `replication_round_routing`
  (`routed_to_responder` / `routed_to_initiator` / `reply_dropped` /
  `inbound_backpressure_drops`) and `bootstrap_door_outcomes`
  (`attributed` / `unbound` / `not_applicable` — never a drop), and into
  `delivery_status().replication_plane.round_routing`. On a healthy mutual
  pair both `routed_to_*` climb on both nodes; a `reply_dropped` names the
  reason (a `BackPressure` names the role whose inbox is full); a fleet where
  `attributed` never climbs is one where no first contact ever completed. `ciris_server.delivery_receipt(…)` / `GET /v1/node/delivery-receipt`
  (§6c, "Delivery of traces") is still the answer to "did MY traces land";
  the counters say *why not* when it is 0.
- **The owner's key record heals itself** (CIRISServer#606, persist v44.7.0's
  `rebind_key_record`): a fedID registered before persist #659 carried an
  envelope of `{key_id}` only and every verify v15.2.0 peer refused it — which
  stalled the identity round for every node that owner stewards. The server
  rebuilds the bound envelope from the row's own pubkeys and re-signs it with
  the owner's pen at boot, at claim and after your author door.
  `delivery_status().owner_key_record` reads `bound | unbound | absent |
  unknown` — those four and no others. `unbound` means the heal could not run
  (hardware custody, or the pen does not hold those pubkeys) and is worth
  surfacing to the operator; `unknown` means this node could not read the
  record at all (no owner resolved yet, or the directory read failed) and is
  NOT the same as `absent`. There is no `rebound`: a heal that ran leaves a
  record that reads `bound`, exactly like one that never needed healing —
  whether a rebind happened is in the logs, not in this field. An earlier draft
  of this line listed `rebound` and omitted `unknown`, so an adopter coding to
  it would wait for a state that is never emitted and reject one that is.
- **The body opens.** Three host-side doors the server had never set kept
  every chat body sealed on the far node while the row itself crossed: edge's
  key-grant engine (`ReplicationRuntimeConfig::engine`, CIRISPersist#848 —
  without it the wraps were stored and never projected), the scope-address
  lifecycle (CIRISEdge#499 — compose *armed* scope-native addressing and never
  *drove* it, so no community blob was routable), and the blob chunk source
  (`EdgeBuilder::blob_chunk_source`, CIRISEdge#55 — the holder received the
  fetch and dropped it). All three are wired now; the ladder's `arrived` rung
  is REQUIRED and can no longer be inferred from `hamburger`. Edge v27.0.0
  makes the half-wired node unconstructible (`SealedContentWiring` bundles
  the three receive-side hooks; a scope-native build without a chunk source
  that `answers_scope()` is refused by name), so an embedded host that builds
  its own edge inherits the same refusals. What to look for
  in a node's log, in order: `blob chunk source wired` and `key_grant_door=true`
  at boot; `chat: room addresses in the scope-address table … verb="install"`
  when a room keys; `chat: message sent` on the sender; `key_grant set
  admitted`, `blob_swarm::pull … outcome=Adopted` and `chat: body opened` on
  the recipient. `chat: the transcript is empty or partly unreadable — <one
  reading>` names the single layer that failed when it did not.
- **Consent scope tokens are a grammar now** (persist v44.8.0): the envelope
  `scope` member is normative; `share:cohort:<scope>`, `analyze:<family>`,
  `retain:<n>d|<n>h` have closed sub forms and a malformed one is refused by
  name (`federation_consent_scope_token_invalid`). The server's bare `analyze`
  / `share` / `view` tokens are unchanged and cover every narrower ask. If you
  mint your own tokens, keep to the grammar; an unknown *kind* is still yours.

### 6c″. A claimed node reads its own config again — 0.5.214 (added 2026-09-22)

**Adopt the triple together: edge v29.3.1 · persist v46.3.1 · verify v16.1.0.** 0.5.213
failed your five-platform gate at first-run setup (CIRISServer#624): the *second*
`POST /v1/federation/announce` returned 500. The 500 was a symptom. On a **claimed** node
`GET /v1/config` read `{}` over rows that existed and were stamped exactly as CC 3.1.9 / 3.4.5
prescribe, because persist's read-side `self` gate compared the caller's *resolved* identity to
the row's *raw* target — since persist#873 a claimed node resolves to its owner, so its own rows
vanished, for the node too. With no leaf head to renew, the next write opened the leaf a second
time and persist's (correct) duplicate-live-row guard refused it. Fixed upstream in persist
v46.3.1 (CIRISPersist#888/#889): the gate admits the caller's **self-collective** on both twins.

What this means for you:

- **Nothing changes in the agent.** No route, wire, migration or vocabulary moved. Your two-pass
  gate (run-without-AI, then with-AI, over one node) now passes the second announce; the first
  always did.
- **What to re-run:** the five-platform gate on 0.5.214 (CIRISAgent#1184). The server's own
  witness for this is `tests/a_claimed_node_reads_its_own_config.rs`: claimed node → write
  config → read returns it → the second write is a `supersedes`, not a refused `scores`.
- **Sensitive config leaves stay node-local.** persist's widening admits the owner's other keys to
  a node's `self` rows *except* `config:admission` and `config:transport` (CC 3.4.5.1), which only
  the node itself reads. `net.announce_ownership` / `net.bootstrap_peers` are not in that set.
- **Also in the triple, no action needed:** edge v29.2.0 `refresh_members` — a room member whose
  announce lands after the room was addressed is now addressed at the same epoch instead of staying
  unroutable until the next rekey (CIRISEdge#648); edge v29.3.0 / persist v46.3.0 `send_set_for` —
  a `self` row now reaches the owner's second device with no grant between them (R2, the rung under
  "my stuff on my other devices"; the self-room drive and `GET /v1/drive` are the cuts after this);
  verify v16.1.0 `create_federation_identity_in` (a dedicated `--home` seals its own PQC half).

### 6d. Not in this cut (tracked)

- Rooms are **pairs only**: no create/invite/revoke, roster check is exactly
  two — CIRISServer#594.
- **Text only**: `send_message` refuses any other content type; file sharing
  waits on edge's chunk-DAG store gate and the pull-on-attestation hook
  (CIRISEdge#601). A member who missed roster anti-entropy sees `unopened_reason`
  until that hook exists.
- The user-signer alias flip (edge v24.2.0 §4) is deferred to CIRISServer#597;
  production is unaffected.
- Client-signed (2-phase) consent for hardware-custodied owners — CIRISServer#599 (open for that item).

## 7. One agent on several devices: 0.7.11 (CIRISAgent#840, added 2026-12-26)

One agent can run on more than one of its owner's devices, each with a store of
its own. What it keeps is the same in all of them, by the same road a person's
own content takes between their devices: signed rows placed at `self`, which the
node offers only to the nodes of the same person. Persist holds the rules
(63.8.0, `ciris_persist::ask::{agent_keys, agent_records}`), Edge carries the
rows with no change of its own, and the text is CC 3.3.6 and CC 3.1.3.4 on the
Constitution's `feature/agent-occurrences`.

### 7a. Whose the agent is, and its keys (`src/agent_places.rs`)

- Every home's agent has a key of its own, and every such key has an owner
  binding placed at `self`. The node writes it, with the statement of the content
  keys of the home's store, wherever the owner's key opens on the home: at the
  claim, at the start, and when a device is added. A binding the owner took back
  is not written again.
- Two homes of one owner run two agents until the owner says otherwise.
  `POST /v1/self/agents/{agent_key_id}/places`, asked at the home that is to
  become a place of agent A, adds the home's key to A's. From then on the key
  signs as A.
- `GET /v1/self/agents` lists the agents of the person signed in, each with its
  places. `POST /v1/self/agents/{agent_key_id}/places/{key_id}/end` ends one;
  `"keep"` in its body says whether what the agent wrote there stands.
- The first key is the agent's identity. It does not end alone, and an agent that
  runs in other places cannot become a place of another.
- **A home the owner's key never comes to** (a managed agent): the node lists what
  the owner has to sign among the owner requests (`GET /v1/self/owner-requests`,
  kinds `agent_binding` and `agent_key`), and the route above answers 409
  `agent_places.sign_elsewhere` with the requests in its body. The owner's device
  signs them as it signs the others. A client hands a request on with every member
  it came with, the ones it does not know included (`agent_key`, `rows`). A new
  home takes two rounds: its content keys can be stated once the agent has its
  owner.
- "Start over" and "Erase everything" end the agent on the device with the owner's
  bindings of the node. Where it is the agent's first home and others are live,
  nothing of the agent ends, and the answer says so (`src/owner_binding_ends.rs`).

### 7b. What the brain calls

The brain says which of its nodes the agent keeps; the node carries whatever has a
record. Every call blocks and releases the GIL: not on an event loop.

- `engine.agent_graph_put_node(node_json, expected_version)`,
  `engine.agent_graph_put_edge(edge_json)`,
  `engine.agent_graph_forget_node(node_id, scope)`: persist's, in the wheel like
  the rest of its engine. A put writes the graph's node and its record in one step.
  It answers `{"version", "recorded", "reason"?}`: where no record can be made
  (`agent_without_owner`, `waiting`, `too_large`, and so on) the node is in the graph
  of this place only, and is recorded when it is put again.
- `ciris_server.agent_graph_changes(since)`: the nodes that the other places
  changed, and who the agent is (`agent`, its number of `places`, and `not_ready`
  where no record can be made here yet). `owner` is the agent's owner (absent
  while it is not known) and `of_another_owner` says that records of a former
  owner's went: what the brain kept for them beside the graph goes too. `None`
  where the node keeps no agent's graph.
- `ciris_server.move_under_way()` and `ciris_server.store_news()` (Persist's own
  store, CIRISPersist#1447): JSON or `None`. The first says how far the move of an
  older store is, for the screen of the first start; ask from a second thread while
  `Engine(...)` waits. Its `step` is `preparing`, `copying`, `checking`,
  `reading_back` or `emptying_the_old`. The second is a list of `{code, message,
  severity, action_url}`, empty where all is well: the entries that the node's health
  shows, so the app need not show them twice. There is no call to delete a store:
  Reset and Wipe are the node's, and `finish_pending_reset` ends one that was cut off
  before anything opens the store.
- The node brings the graph to the rows that came by itself
  (`src/agent_state.rs`): the brain reads its graph as before and drops what it
  holds of it in memory.
- `ciris_server.agent_who_decides(what, asked_ms)` and
  `ciris_server.agent_has_decided(what, asked_ms, outcome, why=None)`: what the
  agent decides once for all its places, its wakeup and its shutdown
  (`src/agent_decisions.rs`). A place that is asked writes that it is deciding
  and tells the owner's linked nodes so, over the mesh's request door; each
  answers with what its own place said, and the earliest decides. A linked node
  that gives no answer is waited for eight seconds. The outcome is told in the
  same way; the rows say the same and stay. The answer is `here`, `elsewhere`
  (ask again) or `decided` with the outcome.
  `completed` holds for an hour in the other places; any other outcome answers
  only those who were waiting for it. It is no lock: places that cannot reach
  each other each decide, and so does one that has waited five minutes. Nobody
  waits where no other node of the owner's is linked; what was decided is written
  all the same, for a place that is started later.

### 7c. What stays apart

Traces, the consent to them and the capacity scores are read per key, so each
place has its own. The rows of a deferral and of an identity amendment speak for
the agent whichever of its keys signed them.

### 7d. Not in this cut

- Tasks, thoughts, tickets, secrets, the audit chain and token revocations stay in
  their place.
- The owner requests are carried by the owner's client, not over the mesh
  (CIRISPersist#1140).
- No screen of the client lists an agent's places yet.

## Top 3 gaps where Rust does NOT yet fully cover Python (block clean deletion)

1. **Free-`#[pyfunction]` re-export is incomplete (the wheel is leaky here).**
   `lib.rs:438-475` documents that persist's `reset_engine` and edge's
   `init_edge_runtime` are **private upstream fns** and CANNOT be re-hosted from
   the ciris-server wheel — they need an upstream `pub fn register` (the
   lens-core pattern). Until then **the agent cannot mint an `Edge` from the one
   wheel** (`register_edge` notes "edge re-export is INCOMPLETE until upstream").
   *Blocks:* fully deleting `edge_runtime.py`'s construction path in Phase 4.
   *Upstream issues:* `CIRISPersist: pub fn register`, `CIRISEdge: pub fn
   register` (the two asks in `FSD/ONE_WHEEL_REEXPORT.md`).

2. **No PyO3 adapter-registration hook across the wheel boundary.**
   `adapter.rs` mirrors `BaseAdapterProtocol` for *Rust* adapters
   (`serve_with_adapter` takes a Rust `Adapter`). There is no exposed way for a
   *Python* brain object to satisfy the trait and fold its routes/lifecycle into
   the node's router. *Blocks:* the literal "mount the brain on the seam"
   (Phase 4) — interim, the brain runs as a sibling process/listener (8080)
   rather than inside the node. *Needs:* a `ciris_server.register_adapter(py_obj)`
   PyO3 surface.

3. **Cognition has no Rust home (by design) — but the boundary at telemetry /
   capacity / safety is only partially substrate.** Capacity scoring's substrate
   half (`scorer.rs` `n_eff`/`sustained_coherence`) is covered, but agent
   telemetry (`logic/telemetry/` 694) and the agent-specific halves of
   safety/audit surfaces still mix cognition + fabric. These must be split, not
   bulk-deleted; mis-slicing risks dropping agent-only incident capture.
   *Also note:* the `#247` user-key-derived migration is wire-changing for
   already-claimed pre-0.5.14 nodes (Cargo.toml history) — agent adoption on an
   existing node re-emits its owner-binding under the derived id on re-claim
   (the key itself is preserved via `seal_alias`), which the migration must
   account for.

---

## Executive headline

- **Dies:** ~**80–95k LOC** of Python — `services/graph` (14.7k), `runtime`
  (11.6k), `services/governance` (9.2k), `persistence` (8.4k),
  `services/infrastructure` (6.9k), `routes/setup` (7.2k), plus
  config/secrets/audit/accord/federation and the `cirisnode`+`ciris_verify`
  adapters (~10k). Env-var handling and the SQLite layer disappear entirely.
- **Survives (the brain):** `processors` (12.9k) + `dma` (6.6k) + `conscience`
  (1.9k) + `context` (3.5k) + `handlers` (2.3k) + LLM/tool services + templates
  ≈ **~30k LOC of core cognition**, plus the cognitive adapter connectors.
- **Assembly:** `pip install ciris-server`; `main.py` → `ciris_server.main()` +
  a brain adapter; `setup.py` ships only `ciris_brain`.
- **UI:** adopt CIRISServer's superset `client/` (+6 substrate screens); split
  `CIRISApiClient` from its single hardcoded port 4243 (`CIRISApiClient.kt:195,324`)
  into 4243-substrate / 8080-brain and move all node/federation/identity/trust/
  config/score reads to 4243.

---

*Worktree branch:* `worktree-agent-ac63c467131649881` (committed here, not pushed).
