# genesis-ceremony

Mints the genesis bundle of a CIRIS federation trust root and every object it cites, as edition-2 CBOR/COSE
statements (`ceg-row/2`, content type `application/vnd.ciris.row+cbor`, and `ceg-genesis-bundle/2`), which
CIRISVerify v23.16.0's readers accept. It follows `CIRISConstitution/formal/ceremony/CEREMONY.md` and writes the
same package layout as the record of the 21-Nov ceremony (`CIRISConstitution/genesis/humanity-accord-v1/package/`).

This crate rebuilds the ceremony tool whose only copy was lost. It is a standalone crate with its own `[workspace]`
table: it is not a member of the server's workspace and does not pull the server's edge graph. Its CIRIS
dependencies are `ciris-verify-core`, `ciris-crypto` and `ciris-keyring` at the server's Verify tag, and ciris-persist at the server's Persist tag (core only, no store) for `sign-draft` / `voice-draft`.

## Build and run

Every cargo command on the shared box goes through the scheduler:

    cd tools/genesis-ceremony
    GRACE_SCHED_OWNER=cirisserver GRACE_SCHED_PRIORITY=critical CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \
      CARGO_TARGET_DIR=$HOME/.cache/cirisserver-ceremony-target \
      ~/CIRISGrace/bin/cargo_guard.sh cargo test

    # a dry run into an empty directory
    ... ~/CIRISGrace/bin/cargo_guard.sh cargo run -- dry-run --out /tmp/genesis-dry-run

`dry-run` options: `--family ID` (default `dry-run-accord`, deliberately not the production lineage's name),
`--holders A1,B1,C1`, `--seat NAME=HOST:PORT[,HOST:PORT...]` (repeatable; default `canonical-1` at
`seat1.genesis.example.net:4242` and `192.0.2.10:4242`), `--t0-ms MS`, `--prior-key-material FILE` (repeatable: a
`key_material.json` of an earlier bundle whose recovery commitments must never return).

Output:

    <out>/package/                      the publishable package, file for file as 21-Nov's
    <out>/sealed/halt-SEALED-<i>.cose   the pre-signed halts (never published; each holder keeps its own)
    <out>/DRY-RUN-mock-attestation-root.der   the mock Yubico root the dry run's custody chains end at

No private key or seed is ever written or printed. The dry run's keys exist only in memory for the run.

## sign-draft and voice-draft (a holder signs a row, one holder at a time)

    # holder 1, YubiKey in, stick mounted
    genesis-ceremony sign-draft --draft grant.json --out grant-A1.statement \
      --key-id A1 --mldsa-seed /media/USB/GENESIS-2026-11-21/A1-mldsa65.seed [--identity-ref REF] \
      [--module /usr/lib/x86_64-linux-gnu/libykcs11.so] [--piv-slot 9c] [--pin-stdin] [--yes]
    # the next holder's draft of the same row
    genesis-ceremony voice-draft --statement grant-A1.statement --voicer <B1's identity ref> --out grant-B1.json
    # rehearsal: two raw (or 64-hex) seed files in place of the token
    genesis-ceremony sign-draft --draft d.json --out d.statement --ed25519-seed ed25519.seed --mldsa-secret mldsa65.secret

The draft is persist's `Draft::to_json` (`protected`, `payload`, `sig_structure`, hex). The tool recomputes the
Sig_structure from the header and payload and refuses a draft whose stated one differs, then prints (stderr) the
signer and row it names and every payload member (row type, family, sub, row id, dimension, scope, projects,
cohort_scope, refs, asserted_at in UTC, the rest), and waits for `yes` on stdin (`--yes` skips it). Before the PIN,
the slot's public key is read with `ykman` (no PIN); with the ML-DSA seed it must make the key the draft names, or
nothing is asked (a token holding another genesis holder's key is named). After the PIN the opened key is checked
again. The statement is assembled by persist's `Draft::assemble`, read back by Verify's `verify_row_statement`
under the signer's key (Valid, same row, same signer) and only then written; an existing `--out` is never
overwritten. With `--pin-stdin` and no `--yes`, stdin gives `yes` then the PIN. No seed or PIN is printed.

Since server 0.7.7 (CIRISServer#1045, what tripped the sitting of 2026-12-20):

- `--draft` takes either the bare draft or a node's draft route's whole answer (`{"draft": {...}, ...}`); the
  bytes signed are the same.
- Before any PIN the tool states and checks what it needs: **ykman 5.5.1 or later** (`ykman --version`; stock
  Ubuntu 5.2.1 cannot read the holders' keys) and a **ykcs11** module that loads, finds the token and lists
  `CKM_EDDSA` (2.7.3 is known good; 2.2.0 is not). The module is opened and the token read with no login.
- The slot's key is read before the PIN through ykman, else from the token's public object through ykcs11. If
  neither reads it, the tool STOPS before the PIN; `--go-on-unread-slot` goes on as before (the key is then
  checked after the PIN, before anything is signed).
- The tool pins the same Persist and Verify tags as the server; CI checks it, runs its tests, and the release
  carries its binary for Linux x86_64.

## The amend (a later bundle over a predecessor)

The tool's first real use is likely an amend of the 21-Nov genesis, not a new genesis: CC 3.2 "A chain from a root
grant" expects the successor's charter to carry `sub_delegation`. `amend.rs` mints a successor (CC 2.6.1.11; CC 3.2
"What moves the head") that names the predecessor's object id in `refs.prev`, has `version` = prev + 1 and the same
`family_key_id`, re-cites the predecessor's records and bindings, and keeps every holder at the key the predecessor
seats (no rotation in the same step). `mint` enforces, at mint time:

1. the counting signers are holders the predecessor seats, each under the key it seats, at least a strict majority
   of the PREDECESSOR's holders (read from its Valid placement: 2 of 3 for 21-Nov);
2. a holder whose recovery commitment changes is among those signers;
3. an added holder signs as well, under its own new key record (minted and cited by the amend, with its own
   pre-signed halt), and its voice never counts toward (1);
4. no second successor of the same predecessor (`known` successors; the CLI's `--known-successor`): two are a fork,
   and only their shared charter stays in force.

Every new commitment is fresh (never one the lineage named or spent, never shared, never over a seated signing key).

- `dry-run --amend-add-scope sub_delegation` also mints the amend over the dry-run genesis, signed by A1 and B1 only,
  checks it through Verify, and writes `<out>/amend/` (voices, `terms.json` with `prev` and the count, `SHA256SUMS`).
- `amend --predecessor PACKAGE_DIR --out DIR --add-scope S [--root DER] [--t1-ms MS] [--known-successor DIR]...`
  reads a predecessor package read-only through Verify (the production baked roots unless `--root`), refuses one that
  is not Valid, and writes the successor's UNSIGNED payload (`successor-payload.cbor`, `successor-terms.json`).
  `--add-seat FILE` (repeatable) seats a server. FILE is that server's own answer to
  `POST /v1/ceremony/pipeline/seat-drafts`: its signed key record and seat binding. Both are read through Verify, and
  either one not at `cohort_scope: federation` is refused.

## Signing an amend (sign-amend, check-amend)

    # each holder in turn, YubiKey in, stick mounted
    genesis-ceremony sign-amend --predecessor PACKAGE_DIR --amend DIR --key-id A1 --mldsa-seed FILE \
      [--root DER] [--module LIB] [--piv-slot 9c] [--pin-stdin] [--yes]
    # anyone, at any time: how many holders have signed, and whether it is Valid
    genesis-ceremony check-amend --predecessor PACKAGE_DIR --amend DIR [--root DER] [--import-out FILE]

Both commands rebuild the payload from the predecessor and the added servers' own statements, and refuse the directory
unless the payload in it is the same bytes. They print everything the successor changes: each added server's identity,
key, key end, rows and the address it is dialled at. A holder compares those with the server before typing `yes`.
`--import-out` writes the body for `POST /v1/trust-root/import`.

Do not import a successor into a node that shares a mesh with others until the release notes say that mesh is ready.

**`sub_delegation` is carried as a scope string.** Verify v23.8.0's charter is a closed map (`recovery_commitments`,
`scope`, `halt_fuse_secs`, `attach_window_secs`, `receipt_cadence_secs`, `receipt_quorum`, `transparency_services`);
a `sub_delegation` member is `genesis_bundle_schema`. The text says the charter "carries `sub_delegation`" without
naming a member, so the tool adds `sub_delegation` to `charter.scope`. This is an open question for the text and
Verify to settle before the real amend is signed.

## The steps against CEREMONY.md section 3

| # | CEREMONY.md | Here | State |
|---|---|---|---|
| 1 | each holder's `key:record`: `identity_type` {`accord_holder`}, no `valid_until`, `attestation_evidence` with `hardware_class`, `pq_custody` `removable_offline` and the chain | `Ceremony::step1_holder_records` → `holder-record-<i>.cose`. Pins each holder's genesis key. Refuses a custody that is not `removable_offline` or has no chain, a repeated holder, fewer than two holders, and a recovery commitment that is shared, over the signing key, or carried by an earlier bundle | done (software key + mock chain) |
| 2 | each seat's `key:record` {`node`}, `valid_until` ≤ 365 days, and its `identity:occurrence` binding with `transport_destination`, the two X-Wing keys at the payload's top level | `Ceremony::step2_seats` → `seat-record-<i>.cose`, `seat-binding-<i>.cose`, `<seat>.transport.json`. The binding: `refs.head` and `refs.also.cites` = the seat's own record; `dial_hints` with ≥ 1 tcp hint; `device_class` `server`; `identity_key_id` = `occurrence_key_id` = `author` = CWT `sub` = `iss` = the seat; X-Wing keys 1216 bytes, halves not reused on the row | done |
| 3 | each holder's pre-signed halt, sealed; `author` = the holder, no row named | `Ceremony::step3_halt` → `sealed/halt-SEALED-<i>.cose`. Family `accord:invoke:constitutional:.halt_id`, `sub` = `accord_root` = `family_key_id`, closed payload (`author`, `accord_root`, `invocation_id` `genesis-halt-<name>`, 32-byte fresh `nonce`, `asserted_at`, `valid_until` = t0 + 365 d). Only under the holder's step-1 key; one per holder; nonces distinct | done; the trace carries the halts' decoding and hash with `cose_hex` null, as 21-Nov's |
| 4 | the genesis: `ceg-genesis-bundle/2`, version 1, no `prev`, `holders`, `serve_nodes`, charter with `halt_fuse_secs` and one new `recovery_commitments` entry per holder; every holder signs | `Ceremony::bundle_payload`, `Ceremony::step4_voice` → `voice-<i>.cose`, `terms.json`, `ceremony.json`, `key_material.json`, `trace.json`, `SHA256SUMS`, `WITHHELD.txt`. Minted only once every halt exists (the `publish_ungated` plant); each voice under the holder's step-1 key, CWT `sub` = `family_key_id`, `iat` = ⌊t0/1000⌋ | done |
| 5 | the anchor: holders' thumbprints; the object id once published | the object id is in `terms.json`; the self-check reads the bundle under the thumbprint anchor | publishing is the steward's, not the tool's |
| 6 | release and upgrade | — | not the tool's |
| 7 | every key's own `key:record` | — | not built |
| 8 | each owner's acceptance edge (under the owner's GENESIS key) | — | not built |
| 9 | each owner-binding; a canonical seat's at federation scope, `infra:attest`, its named operator's person key | — | not built |
| 10 | each community's founding record (a grant names ONE duty) | — | not built |
| 11 | the first drill within 7 days | — | not built |

All statements of steps 1 to 4 carry the one agreed instant `t0` as `asserted_at` (and `iat` = ⌊t0/1000⌋), as the
21-Nov ceremony did.

### The 2026-11-29 ruling, where it is enforced

| Constraint | Where |
|---|---|
| every holder accepts under its GENESIS key | steps 3 and 4 accept only a signer whose thumbprint is the step-1 key and the identity reference's thumbprint (`Ceremony::pinned`); the acceptance edges of step 8 are not built |
| no holder key rotates beside an open bundle | the step-1 key is pinned until the bundle is minted; any other key under a holder's name is refused at steps 3 and 4 |
| the halts are pre-signed under the keys the first bundle seats | step 3 uses the pinned keys; the self-check and the tests verify every halt with `verify_invocation_row` against `HaltRoster::from_placement` of the Valid bundle |
| a serve seat's binding carries a `tcp` dial hint and cites its own key record | step 2 refuses a seat with no tcp hint; the binding names its record in `refs.head` and `refs.also.cites` |
| a grant names ONE duty | belongs to steps 9 and 10, not built |
| no bundle reuses a spent recovery commitment | step 1 refuses any commitment in `--prior-key-material` (stricter than spent: no earlier commitment returns), a shared one, one over the holder's own key; `bundle_payload` refuses one over any seated signing key; step 2 refuses a seat whose key a commitment commits to |
| X-Wing keys at the top level of the seat's `identity:occurrence`; `device_class` `server`; `identity_key_id` = `occurrence_key_id` = `author` = CWT `sub` = the seat | step 2, and the test `the_seat_binding_is_the_seats_own_occurrence` |

## What checks the output

- The tool's own check (`check.rs`), run before anything is written: `read_genesis_bundles` (Verify v23.16.0) under a
  thumbprint anchor must answer Valid with every holder counted; every halt must verify under the bundle's roster;
  each holder's custody chain must verify, and no two leaves may name one device.
- `cargo test`:
  - `tests/dry_run.rs`: the dry run's package read back from disk, as a node would read it, through
    `read_genesis_bundles` under both anchors (Valid), with no anchor (not anchored), and under the production
    baked roots (`genesis_holder_custody` / `custody_chain_invalid`: a dry run seats nobody in production); every
    halt through `verify_invocation_row`; the file layout and `SHA256SUMS`; each statement's protected header and
    payload shape against the 21-Nov `trace.json`; `formal/ceremony/check_trace.py` (with `--plants`) over the
    dry run's trace; and each constraint above refused at mint.
  - `tests/amend.rs`: the dry-run amend read Valid from disk over its predecessor, Waiting without it, and
    `genesis_bundle_prev_not_valid` over a broken one (a voice dropped; a signature flipped); rules 1 to 4 each
    refused at mint, and each shown refused by Verify too (`genesis_bundle_count_unmet`, a fork in `find_forks`)
    when the same bundle is signed without the tool's checks.
  - `tests/real_package.rs`: the REAL 21-Nov package, read only, `SHA256SUMS` checked against the timestamped hash,
    through `read_genesis_bundles` under the baked production roots and the holders' thumbprints (Valid), and the
    successor payload built over it in memory (never signed).
  - `tests/join_vectors.rs`: Verify v23.16.0's `genesis_join_v2.json` (47 cases) and its four pool files, vendored
    byte for byte from the tag and pinned by the same SHA-256 Verify's own test pins, each giving its declared
    verdict.

  The shape and check_trace tests read `../../../CIRISConstitution` (override with `CIRIS_GENESIS_RECORD` and
  `CIRIS_CHECK_TRACE`) and skip, saying so, where it is absent.

## Signers: what is done and what is not

`signer.rs` defines `CeremonySigner` (`public_key`, `sign`, `custody`). Every step takes `&dyn CeremonySigner`.

- Done: `SoftwareSigner`, a software composite key (dry-run test keys only), and the dry run's custody evidence from
  CIRISVerify's `test_support::MockYubicoCa` (inert against the baked Yubico roots).
- Done (2026-12-14): `TokenSigner` (`pkcs11` feature, on by default). A holder's Ed25519 half on its YubiKey (PIV
  slot 9c, through ciris-keyring's PKCS#11 signer, the one ciris-server's `accord sign-bytes` uses) and its ML-DSA-65
  half from a seed on removable media, signing through `ciris_crypto::composite::SplitCompositeSigner`. It signs
  `sign-draft` only: it states no custody evidence (no attestation chain is exported), so it mints no genesis.
  Not exercised by any test (no token on CI); the rehearsal test runs the same path with software seeds.
- Not done: a seat operator's offline signer for step 2 (the seat key is a software key in the dry run); a
  multi-session flow (each holder signing on its own machine and the voices gathered); the steps 5 to 11 above.
