# Field baseline: first NAT-traversed peer-to-peer video call (2026-12-02)

**Status: PROVEN IN THE FIELD on 0.5.255. Server 0.6.0 must not ship below this.**

Two real installs, on two home networks in two countries, each behind its own NAT,
held a video call over a NAT hole-punched direct link. Neither node had a public
address. The canonical brokered the call but carried no media while the punched
link was up. When the punched link dropped, the call carried on over the relayed
path without ending.

## The stack

| | Side A (owner's desktop) | Side B (second person, Windows 11) |
|---|---|---|
| server | 0.5.255 | 0.5.255 |
| edge | 45.3.1 (paced egress, peer_reach, KeyframeWanted, R35 egress budget) | 45.3.1 |
| agent | folded (split home: actor/node) | 2.24.0-stable |
| keys | software tier | software tier |
| room | private pair chat (`chat:pair:v1:…`), MLS-keyed A/V group, epoch 1 | same |

## What happened (side A's node log, UTC)

| Time | Event |
|---|---|
| 16:10–16:20 | 6 direct-link proposals fail (`PunchFailed` / `Rejected(16)`); every link keeps its relayed path |
| 16:13:42 | a first call join publishes nothing (`published=0`, left after 7 s) |
| 16:21:34 | **direct link ESTABLISHED over a punched interface** (the peer proposed; this side accepted, `shares_room=true`) |
| 16:22:59 | call joined; A/V leg up in 172 ms over a link keyed by its transit KEX; the peer's streams arrive bound by its hybrid signature |
| 16:22:59–16:26:04 | three short sessions (audio, then video, then audio): 979, 9,143 and 2,136 chunks published |
| 16:26:07 | **the long session joins, with video** |
| 16:27:17 | uplink backlog of 612 ms under the egress budget (~467 kbit/s) → shed to one direct child (G8); load tier 0 → 1 |
| 16:27:33 | a second direct link ESTABLISHED over a punched interface |
| 16:29:48 | load tier back to 0 (cooldown) |
| 16:32:32 | a second backlog (607 ms, ~447 kbit/s budget) → the same shed; tier 0 → 1 |
| 16:32:48 | **direct link LOST**: the punched interface went down and the link returned to its relayed path. The call did not drop |
| 16:34:39 | load tier back to 0 |
| 16:39:38 | call left after **13 min 31 s, 50,399 chunks published** |

## What this proves

- **NAT traversal:** the direct-link facilitator, the punch and the link upgrade work between two NAT'd homes (edge #805 item 8).
- **Call keying:** a private pair room's MLS group keys the A/V group. Each leg is keyed by its link's transit KEX, and each stream's chunk key is bound by its publisher's hybrid signature.
- **Degradation:** the egress budget and the G8 shed held a sustained video call on a constrained uplink. The load tier rose and recovered twice.
- **Fallback:** losing the punched interface mid-call fell back to the relayed path without ending the call.

## What it did not prove, and what was rough

- **Punch success rate:** 2 established out of 8 attempts in 30 minutes. The first six failed (`PunchFailed`, `Rejected(16)`).
- **Wasted first link:** one A/V link the peer dialled carried no application frame inside the establish window (`responder_link_up` timeout). It stayed up.
- **Dropped control frames:** an ALM control frame was dropped at the A/V sink when the per-link control queue filled (`av_inbound_control_dropped`) as a session ended.
- **One log file is broken:** the node's lines left the host's `latest.log` seconds after boot on both machines. `serve_with_python_adapter` re-installed the node's own dated file over the host's Python sink. It is fixed on 0.5.256 and 0.6 (one log file: once the host picks Python `logging`, a later file-sink request leaves it in place).
- **Not measured here:** codec, resolution, frame rate and per-leg loss. Neither node logs them at INFO. Edge's counters are the source.

## What 0.6.0 owes

0.6 moves calls to edge 47's call wire (`src/call_routes.rs`, `src/call_ring.rs`) and the
rooms to MLS (#918). This baseline is the bar for the roll:

1. A two-node call in a private pair room between two NAT'd homes, with a punched direct link.
2. A call that outlives the loss of its direct link (falls back to relay).
3. The egress budget and shed path under a sustained video uplink.

The native harness (`harness/native`, FSD/SERVER_0_6_HARNESS.md) proves the call on
loopback only. It has no NAT topology, so (1) and (2) stay a field check until the
harness grows one. Track this under #925 (calls after a restart) and the edge roll release.
