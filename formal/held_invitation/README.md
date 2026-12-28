# HeldInvitation: a held invitation, passed between a person's own devices

`HeldInvitation.tla` adapts `formal/add_device/AddDevice.tla` (a device joining through its owner's first
device on edge's first-contact opaque plane) to CIRISServer#982: an invitation is one sealed envelope per
binding key of the invitee's live devices at send time, so a device the invitee adds later holds no copy.

Two repairs are compared under one vocabulary:

- **Reseal**: the inviter seals the invitation again to the new device's key (persist `owed_by`
  InvitationSeal). The envelope travels the person's mailbox, which hands a recipient's envelope to ONE node
  that answers for the recipient (edge `mailbox.rs`: anycast, "delivered" recorded at the first node that
  claims the recipient id).
- **Pass**: a device of the person that holds the invitation passes the opened plaintext to the person's
  later device over the seat channel, which answers only for a node the person owns. Nothing is signed: the
  proposal inside is the inviter's.

The adversary sends any number of envelopes, sees every ciphertext, holds the plaintext of a real invitation
the inviter made to the adversary itself, and may ask any device for anything. It cannot forge the owner's
signature (so cannot become a device of the person, `formal/add_device`), nor the inviter's, nor open an
envelope sealed to another key.

Run: `java -cp tla2tools.jar tlc2.TLC -deadlock -config HeldInvitation_<name>.cfg HeldInvitation.tla`
(TLC 1.7.4; each config under five seconds).

| config | design | expectation | TLC verdict (2026-12-11) |
|---|---|---|---|
| `pass` | Pass and Reseal, mailbox unreliable | all invariants, and the later device holds the invitation | **no error**, 1,520 distinct states |
| `pass_only` | Pass alone, mailbox unreliable | the same | **no error**, 392 distinct states |
| `reseal_only` | Reseal alone, mailbox unreliable (server 0.6.10 as first built) | liveness fails | **violated** (as found in the harness): the envelope reaches the node that cannot open it |
| `reseal_reliable` | Reseal alone, an envelope always reaches the node whose key it is sealed to | liveness holds | **no error**, 496 distinct states. This is edge's fix: address each envelope to the exact key it is sealed to, and claim only what the node can open |
| `nocheck` | a device lists whatever opens | `Inv_ListsOnlyOwn` violated | **violated** (as designed): the adversary re-seals its OWN invitation to the person's device |
| `toany` | a device passes to whoever asks | `Inv_OnlyOwnDevices` violated | **violated** (as designed) |
| `nogate` | every device may answer | `Inv_OneAnswer` violated | **violated** (as designed): one device accepts, another declines |

## Invariants

- `Inv_OnlyOwnDevices`: the invitation's plaintext reaches only keys the owner signed as devices.
- `Inv_ListsOnlyOwn`: a device shows its person only invitations made to that person.
- `Inv_OneAnswer`: one answer row for the person, whichever device signs it.
- `Inv_ListedIsHeld`, `Inv_Type`.
- `Prop_LaterDeviceHolds` (liveness): once the later device is live it comes to hold the invitation, or the
  invitation was answered first.

## What it requires of the implementation

1. **Pass only to a live device of the same person.** The seat channel already answers only for a node its
   own person owns (`AddDevice::on_own_node`); the pass must use that door and no other.
2. **The receiving device checks the proposal names its own person** before listing it. Passing adds a way
   in for an envelope the inviter never addressed to this person (`nocheck`).
3. **One device answers.** With the invitation on two devices, both can answer (`nogate`). This is not new
   with the pass: the inviter already seals to every device live at send time. The accept and the decline
   must go through the exchange claim (CC 3.1.3.1), or the door must refuse a second answer row.
4. **Stop passing once an answer is held.**
5. **Fairness is per envelope.** The first run of `reseal_reliable` failed: with fairness on "some envelope
   is received", a flood of the adversary's own envelopes counted as delivery. A mailbox must not let one
   sender's envelopes starve another's.

## What it does not model

Expiry and withdrawal of the proposal (an expired proposal is refused at the answer, as today); a revoked
device (a pass to a device whose revocation the passing device does not hold yet is the same exposure as the
inviter's own seal to it); the size of the plaintext (the seat channel carries it in parts); the mailbox
itself, which is edge's `Mailbox.tla` (one node per recipient today; edge is extending it with two nodes of
one person, a claimed-but-cannot-open action, and hold-until-advertised). The exchange claim is an oracle
here, as the matching code is in `formal/add_device`.
