# Notifications: one rule, one screen, three push services

Status: DRAFT for agreement between Server and Client, 2026-12-30. Nothing here is built.

The owner's order of 2026-12-30: a settings screen for notifications, agreed with
the Client and built, that answers:

1. a visible notification, "Something new in CIRIS", is right to begin with;
2. only contacts and people you share a room with may wake you;
3. sounds per person; ring, silent, do not disturb, and somebody who calls
   repeatedly gets through (an emergency); one design for Apple, Google and the
   open standard.

Builds on: CIRISServer#1106 (gateway), CIRISAgent#1495 (the apps' half),
CIRISAgent#1496 (without Apple and Google), CIRISClient#510, #675, #676.
The ruling of 2026-12-24 stands: push is for people with an announced identity,
sent by the canonicals; no message is held in between.

## 1. Where each thing is done, once

| Thing | Where | Why there |
|---|---|---|
| The settings | the node, per device | one store and one route for every app |
| "Does this make a sound?" | the node, one function | the app is told the answer, no app repeats the rule |
| Showing and sounding | the app | only it can talk to the system |
| "May this one wake me?" | the phone's node decides, the gateway checks | the gateway needs no contact list |
| Apple, Google, open standard | the gateway, one sender each | everything before that is the same |

## 2. Settings

`GET /v1/self/notifications` and `PUT` of the whole document with the `revision`
that was read (an older one is refused). Owner's session, this device only.

```json
{
  "v": 1, "revision": 7,
  "messages": { "mode": "sound", "sound": "default", "vibrate": true },
  "calls":    { "mode": "sound", "sound": "default", "vibrate": true },
  "people": { "<person>": { "messages": {}, "calls": {}, "muted_until_ms": null, "always": false } },
  "rooms":  { "<room>":   { "messages": {}, "calls": {}, "muted_until_ms": null } },
  "dnd": {
    "until_ms": null,
    "schedule": [ { "days": [1,2,3,4,5,6,7], "from": "22:00", "to": "07:00" } ],
    "repeat_calls": true
  },
  "push": { "on": false }
}
```

- `mode`: `sound` (rings, or makes its sound), `silent` (shown, no sound, no
  vibration), `off` (nothing shown outside the app; the chat still counts it).
- A field left out takes the next more general value.
- `sound` is a name from one list that every app carries (section 6).
- What a person is called here never leaves the device: nobody learns that they
  are muted, and the caller sees an ordinary ring.

## 3. The rule

`decide(what, who, room, at) -> { show, sound, vibrate, through_dnd }`, in this order:

1. Blocked: nothing.
2. The most special setting wins. Chat of two: person, then general. Group: room,
   then general; a muted group stays muted whoever writes. A person's own sound is
   used in groups too, where the group makes a sound at all.
3. `muted_until_ms` in the future: as `silent` for messages and calls.
4. The caller chose "Tell them, don't ring": at most `silent`.
5. Do not disturb (by hand or by schedule) turns `sound` into `silent`, except:
   - the person is marked `always`;
   - `repeat_calls` is on and the same person calls a second time within 3 minutes.
6. A second call counts when it is another call (another call id), and the first
   was missed or given up. One that was declined here does not count. A person
   who is set to `silent`, `off` or muted does not get through by calling again:
   the exception is for do not disturb, not for somebody silenced on purpose.

The node says the answer with each thing it announces (`call_ringing` gets an
`alert`; new messages get an event with the same `alert`). An app that finds no
`alert` (an older node) does what it does today.

## 4. Who may wake

- The phone's node makes one random 16-byte **handle** for each contact and each
  person it shares a room with, and tells it to that person's devices over the
  links between the nodes (as addresses are told since 0.7.11).
- It gives the gateway its push token and the hashes of the handles, each with
  what it may wake for: messages, calls, both, or neither (`off`).
- A wake names the target and the handle. A handle the gateway does not find
  wakes nobody. The answer is `accepted` either way, so asking tells nothing.
- Block somebody, remove a contact, leave a room: the handle is gone from the next
  table, which is sent at once.
- Limits are counted separately for calls and messages: with one common gap of a
  minute, a message would hold back the call that follows it. A second call within
  3 minutes must get through.

Who learns what: Apple, Google or the chosen push service learn that this device
was woken, and when. The gateway also learns the push token, how many handles there
are, and which node asked for a call or for a message. It is told no names, no
rooms and no contents. None of it becomes a row.

## 5. One wake, three services

The phone makes one key pair and one secret (Web Push, RFC 8291). The gateway seals
one small body to it, the same for all: `{ v, kind: message|call, handle, nonce }`.
The visible text is always the app's own "Something new in CIRIS".

| | Apple | Google | Open standard (Web Push, UnifiedPush) |
|---|---|---|---|
| Registration | device token, `sandbox` | device token | endpoint address |
| Sent as | visible alert, `mutable-content: 1`, sealed body beside it | data message, high priority, sealed body | the sealed body itself, `Urgency: high`, `TTL` |
| Who shows it | iOS, or our extension with the person's sound | the app | the app |
| Gateway's key | from the publisher | from the publisher | made by the gateway itself (VAPID) |
| Token is dead | 410 | `UNREGISTERED` | 404 or 410 |

An endpoint of the open standard is an address the phone names. The gateway sends
there only over https, follows no redirect, and never to a private or local address.

The December draft (`feat/push-to-wake-gateway`) gives the frame. Changed: the
request number (0x0A03 is taken since 0.7.11), the token host is fixed to
`oauth2.googleapis.com`, settings are `notify.*` rows and the keys are files under
`<home>/modules/notify/secrets/`, the registry lies in the same place.

## 6. What the systems allow

- **Android.** A channel's sound and importance are fixed when it is made; after
  that only the person can change them. So: one channel for messages, one for
  calls, one more for a person only when they are given their own sound, and a new
  one when that sound changes. Getting through the phone's own do not disturb needs
  a separate permission. A muted wake must not be sent at all: Google lowers the
  priority of an app whose messages show nothing.
- **iPhone.** With the app closed, the general sound plays until the extension
  exists; the extension has about 30 seconds and then the plain text is shown.
  Sounds are under 30 seconds, as wav, aiff or caf. Dropping a notification entirely
  needs Apple's leave, so a muted wake must not be sent here either. A real ringing
  screen needs Apple's call push, where every push must report a call.
- **The phone's own do not disturb is above ours.** The screen says so and links to
  the system's settings.
- **Sounds**: one list of names, the same files in every app. A person's own file
  comes later.

## 7. The screen

**Settings → Notifications**

- Notifications on this device: on/off. The system's permission is asked for here.
- Also when CIRIS is closed (push): on/off, with the sentence of who learns what;
  greyed out with the reason without an announced identity.
- Messages: ring/silent/off, sound, vibration.
- Calls: ring/silent/off, ringtone, vibration.
- Do not disturb: now (1 hour, until tomorrow, until I turn it off), times of day
  and days, "Somebody who calls again within 3 minutes gets through", people who
  always get through.
- People and chats with their own settings (a list, each leads there).

**On a contact, and in a chat's menu: "Notifications"**

- Messages and calls: like the general setting / ring / silent / off; own sounds.
- Mute for 1 hour, 8 hours, until I turn it on.
- Always gets through do not disturb.

## 8. Steps

1. Settings, rule, screen, and what is broken today (CIRISClient#676): works while
   CIRIS runs, on computers and phones. No push needed.
2. Handles, gateway, the three senders: a closed phone shows "Something new in CIRIS".
3. The person's own sound with the app closed (iOS extension, Android channels).
4. A real ringing screen with the app closed (CallKit and PushKit; Android's call
   notification).

Until step 4 a call to a closed phone is a notification and not a ring. The screen
says so. A ring lasts 45 seconds; whether a woken phone is up in time to answer has
to be measured on real phones in step 2.

## 9. Open between Server and Client

1. Does the node decide (section 1), or shared Kotlin code? Proposed: the node.
2. Settings per device, or the same on all of a person's devices? Proposed: per
   device, with "use these on my other devices" later.
3. The list of sounds, and who makes them.
4. Who builds the parts that are in CIRISAgent's apps too (service, extension).
