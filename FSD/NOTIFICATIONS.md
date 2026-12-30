# Notifications: one rule, one screen, three push services

Status: agreed between Server and Client on 2026-12-30 in shape and names. Building: step 1.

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
| Is the app in front, is that chat open, is this device in a call | the app | the node cannot know; the app shows less for these, never more |
| "May this one wake me?" | the phone's node decides, the gateway checks | the gateway needs no contact list |
| Apple, Google, open standard | the gateway, one sender each | everything before that is the same |

## 2. Settings

`GET /v1/self/notifications` and `PUT` of the whole document with the `revision`
that was read. Both answer `{ settings, dnd_on }`; `dnd_on` is whether do not disturb
is on at this moment. An older `revision` is refused with 409 and the present
document, an unknown field with 400 and its name. Owner's session, this device only.

```json
{
  "v": 1, "revision": 7, "on": true,
  "messages": { "mode": "sound", "sound": "default", "vibrate": true },
  "calls":    { "mode": "sound", "sound": "default", "vibrate": true },
  "requests": { "mode": "silent" },
  "people": { "<person>": { "messages": {}, "calls": {}, "mute": { "until_ms": null }, "always": false } },
  "rooms":  { "<room>":   { "messages": {}, "calls": {}, "mute": { "until_ms": 1798700000000 } } },
  "dnd": {
    "now": { "until_ms": null },
    "schedule": [ { "days": [1,2,3,4,5,6,7], "from": "22:00", "to": "07:00" } ],
    "utc_offset_min": -360,
    "repeat_calls": true
  },
  "push": { "on": false }
}
```

- `mode`: `sound` (rings, or makes its sound), `silent` (shown, no sound, no
  vibration), `off` (nothing shown outside the app; the chat still counts it).
- `on`: notifications on this device at all. Off: `show` is false for everything.
- A field left out takes the next more general value, at last `sound`,
  `default` and `true`; for `requests` the last is `silent`.
- `mute` and `dnd.now`: not there is off; `until_ms` null is on until it is turned
  off; a time is on until then.
- `requests` are contact requests and invitations to a room. They can come from
  strangers, so they are shown while CIRIS runs, silently (the owner, 2026-12-30),
  and never wake a closed device.
- `days`: 1 is Monday, 7 is Sunday, the day the span begins. `to` not later than
  `from` ends the next day.
- `utc_offset_min`: this device's zone in minutes ahead of UTC. The app sends it
  with a schedule and again when it has changed (a node inside a phone app cannot
  always read the zone). Left out, the node takes its own.
- `sound` is a name (`a-z 0-9 _ -`) from the list the apps carry (section 6);
  `none` is vibration only. The node does not know the list; an app plays
  `default` for a name it does not know.
- What a person is set to here never leaves the device: nobody learns that they
  are muted, and the caller sees an ordinary ring.
- A node that has all this names `self:notifications` in `features` of
  `GET /v1/federation/conformance`. Without the word the app hides the screen.

## 3. The rule

`decide(what, who, room, at) -> { show, sound, vibrate, through_dnd }`
(`src/notifications.rs`), in this order:

1. Blocked: nothing.
2. The most special setting wins. Chat of two: person, then general. Group: room,
   then general; a muted group stays muted whoever writes. A person's own sound is
   used in groups too, where the group makes a sound at all.
3. Muted: as `silent` for messages and calls.
4. The caller chose "Tell them, don't ring": at most `silent`.
5. Do not disturb (by hand or by schedule) turns `sound` into `silent`, except:
   - the person is marked `always`;
   - `repeat_calls` is on and the same person calls a second time within 3 minutes.
6. A second call counts when it is another call (another call id), and the first
   was missed or given up. One that was declined or answered was heard, and does
   not count. A person
   who is set to `silent`, `off` or muted does not get through by calling again:
   the exception is for do not disturb, not for somebody silenced on purpose.

The node says the answer as `tell: { show, sound, vibrate, through_dnd }` with each
thing it announces: on `call_ringing`, on `call_notice`, in `GET /v1/calls/ringing`,
and on the event for a new message or request, which names the chat so that a tap
opens it. (`alert` is taken: on a call it is the caller's wish.) `sound` null is no
sound. An app that finds no `tell` does what it does today.

`GET /v1/self/notifications/events` (owner's session) is the stream of what comes in:

- `message { room, person, at_ms, tell }`: a message or a file in a chat. `room` is
  the id the chat has in the list; `person` is null where this device does not know
  yet whose key it is. It never says what the message holds.
- `request { person, waiting, tell }`: somebody asks to be a contact.
- `invitation { room, person, waiting, tell }`: somebody invites into a room; the setting is
  the one of `requests`. `person` is null until it is proven that the invitation is
  from them: a claim could put any name on a locked phone. The same invitation sent
  again is no event.
- `resync {}`: more came than this reader took; the lists hold everything.

No event for a person's own words from another of their devices, for somebody they
block, for edits and withdrawals, and for what was written before this device was in
the chat. Many at once are one event for each writer and chat. `request` and `invitation`
come at most every 5 seconds, each about the newest, with `waiting`, how many wait.
Rings stay on
`GET /v1/calls/events`.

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
- **Sounds**: made from numbers in the app's shared code, the same everywhere; a
  build step writes the files the phones need. Calls: `default`, `bell`, `pulse`,
  `soft`. Messages: `default`, `chime`, `tick`, `soft`. A person's own file comes
  later.

## 7. The screen

**Me → Notifications**

- Notifications on this device: on/off. The system's permission is asked for here.
- Also when CIRIS is closed (push): on/off, with the sentence of who learns what;
  greyed out with the reason without an announced identity.
- Messages: ring/silent/off, sound, vibration.
- Calls: ring/silent/off, ringtone, vibration.
- Contact requests: silent/sound/off.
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
   CIRIS runs: on computers and Android also in the background, on the iPhone only
   in front or in a call, and the screen says so. No push needed.
2. Handles, gateway, the three senders: a closed phone shows "Something new in CIRIS".
3. The person's own sound with the app closed (iOS extension, Android channels).
4. A real ringing screen with the app closed (CallKit and PushKit; Android's call
   notification).

Until step 4 a call to a closed phone is a notification and not a ring. The screen
says so. A ring lasts 45 seconds; whether a woken phone is up in time to answer has
to be measured on real phones in step 2.

## 9. However many ask

Contact requests and invitations are the one door open to everybody who has a
person's code (the owner, 2026-12-30: thousands or millions must be "just a number
and some options to address"). Until 0.7.11 the node read one page of 512 rows
addressed to the person, in the order of their ids: beyond that, which requests
were seen was chance, and whether a contact had added the person back was read from
the same page. Now (`src/rooms/asked.rs`, named by `contacts:requests_paged`):

- Every request is read once and kept in the order it came to this device. The date
  a sender states changes nothing.
- `GET /v1/contacts/requests?limit=&before=` gives a page, the newest first: entries
  with a `cursor`, `total`, `ignored_total`, and `next`, the cursor of the next page.
  `&ignored=true` gives a page of the ignored ones. `limit` is 1 to 200. Without a
  query the newest 100 of both.
- `POST /v1/contacts/requests/ignore-all { up_to }` puts away everything up to a
  cursor, answers `{ ignored, total, ignored_total }`; one that comes later is not
  put away unseen. `DELETE` brings them back; what was ignored by itself stays so.
- `GET`/`PUT /v1/contacts/requests/settings { who_may_ask: anyone | nobody }`, for
  this device. With `nobody` none is shown or told and the sender learns nothing.
  They still reach the store; a refusal at the door would be Edge's and Persist's.
- `GET /v1/self/invites?limit=&before=` the same way. At most 100 invitations are
  kept from people who are no contacts, and at most 5 that carry a contact's name
  without its being proven. Further ones are not kept, only counted in the log.
  With `nobody`, only those proven to be from a contact are shown.

What fills the store is bounded by Edge (`mesh/strangers.rs`): 16 MiB on a phone,
64 MiB on a home computer, an eighth of it a day.

## 10. Who builds what

- **Server**: settings, rule, events, handles, gateway, the three senders.
- **Client**, once for every app: the screen, the sounds, the Android push service,
  opening the sealed body, the iPhone extension (Swift; it is too small for the
  shared code).
- **Agent**, what only an app project holds: the extension's target, the push
  entitlement and shared container, Google's library and its file.
- **The owner**: Apple's key and the Google project; every release and every canonical.
