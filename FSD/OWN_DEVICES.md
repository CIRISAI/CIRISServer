# FSD: a person's own devices (CIRISServer#1157, 0.7.14)

Each device of a person holds one key of the person's device list (CC 3.3.6.4). A
node that serves what is below names `self:devices` in `features` of
`GET /v1/federation/conformance`; without the word the app hides the page. All
routes need the owner's session, and a delegate cannot use them.

## 1. One key for each device

The device a person began with speaks with the person's first key and has no second
one (`src/rooms/one_key.rs`). A home from before 0.7.14 has a second key there: it is
taken off the list by itself where the two keys are more than half of the list, so at
up to three live keys. At four and more it stays until the list is shorter.

## 2. The rule for a removal

- More than half of the live keys: at once. One device asks, and the person presses
  the same on another.
- One device alone: it asks, waits a day, and then removes. The day begins again where
  the device being removed signs something during it. An objection on that device ends
  it.
- Each private room has its own list, by the same rule; the device reads there until
  its key is off that list too.
- Afterwards the ownership of the device's node ends, and what contacts were given to
  reach it is withdrawn.
- Nothing is done by itself unless the person pressed, or the end of the ownership is
  stated. A day goes on over restarts.

## 3. Which key is on which device

No row says so. `src/own_devices.rs` reads it from the two rows that are signed
together when a device is added: the key's place on the list, and the ownership of the
node. An announced device has the second row twice. Where a key could be another
device's, `node` is null and `can_remove` is `unknown`: the key can be taken off the
list, and the app cannot say which device it is.

## 4. Routes

`GET /v1/self/devices` answers
`{ devices, alone_waits_ms, live_keys, needed }`, each device with

| Field | |
|---|---|
| `key`, `keys` | its keys on the list; `key` names it in the routes below |
| `node` | its node, or null |
| `this_device`, `first` | the one that answers; the one the person began with |
| `label`, `device_class` | the name the person gave it; what it said it is, or null |
| `added_at_ms`, `last_seen_ms` | or null |
| `can_remove` | `yes`, `start_over` (this device), `unknown` (its node is not known) |
| `needed` | how many keys decide at once |
| `if_asked` | what a press here comes to: `now`, `waits`, `needs_another_device` |
| `removal` | null, or how it stands (below) |

`POST /v1/self/devices/{key}/remove` asks, or says yes to what another device asked.
It answers `state` and, for the rooms, `rooms_ended`, `rooms_waiting`, `rooms_until_ms`.

`GET /v1/self/devices/{key}/removal`: how it stands; nothing is signed.
`DELETE` takes this device's own request back.

| `state` | |
|---|---|
| `removed` | it is off the list |
| `waiting` | a day runs, until `until_ms` at the earliest (only the device that asked knows that one) |
| `needs_another_device` | another device has to press too |
| `objected` | its person said on it that it is still theirs (`by`) |
| `after_another` | another removal comes first (`another`) |

With it: `request`, `asked_by`, `since_ms`, `agreed` (the keys that said yes),
`can_agree`, `can_take_back`, `not_before_ms`, and `again`: null, `used` (the device
signed something during the day) or `came_back` (after it was off).

On the device that is being removed: `GET /v1/self/removal-requests`, and
`POST /v1/self/removal-requests/{request}/acknowledge` or `/object`.

The event `device_removal` and the wake of a closed phone: `FSD/NOTIFICATIONS.md`.
