"""0.7.7 contacts: a person's second device and its direct links to contacts,
and the end of a contact on every node of the person.

Loaded with `ciris-harness server <scenario> --scenarios harness/scenarios_077`.

- `c077_contact_offline_device` (CIRISServer#1086, #1040): Alice and Bob are
  contacts; Bob's node is DOWN when Alice's second device (the phone) joins.
  The phone adopts Bob from Alice's rows and its catch-up addresses the phone
  to Bob while Bob is still away (`catch-up: this device is addressed to a
  contact now`). Then Bob returns: the phone refuses none of Bob's
  direct-link requests (`direct_request_refused_no_standing` stays where it
  was) and a direct link between the two is accepted. The built-in
  `add_device_then_contact` keeps the contact online throughout, which is
  why it missed the fault: the catch-up left out a contact whose dial hint
  had just been re-recorded, and an offline contact's hint is re-recorded
  about once a minute.
- `c077_accept_while_first_away` (CIRISServer#1020 point 4): Alice's first
  device is DOWN; Bob adds Alice by the code her phone gives, and the phone
  accepts. The phone holds no key of Alice's and her other node does not
  answer, so the add cannot address the rows; the catch-up does it with the
  phone's own seated key, and Bob and the phone link directly.
- `c077_remove_contact` (CIRISServer#956, CC 2.6.8): A adds B, B accepts,
  the link goes direct; B removes A: B's rows addressed to A are withdrawn
  (`rows_withdrawn`), the direct link is retired
  (`direct_link_retired_no_standing` on B), A's next proposal is refused by
  B (`direct_request_refused_no_standing` on B), and B no longer lists A.
  B adds A again: the rows are addressed again and the link goes direct
  again.

Every node is `hidden` (no dial hint, as behind NAT), so the people's links
cross the canonical and are the ones a direct link is proposed on.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from ciris_harness.server.mesh import MeshError, Node, wait_for
from ciris_harness.server.scenarios import Ctx, _direct, _people

ADDRESSED_NOW = r"catch-up: this device is addressed to a contact now"
NOT_ADDRESSED = r"catch-up: (this device is not addressed to a contact yet|an accepted contact has no owner binding)"
REFUSED = r"direct link: refused a peer's request"
DIRECT_LINES = r"direct link|catch-up|contacts:"


def _node_named(ctx: Ctx, name: str) -> Node:
    n = ctx.mesh.nodes.get(name)
    if n is None:
        raise MeshError(f"this stage needs the node {name!r}; the topology has {sorted(ctx.mesh.nodes)}")
    return n


def _lists(n: Node, person: str) -> bool:
    st, body = n.api("GET", "/v1/contacts")
    rows = (body or {}).get("contacts") if st == 200 and isinstance(body, dict) else None
    return any(r.get("identity") == person for r in (rows or []))


def _addressed_lines(n: Node, person: str) -> List[str]:
    return [line for line in n.grep(ADDRESSED_NOW) if person in line]


def _key(n: Node) -> str:
    """The node's key id (read once from its node code)."""
    if not n.node_key_id:
        n.node_code()
    return n.node_key_id or ""


def _about(n: Node, peer: Node, pattern: str) -> List[str]:
    """`n`'s log lines since its start that match `pattern` and name `peer`'s
    node, by its full key id or the short form edge logs (`peer=kSqypdKu`)."""
    key = _key(peer)
    short = key.rsplit(":", 1)[-1][:8] if key else ""
    return [line for line in n.grep(pattern, since_start=True) if key and (key in line or (short and short in line))]


def _established(n: Node, peer: Node) -> int:
    """How many times `n` moved its link with `peer` onto a punched path."""
    return len(_about(n, peer, r"direct link ESTABLISHED"))


def _direct_now(n: Node, peer: Node) -> bool:
    """Is `n`'s link with `peer` on a punched path NOW? Read from the node's
    own lines (`direct link ESTABLISHED` / `direct link LOST`), not from the
    metrics: those are totals since boot (`direct_up` never goes down), and a
    link a peer's nudge takes down is not booked as `direct_down` on every
    side (round 4: bob counted it, alice did not)."""
    return _established(n, peer) > len(_about(n, peer, r"direct link LOST"))


def _up_between(x: Node, y: Node) -> Optional[Dict[str, bool]]:
    if _direct_now(x, y) and _direct_now(y, x):
        return {x.name: True, y.name: True}
    return None


def _request_of(n: Node, who: str) -> Optional[Dict[str, Any]]:
    st, inv = n.api("GET", "/v1/self/invites")
    reqs = (inv or {}).get("contact_requests") if isinstance(inv, dict) else None
    return next((r for r in (reqs or []) if r.get("requester_key_id") == who), None)


def _goes_direct(ctx: Ctx, tag: str, x: Node, y: Node, wait: float) -> bool:
    """From now: `y` takes a direct link with `x` (a new `direct link
    ESTABLISHED` naming `x`, or one up on both) within `wait`, and refuses
    none of `x`'s requests for want of standing meanwhile. Read from `y`'s own
    lines, which are written at once; the metrics lag, and a refusal made
    BEFORE this point (the contact proposing before `y` accepted it, which is
    the rule) was booked after the snapshot in round 4 and read as one made
    after it."""
    t0 = time.monotonic()
    refused0 = len(_about(y, x, REFUSED))
    est0 = _established(y, x)

    def accepted() -> Optional[Dict[str, Any]]:
        refused = _about(y, x, REFUSED)
        if len(refused) > refused0:
            raise MeshError(f"{y.name} refused a direct-link request for want of standing: {refused[-1][-220:]}")
        if _established(y, x) > est0 or _up_between(x, y):
            return {"established": _established(y, x), "up_on_both": bool(_up_between(x, y))}
        return None

    try:
        seen = wait_for(f"{y.name} to take a direct link with {x.name}", accepted, wait, every=1)
        ctx.step(f"{tag}:direct", proves=f"{y.name} takes {x.name}'s direct link and refuses none for standing",
                 secs=round(time.monotonic() - t0, 1), seen=seen)
        return True
    except MeshError as e:
        ctx.step.fail(f"{tag}:direct_NOT", f"{y.name} refused {x.name}'s direct link, or none was taken",
                      [x, y], DIRECT_LINES, error=str(e)[:400], x=_direct(x), y=_direct(y),
                      refused=[line[-220:] for line in _about(y, x, REFUSED)[-3:]])
        return False


# ── c077_contact_offline_device ─────────────────────────────────────────────


def stage_c077_contact_away(ctx: Ctx) -> None:
    """Bob's node stops: the contact is offline when Alice's phone joins."""
    a, b = _people(ctx, 2)
    ctx.values["c077_contact"] = b
    b.stop()
    ctx.step("c077_contact_away", proves=f"{b.name} (the contact) is offline before {a.name}'s second device joins")


def stage_c077_contact_returns(ctx: Ctx) -> None:
    """The phone is addressed to Bob while Bob is away; Bob returns and the
    phone accepts his direct link (CIRISServer#1086, #1040)."""
    owner, phone = ctx.values.get("device_owner"), ctx.values.get("device_new")
    bob = ctx.values.get("c077_contact")
    if not owner or not phone or not phone.token or bob is None:
        ctx.step.fail("c077_returns:setup_NOT", "this stage follows c077_contact_away and add_device", [])
        raise MeshError("no joined device or no away contact")
    wait = max(ctx.args.arrive_wait, 120)
    # The phone lists Bob, adopted from Alice's rows (CIRISServer#942).
    try:
        wait_for(f"{phone.name} to list {bob.name}", lambda: True if _lists(phone, bob.person) else None, wait, every=3)
        ctx.step("c077_returns:adopted", proves="the joined device lists the person's contact, adopted from the rows")
    except MeshError:
        ctx.step.fail("c077_returns:adopted_NOT", "the joined device never listed the person's contact",
                      [owner, phone], r"contacts:|addressed")
        raise
    # Addressed BEFORE the contact returns: no re-dial of the away contact may
    # hold the catch-up back (#1086).
    t0 = time.monotonic()
    try:
        wait_for(f"{phone.name} to be addressed to {bob.name} while {bob.name} is away",
                 lambda: _addressed_lines(phone, bob.person) or None, wait, every=2)
        ctx.step("c077_returns:addressed_while_away", proves="the joined device is addressed to the away contact "
                 "before the contact returns", secs=round(time.monotonic() - t0, 1),
                 line=_addressed_lines(phone, bob.person)[-1][-240:])
    except MeshError:
        ctx.step.fail("c077_returns:addressed_while_away_NOT", "the joined device was not addressed to the contact "
                      "while the contact was away (CIRISServer#1086)", [phone], r"catch-up|contacts:",
                      not_addressed=[line[-240:] for line in phone.grep(NOT_ADDRESSED)[-3:]])
        raise
    secs = bob.start(health_timeout=ctx.args.ready_wait)
    ctx.step("c077_returns:contact_back", proves=f"{bob.name} is back", secs=secs)
    # From the contact's return (the phone was addressed before it).
    _goes_direct(ctx, "c077_returns", bob, phone, max(wait, 180))


# ── c077_accept_while_first_away ────────────────────────────────────────────


def stage_c077_first_away(ctx: Ctx) -> None:
    """The person's first device stops; the joined device stays."""
    owner, phone = ctx.values.get("device_owner"), ctx.values.get("device_new")
    if not owner or not phone or not phone.token:
        ctx.step.fail("c077_first_away:setup_NOT", "this stage follows add_device", [])
        raise MeshError("no joined device")
    owner.stop()
    ctx.step("c077_first_away", proves=f"{owner.name}'s first device is offline; {phone.name} stays")


def stage_c077_accept_on_second(ctx: Ctx) -> None:
    """Bob adds the person by the phone's code; the phone accepts while the
    first device is away; the catch-up addresses the phone; they go direct
    (CIRISServer#1020 point 4)."""
    owner, phone = ctx.values.get("device_owner"), ctx.values.get("device_new")
    bob = next((p for p in ctx.mesh.people if p.token and p is not owner and p is not phone), None)
    if not owner or not phone or bob is None:
        ctx.step.fail("c077_accept:setup_NOT", "this stage follows add_device and c077_first_away", [])
        raise MeshError("no joined device or no contact")
    wait = max(ctx.args.arrive_wait, 120)
    for n in (phone, bob):
        n.node_code()
        st, body = n.api("POST", "/v1/federation/announce", {})
        ctx.step(f"c077_accept:announce:{n.name}", status=st, body=str(body)[:160])
    st, body = phone.api("GET", "/v1/self/contact-code")
    code = (body or {}).get("code") if isinstance(body, dict) else None
    ctx.step("c077_accept:phone_code", status=st, has_code=bool(code),
             included=len((body or {}).get("included_nodes", [])) if isinstance(body, dict) else 0)
    if st != 200 or not code:
        ctx.step.fail("c077_accept:phone_code_NOT", "the joined device gave no contact code", [phone], r"contact|code")
        raise MeshError(f"no code: {body}")
    st, added = bob.api("POST", "/v1/contacts", {"key_id": code})
    ctx.step("c077_accept:bob_adds", proves="Bob adds the person by the joined device's code", status=st)
    if st not in (200, 201):
        ctx.step.fail("c077_accept:bob_adds_NOT", "Bob's add was refused", [bob], r"contact|code", seen=str(added)[:300])
        raise MeshError("add refused")
    try:
        entry = wait_for(f"{phone.name} to see {bob.name}'s request", lambda: _request_of(phone, bob.person), wait)
    except MeshError:
        ctx.step.fail("c077_accept:request_NOT", "Bob's request never reached the joined device", [bob, phone],
                      r"contacts:|mail|sealed|withheld")
        raise
    acc = entry.get("accept") or {}
    st, back = phone.api(acc.get("method", "POST"), acc.get("path", "/v1/contacts"), acc.get("body"))
    ctx.step("c077_accept:accept", proves="the joined device accepts while the first device is away", status=st,
             device_rows_addressed=(back or {}).get("device_rows_addressed") if isinstance(back, dict) else None,
             reason=(back or {}).get("device_rows_not_addressed_reason") if isinstance(back, dict) else None)
    if st not in (200, 201):
        ctx.step.fail("c077_accept:accept_NOT", "the accept was refused", [phone], r"contact", seen=str(back)[:300])
        raise MeshError("accept refused")
    addressed_by_add = isinstance(back, dict) and back.get("device_rows_addressed") is True
    if not addressed_by_add:
        t0 = time.monotonic()
        try:
            wait_for(f"{phone.name}'s catch-up to address it to {bob.name}",
                     lambda: _addressed_lines(phone, bob.person) or None, wait, every=2)
            ctx.step("c077_accept:addressed_by_catch_up", proves="the catch-up addresses the joined device to the "
                     "contact with its own key while the first device is away", secs=round(time.monotonic() - t0, 1))
        except MeshError:
            ctx.step.fail("c077_accept:addressed_NOT", "the joined device was never addressed to the contact it "
                          "accepted (CIRISServer#1020)", [phone], r"catch-up|contacts:",
                          not_addressed=[line[-240:] for line in phone.grep(NOT_ADDRESSED)[-3:]])
            raise
    # From the moment the phone is addressed: a request Bob made before the
    # phone accepted him is refused by rule and is not counted. Bob's next
    # proposal comes after his back-off (about 70 s in round 4).
    _goes_direct(ctx, "c077_accept", bob, phone, max(wait, 180))


# ── c077_remove_contact ─────────────────────────────────────────────────────


def stage_c077_remove(ctx: Ctx) -> None:
    """After `direct_after_accept`: B removes A; the rows are withdrawn, the
    direct link is retired and A's next proposal is refused; B adds A again
    and the link goes direct again (CIRISServer#956)."""
    a, b = ctx.pair()
    wait = max(ctx.args.arrive_wait, 90)
    # `direct_after_accept` records an accepted proposal whose punch did not
    # complete on this host as a pass; the retirement is read only where the
    # link was up.
    was_up = bool(_up_between(a, b))
    da0, db0 = _direct(a), _direct(b)
    ctx.step("c077_remove:before", proves="where the link stands before the removal", direct_on_both=was_up,
             a=da0, b=db0)
    st, gone = b.api("DELETE", f"/v1/contacts/{a.person}")
    withdrawn = (gone or {}).get("rows_withdrawn") if isinstance(gone, dict) else None
    everywhere = (gone or {}).get("withdrawn_everywhere") if isinstance(gone, dict) else None
    ctx.step("c077_remove:delete", proves="B removes A; B's rows addressed to A are withdrawn, signed by B's person",
             status=st, rows_withdrawn=withdrawn, withdrawn_everywhere=everywhere,
             reason=(gone or {}).get("withdrawal_not_signed_reason") if isinstance(gone, dict) else None)
    if st != 200 or not withdrawn or everywhere is not True:
        ctx.step.fail("c077_remove:delete_NOT", "the removal must withdraw B's rows addressed to A", [b],
                      r"contacts:|rooms: the person withdrew|withdraw", seen=str(gone)[:400])
        raise MeshError(f"removal {st}: {gone}")
    if _lists(b, a.person):
        ctx.step.fail("c077_remove:still_listed_NOT", "B still lists A after the removal", [b], r"contacts:")
    t0 = time.monotonic()

    def retired() -> Optional[Dict[str, int]]:
        db = _direct(b)
        return db if db.get("direct_link_retired_no_standing", 0) > db0.get("direct_link_retired_no_standing", 0) else None

    if not was_up:
        ctx.step.skip("c077_remove:retired", "the link was not direct on both nodes before the removal (the punch "
                      "did not complete on this host), so there was no direct link to retire")
    else:
        try:
            seen = wait_for("B to retire the direct link for want of standing", retired, wait, every=1)
            ctx.step("c077_remove:retired", proves="B retires the direct link: its person no longer chose A",
                     secs=round(time.monotonic() - t0, 1), b=seen)
        except MeshError:
            ctx.step.fail("c077_remove:retired_NOT", "the direct link was not retired after the removal", [a, b],
                          DIRECT_LINES, a=_direct(a), b=_direct(b))
    # A still holds its binding to B, so A proposes again after its back-off;
    # B refuses it. B proposes nothing.
    t1 = time.monotonic()

    def refused() -> Optional[Dict[str, int]]:
        db = _direct(b)
        if db.get("direct_request_refused_no_standing", 0) > db0.get("direct_request_refused_no_standing", 0):
            return db
        return None

    try:
        seen = wait_for("B to refuse A's next direct-link request", refused, max(wait, 180), every=2)
        ctx.step("c077_remove:refused", proves="a new proposal from A is refused by B for want of standing",
                 secs=round(time.monotonic() - t1, 1), b=seen,
                 line=next((line[-220:] for line in reversed(_about(b, a, REFUSED))), None))
    except MeshError:
        ctx.step.fail("c077_remove:refused_NOT", "no proposal of A's was refused by B within the wait (none was "
                      "made, or B accepted it)", [a, b], DIRECT_LINES, a=_direct(a), b=_direct(b))
    if _up_between(a, b):
        ctx.step.fail("c077_remove:still_direct_NOT", "the link is direct on both nodes after the removal", [a, b],
                      DIRECT_LINES, a=_direct(a), b=_direct(b))
    proposed_by_b = _direct(b).get("direct_proposed", 0) - db0.get("direct_proposed", 0)
    ctx.step("c077_remove:b_proposes_nothing", proves="B proposes no direct link to a removed contact",
             proposed=proposed_by_b)
    if proposed_by_b > 0:
        ctx.step.fail("c077_remove:b_proposed_NOT", "B proposed a direct link to the contact it removed", [b],
                      DIRECT_LINES)
    # Added again: the rows are addressed again and the link goes direct again.
    st, again = b.api("POST", "/v1/contacts", {"key_id": a.person}, timeout=40)
    addressed = (again or {}).get("device_rows_addressed") if isinstance(again, dict) else None
    ctx.step("c077_remove:add_again", proves="B adds A again and its rows are addressed to A again", status=st,
             device_rows_addressed=addressed,
             reason=(again or {}).get("device_rows_not_addressed_reason") if isinstance(again, dict) else None)
    if st not in (200, 201) or addressed is not True:
        ctx.step.fail("c077_remove:add_again_NOT", "adding A again did not address B's rows again", [b],
                      r"contacts:|addressed", seen=str(again)[:300])
        return
    # Direct again means a NEW punched path on both sides from here: the
    # metrics are totals since boot, so the counters before the add proved
    # nothing (round 4: the step "passed" in 0.0 s with the counters as they
    # were).
    est_a, est_b = _established(a, b), _established(b, a)
    t2 = time.monotonic()

    def direct_again() -> Optional[Dict[str, Any]]:
        na, nb = _established(a, b), _established(b, a)
        if na > est_a and nb > est_b and _up_between(a, b):
            return {"established_a": na, "established_b": nb}
        return None

    try:
        seen = wait_for("the link to go direct again", direct_again, max(wait, 180), every=1)
        ctx.step("c077_remove:direct_again", proves="after the add again a new direct link is established on both "
                 "nodes", secs=round(time.monotonic() - t2, 1), seen=seen)
    except MeshError:
        ctx.step.fail("c077_remove:direct_again_NOT", "no new direct link on both nodes after the add again",
                      [a, b], DIRECT_LINES, a=_direct(a), b=_direct(b), before=da0)


# ── c077_remove_then_readd ─────────────────────────────────────────────────


def stage_c077_remove_then_readd(ctx: Ctx) -> None:
    """CC 2.6.8 both ways (CIRISServer#956): a removal on the first device
    ends the contact on the second; adding it again on the second brings it
    back on the first, the device that removed it; removed again with nothing
    added, it never comes back on either."""
    owner, phone = ctx.values.get("device_owner"), ctx.values.get("device_new")
    bob = next((p for p in ctx.mesh.people if p.token and p is not owner and p is not phone), None)
    if not owner or not phone or not phone.token or bob is None:
        ctx.step.fail("c077_readd:setup_NOT", "this stage follows codes and add_device", [])
        raise MeshError("no joined device or no contact")
    wait = max(ctx.args.arrive_wait, 120)

    def listed(n: Node) -> Optional[bool]:
        return True if _lists(n, bob.person) else None

    def unlisted(n: Node) -> Optional[bool]:
        return None if _lists(n, bob.person) else True

    try:
        wait_for(f"{phone.name} to list {bob.name}", lambda: listed(phone), wait, every=3)
    except MeshError:
        ctx.step.fail("c077_readd:adopted_NOT", "the joined device never listed the person's contact", [owner, phone],
                      r"contacts:")
        raise
    st, gone = owner.api("DELETE", f"/v1/contacts/{bob.person}")
    ctx.step("c077_readd:remove_on_first", status=st, body=str(gone)[:240],
             proves="the first device removes the contact and withdraws the person's rows addressed to it")
    if st != 200 or not (gone or {}).get("rows_withdrawn"):
        ctx.step.fail("c077_readd:remove_NOT", "the removal withdrew nothing", [owner], r"contacts:|rooms:")
        raise MeshError(f"removal {st}: {gone}")
    try:
        wait_for(f"{phone.name} to drop {bob.name}", lambda: unlisted(phone), wait, every=3)
        ctx.step("c077_readd:dropped_on_second", proves="the second device drops the contact the person ended")
    except MeshError:
        ctx.step.fail("c077_readd:dropped_on_second_NOT", "the second device still lists the ended contact",
                      [owner, phone], r"catch-up|contacts:")
        raise
    st, again = phone.api("POST", "/v1/contacts", {"key_id": bob.person}, timeout=40)
    ctx.step("c077_readd:add_on_second", status=st, proves="the person adds the contact again on the second device",
             device_rows_addressed=(again or {}).get("device_rows_addressed") if isinstance(again, dict) else None)
    if st not in (200, 201):
        ctx.step.fail("c077_readd:add_on_second_NOT", "the add again was refused", [phone], r"contact",
                      seen=str(again)[:300])
        raise MeshError("add again refused")
    t0 = time.monotonic()
    try:
        wait_for(f"{owner.name} to list {bob.name} again", lambda: listed(owner), wait, every=3)
        ctx.step("c077_readd:back_on_first", proves="the device that removed the contact lists it again once the "
                 "person accepted it again elsewhere", secs=round(time.monotonic() - t0, 1))
    except MeshError:
        ctx.step.fail("c077_readd:back_on_first_NOT", "the first device never listed the contact accepted again "
                      "on the second", [owner, phone], r"contacts:|catch-up")
        raise
    st, gone = owner.api("DELETE", f"/v1/contacts/{bob.person}")
    ctx.step("c077_readd:remove_again", status=st, body=str(gone)[:240])
    if st != 200:
        ctx.step.fail("c077_readd:remove_again_NOT", "the second removal was refused", [owner], r"contacts:")
        raise MeshError(f"removal {st}: {gone}")
    try:
        wait_for(f"{phone.name} to drop {bob.name} again", lambda: unlisted(phone), wait, every=3)
    except MeshError:
        ctx.step.fail("c077_readd:dropped_again_NOT", "the second device kept the contact ended again", [phone],
                      r"catch-up|contacts:")
    # The second device signs nothing new for the ended contact: no further
    # "addressed to a contact now" line for Bob on it while it is held.
    signed_before = len(_addressed_lines(phone, bob.person))
    hold = 60.0
    end = time.monotonic() + hold
    back: List[str] = []
    while time.monotonic() < end and not back:
        back = [n.name for n in (owner, phone) if _lists(n, bob.person)]
        time.sleep(4)
    ctx.step("c077_readd:never_back", proves=f"with nothing added again, neither device lists the contact for "
             f"{int(hold)} s", back=back)
    if back:
        ctx.step.fail("c077_readd:came_back_NOT", "a contact removed with nothing added again came back",
                      [owner, phone], r"contacts:|catch-up", back=back)
    signed_after = len(_addressed_lines(phone, bob.person))
    ctx.step("c077_readd:second_signs_nothing", proves="the second device signs nothing new for the ended contact",
             addressed_lines_before=signed_before, addressed_lines_after=signed_after)
    if signed_after > signed_before:
        ctx.step.fail("c077_readd:second_signed_NOT", "the second device addressed itself again to a contact the "
                      "person ended", [phone], r"catch-up|contacts:")


# ── c077_remove_on_joined_device ──────────────────────────────────────────


def _row_for(n: Node, person: str) -> Optional[Dict[str, Any]]:
    st, body = n.api("GET", "/v1/contacts")
    rows = (body or {}).get("contacts") if st == 200 and isinstance(body, dict) else None
    return next((r for r in (rows or []) if r.get("identity") == person), None)


def stage_c077_remove_on_joined_device(ctx: Ctx) -> None:
    """A removal SIGNED BY A DEVICE THAT JOINED BY CODE, read at the contact
    (CIRISServer#956; persist 63.3.1 `claim_withdraw_voiced`). The person's
    first device is stopped, so the phone cannot ask it and signs the
    withdrawals with its own seated key (`withdrawal_signed_by` =
    `this_devices_seated_key`). Bob's node must then list Alice neither as
    `mutual` nor as a request within a minute: it reads a device's withdrawal
    as the person's only if it reads the device as a key of the person (the
    phone's occurrence and key record, addressed to Bob when the phone was
    addressed to him). Alice's first device, back, drops Bob too. Then the
    phone adds Bob again and all three list each other."""
    owner, phone = ctx.values.get("device_owner"), ctx.values.get("device_new")
    bob = next((p for p in ctx.mesh.people if p.token and p is not owner and p is not phone), None)
    if not owner or not phone or not phone.token or bob is None:
        ctx.step.fail("c077_joined_remove:setup_NOT", "this stage follows codes and add_device", [])
        raise MeshError("no joined device or no contact")
    wait = max(ctx.args.arrive_wait, 120)
    try:
        wait_for(f"{phone.name} to list {bob.name}", lambda: True if _lists(phone, bob.person) else None, wait, every=3)
        # The phone is addressed to Bob before it removes him, so Bob holds
        # the phone's rows (its occurrence addressed to him).
        wait_for(f"{phone.name} to be addressed to {bob.name}", lambda: _addressed_lines(phone, bob.person) or None,
                 wait, every=3)
        ctx.step("c077_joined_remove:ready", proves="the joined device lists the contact and is addressed to it")
    except MeshError:
        ctx.step.fail("c077_joined_remove:ready_NOT", "the joined device never listed, or was never addressed to, "
                      "the contact", [owner, phone], r"contacts:|catch-up")
        raise
    try:
        wait_for(f"{bob.name} to read {owner.name}'s person as mutual",
                 lambda: True if (_row_for(bob, owner.person) or {}).get("mutual") is True else None, wait, every=3)
    except MeshError:
        ctx.step.fail("c077_joined_remove:mutual_before_NOT", "the contact never read the person as mutual before the "
                      "removal", [bob], r"contacts:")
        raise
    owner.stop()
    ctx.step("c077_joined_remove:first_away", proves="the first device is stopped, so the phone signs with its own key")
    st, gone = phone.api("DELETE", f"/v1/contacts/{bob.person}")
    by = (gone or {}).get("withdrawal_signed_by") if isinstance(gone, dict) else None
    ctx.step("c077_joined_remove:remove", status=st, signed_by=by,
             rows_withdrawn=(gone or {}).get("rows_withdrawn") if isinstance(gone, dict) else None,
             reason=(gone or {}).get("withdrawal_not_signed_reason") if isinstance(gone, dict) else None,
             proves="the joined device removes the contact, signing the withdrawals with its own seated key")
    if st != 200 or not (gone or {}).get("rows_withdrawn") or by != ["this_devices_seated_key"]:
        ctx.step.fail("c077_joined_remove:remove_NOT", "the joined device did not withdraw the rows with its own key",
                      [phone], r"contacts:|rooms:|withdraw", seen=str(gone)[:400])
        raise MeshError(f"removal {st}: {gone}")
    t0 = time.monotonic()

    def ended_at_contact() -> Optional[Dict[str, Any]]:
        row = _row_for(bob, owner.person)
        mutual = (row or {}).get("mutual")
        req = _request_of(bob, owner.person)
        return {"mutual": mutual, "request": bool(req)} if mutual is not True and req is None else None

    try:
        seen = wait_for(f"{bob.name} to stop reading {owner.name}'s person as mutual", ended_at_contact, 60, every=2)
        ctx.step("c077_joined_remove:ended_at_contact", proves="the contact's node reads the device-signed withdrawal "
                 "as the person's: the person is neither mutual nor a request there", secs=round(time.monotonic() - t0, 1),
                 seen=seen)
    except MeshError:
        ctx.step.fail("c077_joined_remove:ended_at_contact_NOT", "the contact still reads the person as mutual (or as a "
                      "request) a minute after a removal signed by the person's joined device", [phone, bob],
                      r"contacts:|rooms:|withdraw|not_recipient|Waiting|device list",
                      row=_row_for(bob, owner.person), request=_request_of(bob, owner.person))
    secs = owner.start(health_timeout=ctx.args.ready_wait)
    ctx.step("c077_joined_remove:first_back", secs=secs)
    try:
        wait_for(f"{owner.name} to drop {bob.name}", lambda: None if _lists(owner, bob.person) else True, wait, every=3)
        ctx.step("c077_joined_remove:first_drops", proves="the first device drops the contact its person's joined "
                 "device removed")
    except MeshError:
        ctx.step.fail("c077_joined_remove:first_drops_NOT", "the first device still lists the contact removed on the "
                      "joined device", [owner, phone], r"catch-up|contacts:")
    st, again = phone.api("POST", "/v1/contacts", {"key_id": bob.person}, timeout=40)
    ctx.step("c077_joined_remove:add_again", status=st,
             device_rows_addressed=(again or {}).get("device_rows_addressed") if isinstance(again, dict) else None,
             proves="the joined device adds the contact again")
    if st not in (200, 201):
        ctx.step.fail("c077_joined_remove:add_again_NOT", "the add again was refused", [phone], r"contact",
                      seen=str(again)[:300])
        return
    t1 = time.monotonic()

    def all_three() -> Optional[Dict[str, Any]]:
        got = {
            "owner_lists_bob": _lists(owner, bob.person),
            "phone_lists_bob": _lists(phone, bob.person),
            "bob_mutual": (_row_for(bob, owner.person) or {}).get("mutual") is True,
        }
        return got if all(got.values()) else None

    try:
        seen = wait_for("all three to list each other again", all_three, max(wait, 180), every=3)
        ctx.step("c077_joined_remove:all_again", proves="after the add again on the joined device, both of the "
                 "person's devices list the contact and the contact reads the person as mutual",
                 secs=round(time.monotonic() - t1, 1), seen=seen)
    except MeshError:
        ctx.step.fail("c077_joined_remove:all_again_NOT", "not all three list each other after the add again",
                      [owner, phone, bob], r"contacts:|catch-up",
                      owner=_lists(owner, bob.person), phone=_lists(phone, bob.person),
                      bob=_row_for(bob, owner.person))


STAGES = {
    "c077_contact_away": stage_c077_contact_away,
    "c077_contact_returns": stage_c077_contact_returns,
    "c077_first_away": stage_c077_first_away,
    "c077_accept_on_second": stage_c077_accept_on_second,
    "c077_remove": stage_c077_remove,
    "c077_remove_then_readd": stage_c077_remove_then_readd,
    "c077_remove_on_joined_device": stage_c077_remove_on_joined_device,
}

TOPOLOGIES = {
    # Two people and the first person's new device, every one behind NAT (no
    # dial hint): their links cross the canonical, so direct links are
    # proposed on them.
    "c077-hidden-pair-plus-device": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "hidden": True},
        {"id": "bob", "hidden": True},
        {"id": "phone", "claim": False, "hidden": True},
    ]},
}

SCENARIOS = {
    "c077_contact_offline_device": ("c077-hidden-pair-plus-device",
                                    ["boot", "claim", "contact_request", "c077_contact_away", "add_device",
                                     "c077_contact_returns"]),
    "c077_accept_while_first_away": ("c077-hidden-pair-plus-device",
                                     ["boot", "claim", "add_device", "c077_first_away", "c077_accept_on_second"]),
    "c077_remove_contact": ("pair-hidden-via-canonical", ["boot", "claim", "direct_after_accept", "c077_remove"]),
    "c077_remove_then_readd": ("pair-plus-device", ["boot", "claim", "codes", "add_device",
                                                    "c077_remove_then_readd"]),
    "c077_remove_on_joined_device": ("pair-plus-device", ["boot", "claim", "codes", "add_device",
                                                          "c077_remove_on_joined_device"]),
}

PLANS = {
    "c077_contact_away": "the contact's node stops before the person's second device joins",
    "c077_contact_returns": "the second device lists the contact and is addressed to it while it is away; the "
                            "contact returns and the second device accepts its direct link, refusing none",
    "c077_first_away": "the person's first device stops; the joined device stays",
    "c077_accept_on_second": "Bob adds the person by the joined device's code; the joined device accepts while the "
                             "first is away; the catch-up addresses it; Bob and the joined device go direct",
    "c077_remove": "B removes A: rows withdrawn, direct link retired, A's next proposal refused, A unlisted; "
                   "B adds A again: rows addressed again, direct again",
    "c077_contact_offline_device": "CIRISServer#1086/#1040: a second device and a contact offline when it starts",
    "c077_accept_while_first_away": "CIRISServer#1020 point 4: a contact accepted on a second device while the "
                                    "first device is offline",
    "c077_remove_on_joined_device": "CIRISServer#956: a removal signed by a device that joined by code (first device "
                                    "away) ends the contact at the contact within a minute and on the first device; "
                                    "added again on the joined device, all three list each other",
    "c077_remove_then_readd": "CIRISServer#956 both ways: removed on the first device, added again on the second, "
                              "listed again on the first; removed again, back on neither",
    "c077_remove_contact": "CIRISServer#956: removing a contact ends its rows and its direct link; adding it "
                           "again restores both",
}
