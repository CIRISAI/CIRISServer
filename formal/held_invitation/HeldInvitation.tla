--------------------------- MODULE HeldInvitation ---------------------------
(* A held invitation, passed between a person's own devices (CIRISServer#982).

   An invitation is a sealed envelope, one per binding key of the invitee's
   live devices at the time it is sent (CC 3.1.3.2; binding_carriage: "the
   flows ride sealed envelopes addressed to one room key"). It is no row: only
   the `membership:proposal` inside is signed, by the inviting voice. A device
   the invitee adds LATER holds no copy.

   Two repairs are compared:
     Reseal   the INVITER seals it again to the new device's key (persist
              `owed_by` InvitationSeal, server 0.6.10). The envelope travels
              the person's MAILBOX, which hands a recipient's envelope to one
              node that answers for the recipient; a node that cannot open it
              (sealed to the other device's key) keeps nothing.
     Forward  a device of the person that HOLDS the invitation seals the
              opened plaintext to the person's later device, over the seat
              channel of the add-device flow (formal/add_device: edge's
              first-contact opaque plane, answered only for a node the person
              owns). Nothing is signed: the proposal inside is the inviter's.

   Parties. The inviter I. The invitee P with a first device `a` (holds the
   invitation) and a later device `b` (live once the OWNER signs its
   occurrence). An adversary `m`: any number of envelopes, sees every
   envelope's ciphertext, holds the plaintext of a REAL invitation I made to
   m itself, may ask any device for anything -- but cannot forge the owner's
   signature (so cannot make itself a device of P), nor the inviter's (so
   cannot make a proposal), nor open an envelope sealed to another key.

   Conventions follow formal/add_device/AddDevice.tla. *)
EXTENDS Naturals, FiniteSets

CONSTANTS a, b, m,       \* P's first device, P's later device, the adversary
          Forward,       \* TRUE: a holding device passes the invitation to its person's live devices
          Reseal,        \* TRUE: the inviter seals again to a device that went live later
          MailReliable,  \* TRUE: a mailbox envelope always reaches the node whose key it is sealed to
          CheckInvitee,  \* TRUE: a device lists an invitation only when its proposal names its own person
          ForwardToAny,  \* TRUE (a planted break): a device passes the invitation to whoever asks
          Gate           \* TRUE: one device of the person answers (the exchange claim, CC 3.1.3.1)

Dev  == {a, b}                    \* the person's device keys
Keys == Dev \cup {m}
Props == {"toP", "toM"}           \* the two proposals the inviter really signed
From == {"I", "m"} \cup Dev       \* who sealed an envelope
Env == [key: Keys, prop: Props, from: From]
Seat(e) == e.from \in Dev         \* carried by the seat channel, not the mailbox

VARIABLES live,      \* P's devices whose occurrence the owner signed
          env,       \* sealed envelopes in flight (the adversary sees the ciphertext)
          held,      \* keys that hold the plaintext of the invitation to P
          listed,    \* <<device, proposal>>: what each device shows its person
          answers,   \* answer rows signed for P: [by, v]
          knows,     \* devices that hold an answer row
          claim      \* the device holding the exchange claim, or "none"
vars == <<live, env, held, listed, answers, knows, claim>>

Answer == [by: Dev, v: {"accept", "decline"}]

TypeOK == /\ live \subseteq Dev /\ env \subseteq Env /\ held \subseteq Keys
          /\ listed \subseteq (Dev \X Props) /\ answers \subseteq Answer
          /\ knows \subseteq Dev /\ claim \in Dev \cup {"none"}

\* `a` is live and holds the invitation: the precondition of the case.
Init == /\ live = {a} /\ env = {} /\ held = {a} /\ listed = {<<a, "toP">>}
        /\ answers = {} /\ knows = {} /\ claim = "none"

\* ── the owner ──
\* The owner signs b's occurrence (formal/add_device proves only the owner can).
Join == /\ b \notin live /\ live' = live \cup {b}
        /\ UNCHANGED <<env, held, listed, answers, knows, claim>>

\* ── the inviter ──
\* owed_by InvitationSeal: an unanswered proposal, a live device with no seal yet.
InviterReseal(d) == /\ Reseal /\ d \in live /\ answers = {}
                    /\ env' = env \cup {[key |-> d, prop |-> "toP", from |-> "I"]}
                    /\ UNCHANGED <<live, held, listed, answers, knows, claim>>

\* ── the network ──
\* The mailbox hands a recipient's envelope to ONE node that answers for the
\* recipient. When that node's key is not the envelope's, nothing is kept.
MailLost(e) == /\ ~MailReliable /\ e \in env /\ ~Seat(e)
               /\ env' = env \ {e}
               /\ UNCHANGED <<live, held, listed, answers, knows, claim>>

\* ── a device of the person ──
\* Open an envelope sealed to this device's key. The proposal inside is the
\* inviter's signed row (nobody else can make one); the device lists it only
\* when it names the device's own person.
Receive(d, e) == /\ d \in Dev /\ e \in env /\ e.key = d
                 /\ env' = env \ {e}
                 /\ IF CheckInvitee /\ e.prop # "toP"
                      THEN UNCHANGED <<held, listed>>
                      ELSE /\ listed' = listed \cup {<<d, e.prop>>}
                           /\ held' = IF e.prop = "toP" THEN held \cup {d} ELSE held
                 /\ UNCHANGED <<live, answers, knows, claim>>

\* Pass a held, unanswered invitation to another LIVE device of the person:
\* the seat channel answers only for a node the person owns.
Pass(d, k) == /\ Forward /\ d \in Dev \cap held /\ d \notin knows /\ k # d
              /\ IF ForwardToAny THEN k \in Keys ELSE k \in live
              /\ env' = env \cup {[key |-> k, prop |-> "toP", from |-> d]}
              /\ UNCHANGED <<live, held, listed, answers, knows, claim>>

\* Answer for the person. With the gate, the device that holds the exchange
\* claim answers and no other (the claim is an oracle here, as the matching
\* code is in formal/add_device).
Answers(d, v) == /\ d \in Dev \cap held /\ <<d, "toP">> \in listed /\ d \notin knows
                 /\ Gate => claim \in {"none", d}
                 /\ answers' = answers \cup {[by |-> d, v |-> v]}
                 /\ knows' = knows \cup {d} /\ claim' = d
                 /\ UNCHANGED <<live, env, held, listed>>

\* The answer row replicates between the person's devices.
Learn(d) == /\ d \in live \ knows /\ answers # {}
            /\ knows' = knows \cup {d}
            /\ UNCHANGED <<live, env, held, listed, answers, claim>>

\* ── the adversary ──
\* It holds the plaintext of its OWN invitation always, and P's only if it was
\* ever sealed to its key. It seals what it holds to any key.
AdvHolds(p) == p = "toM" \/ (p = "toP" /\ m \in held)
AdvSeal(k, p) == /\ AdvHolds(p)
                 /\ env' = env \cup {[key |-> k, prop |-> p, from |-> "m"]}
                 /\ UNCHANGED <<live, held, listed, answers, knows, claim>>
\* It opens an envelope sealed to its own key.
AdvOpen(e) == /\ e \in env /\ e.key = m
              /\ env' = env \ {e}
              /\ held' = IF e.prop = "toP" THEN held \cup {m} ELSE held
              /\ UNCHANGED <<live, listed, answers, knows, claim>>

Honest == \/ Join
          \/ \E d \in Dev : InviterReseal(d)
          \/ \E d \in Dev, e \in env : Receive(d, e)
          \/ \E d \in Dev, k \in Keys : Pass(d, k)
          \/ \E d \in Dev, v \in {"accept", "decline"} : Answers(d, v)
          \/ \E d \in Dev : Learn(d)
Adversary == \/ \E e \in env : MailLost(e)
             \/ \E k \in Keys, p \in Props : AdvSeal(k, p)
             \/ \E e \in env : AdvOpen(e)
Next == Honest \/ Adversary

\* Fairness: the seat channel delivers; a holding device passes; answer rows
\* replicate; the inviter re-seals. The mailbox gets fairness only when it is
\* reliable. The owner and the adversary get none.
\* Per envelope, never "some envelope": a flood of the adversary's own
\* envelopes must not count as delivery of the one that matters.
Fair == /\ \A d \in Dev, k \in Keys : WF_vars(Pass(d, k))
        /\ \A d \in Dev, e \in Env : Seat(e) => WF_vars(Receive(d, e))
        /\ \A d \in Dev : WF_vars(Learn(d))
        /\ \A d \in Dev : WF_vars(InviterReseal(d))
        /\ MailReliable => \A d \in Dev, e \in Env : WF_vars(Receive(d, e))
Spec == Init /\ [][Next]_vars /\ Fair

\* ── safety ──
Inv_Type == TypeOK
\* The invitation's plaintext reaches only keys the owner signed as devices.
Inv_OnlyOwnDevices == held \subseteq live
\* A device shows its person only invitations made to that person.
Inv_ListsOnlyOwn == \A x \in listed : x[2] = "toP"
\* One answer row for the person, whichever device signs it.
Inv_OneAnswer == Cardinality(answers) <= 1
\* A device lists the invitation only if it holds it.
Inv_ListedIsHeld == \A x \in listed : x[2] = "toP" => x[1] \in held

\* ── liveness ──
\* Once the later device is live, it comes to hold the invitation, or the
\* invitation was answered first.
Prop_LaterDeviceHolds == (b \in live) ~> (b \in held \/ answers # {})
=============================================================================
