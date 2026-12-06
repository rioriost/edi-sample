import Std

/- Disposable P2 model bounded to two tenants, two messages sharing one order
   key per tenant, and two payload tags. The harness supplies retained event and
   attempt handles, represented here by tenant/message references. It models
   trace outcomes, not SQL, real-time leases, network behavior, or liveness. -/
namespace LocalLedger

inductive Tenant where
  | a | b
  deriving DecidableEq

inductive Message where
  | x | y

inductive Tag where
  | one | two
  deriving DecidableEq

inductive Phase where
  | pending
  | leased (fence : Nat) (expired : Bool)
  | applied (fence : Nat)
  | rejected (fence : Nat)

inductive DeliveryState where
  | notQueued | queued | sending | unknown | transportConfirmed
  deriving DecidableEq

inductive TransportOutcome where
  | confirmed | uncertain

inductive AckKind where
  | functional | business

structure Receipt where
  tag : Tag
  hasConflict : Bool := false
  phase : Phase := .pending
  published : Bool := false
  delivery : DeliveryState := .notQueued
  functionalAck : Option Bool := none
  businessAck : Option Bool := none

structure Ledger where
  aX : Option Receipt := none
  aY : Option Receipt := none
  bX : Option Receipt := none
  bY : Option Receipt := none

def empty : Ledger := {}

def Ledger.get (ledger : Ledger) : Tenant → Message → Option Receipt
  | .a, .x => ledger.aX
  | .a, .y => ledger.aY
  | .b, .x => ledger.bX
  | .b, .y => ledger.bY

inductive Command where
  | receive (tenant : Tenant) (message : Message) (tag : Tag)
  | claim (tenant : Tenant) (message : Message)
  | expire (tenant : Tenant) (message : Message)
  | applyClaim (tenant : Tenant) (message : Message) (fence : Nat)
  | foreignClaim (tenant : Tenant) (message : Message) (fence : Nat)
  | abortApply (tenant : Tenant) (message : Message) (fence : Nat)
  | offer (tenant : Tenant) (message : Message)
  | publish (tenant : Tenant) (message : Message)
  | consume (tenant : Tenant) (message : Message) (source : Tenant)
  | start (tenant : Tenant) (message : Message)
  | finish (tenant : Tenant) (message : Message) (outcome : TransportOutcome)
  | interrupt (tenant : Tenant) (message : Message)
  | ack (tenant : Tenant) (message : Message) (owner : Tenant) (kind : AckKind) (accepted : Bool)

inductive Result where
  | stored | duplicate | quarantined
  | claimed | noClaim | expired | noExpiry
  | stale | applied | rejected | wrongTenant | aborted
  | offered | noEvent | published | consumed | duplicateEvent
  | started | noAttempt | transportConfirmed | transportUnknown | deliveryState
  | interrupted | noInterruption | unknownDelivery | acknowledged | ackConflict

private def put (ledger : Ledger) (receipt : Receipt) : Tenant → Message → Ledger
  | .a, .x => { ledger with aX := some receipt }
  | .a, .y => { ledger with aY := some receipt }
  | .b, .x => { ledger with bX := some receipt }
  | .b, .y => { ledger with bY := some receipt }

private def receive (ledger : Ledger) (tenant : Tenant) (message : Message)
    (tag : Tag) : Result × Ledger :=
  match ledger.get tenant message with
  | none => (.stored, put ledger { tag } tenant message)
  | some receipt =>
    if tag = receipt.tag then
      (.duplicate, ledger)
    else if receipt.hasConflict then
      (.quarantined, ledger)
    else
      (.quarantined, put ledger { receipt with hasConflict := true } tenant message)

private def claim (ledger : Ledger) (tenant : Tenant) (message : Message) : Result × Ledger :=
  match ledger.get tenant message with
  | none => (.noClaim, ledger)
  | some receipt =>
    let nextFence := match receipt.phase with
      | .pending => some 1
      | .leased fence true => some (fence + 1)
      | _ => none
    match nextFence with
    | none => (.noClaim, ledger)
    | some fence => (.claimed, put ledger { receipt with phase := .leased fence false } tenant message)

private def expire (ledger : Ledger) (tenant : Tenant) (message : Message) : Result × Ledger :=
  match ledger.get tenant message with
  | none => (.noExpiry, ledger)
  | some receipt =>
    match receipt.phase with
    | .leased fence false => (.expired, put ledger { receipt with phase := .leased fence true } tenant message)
    | _ => (.noExpiry, ledger)

def liveReceipt (ledger : Ledger) (tenant : Tenant) (message : Message)
    (fence : Nat) : Option Receipt := do
  let receipt ← ledger.get tenant message
  match receipt.phase with
  | .leased issued false => if issued = fence then some receipt else none
  | _ => none

private def sibling : Message → Message
  | .x => .y
  | .y => .x

private def isApplied : Option Receipt → Bool
  | none => false
  | some receipt =>
    match receipt.phase with
    | .applied _ => true
    | _ => false

private def applyEffect (ledger : Ledger) (tenant : Tenant) (message : Message)
    (fence : Nat) : Result × Ledger :=
  match liveReceipt ledger tenant message fence with
  | none => (.stale, ledger)
  | some receipt =>
    match isApplied (ledger.get tenant (sibling message)) with
    | true => (.rejected, put ledger { receipt with phase := .rejected fence } tenant message)
    | false => (.applied, put ledger { receipt with phase := .applied fence } tenant message)

private def committedReceipt (ledger : Ledger) (tenant : Tenant) (message : Message) :
    Option Receipt :=
  let receipt := ledger.get tenant message
  if isApplied receipt then receipt else none

private def offer (ledger : Ledger) (tenant : Tenant) (message : Message) : Result × Ledger :=
  match committedReceipt ledger tenant message with
  | some receipt => (if receipt.published then .noEvent else .offered, ledger)
  | none => (.noEvent, ledger)

private def publish (ledger : Ledger) (tenant : Tenant) (message : Message) : Result × Ledger :=
  match committedReceipt ledger tenant message with
  | some receipt => (.published, put ledger { receipt with published := true } tenant message)
  | none => (.noEvent, ledger)

private def consume (ledger : Ledger) (tenant : Tenant) (message : Message)
    (source : Tenant) : Result × Ledger :=
  if tenant ≠ source then
    (.wrongTenant, ledger)
  else
    match committedReceipt ledger tenant message with
    | none => (.noEvent, ledger)
    | some receipt =>
      match receipt.delivery with
      | .notQueued => (.consumed, put ledger { receipt with delivery := .queued } tenant message)
      | _ => (.duplicateEvent, ledger)

private def transitionDelivery (ledger : Ledger) (tenant : Tenant) (message : Message)
    (source target : DeliveryState) (success failure : Result) : Result × Ledger :=
  match ledger.get tenant message with
  | some receipt =>
    if receipt.delivery = source then
      (success, put ledger { receipt with delivery := target } tenant message)
    else (failure, ledger)
  | none => (failure, ledger)

private def DeliveryState.hasAttempt : DeliveryState → Bool
  | .notQueued | .queued => false
  | .sending | .unknown | .transportConfirmed => true

private def acknowledge (ledger : Ledger) (tenant : Tenant) (message : Message)
    (owner : Tenant) (kind : AckKind) (accepted : Bool) : Result × Ledger :=
  if tenant ≠ owner then
    (.unknownDelivery, ledger)
  else
    match ledger.get tenant message with
    | none => (.unknownDelivery, ledger)
    | some receipt =>
      if !receipt.delivery.hasAttempt then
        (.unknownDelivery, ledger)
      else
        let saved := match kind with
          | .functional => receipt.functionalAck
          | .business => receipt.businessAck
        match saved with
        | some old => (if old = accepted then .acknowledged else .ackConflict, ledger)
        | none =>
          let updated := match kind with
            | .functional => { receipt with functionalAck := some accepted }
            | .business => { receipt with businessAck := some accepted }
          (.acknowledged, put ledger updated tenant message)

def step (ledger : Ledger) : Command → Result × Ledger
  | .receive tenant message tag => receive ledger tenant message tag
  | .claim tenant message => claim ledger tenant message
  | .expire tenant message => expire ledger tenant message
  | .applyClaim tenant message fence => applyEffect ledger tenant message fence
  -- The trace supplies an issued foreign claim or an otherwise successful apply.
  | .foreignClaim .. => (.wrongTenant, ledger)
  | .abortApply .. => (.aborted, ledger)
  | .offer tenant message => offer ledger tenant message
  | .publish tenant message => publish ledger tenant message
  | .consume tenant message source => consume ledger tenant message source
  | .start tenant message =>
    transitionDelivery ledger tenant message .queued .sending .started .noAttempt
  | .finish tenant message .confirmed =>
    transitionDelivery ledger tenant message .sending .transportConfirmed .transportConfirmed .deliveryState
  | .finish tenant message .uncertain =>
    transitionDelivery ledger tenant message .sending .unknown .transportUnknown .deliveryState
  | .interrupt tenant message =>
    transitionDelivery ledger tenant message .sending .unknown .interrupted .noInterruption
  | .ack tenant message owner kind accepted => acknowledge ledger tenant message owner kind accepted

theorem stale_apply_preserves_state (ledger : Ledger) (tenant : Tenant) (message : Message)
    (fence : Nat) (stale : (step ledger (.applyClaim tenant message fence)).1 = .stale) :
    (step ledger (.applyClaim tenant message fence)).2 = ledger := by
  change (applyEffect ledger tenant message fence).1 = .stale at stale
  change (applyEffect ledger tenant message fence).2 = ledger
  unfold applyEffect at stale ⊢
  generalize liveReceipt ledger tenant message fence = live at stale ⊢
  cases live with
  | none => rfl
  | some _ =>
    generalize isApplied (ledger.get tenant (sibling message)) = occupied at stale
    cases occupied <;> cases stale

theorem unknown_delivery_cannot_restart (ledger : Ledger) (tenant : Tenant) (message : Message)
    (receipt : Receipt) (found : ledger.get tenant message = some receipt)
    (unknown : receipt.delivery = .unknown) :
    step ledger (.start tenant message) = (.noAttempt, ledger) := by
  change transitionDelivery ledger tenant message .queued .sending .started .noAttempt =
    (.noAttempt, ledger)
  unfold transitionDelivery
  rw [found]
  dsimp only
  rw [unknown]
  exact if_neg (by intro impossible; cases impossible)

private def resultLabel : Result → String
  | .stored => "stored"
  | .duplicate => "duplicate"
  | .quarantined => "quarantined"
  | .claimed => "claimed"
  | .noClaim => "no-claim"
  | .expired => "expired"
  | .noExpiry => "no-expiry"
  | .stale => "stale"
  | .applied => "applied"
  | .rejected => "rejected"
  | .wrongTenant => "wrong-tenant"
  | .aborted => "aborted"
  | .offered => "offered"
  | .noEvent => "no-event"
  | .published => "published"
  | .consumed => "consumed"
  | .duplicateEvent => "duplicate-event"
  | .started => "started"
  | .noAttempt => "no-attempt"
  | .transportConfirmed => "transport-confirmed"
  | .transportUnknown => "transport-unknown"
  | .deliveryState => "delivery-state"
  | .interrupted => "interrupted"
  | .noInterruption => "no-interruption"
  | .unknownDelivery => "unknown-delivery"
  | .acknowledged => "acknowledged"
  | .ackConflict => "ack-conflict"

-- Phase projects state, fence, expiry, atomic commit membership, and rejection.
private def phaseColumns : Phase → String × Nat × Nat × Nat × Nat
  | .pending => ("pending", 0, 0, 0, 0)
  | .leased fence expired => ("leased", fence, if expired then 1 else 0, 0, 0)
  | .applied fence => ("applied", fence, 0, 1, 0)
  | .rejected fence => ("rejected", fence, 0, 0, 1)

private def deliveryLabel : DeliveryState → String
  | .notQueued => "none"
  | .queued => "queued"
  | .sending => "sending"
  | .unknown => "unknown"
  | .transportConfirmed => "transport_confirmed"

private def ackLabel : Option Bool → String
  | none => "none"
  | some true => "accepted"
  | some false => "rejected"

private def rowColumns : Option Receipt → String
  | none => "missing,0,0,0,0,0,0,0,0,0,0,0,0,none,0,none,none,none"
  | some receipt =>
    let (state, fence, expired, committed, rejected) := phaseColumns receipt.phase
    let tag : Nat := match receipt.tag with | .one => 1 | .two => 2
    let conflicts : Nat := if receipt.hasConflict then 1 else 0
    let published : Nat := if receipt.published then 1 else 0
    -- The delivery phase determines the consumer row, sole attempt, and transport ACK.
    let consumed : Nat := if receipt.delivery = .notQueued then 0 else 1
    let attempts : Nat := if receipt.delivery.hasAttempt then 1 else 0
    let transportAck := if receipt.delivery = .transportConfirmed then some true else none
    s!"{state},{fence},{expired},{tag},{conflicts},{committed},{committed},{committed},1,{committed},{rejected}," ++
      s!"{published},{consumed},{deliveryLabel receipt.delivery},{attempts}," ++
      s!"{ackLabel transportAck},{ackLabel receipt.functionalAck},{ackLabel receipt.businessAck}"

def render (result : Result) (ledger : Ledger) : String :=
  String.intercalate "|" [
    resultLabel result,
    rowColumns ledger.aX,
    rowColumns ledger.aY,
    rowColumns ledger.bX,
    rowColumns ledger.bY
  ]

private def parseTenant : String → Option Tenant
  | "a" => some .a
  | "b" => some .b
  | _ => none

private def parseMessage : String → Option Message
  | "x" => some .x
  | "y" => some .y
  | _ => none

private def parseTag : String → Option Tag
  | "1" => some .one
  | "2" => some .two
  | _ => none

private def parseOutcome : String → Option TransportOutcome
  | "confirmed" => some .confirmed
  | "uncertain" => some .uncertain
  | _ => none

private def parseAckKind : String → Option AckKind
  | "functional" => some .functional
  | "business" => some .business
  | _ => none

private def parseAccepted : String → Option Bool
  | "0" => some false
  | "1" => some true
  | _ => none

private def parseFence (arg : String) : Option Nat := do
  let fence ← arg.toNat?
  if fence > 0 then some fence else none

def parseCommand (arg : String) : Option Command :=
  match arg.splitOn ":" with
  | [verb, tenantArg, messageArg] => do
    let tenant ← parseTenant tenantArg
    let message ← parseMessage messageArg
    match verb with
    | "claim" => return .claim tenant message
    | "expire" => return .expire tenant message
    | "offer" => return .offer tenant message
    | "publish" => return .publish tenant message
    | "start" => return .start tenant message
    | "interrupt" => return .interrupt tenant message
    | _ => none
  | [verb, tenantArg, messageArg, value] => do
    let tenant ← parseTenant tenantArg
    let message ← parseMessage messageArg
    match verb with
    | "receive" => return .receive tenant message (← parseTag value)
    | "apply" => return .applyClaim tenant message (← parseFence value)
    | "foreign" => return .foreignClaim tenant message (← parseFence value)
    | "abort" => return .abortApply tenant message (← parseFence value)
    | "consume" => return .consume tenant message (← parseTenant value)
    | "finish" => return .finish tenant message (← parseOutcome value)
    | _ => none
  | ["ack", tenantArg, messageArg, owner, kind, accepted] => do
    let tenant ← parseTenant tenantArg
    let message ← parseMessage messageArg
    return .ack tenant message (← parseTenant owner) (← parseAckKind kind) (← parseAccepted accepted)
  | _ => none

end LocalLedger

def main (args : List String) : IO UInt32 := do
  let commands : Except String (List LocalLedger.Command) := args.mapM fun arg =>
    match LocalLedger.parseCommand arg with
    | some command => .ok command
    | none => .error s!"invalid ledger operation: {reprStr arg}"
  match commands with
  | .error message =>
    IO.eprintln message
    return 2
  | .ok commands =>
    let mut ledger := LocalLedger.empty
    for command in commands do
      let (result, next) := LocalLedger.step ledger command
      IO.println (LocalLedger.render result next)
      ledger := next
    return 0
