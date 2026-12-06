------------------------------- MODULE LocalEdi -------------------------------
EXTENDS Integers, FiniteSets

\* Bounded safety model for design sections 4 and 7: two tenants, each with
\* one synthetic order and the same tenant-local event/control IDs.
\* Receipt abstracts the durable raw reference and inbox commit. Transaction
\* aborts and receipt replays have no new durable effect (stuttering).
\* Per tenant: at most one lease expiry/reclaim, two broker deliveries, and
\* one send attempt to a non-idempotent destination. This base specification
\* assumes no fairness; LocalEdiProgress adds the liveness assumptions.
\* The partner may receive after a timeout; only evidence from an actual
\* receipt can be observed. Actual DB/RLS/CAS, network, and evidence
\* authentication behavior are not verified by this model. Failover epochs,
\* multiple orders, and negative/business ACKs are outside the bound.

CONSTANTS Tenants, MaxDeliveries
ASSUME Cardinality(Tenants) = 2 /\ MaxDeliveries = 2

VARIABLE rows

Tokens == 1..2
EvidenceKinds == {"transport", "functional"}

EmptyRow ==
    [inbox            |-> "missing",
     receiptAck       |-> FALSE,
     fence            |-> 0,
     rejectedStale    |-> FALSE,
     appliedFence     |-> 0,
     businessEffects  |-> 0,
     outbox           |-> FALSE,
     audit            |-> FALSE,
     published        |-> FALSE,
     brokerDeliveries |-> 0,
     consumerEffects  |-> 0,
     deliveryOrigin   |-> {},
     transport        |-> "none",
     attempts         |-> 0,
     shipped          |-> FALSE,
     evidence         |-> [kind \in EvidenceKinds |-> {}],
     functionalAck    |-> FALSE]

Init == rows = [t \in Tenants |-> EmptyRow]

Receive(t) ==
    /\ rows[t].inbox = "missing"
    /\ rows' = [rows EXCEPT ![t].inbox = "pending"]

ReceiptAck(t) ==
    /\ rows[t].inbox # "missing"
    /\ ~rows[t].receiptAck
    /\ rows' = [rows EXCEPT ![t].receiptAck = TRUE]

Claim(t) ==
    /\ rows[t].inbox \in {"pending", "expired"}
    /\ rows[t].fence < 2
    /\ rows' = [rows EXCEPT ![t].inbox = "leased", ![t].fence = @ + 1]

Expire(t) ==
    /\ rows[t].inbox = "leased"
    /\ rows[t].fence = 1
    /\ rows' = [rows EXCEPT ![t].inbox = "expired"]

\* Both issued tokens remain available to their workers after a reclaim.
FinishWork(t, token) ==
    /\ token <= rows[t].fence
    /\ IF rows[t].inbox = "leased" /\ token = rows[t].fence
       THEN rows' = [rows EXCEPT ![t].inbox = "applied",
                                 ![t].appliedFence = token,
                                 ![t].businessEffects = @ + 1,
                                 ![t].outbox = TRUE,
                                 ![t].audit = TRUE]
       ELSE IF token < rows[t].fence
            THEN rows' = [rows EXCEPT ![t].rejectedStale = TRUE]
            ELSE UNCHANGED rows

Publish(t) ==
    /\ rows[t].outbox
    /\ ~rows[t].published
    /\ rows' = [rows EXCEPT ![t].published = TRUE]

\* A duplicate carries the original tenant-qualified event ID; consumer
\* ledger and delivery creation take effect together on first consumption.
BrokerDeliver(t, source) ==
    /\ rows[source].published
    /\ rows[source].brokerDeliveries < MaxDeliveries
    /\ IF t # source
       THEN UNCHANGED rows
       ELSE IF rows[t].consumerEffects = 0
            THEN rows' = [rows EXCEPT ![source].brokerDeliveries = @ + 1,
                                      ![t].consumerEffects = @ + 1,
                                      ![t].deliveryOrigin = {source},
                                      ![t].transport = "queued"]
            ELSE rows' = [rows EXCEPT ![source].brokerDeliveries = @ + 1]

BeginSend(t) ==
    /\ rows[t].transport = "queued"
    /\ rows' = [rows EXCEPT ![t].transport = "sending", ![t].attempts = @ + 1]

MarkUnknown(t) ==
    /\ rows[t].transport = "sending"
    /\ rows' = [rows EXCEPT ![t].transport = "unknown"]

\* This is the external receipt of the outbound shipment, not the sender's
\* guess. Timed-out work may still reach the partner.
PartnerReceives(t) ==
    /\ rows[t].transport \in {"sending", "unknown"}
    /\ ~rows[t].shipped
    /\ rows' = [rows EXCEPT ![t].shipped = TRUE]

ObserveEvidence(t, source, kind) ==
    /\ rows[source].shipped
    /\ rows[t].evidence[kind] = {}
    /\ IF t # source
       THEN UNCHANGED rows
       ELSE rows' = [rows EXCEPT ![t].evidence[kind] = {source}]

\* While sending this records the response; from unknown it is only
\* reconciliation, never another send.
ConfirmTransport(t) ==
    /\ rows[t].transport \in {"sending", "unknown"}
    /\ rows[t].evidence["transport"] # {}
    /\ rows' = [rows EXCEPT ![t].transport = "confirmed"]

ApplyFunctionalAck(t) ==
    /\ rows[t].evidence["functional"] # {}
    /\ ~rows[t].functionalAck
    /\ rows' = [rows EXCEPT ![t].functionalAck = TRUE]

Next ==
    \E t \in Tenants :
        \/ Receive(t)
        \/ ReceiptAck(t)
        \/ Claim(t)
        \/ Expire(t)
        \/ \E token \in Tokens : FinishWork(t, token)
        \/ Publish(t)
        \/ \E source \in Tenants : BrokerDeliver(t, source)
        \/ BeginSend(t)
        \/ MarkUnknown(t)
        \/ PartnerReceives(t)
        \/ \E source \in Tenants, kind \in EvidenceKinds :
               ObserveEvidence(t, source, kind)
        \/ ConfirmTransport(t)
        \/ ApplyFunctionalAck(t)

Spec == Init /\ [][Next]_rows

TypeOK ==
    rows \in [Tenants ->
        [inbox            : {"missing", "pending", "leased", "expired", "applied"},
         receiptAck       : BOOLEAN,
         fence            : 0..2,
         rejectedStale    : BOOLEAN,
         appliedFence     : 0..2,
         businessEffects  : 0..2,
         outbox           : BOOLEAN,
         audit            : BOOLEAN,
         published        : BOOLEAN,
         brokerDeliveries : 0..MaxDeliveries,
         consumerEffects  : 0..2,
         deliveryOrigin   : SUBSET Tenants,
         transport        : {"none", "queued", "sending", "confirmed", "unknown"},
         attempts         : 0..2,
         shipped          : BOOLEAN,
         evidence         : [EvidenceKinds -> SUBSET Tenants],
         functionalAck    : BOOLEAN]]

TenantIsolation ==
    \A t \in Tenants :
        /\ rows[t].deliveryOrigin \subseteq {t}
        /\ \A kind \in EvidenceKinds : rows[t].evidence[kind] \subseteq {t}

BusinessAtMostOnce == \A t \in Tenants : rows[t].businessEffects <= 1

AtomicCommit ==
    \A t \in Tenants :
        LET applied == rows[t].businessEffects > 0 IN
            /\ applied = (rows[t].inbox = "applied")
            /\ applied = rows[t].outbox
            /\ applied = rows[t].audit
            /\ rows[t].published => rows[t].outbox

CommitUsesLiveFence ==
    \A t \in Tenants :
        (rows'[t].businessEffects > rows[t].businessEffects) =>
            /\ rows[t].inbox = "leased"
            /\ rows'[t].appliedFence = rows[t].fence

LiveFence == [][CommitUsesLiveFence]_rows

ConsumerAtMostOnce ==
    \A t \in Tenants :
        /\ rows[t].consumerEffects <= 1
        /\ (rows[t].brokerDeliveries > 0) => rows[t].published
        /\ (rows[t].brokerDeliveries > 0) = (rows[t].consumerEffects = 1)
        /\ (rows[t].transport # "none") = (rows[t].consumerEffects = 1)
        /\ (rows[t].consumerEffects = 1) => rows[t].deliveryOrigin = {t}

NoResend ==
    \A t \in Tenants :
        /\ rows[t].attempts <= 1
        /\ (rows[t].attempts = 1) =
               (rows[t].transport \in {"sending", "confirmed", "unknown"})
        /\ rows[t].shipped => rows[t].attempts = 1

PreserveAttemptHistory ==
    \A t \in Tenants :
        /\ rows'[t].attempts >= rows[t].attempts
        /\ (rows[t].transport = "unknown") =>
               /\ rows'[t].transport \in {"unknown", "confirmed"}
               /\ rows'[t].attempts = rows[t].attempts

NoRetryAfterUnknown == [][PreserveAttemptHistory]_rows

AckHasEvidence ==
    \A t \in Tenants :
        /\ rows[t].receiptAck => rows[t].inbox # "missing"
        /\ (rows[t].transport = "confirmed") =>
               rows[t].shipped /\ rows[t].evidence["transport"] = {t}
        /\ rows[t].functionalAck =>
               rows[t].shipped /\ rows[t].evidence["functional"] = {t}
        /\ \A kind \in EvidenceKinds :
               (rows[t].evidence[kind] # {}) => rows[t].shipped

=============================================================================
