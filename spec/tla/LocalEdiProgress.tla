---------------------------- MODULE LocalEdiProgress ----------------------------
EXTENDS LocalEdi

\* INV-08 uses the unchanged safety graph: two tenants, at most one valid order,
\* one lease expiry, one send, and two broker deliveries per tenant.

CommitLive(t) ==
    /\ rows[t].inbox = "leased"
    /\ rows[t].fence \in Tokens
    /\ FinishWork(t, rows[t].fence)

SettleSending(t) ==
    /\ rows[t].transport = "sending"
    /\ (MarkUnknown(t) \/ ConfirmTransport(t))

PipelineFairness ==
    \A t \in Tenants :
        /\ WF_rows(Claim(t))
        /\ WF_rows(CommitLive(t))
        /\ WF_rows(Publish(t))
        /\ WF_rows(BrokerDeliver(t, t))
        /\ WF_rows(BeginSend(t))

WithoutSettlementSpec == Spec /\ PipelineFairness

\* No wall clock is modeled. Settlement fairness assumes a working timeout
\* to stop for manual inspection, not eventual partner receipt, evidence, ACK,
\* or reconciliation from UNKNOWN.
ProgressSpec ==
    /\ WithoutSettlementSpec
    /\ \A t \in Tenants : WF_rows(SettleSending(t))

DurablyAccepted(t) == rows[t].inbox # "missing"
HasTransportOutcome(t) == rows[t].transport \in {"confirmed", "unknown"}
NoTransportEvidence(t) == rows[t].evidence["transport"] = {}
TransportUnknown(t) == rows[t].transport = "unknown"

AcceptedReachesOutcome ==
    \A t \in Tenants : DurablyAccepted(t) ~> HasTransportOutcome(t)

SilentPartnerReachesManual ==
    \A t \in Tenants :
        ([]NoTransportEvidence(t)) => (DurablyAccepted(t) ~> TransportUnknown(t))

=============================================================================
