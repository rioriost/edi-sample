//! Property-based, fuzz-counterexample regression, and mutation-killing tests
//! covering `INV-01` through `INV-08` and Section 03-B of `docs/edi-framework-quality-plan.html`.

use std::collections::{BTreeMap, BTreeSet};

use edi_local::{
    Tenant,
    domain::{self, DomainError, MAX_ENVELOPE_BYTES, Order},
    p4_protocol::{
        AckAxis, As2InboundRequest, CapacitySample, CellControlPlane, DeliveryAxisState,
        FairTenantScheduler, MdnDisposition, MultiAxisDeliveryTracker, P4Error, PartnerAgreement,
        compute_mic_sha256, evaluate_capacity_and_slo, format_edifact_orders, format_x12_850,
        parse_edifact_orders, parse_x12_850, verify_as2_and_parse_edifact,
        verify_as2_and_parse_order, verify_as2_and_parse_x12_850,
    },
    p5_graph_ai::{
        AdvisoryEnrichmentOutcome, AiGovernanceBoundary, CandidateClaim, CopilotToolAction,
        EdgeKind, GraphEdgeSpec, P5Error, PreviewFeatureState, ProjectionDeltaEvent,
        ReviewerApproval, SupplyChainGraphEngine, VertexKind,
    },
    p6_readiness::{
        CellTelemetrySample, DeploymentTopologyScope, GuardrailBreach, GuardrailThresholds,
        RequirementEvidence, ReviewRequirementId, RolloutStage, SignedArtifactBundle,
        StagedRolloutController, StakeholderApproval, StakeholderRole, TraceabilityMatrix,
        VerificationStatus,
    },
};
use sha2::{Digest, Sha256};

/// Deterministic SHA-256 stream PRNG for reproducible property-based testing without external crates.
struct DeterministicRng {
    seed: u64,
    counter: u64,
}

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self { seed, counter: 0 }
    }

    fn next_u64(&mut self) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(self.seed.to_le_bytes());
        hasher.update(self.counter.to_le_bytes());
        self.counter += 1;
        let digest = hasher.finalize();
        u64::from_le_bytes(digest[0..8].try_into().unwrap())
    }

    fn range_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        if low >= high_inclusive {
            return low;
        }
        let span = (high_inclusive - low) + 1;
        low + (self.next_u64() as usize % span)
    }

    fn gen_valid_key(&mut self, prefix: &str, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        let min_extra = 1;
        let max_extra = max_len.saturating_sub(prefix.len()).max(min_extra);
        let extra_len = self.range_usize(min_extra, max_extra.min(24));
        let mut out = String::with_capacity(prefix.len() + extra_len);
        out.push_str(prefix);
        for _ in 0..extra_len {
            let idx = (self.next_u64() as usize) % ALPHABET.len();
            out.push(ALPHABET[idx] as char);
        }
        out
    }

    fn gen_currency(&mut self) -> String {
        const CURRENCIES: &[&str] = &["JPY", "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "SGD"];
        CURRENCIES[(self.next_u64() as usize) % CURRENCIES.len()].to_owned()
    }

    fn gen_valid_order(&mut self) -> Order {
        let message_key = self.gen_valid_key("MSG_", 64);
        let order_id = self.gen_valid_key("ORD_", 64);
        let quantity = (self.next_u64() % 50_000 + 1) as i32;
        let unit_price_minor = (self.next_u64() % 10_000_000) as i64;
        let total_minor = i64::from(quantity) * unit_price_minor;
        let currency = self.gen_currency();
        Order {
            message_key,
            order_id,
            quantity,
            unit_price_minor,
            total_minor,
            currency,
        }
    }

    fn gen_arbitrary_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.range_usize(0, max_len);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let word = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&word[..take]);
        }
        out
    }
}

fn sample_agreements() -> BTreeMap<String, PartnerAgreement> {
    let mut map = BTreeMap::new();
    map.insert(
        "order-v1".to_owned(),
        PartnerAgreement {
            agreement_id: "order-v1".to_owned(),
            tenant: "edi_tenant_a".to_owned(),
            as2_from: "PARTNER_A".to_owned(),
            as2_to: "HORIZON_EDI".to_owned(),
            expected_cert_sha256: "cert-fp-tenant-a-001".to_owned(),
            partner_supports_idempotent_retry: false,
        },
    );
    map.insert(
        "order-v1-b".to_owned(),
        PartnerAgreement {
            agreement_id: "order-v1-b".to_owned(),
            tenant: "edi_tenant_b".to_owned(),
            as2_from: "PARTNER_B".to_owned(),
            as2_to: "HORIZON_EDI".to_owned(),
            expected_cert_sha256: "cert-fp-tenant-b-002".to_owned(),
            partner_supports_idempotent_retry: true,
        },
    );
    map
}

#[test]
fn property_roundtrip_canonical_json_edifact_and_x12_850_across_generated_orders() {
    let mut rng = DeterministicRng::new(0xED1_2026_1212_0001);
    let agreements = sample_agreements();

    for case_idx in 0..250 {
        let order = rng.gen_valid_order();
        let sender = rng.gen_valid_key("SND_", 20);
        let recipient = rng.gen_valid_key("RCV_", 20);
        let interchange_ref = rng.gen_valid_key("IC_", 20);
        let pad_choice = match case_idx % 4 {
            0 => None,
            1 => Some(1024),
            2 => Some(4096),
            _ => Some(MAX_ENVELOPE_BYTES),
        };

        // 1. Canonical JSON envelope roundtrip
        let json_envelope = format!(
            r#"{{"message_key":"{}","order_id":"{}","quantity":{},"unit_price_minor":{},"currency":"{}"}}"#,
            order.message_key,
            order.order_id,
            order.quantity,
            order.unit_price_minor,
            order.currency
        );
        let parsed_json =
            domain::parse_order(json_envelope.as_bytes()).expect("parse canonical order");
        assert_eq!(
            parsed_json, order,
            "JSON roundtrip mismatch at case {case_idx}"
        );
        assert_eq!(
            serde_json::to_vec(&parsed_json).unwrap(),
            serde_json::to_vec(&order).unwrap()
        );

        // 2. UN/EDIFACT D.96A ORDERS roundtrip
        let edifact_wire =
            format_edifact_orders(&sender, &recipient, &interchange_ref, &order, pad_choice)
                .expect("format EDIFACT ORDERS");
        if let Some(expected_len) = pad_choice {
            assert_eq!(edifact_wire.len(), expected_len);
        }
        let parsed_edifact =
            parse_edifact_orders(&edifact_wire).expect("parse formatted EDIFACT ORDERS");
        assert_eq!(
            parsed_edifact, order,
            "EDIFACT roundtrip mismatch at case {case_idx}"
        );

        // 3. ANSI ASC X12 850 roundtrip
        let x12_wire = format_x12_850(&sender, &recipient, &interchange_ref, &order, pad_choice)
            .expect("format X12 850");
        if let Some(expected_len) = pad_choice {
            assert_eq!(x12_wire.len(), expected_len);
        }
        let parsed_x12 = parse_x12_850(&x12_wire).expect("parse formatted X12 850");
        assert_eq!(
            parsed_x12, order,
            "X12 850 roundtrip mismatch at case {case_idx}"
        );

        // 4. AS2 auto-detection over both wire formats
        for (wire, is_x12) in [(&edifact_wire, false), (&x12_wire, true)] {
            let mic = compute_mic_sha256(wire);
            let req = As2InboundRequest {
                agreement_id: "order-v1",
                as2_from: "PARTNER_A",
                as2_to: "HORIZON_EDI",
                message_id: "<prop-msg@partner-a.example>",
                cert_sha256: "cert-fp-tenant-a-001",
                claimed_mic_sha256: &mic,
                unauthenticated_tenant_hint: Some("edi_tenant_b"),
                raw_wire_bytes: wire,
            };
            let (verified, mdn) =
                verify_as2_and_parse_order(&agreements, &req).expect("AS2 auto-detect parse");
            assert_eq!(verified.tenant, Tenant::A);
            assert_eq!(verified.order, order);
            assert_eq!(mdn.disposition, MdnDisposition::Processed);
            if is_x12 {
                let (v_x12, _) =
                    verify_as2_and_parse_x12_850(&agreements, &req).expect("explicit X12 parse");
                assert_eq!(v_x12.order, order);
            } else {
                let (v_edi, _) = verify_as2_and_parse_edifact(&agreements, &req)
                    .expect("explicit EDIFACT parse");
                assert_eq!(v_edi.order, order);
            }
        }
    }
}

#[test]
fn fuzz_smoke_and_counterexample_regressions_for_edifact_and_x12_parsers() {
    let sample_order = Order {
        message_key: "MSG_FUZZ_01".to_owned(),
        order_id: "ORD_FUZZ_01".to_owned(),
        quantity: 5,
        unit_price_minor: 1_200,
        total_minor: 6_000,
        currency: "USD".to_owned(),
    };

    // Counterexample 1: Missing final segment terminator (`'` in EDIFACT, `~` in X12)
    let valid_edifact =
        format_edifact_orders("PARTNER_A", "HORIZON_EDI", "IC_01", &sample_order, None).unwrap();
    let truncated_edifact = &valid_edifact[..valid_edifact.len() - 1];
    assert!(
        matches!(
            parse_edifact_orders(truncated_edifact),
            Err(P4Error::InvalidEdifact("missing segment terminator"))
        ),
        "EDIFACT missing trailing quote terminator must be rejected"
    );

    let valid_x12 =
        format_x12_850("PARTNER_A", "HORIZON_EDI", "000000901", &sample_order, None).unwrap();
    let truncated_x12 = &valid_x12[..valid_x12.len() - 1];
    assert!(
        matches!(
            parse_x12_850(truncated_x12),
            Err(P4Error::InvalidX12("missing segment terminator"))
        ),
        "X12 missing trailing tilde terminator must be rejected"
    );

    // Counterexample 2: Empty segment inside interchange (`''` in EDIFACT, `~~` in X12)
    let edifact_with_empty_seg = String::from_utf8(valid_edifact.clone())
        .unwrap()
        .replacen("'\nUNH+", "''\nUNH+", 1);
    assert!(
        matches!(
            parse_edifact_orders(edifact_with_empty_seg.as_bytes()),
            Err(P4Error::InvalidEdifact("empty segment in interchange"))
        ),
        "EDIFACT empty internal segment must be rejected"
    );

    let x12_with_empty_seg = String::from_utf8(valid_x12.clone())
        .unwrap()
        .replacen("~\nGS*", "~~\nGS*", 1);
    assert!(
        matches!(
            parse_x12_850(x12_with_empty_seg.as_bytes()),
            Err(P4Error::InvalidX12("empty segment in X12 interchange"))
        ),
        "X12 empty internal segment must be rejected"
    );

    // Counterexample 3: Trailing space inside a segment element right before segment terminator
    let edifact_trailing_space_in_ref = String::from_utf8(valid_edifact.clone())
        .unwrap()
        .replace("UNZ+1+IC_01'", "UNZ+1+IC_01   '");
    assert!(
        parse_edifact_orders(edifact_trailing_space_in_ref.as_bytes()).is_err(),
        "Trailing spaces inside UNZ reference before terminator must not be silently stripped"
    );

    let x12_trailing_space_in_iea = String::from_utf8(valid_x12.clone())
        .unwrap()
        .replace("IEA*1*000000901~", "IEA*1*000000901   ~");
    assert!(
        parse_x12_850(x12_trailing_space_in_iea.as_bytes()).is_err(),
        "Trailing spaces inside IEA control number before terminator must not be silently stripped"
    );

    // Counterexample 4: Delimiter injection in sender / recipient / control_number during formatting
    for bad_token in [
        "BAD+SENDER",
        "BAD'SENDER",
        "BAD*SENDER",
        "BAD~SENDER",
        "BAD:SENDER",
        "",
        "BAD SENDER",
    ] {
        assert!(
            format_edifact_orders(bad_token, "HORIZON_EDI", "IC_01", &sample_order, None).is_err(),
            "format_edifact_orders must reject delimiter injection in sender: {bad_token:?}"
        );
        assert!(
            format_x12_850(bad_token, "HORIZON_EDI", "000000901", &sample_order, None).is_err(),
            "format_x12_850 must reject delimiter injection in sender: {bad_token:?}"
        );
    }

    // Counterexample 5: pad_to_bytes smaller than encoded payload or larger than MAX_ENVELOPE_BYTES
    assert!(matches!(
        format_edifact_orders("PARTNER_A", "HORIZON_EDI", "IC_01", &sample_order, Some(10)),
        Err(P4Error::InvalidEdifact(
            "pad_to_bytes smaller than encoded payload"
        ))
    ));
    assert!(matches!(
        format_x12_850(
            "PARTNER_A",
            "HORIZON_EDI",
            "000000901",
            &sample_order,
            Some(10)
        ),
        Err(P4Error::InvalidX12(
            "pad_to_bytes smaller than encoded payload"
        ))
    ));
    assert_eq!(
        format_edifact_orders(
            "PARTNER_A",
            "HORIZON_EDI",
            "IC_01",
            &sample_order,
            Some(MAX_ENVELOPE_BYTES + 1)
        ),
        Err(P4Error::EnvelopeTooLarge)
    );
    assert_eq!(
        parse_edifact_orders(&vec![b'A'; MAX_ENVELOPE_BYTES + 1]),
        Err(P4Error::EnvelopeTooLarge)
    );
    assert_eq!(
        parse_x12_850(&vec![b'A'; MAX_ENVELOPE_BYTES + 1]),
        Err(P4Error::EnvelopeTooLarge)
    );

    // Counterexample 6: Broken total_minor invariant or overflow in Order passed to formatter
    let mut inconsistent_order = sample_order.clone();
    inconsistent_order.total_minor += 1;
    assert!(
        format_edifact_orders(
            "PARTNER_A",
            "HORIZON_EDI",
            "IC_01",
            &inconsistent_order,
            None
        )
        .is_err()
    );
    assert!(
        format_x12_850(
            "PARTNER_A",
            "HORIZON_EDI",
            "000000901",
            &inconsistent_order,
            None
        )
        .is_err()
    );

    // Counterexample 7: ISA / GS sender or recipient mismatch in X12 850
    let x12_isa_gs_mismatch = String::from_utf8(valid_x12).unwrap().replace(
        "GS*PO*PARTNER_A*HORIZON_EDI*",
        "GS*PO*OTHER_PARTNER*HORIZON_EDI*",
    );
    assert!(
        matches!(
            parse_x12_850(x12_isa_gs_mismatch.as_bytes()),
            Err(P4Error::InvalidX12("invalid GS functional group header"))
        ),
        "Mismatched ISA/GS sender must be rejected"
    );

    // Fuzz smoke: 1,000 deterministic arbitrary/mutated byte buffers must never panic
    let mut rng = DeterministicRng::new(0xF022_2026_1212);
    for _ in 0..1_000 {
        let random_bytes = rng.gen_arbitrary_bytes(256);
        let _ = parse_edifact_orders(&random_bytes);
        let _ = parse_x12_850(&random_bytes);
        let _ = domain::parse_order(&random_bytes);
    }
}

#[test]
fn mutation_guard_ack_axes_prevent_downgrade_or_resend_after_functional_or_business_ack() {
    // Mutation target 1: Out-of-order functional ACK (`CONTRL` or `997`) arrives while transport is `Unknown`,
    // followed by a late negative `TransportMdn`. Must reject with `AckConflict` and keep `TransportConfirmed`.
    let mut tracker =
        MultiAxisDeliveryTracker::new(Tenant::A, "order-v1", "MSG_MUT_01", "DELIV_01", false);
    tracker.mark_transport_uncertain();
    assert_eq!(tracker.delivery_state, DeliveryAxisState::Unknown);
    assert_eq!(
        tracker.request_resend(false),
        Err(P4Error::UnsafeAutoResend),
        "Automatic resend from UNKNOWN must be blocked for non-idempotent partner"
    );

    // Out-of-order functional ACK proves partner received the payload
    tracker
        .record_ack(AckAxis::FunctionalContrl, true)
        .expect("functional CONTRL accepted");
    assert_eq!(
        tracker.delivery_state,
        DeliveryAxisState::TransportConfirmed
    );

    // Late negative MDN contradicts functional ACK and must NOT downgrade state to Retryable
    assert_eq!(
        tracker.record_ack(AckAxis::TransportMdn, false),
        Err(P4Error::AckConflict)
    );
    assert_eq!(
        tracker.delivery_state,
        DeliveryAxisState::TransportConfirmed
    );
    assert_eq!(
        tracker.request_resend(false),
        Err(P4Error::UnsafeAutoResend)
    );
    assert_eq!(
        tracker.request_resend(true),
        Err(P4Error::UnsafeAutoResend),
        "Even operator_authorized cannot resend an already functionally-acknowledged order"
    );

    // Late positive MDN is consistent and succeeds
    tracker
        .record_ack(AckAxis::TransportMdn, true)
        .expect("consistent late positive MDN");
    assert_eq!(tracker.transport_mdn_accepted, Some(true));

    // Mutation target 2: Retryable -> Queued clears transport_mdn_accepted so subsequent attempt can record new MDN
    let mut retry_tracker =
        MultiAxisDeliveryTracker::new(Tenant::A, "order-v1", "MSG_MUT_02", "DELIV_02", false);
    retry_tracker
        .record_ack(AckAxis::TransportMdn, false)
        .expect("negative MDN enters Retryable");
    assert_eq!(retry_tracker.delivery_state, DeliveryAxisState::Retryable);
    retry_tracker
        .request_resend(false)
        .expect("Retryable allows resend");
    assert_eq!(retry_tracker.delivery_state, DeliveryAxisState::Queued);
    assert_eq!(retry_tracker.transport_mdn_accepted, None);
    retry_tracker
        .record_ack(AckAxis::TransportMdn, true)
        .expect("second attempt records positive MDN without false AckConflict");
    assert_eq!(
        retry_tracker.delivery_state,
        DeliveryAxisState::TransportConfirmed
    );
}

#[test]
fn mutation_guard_cell_migration_invalidates_offline_cache_and_enforces_dual_fences() {
    let agreements = sample_agreements();
    let mut cp = CellControlPlane::new(agreements);
    cp.register_tenant_cell(Tenant::A, "cell-01", 10).unwrap();

    // While active, offline fallback uses verified_cache
    cp.set_control_plane_online(false);
    let (tenant, cell, epoch) = cp.resolve_route_for_agreement("order-v1").unwrap();
    assert_eq!((tenant, cell.as_str(), epoch), (Tenant::A, "cell-01", 10));
    cp.set_control_plane_online(true);

    // Begin migration -> IngressStopped MUST invalidate verified_cache so an offline control plane
    // during migration never routes traffic to a draining or fenced source cell!
    cp.begin_migration(Tenant::A, "cell-02", 2).unwrap();
    assert_eq!(
        cp.resolve_route_for_agreement("order-v1"),
        Err(P4Error::StaleRoutingEpoch)
    );
    cp.set_control_plane_online(false);
    assert_eq!(
        cp.resolve_route_for_agreement("order-v1"),
        Err(P4Error::ControlPlaneUnavailable),
        "Offline control plane during active migration must NOT serve stale source cell route from cache"
    );
    cp.set_control_plane_online(true);

    // Drain in-flight deliveries into UNKNOWN
    let parked = cp.drain_in_flight_to_unknown(Tenant::A).unwrap();
    assert_eq!(parked, 2);

    // Require BOTH DB write fence and egress fence
    assert_eq!(
        cp.confirm_source_fences(Tenant::A, true, false, "digest-a"),
        Err(P4Error::SourceFenceIncomplete)
    );
    assert_eq!(
        cp.confirm_source_fences(Tenant::A, false, true, "digest-a"),
        Err(P4Error::SourceFenceIncomplete)
    );
    cp.confirm_source_fences(Tenant::A, true, true, "digest-a")
        .unwrap();

    // Ledger delta verification rejects digest mismatch
    assert_eq!(
        cp.verify_delta_copy(Tenant::A, "digest-wrong"),
        Err(P4Error::DeltaVerificationFailed)
    );
    cp.verify_delta_copy(Tenant::A, "digest-a").unwrap();

    // Cutover increments epoch and restores verified_cache for new cell
    let new_epoch = cp.cutover_epoch(Tenant::A).unwrap();
    assert_eq!(new_epoch, 11);
    assert_eq!(
        cp.verify_worker_fence(Tenant::A, "cell-01", 10),
        Err(P4Error::StaleRoutingEpoch)
    );
    assert_eq!(cp.verify_worker_fence(Tenant::A, "cell-02", 11), Ok(()));

    cp.set_control_plane_online(false);
    let (_, cached_cell, cached_epoch) = cp.resolve_route_for_agreement("order-v1").unwrap();
    assert_eq!((cached_cell.as_str(), cached_epoch), ("cell-02", 11));
}

#[test]
fn mutation_guard_capacity_slo_and_fair_scheduler_boundaries() {
    let samples = vec![
        CapacitySample {
            tenant_id: "edi_tenant_a".to_owned(),
            cell_id: "cell-01".to_owned(),
            raw_bytes: MAX_ENVELOPE_BYTES,
            ingress_latency_ms: 120,
            processing_latency_ms: 850,
        },
        CapacitySample {
            tenant_id: "edi_tenant_b".to_owned(),
            cell_id: "cell-02".to_owned(),
            raw_bytes: MAX_ENVELOPE_BYTES,
            ingress_latency_ms: 500,
            processing_latency_ms: 5_000,
        },
    ];

    // Exact boundary: ingress_p99 == 500 and processing_p99 == 5_000 must pass SLO
    let eval_exact = evaluate_capacity_and_slo(1_400, 1_000, 70, &samples);
    assert!(eval_exact.slo_passed);
    assert_eq!(eval_exact.effective_cell_capacity_mps, 700);
    assert_eq!(eval_exact.required_cells, 2);

    // 1ms over boundary: ingress_p99 == 501 must fail SLO
    let mut breached = samples.clone();
    breached[1].ingress_latency_ms = 501;
    let eval_breached = evaluate_capacity_and_slo(1_400, 1_000, 70, &breached);
    assert!(!eval_breached.slo_passed);

    // Large capacity values must not overflow usize when multiplying by headroom_pct
    let large_eval = evaluate_capacity_and_slo(usize::MAX / 2, usize::MAX / 2, 80, &samples);
    assert!(large_eval.effective_cell_capacity_mps > 0);
    assert!(large_eval.required_cells >= 1);

    // FairTenantScheduler per-window quota & envelope limit
    let mut scheduler = FairTenantScheduler::new(2);
    assert!(scheduler.admit("edi_tenant_a", b"msg-1").is_ok());
    assert!(scheduler.admit("edi_tenant_a", b"msg-2").is_ok());
    assert_eq!(
        scheduler.admit("edi_tenant_a", b"msg-3"),
        Err(P4Error::RateLimited)
    );
    // Tenant B is isolated from Tenant A's rate limit
    assert!(scheduler.admit("edi_tenant_b", b"msg-b1").is_ok());
    scheduler.reset_window();
    assert!(scheduler.admit("edi_tenant_a", b"msg-3").is_ok());
}

#[test]
fn mutation_guard_p5_graph_and_ai_governance_invariants_inv06_and_inv07() {
    // INV-06: Contiguous watermark & sequence gap rejection
    let mut graph = SupplyChainGraphEngine::new();
    let e1 = ProjectionDeltaEvent {
        tenant: Tenant::A,
        partition_id: "p0".to_owned(),
        sequence_no: 1,
        event_id: "ev-a-1".to_owned(),
        source_document_id: "MSG_1".to_owned(),
        canonical_vertex_id: "ORD_1".to_owned(),
        vertex_kind: VertexKind::Order,
        entity_version: 1,
        committed_at_ms: 1_000,
        tombstone: false,
        edges: vec![GraphEdgeSpec {
            from_id: "ORD_1".to_owned(),
            to_id: "LOT_1".to_owned(),
            kind: EdgeKind::Contains,
            valid_from_ms: 1_000,
            valid_to_ms: None,
        }],
    };
    let mut e2 = e1.clone();
    e2.sequence_no = 2;
    e2.entity_version = 2;
    e2.event_id = "ev-a-2".to_owned();
    let mut e3 = e1.clone();
    e3.sequence_no = 3;
    e3.entity_version = 3;
    e3.event_id = "ev-a-3".to_owned();

    assert!(graph.ingest_committed_event(e1).unwrap());
    // Sequence 3 arrives before sequence 2: parked in gap buffer, watermark stays at 1
    assert!(!graph.ingest_committed_event(e3).unwrap());
    assert_eq!(graph.contiguous_watermark(Tenant::A, "p0"), 1);
    assert_eq!(graph.buffered_gap_count(Tenant::A, "p0"), 1);
    // Sequence 2 arrives: drains buffered sequence 3 and advances watermark to 3
    assert!(graph.ingest_committed_event(e2).unwrap());
    assert_eq!(graph.contiguous_watermark(Tenant::A, "p0"), 3);
    assert_eq!(graph.buffered_gap_count(Tenant::A, "p0"), 0);

    // INV-07: AI governance secret redaction, model pin check, fail-open, and CAS approval boundary
    let mut ai = AiGovernanceBoundary::new(
        PreviewFeatureState::ApprovedEnabled,
        "text-embedding-3-large",
        "2026-01",
        1536,
    );
    ai.set_tenant_token_budget(Tenant::A, 1_000);

    // Rejects indexing raw PEM private key or SAS token
    assert_eq!(
        ai.index_tenant_evidence(
            Tenant::A,
            "ev-secret",
            "-----BEGIN PRIVATE KEY----- MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw",
            vec!["secret".to_owned()],
            "text-embedding-3-large",
            "2026-01",
            1536,
        ),
        Err(P5Error::PromptPolicyViolation)
    );

    // Rejects model version mismatch
    assert_eq!(
        ai.index_tenant_evidence(
            Tenant::A,
            "ev-1",
            "Order ORD_100 quantity 12",
            vec!["ord_100".to_owned()],
            "text-embedding-3-large",
            "wrong-version",
            1536,
        ),
        Err(P5Error::EmbeddingModelMismatch)
    );

    // Fail-open when AI circuit breaker is open: returns SkippedCircuitOpenOrBudgetExhausted without mutating approved config
    ai.set_circuit_breaker_open(true);
    let claim = CandidateClaim {
        claim_id: "CLAIM_01".to_owned(),
        tenant: Tenant::A.role().to_owned(),
        proposed_from_id: "LOT_1".to_owned(),
        proposed_to_id: "ORD_1".to_owned(),
        proposed_edge_kind: EdgeKind::Contains,
        source_document_id: "MSG_1".to_owned(),
        model_id: "gpt-4o-mini".to_owned(),
        model_version: "2026-01".to_owned(),
        confidence_bps: 9_200,
    };
    let outcome = ai
        .try_advisory_enrichment(Tenant::A, 100, claim.clone())
        .unwrap();
    assert_eq!(
        outcome,
        AdvisoryEnrichmentOutcome::SkippedCircuitOpenOrBudgetExhausted
    );
    assert!(ai.approved_config(Tenant::A).is_none());

    // When AI circuit breaker is closed, approving with stale expected_config_version fails CAS check
    ai.set_circuit_breaker_open(false);
    assert_eq!(
        ai.try_advisory_enrichment(Tenant::A, 100, claim).unwrap(),
        AdvisoryEnrichmentOutcome::CandidateProposed {
            claim_id: "CLAIM_01".to_owned()
        }
    );
    assert_eq!(
        ai.approve_candidate_claim(
            Tenant::A,
            "CLAIM_01",
            &ReviewerApproval {
                reviewer_id: "sec-reviewer".to_owned(),
                schema_and_golden_valid: true,
                expected_config_version: 99,
                approved_at_ms: 2_000,
            },
        ),
        Err(P5Error::ApprovalValidationFailed)
    );
    assert_eq!(
        AiGovernanceBoundary::authorize_copilot_tool(CopilotToolAction::TriggerPartnerEgressSend),
        Err(P5Error::ForbiddenCopilotToolAction)
    );
}

#[test]
fn mutation_guard_p6_readiness_and_canary_auto_rollback() {
    let mut matrix = TraceabilityMatrix::new();
    for (idx, req) in ReviewRequirementId::ALL.into_iter().enumerate() {
        matrix.record_evidence(RequirementEvidence {
            requirement: req,
            status: VerificationStatus::Verified,
            artifact_uri: format!("evidence://{}.json", req.code()),
            artifact_sha256: format!("{:064x}", idx + 1),
            verified_at_epoch_ms: 1_700_000_000_000 + (idx as u64),
            regional_dr: None,
        });
    }
    let manifest_sha = matrix.manifest_sha256();
    let approvals = vec![
        StakeholderApproval {
            role: StakeholderRole::Business,
            approver_principal_id: "biz-lead@example.com".to_owned(),
            manifest_sha256: manifest_sha.clone(),
            approved_at_epoch_ms: 1_700_000_010_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
        StakeholderApproval {
            role: StakeholderRole::Security,
            approver_principal_id: "sec-lead@example.com".to_owned(),
            manifest_sha256: manifest_sha.clone(),
            approved_at_epoch_ms: 1_700_000_010_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
        StakeholderApproval {
            role: StakeholderRole::Sre,
            approver_principal_id: "sre-lead@example.com".to_owned(),
            manifest_sha256: manifest_sha,
            approved_at_epoch_ms: 1_700_000_010_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
    ];
    let report = matrix.evaluate_release_readiness(
        DeploymentTopologyScope::SingleRegionPrimary,
        true,
        &approvals,
    );
    assert!(report.is_ready());

    // Canary rollout auto-rolls back immediately on any duplicate_business_effects > 0
    let candidate = SignedArtifactBundle {
        image_digest: format!("sha256:{}", "a".repeat(64)),
        sbom_spdx_sha256: "b".repeat(64),
        slsa_provenance_sha256: "c".repeat(64),
    };
    let rollback = SignedArtifactBundle {
        image_digest: format!("sha256:{}", "d".repeat(64)),
        sbom_spdx_sha256: "e".repeat(64),
        slsa_provenance_sha256: "f".repeat(64),
    };
    let mut controller = StagedRolloutController::new(
        BTreeSet::from(["cell-01".to_owned(), "cell-02".to_owned()]),
        GuardrailThresholds::default(),
        candidate,
        rollback.clone(),
    )
    .unwrap();
    controller.start_canary(&report, "cell-01").unwrap();
    controller
        .ingest_telemetry(&CellTelemetrySample {
            cell_id: "cell-01".to_owned(),
            observed_duration_ms: 60_000,
            ingress_p99_ms: 180,
            processing_p99_ms: 800,
            error_budget_burn_rate_milli: 200,
            duplicate_business_effects: 1,
            unknown_auto_resends: 0,
            audit_gaps_or_secret_leaks: 0,
            cross_tenant_or_fence_violations: 0,
        })
        .unwrap();
    assert_eq!(controller.active_image_digest(), rollback.image_digest);
    assert!(matches!(
        controller.stage(),
        RolloutStage::HaltedAndRolledBack {
            breaches,
            ..
        } if breaches.contains(&GuardrailBreach::DuplicateBusinessEffectDetected {
            cell_id: "cell-01".to_owned(),
            count: 1,
        })
    ));
}

#[test]
fn domain_integer_boundary_and_overflow_properties() {
    // Max valid order without i64 overflow: quantity = i32::MAX, unit_price_minor = i64::MAX / i32::MAX
    let max_qty = i32::MAX;
    let max_unit = i64::MAX / i64::from(max_qty);
    let valid_boundary = serde_json::json!({
        "message_key": "BOUNDARY_MAX_OK",
        "order_id": "ORD_MAX_OK",
        "quantity": max_qty,
        "unit_price_minor": max_unit,
        "currency": "JPY"
    });
    let parsed =
        domain::parse_order(&serde_json::to_vec(&valid_boundary).unwrap()).expect("max valid");
    assert_eq!(parsed.total_minor, i64::from(max_qty) * max_unit);

    // Overflow by +1 on unit_price_minor must return TotalOverflow
    let overflow_boundary = serde_json::json!({
        "message_key": "BOUNDARY_OVERFLOW",
        "order_id": "ORD_OVERFLOW",
        "quantity": max_qty,
        "unit_price_minor": max_unit + 1,
        "currency": "JPY"
    });
    assert!(matches!(
        domain::parse_order(&serde_json::to_vec(&overflow_boundary).unwrap()),
        Err(DomainError::TotalOverflow)
    ));
}
