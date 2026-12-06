use edi_local::{
    RawStore, Tenant,
    domain::Order,
    p4_protocol::{
        AckAxis, As2InboundRequest, BusinessAckState, CapacitySample, CellControlPlane,
        DeliveryAxisState, FairTenantScheduler, FunctionalAckState, MdnDisposition,
        MultiAxisDeliveryTracker, P4Error, PartnerAgreement, compute_mic_sha256,
        evaluate_capacity_and_slo, format_edifact_orders, format_x12_850,
        verify_as2_and_parse_edifact, verify_as2_and_parse_order,
    },
    p5_graph_ai::{
        AdvisoryEnrichmentOutcome, AiGovernanceBoundary, CandidateClaim, CopilotToolAction,
        CrossCompanyGrant, EdgeKind, GraphEdgeSpec, P5Error, PreviewFeatureState,
        ProjectionDeltaEvent, ReviewerApproval, SupplyChainGraphEngine, VertexKind,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use tempfile::tempdir;

#[test]
fn p4_and_p5_end_to_end_pipeline_verifies_invariants_inv01_through_inv07() {
    let raw_dir = tempdir().expect("tempdir");

    // 1. P4: Agreement-bound AS2 + EDIFACT verification over exact 20 KiB wire bytes & durable raw store receipt.
    let mut agreements = BTreeMap::new();
    let agreement = PartnerAgreement {
        agreement_id: "order-v1".into(),
        tenant: Tenant::A.role().into(),
        as2_from: "PARTNER-AS2-A".into(),
        as2_to: "HORIZON-AS2-HUB".into(),
        expected_cert_sha256:
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        partner_supports_idempotent_retry: false,
    };
    agreements.insert(agreement.agreement_id.clone(), agreement.clone());

    let canonical_order = Order {
        message_key: "msg-e2e-20kib".into(),
        order_id: "ord-e2e-20kib".into(),
        quantity: 8,
        unit_price_minor: 1_250,
        total_minor: 10_000,
        currency: "JPY".into(),
    };
    let wire_20kib = format_edifact_orders(
        &agreement.as2_from,
        &agreement.as2_to,
        "ICREF20K",
        &canonical_order,
        Some(20 * 1024),
    )
    .expect("exact 20 KiB EDIFACT interchange");
    assert_eq!(wire_20kib.len(), 20 * 1024);

    let claimed_mic = compute_mic_sha256(&wire_20kib);
    let inbound = As2InboundRequest {
        agreement_id: "order-v1",
        as2_from: &agreement.as2_from,
        as2_to: &agreement.as2_to,
        message_id: "<msg-e2e-20kib@partner-a.example>",
        cert_sha256: &agreement.expected_cert_sha256,
        claimed_mic_sha256: &claimed_mic,
        unauthenticated_tenant_hint: Some("edi_tenant_b"),
        raw_wire_bytes: &wire_20kib,
    };
    let (verified, mdn) =
        verify_as2_and_parse_edifact(&agreements, &inbound).expect("AS2 + EDIFACT verified");
    assert_eq!(verified.tenant, Tenant::A);
    assert_eq!(verified.order, canonical_order);
    assert_eq!(mdn.disposition, MdnDisposition::Processed);
    assert!(mdn.durable_receipt_committed);

    // 1b. P4: ANSI ASC X12 850 (USD) auto-detected over AS2 + X12 997/855 acknowledgment axes.
    let x12_order = Order {
        message_key: "msg-x12-850-us".into(),
        order_id: "ord-x12-850-us".into(),
        quantity: 10,
        unit_price_minor: 3_500,
        total_minor: 35_000,
        currency: "USD".into(),
    };
    let wire_x12 = format_x12_850(
        &agreement.as2_from,
        &agreement.as2_to,
        "000000850",
        &x12_order,
        Some(20 * 1024),
    )
    .expect("exact 20 KiB X12 850 interchange");
    let x12_mic = compute_mic_sha256(&wire_x12);
    let x12_inbound = As2InboundRequest {
        agreement_id: "order-v1",
        as2_from: &agreement.as2_from,
        as2_to: &agreement.as2_to,
        message_id: "<msg-x12-850-us@partner-a.example>",
        cert_sha256: &agreement.expected_cert_sha256,
        claimed_mic_sha256: &x12_mic,
        unauthenticated_tenant_hint: Some("edi_tenant_b"),
        raw_wire_bytes: &wire_x12,
    };
    let (verified_x12, mdn_x12) =
        verify_as2_and_parse_order(&agreements, &x12_inbound).expect("AS2 + X12 850 verified");
    assert_eq!(verified_x12.tenant, Tenant::A);
    assert_eq!(verified_x12.order, x12_order);
    assert_eq!(mdn_x12.disposition, MdnDisposition::Processed);

    let mut x12_tracker = MultiAxisDeliveryTracker::new(
        Tenant::A,
        "order-v1",
        "msg-x12-850-us",
        "deliv-x12-1",
        false,
    );
    x12_tracker
        .record_ack(AckAxis::FunctionalX12_997, true)
        .unwrap();
    x12_tracker
        .record_ack(AckAxis::BusinessX12_855, true)
        .unwrap();
    assert_eq!(x12_tracker.functional_ack, FunctionalAckState::Accepted);
    assert_eq!(x12_tracker.business_ack, BusinessAckState::BusinessAccepted);

    let canonical_bytes = serde_json::to_vec(&verified.order).expect("canonical order JSON");
    let stored_digest = compute_mic_sha256(&canonical_bytes);
    raw_dir
        .path()
        .store(verified.tenant, &stored_digest, &canonical_bytes)
        .expect("store raw canonical payload");
    let loaded = raw_dir
        .path()
        .load(verified.tenant, &stored_digest)
        .expect("load raw canonical payload");
    assert_eq!(loaded, canonical_bytes);

    // 2. P4: Multi-cell control-plane routing, drain, dual source fences, delta verification, and epoch cutover.
    let mut cp = CellControlPlane::new(agreements);
    cp.register_tenant_cell(Tenant::A, "cell-01", 1).unwrap();
    cp.begin_migration(Tenant::A, "cell-02", 1).unwrap();
    assert_eq!(cp.drain_in_flight_to_unknown(Tenant::A).unwrap(), 1);
    cp.confirm_source_fences(Tenant::A, true, true, &stored_digest)
        .unwrap();
    cp.verify_delta_copy(Tenant::A, &stored_digest).unwrap();
    let new_epoch = cp.cutover_epoch(Tenant::A).unwrap();
    assert_eq!(new_epoch, 2);
    assert_eq!(
        cp.verify_worker_fence(Tenant::A, "cell-01", 1),
        Err(P4Error::StaleRoutingEpoch)
    );
    assert!(cp.verify_worker_fence(Tenant::A, "cell-02", 2).is_ok());

    // 3. P4: Multi-axis ACK state machine & 20 KiB capacity/SLO harness.
    let mut tracker = MultiAxisDeliveryTracker::new(
        Tenant::A,
        "order-v1",
        "msg-e2e-20kib",
        "deliv-e2e-1",
        false,
    );
    tracker.mark_transport_uncertain();
    assert_eq!(
        tracker.request_resend(false),
        Err(P4Error::UnsafeAutoResend)
    );
    tracker.record_ack(AckAxis::FunctionalContrl, true).unwrap();
    tracker.record_ack(AckAxis::BusinessOrdrsp, true).unwrap();
    tracker.record_ack(AckAxis::TransportMdn, true).unwrap();
    assert_eq!(
        tracker.delivery_state,
        DeliveryAxisState::TransportConfirmed
    );
    assert_eq!(tracker.functional_ack, FunctionalAckState::Accepted);
    assert_eq!(tracker.business_ack, BusinessAckState::BusinessAccepted);

    let mut scheduler = FairTenantScheduler::new(10);
    assert!(scheduler.admit(Tenant::A.role(), &wire_20kib).is_ok());
    let samples: Vec<CapacitySample> = (1..=100)
        .map(|i| CapacitySample {
            tenant_id: Tenant::A.role().into(),
            cell_id: format!("cell-{:02}", (i % 9) + 1),
            raw_bytes: 20 * 1024,
            ingress_latency_ms: 40 + (i % 150),
            processing_latency_ms: 400 + (i * 15),
        })
        .collect();
    let report = evaluate_capacity_and_slo(2_000, 400, 60, &samples);
    assert_eq!(report.required_cells, 9);
    assert!(report.slo_passed);

    // 4. P5: Supply Chain Graph contiguous watermark, staging rebuild, and INV-06 cross-company grant revocation.
    let mut graph = SupplyChainGraphEngine::new();
    let ev1 = ProjectionDeltaEvent {
        tenant: Tenant::A,
        partition_id: "p0".into(),
        sequence_no: 1,
        event_id: "ev-a-1".into(),
        source_document_id: verified.order.message_key.clone(),
        canonical_vertex_id: "lot-e2e-1".into(),
        vertex_kind: VertexKind::Lot,
        entity_version: 1,
        committed_at_ms: 1_000,
        tombstone: false,
        edges: vec![GraphEdgeSpec {
            from_id: "lot-e2e-1".into(),
            to_id: verified.order.order_id.clone(),
            kind: EdgeKind::Contains,
            valid_from_ms: 1_000,
            valid_to_ms: None,
        }],
    };
    let ev2 = ProjectionDeltaEvent {
        tenant: Tenant::A,
        partition_id: "p0".into(),
        sequence_no: 2,
        event_id: "ev-a-2".into(),
        source_document_id: verified.order.message_key.clone(),
        canonical_vertex_id: verified.order.order_id.clone(),
        vertex_kind: VertexKind::Order,
        entity_version: 1,
        committed_at_ms: 1_200,
        tombstone: false,
        edges: vec![GraphEdgeSpec {
            from_id: verified.order.order_id.clone(),
            to_id: "ship-b-e2e-1".into(),
            kind: EdgeKind::Fulfills,
            valid_from_ms: 1_200,
            valid_to_ms: None,
        }],
    };
    let ev_b = ProjectionDeltaEvent {
        tenant: Tenant::B,
        partition_id: "p0".into(),
        sequence_no: 1,
        event_id: "ev-b-1".into(),
        source_document_id: "doc-b-1".into(),
        canonical_vertex_id: "ship-b-e2e-1".into(),
        vertex_kind: VertexKind::Shipment,
        entity_version: 1,
        committed_at_ms: 1_300,
        tombstone: false,
        edges: Vec::new(),
    };
    assert!(graph.ingest_committed_event(ev1).unwrap());
    assert!(graph.ingest_committed_event(ev2).unwrap());
    assert!(graph.ingest_committed_event(ev_b).unwrap());

    let mut allowed = BTreeSet::new();
    allowed.insert("ship-b-e2e-1".into());
    graph.upsert_cross_company_grant(CrossCompanyGrant {
        grant_id: "grant-ab-e2e".into(),
        from_tenant: Tenant::B.role().into(),
        to_tenant: Tenant::A.role().into(),
        allowed_canonical_ids: allowed,
        grant_version: 1,
        revoked: false,
    });
    let trace_granted = graph
        .recall_lot_impact(Tenant::A, "p0", "lot-e2e-1", 4, 2_000)
        .unwrap();
    assert_eq!(
        trace_granted.reached_canonical_ids,
        vec!["lot-e2e-1", "ord-e2e-20kib", "ship-b-e2e-1"]
    );
    graph.revoke_cross_company_grant("grant-ab-e2e").unwrap();
    let trace_revoked = graph
        .recall_lot_impact(Tenant::A, "p0", "lot-e2e-1", 4, 2_000)
        .unwrap();
    assert_eq!(
        trace_revoked.reached_canonical_ids,
        vec!["lot-e2e-1", "ord-e2e-20kib"]
    );

    // 5. P5: HorizonDB AI governance fail-open boundary, human approval CAS, and Copilot tool restrictions (INV-07).
    let mut ai = AiGovernanceBoundary::new(
        PreviewFeatureState::ApprovedEnabled,
        "text-embedding-3-small",
        "2026-01",
        1536,
    );
    ai.set_tenant_token_budget(Tenant::A, 500);
    let claim = CandidateClaim {
        claim_id: "claim-e2e-1".into(),
        tenant: Tenant::A.role().into(),
        proposed_from_id: "lot-e2e-1".into(),
        proposed_to_id: "ord-e2e-20kib".into(),
        proposed_edge_kind: EdgeKind::Contains,
        source_document_id: "msg-e2e-20kib".into(),
        model_id: "gpt-4o-mini".into(),
        model_version: "2026-01".into(),
        confidence_bps: 9500,
    };
    assert_eq!(
        ai.try_advisory_enrichment(Tenant::A, 100, claim).unwrap(),
        AdvisoryEnrichmentOutcome::CandidateProposed {
            claim_id: "claim-e2e-1".into()
        }
    );
    assert!(ai.approved_config(Tenant::A).is_none());
    let new_ver = ai
        .approve_candidate_claim(
            Tenant::A,
            "claim-e2e-1",
            &ReviewerApproval {
                reviewer_id: "operator-alice".into(),
                schema_and_golden_valid: true,
                expected_config_version: 0,
                approved_at_ms: 3_000,
            },
        )
        .unwrap();
    assert_eq!(new_ver, 1);
    assert_eq!(
        AiGovernanceBoundary::authorize_copilot_tool(CopilotToolAction::TriggerPartnerEgressSend),
        Err(P5Error::ForbiddenCopilotToolAction)
    );

    // 6. P6: R01-R18 traceability gate, Business/Security/SRE tripartite approval, and staged canary rollout/rollback.
    use edi_local::p6_readiness::{
        CellTelemetrySample, DeploymentTopologyScope, GuardrailThresholds, ReadinessBlockReason,
        RequirementEvidence, ReviewRequirementId, RolloutStage, SignedArtifactBundle,
        StakeholderApproval, StakeholderRole, StagedRolloutController, TraceabilityMatrix,
        VerificationStatus,
    };

    let mut matrix = TraceabilityMatrix::new();
    for (idx, req) in ReviewRequirementId::ALL.into_iter().enumerate() {
        let status = if req == ReviewRequirementId::R10RegionalDisasterRecovery
            || req == ReviewRequirementId::R18GraphTenancyScalingAndIsolation
        {
            VerificationStatus::PendingExternalTarget
        } else {
            VerificationStatus::Verified
        };
        matrix.record_evidence(RequirementEvidence {
            requirement: req,
            status,
            artifact_uri: format!("evidence://{}.json", req.code()),
            artifact_sha256: format!("{:02x}", (idx as u8) + 1).repeat(32),
            verified_at_epoch_ms: 1_700_000_000_000 + (idx as u64) * 100,
            regional_dr: None,
        });
    }

    let manifest_sha256 = matrix.manifest_sha256();
    let approvals = vec![
        StakeholderApproval {
            role: StakeholderRole::Business,
            approver_principal_id: "00000000-0000-0000-0000-000000000101".into(),
            manifest_sha256: manifest_sha256.clone(),
            approved_at_epoch_ms: 1_700_000_050_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
        StakeholderApproval {
            role: StakeholderRole::Security,
            approver_principal_id: "00000000-0000-0000-0000-000000000202".into(),
            manifest_sha256: manifest_sha256.clone(),
            approved_at_epoch_ms: 1_700_000_050_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
        StakeholderApproval {
            role: StakeholderRole::Sre,
            approver_principal_id: "00000000-0000-0000-0000-000000000303".into(),
            manifest_sha256: manifest_sha256.clone(),
            approved_at_epoch_ms: 1_700_000_050_000,
            approved_contract_and_cost: true,
            approved_slo_and_error_budget: true,
            approved_audit_and_worm_retention: true,
            approved_recovery_and_dr_scope: true,
        },
    ];

    // Regional DR required scope is blocked while Japan West GA / R10 is pending
    let dr_report = matrix.evaluate_release_readiness(
        DeploymentTopologyScope::RegionalDrRequired,
        true,
        &approvals,
    );
    assert!(!dr_report.is_ready());
    assert!(
        dr_report
            .block_reasons
            .contains(&ReadinessBlockReason::RegionalDrUnverified)
    );

    // Single-region primary scope (region-agnostic: US/EU/UK/APAC) and Japan East alias are ready with all P0/P1 core & P5 requirements verified
    let primary_report = matrix.evaluate_release_readiness(
        DeploymentTopologyScope::SingleRegionPrimary,
        true,
        &approvals,
    );
    assert!(primary_report.is_ready());

    let je_report = matrix.evaluate_release_readiness(
        DeploymentTopologyScope::SingleRegionJapanEast,
        true,
        &approvals,
    );
    assert!(je_report.is_ready());

    let candidate_bundle = SignedArtifactBundle {
        image_digest: format!("sha256:{}", "1a".repeat(32)),
        sbom_spdx_sha256: "2b".repeat(32),
        slsa_provenance_sha256: "3c".repeat(32),
    };
    let rollback_bundle = SignedArtifactBundle {
        image_digest: format!("sha256:{}", "0f".repeat(32)),
        sbom_spdx_sha256: "0e".repeat(32),
        slsa_provenance_sha256: "0d".repeat(32),
    };
    let mut rollout = StagedRolloutController::new(
        BTreeSet::from(["cell-01".into(), "cell-02".into()]),
        GuardrailThresholds::default(),
        candidate_bundle.clone(),
        rollback_bundle.clone(),
    )
    .unwrap();

    rollout.start_canary(&je_report, "cell-01").unwrap();
    rollout
        .ingest_telemetry(&CellTelemetrySample {
            cell_id: "cell-01".into(),
            observed_duration_ms: 3_600_000,
            ingress_p99_ms: 310,
            processing_p99_ms: 1_900,
            error_budget_burn_rate_milli: 400,
            duplicate_business_effects: 0,
            unknown_auto_resends: 0,
            audit_gaps_or_secret_leaks: 0,
            cross_tenant_or_fence_violations: 0,
        })
        .unwrap();
    rollout
        .expand_cells(BTreeSet::from(["cell-02".into()]))
        .unwrap();
    assert!(matches!(
        rollout.stage(),
        RolloutStage::FullProduction { active_cells } if active_cells.len() == 2
    ));

    // Inject SLO burn and latency threshold breach -> automatic halt and rollback
    rollout
        .ingest_telemetry(&CellTelemetrySample {
            cell_id: "cell-02".into(),
            observed_duration_ms: 60_000,
            ingress_p99_ms: 540,
            processing_p99_ms: 2_200,
            error_budget_burn_rate_milli: 1_500,
            duplicate_business_effects: 0,
            unknown_auto_resends: 0,
            audit_gaps_or_secret_leaks: 0,
            cross_tenant_or_fence_violations: 0,
        })
        .unwrap();
    assert_eq!(rollout.active_image_digest(), rollback_bundle.image_digest);
}

