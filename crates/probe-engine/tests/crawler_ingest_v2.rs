use probe_engine::{
    CrawlerIngestError, CrawlerIngestOutcome, CrawlerIngestV2Error as Error, CrawlerIntake,
    CrawlerIntakeV2, CrawlerObservation, CrawlerObservationKind as Kind, CrawlerObservationV2,
    CrawlerSource, ExecutionAttribute, ExecutionAttributeValue as Value, ExecutionEvidenceState,
    ExecutionStage, MAX_CRAWLER_OBSERVATION_BYTES, MAX_CRAWLER_OBSERVATIONS,
    MAX_EXECUTION_ATTRIBUTES, MAX_EXECUTION_DEPTH, MAX_EXECUTION_NODES, MAX_EXECUTION_STAGES,
    StageObservation,
};

const FIXTURE: &[u8] =
    include_bytes!("../../../tests/fixtures/crawler/execution-observation-v2.json");
const SOURCE: CrawlerSource = CrawlerSource::NumaAware;

fn fixture() -> CrawlerObservationV2 {
    CrawlerObservationV2::decode_for_source(FIXTURE, SOURCE).unwrap()
}

fn attribute() -> ExecutionAttribute {
    ExecutionAttribute {
        name: "sample".into(),
        value: Value::Null,
        unit: None,
        evidence_state: ExecutionEvidenceState::Unknown,
        evidence_ref: None,
        observed_at_unix_ms: None,
        children: None,
    }
}

fn stage(attributes: Vec<ExecutionAttribute>) -> StageObservation {
    StageObservation {
        stage: ExecutionStage::Other,
        attributes,
    }
}

fn with_stages(stages: Vec<StageObservation>) -> CrawlerObservationV2 {
    let mut item = fixture();
    item.execution_observation.as_mut().unwrap().stages = stages;
    item
}

fn assert_rejected(item: &CrawlerObservationV2, expected: Error) {
    // The typed emitter and raw intake must both fail.
    assert_eq!(item.encode_for_source(item.source), Err(expected));
    let raw = serde_json::to_vec(item).unwrap();
    assert!(raw.len() <= MAX_CRAWLER_OBSERVATION_BYTES);
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&raw, item.source),
        Err(expected)
    );
    let mut intake = CrawlerIntakeV2::new();
    assert_eq!(intake.ingest_numa_aware(&raw), Err(expected));
    assert!(intake.is_empty());
}

#[test]
fn fixture_round_trips_and_deduplicates_without_reinterpreting_evidence() {
    let item = fixture();
    let encoded = item.encode_for_source(SOURCE).unwrap();
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&encoded, SOURCE).unwrap(),
        item
    );
    let original: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    let emitted: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(original, emitted);

    let mut intake = CrawlerIntakeV2::default();
    assert_eq!(
        intake.ingest_numa_aware(&encoded),
        Ok(CrawlerIngestOutcome::Accepted { sequence: 1 })
    );
    assert_eq!(
        intake.ingest_numa_aware(FIXTURE),
        Ok(CrawlerIngestOutcome::Duplicate)
    );
    assert_eq!(intake.len(), 1);
    assert_eq!(intake.observations().next().unwrap().observation, item);
}

#[test]
fn accepts_depth_four_rejects_five() {
    let chain = |depth| {
        let mut root = attribute();
        for _ in 1..depth {
            let mut parent = attribute();
            parent.children = Some(vec![root]);
            root = parent;
        }
        with_stages(vec![stage(vec![root])])
    };
    assert!(chain(MAX_EXECUTION_DEPTH).encode_for_source(SOURCE).is_ok());
    assert_rejected(&chain(MAX_EXECUTION_DEPTH + 1), Error::DepthExceeded);
}

#[test]
fn global_node_count_includes_children_and_all_stages() {
    let mut root = attribute();
    root.children = Some(vec![attribute(); MAX_EXECUTION_ATTRIBUTES - 1]);
    let mut stages = vec![stage(vec![root]); MAX_EXECUTION_NODES / MAX_EXECUTION_ATTRIBUTES];
    assert!(
        with_stages(stages.clone())
            .encode_for_source(SOURCE)
            .is_ok()
    );
    stages.push(stage(vec![attribute()]));
    assert_rejected(&with_stages(stages), Error::NodeLimitExceeded);
}

#[test]
fn stage_root_and_child_list_bounds_are_inclusive() {
    assert!(
        with_stages(vec![stage(vec![]); MAX_EXECUTION_STAGES])
            .encode_for_source(SOURCE)
            .is_ok()
    );
    assert_rejected(
        &with_stages(vec![stage(vec![]); MAX_EXECUTION_STAGES + 1]),
        Error::StageLimitExceeded,
    );
    assert!(
        with_stages(vec![stage(vec![attribute(); MAX_EXECUTION_ATTRIBUTES])])
            .encode_for_source(SOURCE)
            .is_ok()
    );
    assert_rejected(
        &with_stages(vec![stage(vec![attribute(); MAX_EXECUTION_ATTRIBUTES + 1])]),
        Error::AttributeLimitExceeded,
    );

    let mut root = attribute();
    root.children = Some(vec![attribute(); MAX_EXECUTION_ATTRIBUTES]);
    assert!(
        with_stages(vec![stage(vec![root.clone()])])
            .encode_for_source(SOURCE)
            .is_ok()
    );
    root.children.as_mut().unwrap().push(attribute());
    assert_rejected(
        &with_stages(vec![stage(vec![root])]),
        Error::AttributeLimitExceeded,
    );
}

#[test]
fn scalar_fields_and_evidence_states_are_validated() {
    let mut node = attribute();
    node.name = "é".repeat(65);
    assert_rejected(&with_stages(vec![stage(vec![node])]), Error::InvalidField);
    let mut node = attribute();
    node.unit = Some("x".repeat(33));
    assert_rejected(&with_stages(vec![stage(vec![node])]), Error::InvalidField);
    let mut node = attribute();
    node.evidence_ref = Some("x".repeat(257));
    assert_rejected(&with_stages(vec![stage(vec![node])]), Error::InvalidField);
    let mut node = attribute();
    node.observed_at_unix_ms = Some(0);
    assert_rejected(&with_stages(vec![stage(vec![node])]), Error::InvalidField);

    let mut node = attribute();
    node.value = Value::Boolean(false);
    assert_rejected(
        &with_stages(vec![stage(vec![node.clone()])]),
        Error::InvalidEvidenceState,
    );
    node.evidence_state = ExecutionEvidenceState::Observed;
    assert_rejected(
        &with_stages(vec![stage(vec![node.clone()])]),
        Error::InvalidEvidenceState,
    );
    node.observed_at_unix_ms = Some(1);
    assert!(
        with_stages(vec![stage(vec![node.clone()])])
            .encode_for_source(SOURCE)
            .is_ok()
    );
    node.value = Value::Null;
    assert_rejected(
        &with_stages(vec![stage(vec![node.clone()])]),
        Error::InvalidEvidenceState,
    );

    node.value = Value::Boolean(false);
    node.evidence_state = ExecutionEvidenceState::Derived;
    assert_rejected(
        &with_stages(vec![stage(vec![node.clone()])]),
        Error::InvalidEvidenceState,
    );
    node.evidence_ref = Some(" ".into());
    assert_rejected(
        &with_stages(vec![stage(vec![node.clone()])]),
        Error::InvalidEvidenceState,
    );
    node.evidence_ref = Some("measurement.record".into());
    assert!(
        with_stages(vec![stage(vec![node.clone()])])
            .encode_for_source(SOURCE)
            .is_ok()
    );
    node.value = Value::Null;
    assert_rejected(
        &with_stages(vec![stage(vec![node])]),
        Error::InvalidEvidenceState,
    );
}

#[test]
fn rejects_malformed_nested_wire_values_and_authority_fields() {
    let original: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    let attribute_path = "/execution_observation/stages/0/attributes/0";
    for (key, value) in [
        ("evidence_state", serde_json::json!("verified")),
        ("value", serde_json::json!({ "grant": true })),
        ("value", serde_json::json!([1, 2])),
        ("unit", serde_json::Value::Null),
        ("children", serde_json::Value::Null),
        ("authorization", serde_json::json!(true)),
    ] {
        let mut invalid = original.clone();
        invalid.pointer_mut(attribute_path).unwrap()[key] = value;
        let bytes = serde_json::to_vec(&invalid).unwrap();
        assert_eq!(
            CrawlerObservationV2::decode_for_source(&bytes, SOURCE),
            Err(Error::InvalidJson)
        );
    }
    let mut invalid = original.clone();
    invalid
        .pointer_mut(attribute_path)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("value");
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&serde_json::to_vec(&invalid).unwrap(), SOURCE),
        Err(Error::InvalidJson)
    );
    let mut invalid = original.clone();
    invalid["execution_observation"]["stages"][0]["stage"] = serde_json::json!("dispatch");
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&serde_json::to_vec(&invalid).unwrap(), SOURCE),
        Err(Error::InvalidJson)
    );
    let mut invalid = original.clone();
    invalid["execution_observation"]["scheduler_weight"] = serde_json::json!(1);
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&serde_json::to_vec(&invalid).unwrap(), SOURCE),
        Err(Error::InvalidJson)
    );
    let mut invalid = original;
    invalid["authorization"] = serde_json::json!(true);
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&serde_json::to_vec(&invalid).unwrap(), SOURCE),
        Err(Error::InvalidJson)
    );
}

#[test]
fn wire_and_emitted_size_limits_include_exact_boundary() {
    let mut padded = FIXTURE.to_vec();
    padded.resize(MAX_CRAWLER_OBSERVATION_BYTES, b' ');
    assert!(CrawlerObservationV2::decode_for_source(&padded, SOURCE).is_ok());
    padded.push(b' ');
    assert_eq!(
        CrawlerObservationV2::decode_for_source(&padded, SOURCE),
        Err(Error::PayloadTooLarge)
    );

    let mut node = attribute();
    node.evidence_state = ExecutionEvidenceState::Observed;
    node.observed_at_unix_ms = Some(1);
    node.value = Value::Text(String::new());
    let mut item = with_stages(vec![stage(vec![node])]);
    let base_len = item.encode_for_source(SOURCE).unwrap().len();
    let node = &mut item.execution_observation.as_mut().unwrap().stages[0].attributes[0];
    node.value = Value::Text("x".repeat(MAX_CRAWLER_OBSERVATION_BYTES - base_len));
    assert_eq!(
        item.encode_for_source(SOURCE).unwrap().len(),
        MAX_CRAWLER_OBSERVATION_BYTES
    );
    let node = &mut item.execution_observation.as_mut().unwrap().stages[0].attributes[0];
    if let Value::Text(value) = &mut node.value {
        value.push('x');
    }
    assert_eq!(item.encode_for_source(SOURCE), Err(Error::PayloadTooLarge));
}

#[test]
fn three_source_interfaces_and_kind_checks_remain_separate() {
    let mut intake = CrawlerIntakeV2::new();
    let mut item = fixture();
    assert_eq!(intake.ingest_chaos(FIXTURE), Err(Error::SourceMismatch));
    assert_eq!(
        item.encode_for_source(CrawlerSource::ProductionHttp),
        Err(Error::SourceMismatch)
    );
    item.source = CrawlerSource::ProductionHttp;
    assert_eq!(
        item.encode_for_source(item.source),
        Err(Error::KindMismatch)
    );
    item.kind = Kind::EndpointCandidate;
    let http = item.encode_for_source(item.source).unwrap();
    assert_eq!(
        intake.ingest_production_http(&http),
        Ok(CrawlerIngestOutcome::Accepted { sequence: 1 })
    );
    item.source = CrawlerSource::Chaos;
    item.kind = Kind::SyntheticScenario;
    let chaos = item.encode_for_source(item.source).unwrap();
    assert_eq!(
        intake.ingest_chaos(&chaos),
        Ok(CrawlerIngestOutcome::Accepted { sequence: 2 })
    );
    assert_eq!(
        intake.ingest_numa_aware(FIXTURE),
        Ok(CrawlerIngestOutcome::Accepted { sequence: 3 })
    );
}

#[test]
fn v1_keeps_its_contract_and_v2_cannot_enter_v1_intake() {
    let mut legacy = CrawlerIntake::new();
    let v1 = include_bytes!("fixtures/crawler/numa_aware.json");
    let old: CrawlerObservation = serde_json::from_slice(v1).unwrap();
    assert_eq!(
        legacy.ingest_numa_aware(old),
        Ok(CrawlerIngestOutcome::Accepted { sequence: 1 })
    );
    assert_eq!(
        CrawlerObservationV2::decode_for_source(v1, SOURCE),
        Err(Error::UnsupportedSchema)
    );
    assert!(serde_json::from_slice::<CrawlerObservation>(FIXTURE).is_err());

    let mut item = fixture();
    item.execution_observation = None;
    let bytes = item.encode_for_source(SOURCE).unwrap();
    let old: CrawlerObservation = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        legacy.ingest_numa_aware(old),
        Err(CrawlerIngestError::UnsupportedSchema)
    );
    item.schema_version = 3;
    assert_eq!(
        item.encode_for_source(SOURCE),
        Err(Error::UnsupportedSchema)
    );
    assert_eq!(legacy.len(), 1);
}

#[test]
fn capacity_rejects_without_eviction_and_retries_still_deduplicate() {
    let mut intake = CrawlerIntakeV2::new();
    let mut item = fixture();
    item.execution_observation = None;
    for i in 0..MAX_CRAWLER_OBSERVATIONS {
        item.observation_id = i.to_string();
        let bytes = item.encode_for_source(SOURCE).unwrap();
        assert_eq!(
            intake.ingest_numa_aware(&bytes),
            Ok(CrawlerIngestOutcome::Accepted {
                sequence: i as u64 + 1
            })
        );
    }
    let bytes = item.encode_for_source(SOURCE).unwrap();
    assert_eq!(
        intake.ingest_numa_aware(&bytes),
        Ok(CrawlerIngestOutcome::Duplicate)
    );
    item.observation_id = "overflow".into();
    let bytes = item.encode_for_source(SOURCE).unwrap();
    assert_eq!(
        intake.ingest_numa_aware(&bytes),
        Err(Error::CapacityExceeded)
    );
    assert_eq!(intake.len(), MAX_CRAWLER_OBSERVATIONS);
}
