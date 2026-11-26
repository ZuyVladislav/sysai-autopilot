//! Экспорт JSON Schema контрактов v1 и кросс-языковых тестовых векторов в `contracts/v1/`.

use std::env;
use std::fs;
use std::path::PathBuf;

use schemars::schema_for;
use serde_json::json;
use sysai_protocol::{
    canonical_json_string, ActionSpec, AgentInfo, ApprovalToken, ApprovalTokenPayload,
    CollectRequest, CollectorKind, DryRunRequest, DryRunResult, EvidenceItem, ExecuteRequest,
    ExecuteResult, RemediationPlan, RiskLevel, RpcRequest, RpcResponse, VerifyCheck,
};

fn write_pretty_json(path: &PathBuf, value: &serde_json::Value) {
    let mut rendered = serde_json::to_string_pretty(value).expect("serialize pretty json");
    rendered.push('\n');
    fs::write(path, rendered).expect("write schema file");
}

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map_or_else(|| PathBuf::from("../contracts/v1"), PathBuf::from);
    fs::create_dir_all(&out_dir).expect("create output contracts directory");

    let rpc_bundle = json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "SysAI Protocol v1 RPC Bundle",
        "definitions": {
            "RpcRequest": schema_for!(RpcRequest),
            "RpcResponse": schema_for!(RpcResponse),
            "AgentInfo": schema_for!(AgentInfo),
            "CollectRequest": schema_for!(CollectRequest),
            "DryRunRequest": schema_for!(DryRunRequest),
            "DryRunResult": schema_for!(DryRunResult),
            "ExecuteRequest": schema_for!(ExecuteRequest),
            "ExecuteResult": schema_for!(ExecuteResult),
        }
    });
    write_pretty_json(&out_dir.join("rpc.schema.json"), &rpc_bundle);

    let evidence_schema = serde_json::to_value(schema_for!(EvidenceItem)).expect("evidence schema");
    write_pretty_json(&out_dir.join("evidence.schema.json"), &evidence_schema);

    let plan_schema = serde_json::to_value(schema_for!(RemediationPlan)).expect("plan schema");
    write_pretty_json(&out_dir.join("plan.schema.json"), &plan_schema);

    let token_schema = serde_json::to_value(schema_for!(ApprovalToken)).expect("token schema");
    write_pretty_json(&out_dir.join("approval_token.schema.json"), &token_schema);

    // Кросс-языковой эталонный вектор для сверки Rust <-> Python
    let sample_plan = RemediationPlan {
        plan_id: "plan-vector-001".to_owned(),
        host_id: "srv-01".to_owned(),
        diagnosis_summary: "Служба nginx остановлена".to_owned(),
        cited_evidence_ids: vec!["ev-001".to_owned()],
        action: ActionSpec::ServiceRestart {
            service_name: "nginx".to_owned(),
        },
        risk_level: RiskLevel::Low,
        blast_radius: "Кратковременный перезапуск nginx на srv-01".to_owned(),
        verify_checks: vec![VerifyCheck {
            collector: CollectorKind::ServiceStatus,
            params: json!({"service_name": "nginx"}),
            assertion: "status == active".to_owned(),
        }],
    };
    let sample_plan_canonical = canonical_json_string(&sample_plan).expect("canonical sample plan");
    let sample_plan_hash = sample_plan.plan_hash().expect("sample plan hash");

    let sample_payload = ApprovalTokenPayload {
        token_id: "01936a1b-0000-7000-8000-000000000001".to_owned(),
        host_id: "srv-01".to_owned(),
        action_id: "service.restart".to_owned(),
        plan_hash: sample_plan_hash.clone(),
        approver_id: "operator:local".to_owned(),
        issued_at: "2026-11-26T12:00:00Z".to_owned(),
        expires_at: "2026-11-26T12:05:00Z".to_owned(),
    };
    let sample_payload_canonical =
        canonical_json_string(&sample_payload).expect("canonical sample payload");

    let vectors = json!({
        "protocol_version": sysai_protocol::PROTOCOL_VERSION,
        "remediation_plan": sample_plan,
        "remediation_plan_canonical_json": sample_plan_canonical,
        "remediation_plan_sha256": sample_plan_hash,
        "approval_token_payload": sample_payload,
        "approval_token_payload_canonical_json": sample_payload_canonical,
    });
    write_pretty_json(&out_dir.join("test_vectors.json"), &vectors);

    println!(
        "Exported SysAI v1 schemas and test vectors to {}",
        out_dir.display()
    );
}
