use serde_json::{json, Value};
use task_runtime_core::interrupt::BridgeInterruptV1;
#[test]
fn closed_payloads() {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../fixtures/bridge-watermark.json")).unwrap();
    let valid = |v: &Value| serde_json::from_value::<BridgeInterruptV1>(v.clone()).is_ok();
    assert!(valid(&v));
    for d in [json!(null), json!(0)] {
        v["effective_deadline_ms"] = d;
        assert!(!valid(&v));
    }
    let mut v =
        json!({"kind":"lease_expiring","severity":"drain","payload":{"lease_expires_at_ms":5}});
    assert!(!valid(&v));
    v["effective_deadline_ms"] = json!(6);
    assert!(!valid(&v));
    v["effective_deadline_ms"] = json!(5);
    assert!(valid(&v));
    let mut v = json!({"kind":"browser_guard_intercept","severity":"directive","payload":{"guard_reason_code":"read_only","allowed_alternative_code":"read_only_snapshot"}});
    assert!(valid(&v));
    v["payload"]["guard_reason_code"] = json!("<input>");
    assert!(!valid(&v));
}
