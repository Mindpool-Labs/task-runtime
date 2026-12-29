//! Pause after preflight so only the transaction can see the new fence.
use crate::actions::approval_id_for;
use task_runtime_core::records::{action_intent::ActionState, action_receipt::OutcomeState};
use tokio::sync::Notify;
include!("../tests/support/motion.rs");

tokio::task_local! {
    static GATE: Arc<(Notify,Notify)>;
}

pub(crate) async fn before_write() {
    if let Ok(gate) = GATE.try_with(Arc::clone) {
        gate.0.notify_one();
        gate.1.notified().await;
    }
}

async fn fence_before_write<T>(
    h: &Harness,
    operation: impl std::future::Future<Output = Result<T, task_runtime_core::error::RuntimeError>>,
    check: impl FnOnce(),
) {
    let s = observation_session(h, 1).await;
    let gate = Arc::new((Notify::new(), Notify::new()));
    let race = async {
        tokio::join!(GATE.scope(gate.clone(), operation), async {
            gate.0.notified().await;
            check();
            observe(h, &s, OBSERVATION_LIMITS).await.unwrap();
            gate.1.notify_one();
        })
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), race)
        .await
        .unwrap();
    assert_eq!(
        result.err().expect("write crossed the fence").reason_code,
        ReasonCode::AuthorityDenied
    );
}

#[tokio::test]
async fn proposal_rechecks_execution_before_insert() {
    let f = plain(1).await;
    let id = task_id(1);
    fence_before_write(
        &f.h,
        f.h.runtime
            .propose_action(&id, 1, merge_action(42), "merge_change", "proposal"),
        || {},
    )
    .await;
    assert!(f
        .h
        .admin
        .read(|tx| tx.list_actions(&id))
        .unwrap()
        .is_empty());
    assert!(f.task().active_action_id.is_none());
}

#[tokio::test]
async fn approval_rechecks_execution_before_decision() {
    let f = plain(1).await;
    let rt = &f.h.runtime;
    let a = rt
        .propose_action(&task_id(1), 1, merge_action(42), "merge_change", "proposal")
        .await
        .unwrap();
    let id = approval_id_for(&a.attempt_id);
    let req =
        f.h.admin
            .read(|tx| tx.get_approval_request(&id))
            .unwrap()
            .unwrap();
    fence_before_write(
        &f.h,
        rt.submit_approval(&principal(APPROVER), &id, &req.nonce, "approve"),
        || {},
    )
    .await;
    assert_eq!(
        f.h.attempt(&a.action_id).state,
        ActionState::ApprovalPending
    );
    assert!(f
        .h
        .admin
        .read(|tx| tx.get_approval_request(&id))
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn retry_rechecks_execution_before_attempt_and_request() {
    let f = plain(1).await;
    let a = f.approved().await;
    f.h.secrets.fail_resolves();
    assert_eq!(
        f.dispatch(&a).await.unwrap().outcome_state,
        OutcomeState::KnownNoEffect
    );
    f.h.secrets.allow_resolves();
    let db = rusqlite::Connection::open(f.h.dir.path().join("store.db")).unwrap();
    let requests = || {
        db.query_row("SELECT count(*) FROM approval_requests", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    let before = requests();
    let retry = || f.h.runtime.retry(&a.task_id, &a.action_id);
    fence_before_write(&f.h, retry(), || {}).await;
    assert_eq!(
        retry().await.unwrap_err().reason_code,
        ReasonCode::AuthorityDenied
    );
    assert_eq!(
        f.h.admin
            .read(|tx| tx.list_attempts(&a.action_id))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(requests(), before);
}

#[tokio::test]
async fn motion_rechecks_execution_before_lock() {
    let (h, _) = harness();
    start(&h, 1, true).await;
    let a = propose(&h, 1).await;
    fence_before_write(
        &h,
        h.runtime.open_motion_envelope(
            &a.task_id,
            &a.action_id,
            Arc::new(Receiver::default()),
            key(),
        ),
        || {},
    )
    .await;
    assert!(h
        .admin
        .read(|tx| tx.list_actuator_locks())
        .unwrap()
        .is_empty());
    assert_eq!(h.attempt(&a.action_id).state, ActionState::Ready);
}

#[tokio::test]
async fn fenced_marker_releases_the_intent_hold() {
    let f = plain(1).await;
    let a = f.approved().await;
    fence_before_write(&f.h, f.dispatch(&a), || {
        assert_eq!(f.ledger(&a, "operations"), (1, 0));
        assert!(f.h.attempt(&a.action_id).dispatch_started_at.is_none());
    })
    .await;
    assert_eq!(f.ledger(&a, "operations"), (0, 0));
    assert_eq!(f.h.attempt(&a.action_id).state, ActionState::KnownNoEffect);
    assert!(f.h.attempt(&a.action_id).dispatch_started_at.is_none());
    assert_eq!(f.h.target.sent(), 0);
}

#[tokio::test]
async fn exhausted_quota_preserves_live_motion() {
    let (h, _) = harness();
    start(&h, 1, true).await;
    let first = observation_session(&h, 1).await;
    observe(&h, &first, OBSERVATION_LIMITS).await.unwrap();
    let (a, r) = opened(&h, 2).await;
    let second = observation_session(&h, 2).await;
    for (per, total) in [(1, 4), (2, 1)] {
        let limits = crate::SinkholeQuotaLimits {
            max_per_tenant_sinkholes: per,
            max_concurrent_sinkholes: total,
        };
        assert_eq!(
            observe(&h, &second, limits).await.unwrap_err().reason_code,
            ReasonCode::AuthorityDenied
        );
        assert!(r.stops.lock().unwrap().is_empty());
        assert!(h
            .runtime
            .get_session_sinkhole(&second.session_id)
            .await
            .unwrap()
            .is_none());
        h.admin
            .read(|tx| tx.require_task_execution(&a.task_id))
            .unwrap();
    }
    let pose = SignedEnvelope::sign(pose(), &key()).unwrap();
    h.runtime
        .evaluate_setpoint(&a.task_id, 100, 0, &pose)
        .unwrap();
    let stop = h
        .runtime
        .request_stop_envelope(&a.task_id, StopReason::Cancelled)
        .unwrap();
    h.runtime
        .settle_motion_envelope(&a.task_id, Some(&ack(&stop.payload)))
        .await
        .unwrap();
}
