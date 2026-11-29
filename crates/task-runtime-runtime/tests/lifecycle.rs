//! The task lifecycle: creation, grants, the start of a run, and cancellation.

mod support;

use async_trait::async_trait;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::capabilities::Capabilities;
use task_runtime_adapters::fakes::workspace::ScriptedWorkspace;
use task_runtime_adapters::traits::{
    Channel, StopOutcome, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec,
};
use task_runtime_core::digest::Digest;
use task_runtime_core::profile::InstanceIdentity;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::ActionState;
use task_runtime_core::records::admission::AdmissionResult;
use task_runtime_core::records::lease::{DrainState, ExecutionLease};
use task_runtime_core::records::task_run::TriggerKind;
use task_runtime_core::state::TaskState;
use task_runtime_store::{evidence_verify, ObjectKind};
use tokio::sync::Notify;

fn reason(error: task_runtime_core::error::RuntimeError) -> ReasonCode {
    error.reason_code
}

fn lease_of(
    h: &Harness,
    task: &task_runtime_core::records::task_run::TaskRun,
) -> Option<ExecutionLease> {
    let reference = task.execution_lease_ref.as_ref()?;
    h.admin
        .read(|tx| tx.get_lease(&reference.id))
        .expect("the lease reads")
}

#[tokio::test]
async fn person_event_and_schedule_triggers_create_one_task_shape() {
    let h = Harness::build(Setup::default());
    let kinds = [
        TriggerKind::Person,
        TriggerKind::Event,
        TriggerKind::Schedule,
    ];
    for (n, kind) in (1..).zip(kinds) {
        let mut request = create_request(n);
        request.trigger_kind = kind;
        let task = h
            .runtime
            .create_task(&principal(ISSUER), request)
            .await
            .expect("the task is created");
        assert_eq!(task.state, TaskState::Ready);
        assert_eq!(task.state_version, 1);
        assert_eq!(task.run_epoch, 0);
        assert_eq!(task.trigger_kind, kind);
        assert_eq!(task.initiator_subject, "local:operator-1");
        assert_eq!(task.context_refs.len(), 2);
        assert!(task.execution_profile_ref.is_none());
        assert!(task.execution_lease_ref.is_none());
        assert_eq!(h.task(&task_id(n)), Some(task));
    }
}

#[tokio::test]
async fn a_head_revision_that_is_not_hex_is_refused_before_any_row() {
    let h = Harness::build(Setup::default());
    let mut request = create_request(2);
    let mut value: serde_json::Value = serde_json::from_slice(&request.input).expect("json");
    value["head_revision"] = serde_json::json!("not-a-hex-revision-value-not-a-hex-revision!");
    request.input = serde_json::to_vec(&value).expect("json");
    let error = h
        .runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect_err("a head revision that is not hex is refused");
    assert_eq!(error.reason_code, ReasonCode::InputAmbiguous);
    assert!(h.task(&task_id(2)).is_none());
    assert!(!h.input_path(&task_id(2)).exists());
}

#[tokio::test]
async fn a_context_ref_that_names_another_task_is_refused() {
    let h = Harness::build(Setup::default());
    let mut request = create_request(3);
    let mut listed: serde_json::Value = serde_json::json!(embedded_refs(9)[0].clone());
    listed["context_ref_id"] = serde_json::json!(context_id(3, 5).as_str());
    request.context_refs = vec![serde_json::from_value(listed).expect("a context ref")];
    let error = h
        .runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect_err("a context ref of another task is refused");
    assert_eq!(error.reason_code, ReasonCode::InputAmbiguous);
    assert!(h.task(&task_id(3)).is_none());
}

#[tokio::test]
async fn the_input_file_is_written_with_mode_0600_and_its_digest_matches_the_task() {
    let h = Harness::build(Setup::default());
    let request = create_request(4);
    let input = request.input.clone();
    let task = h
        .runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect("the task is created");
    let path = h.input_path(&task.task_id);
    let mode = std::fs::metadata(&path)
        .expect("the input file exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(task.input_digest, expected_input_digest(&input));
    let stored = std::fs::read(&path).expect("the input file reads");
    assert_eq!(expected_input_digest(&stored), task.input_digest);
}

/// A run that stopped before its record was stored leaves its input file. The file must not block
/// the task identifier, and the file that the task stores is the one that the task digests.
#[tokio::test]
async fn a_leftover_input_file_does_not_block_its_task_id() {
    let h = Harness::build(Setup::default());
    std::fs::create_dir_all(h.state_dir.join("inputs")).expect("the input directory");
    std::fs::write(h.input_path(&task_id(60)), b"{\"stale\": true}").expect("the leftover");
    let task = h
        .runtime
        .create_task(&principal(ISSUER), create_request(60))
        .await
        .expect("the task is created over its leftover file");
    let stored = std::fs::read(h.input_path(&task.task_id)).expect("the input file reads");
    assert_eq!(expected_input_digest(&stored), task.input_digest);
}

/// A create request for the test number `n` with another base revision, so that its input differs.
fn other_input(n: u32) -> task_runtime_runtime::tasks::CreateTaskRequest {
    let mut request = create_request(n);
    let mut value: serde_json::Value = serde_json::from_slice(&request.input).expect("json");
    value["base_revision"] = serde_json::json!("abababababababababababababababababababab");
    request.input = serde_json::to_vec(&value).expect("json");
    request
}

/// A second create with the identifier of a stored task is refused, and the input file of the
/// stored task keeps its bytes and its digest.
#[tokio::test]
async fn a_second_create_with_a_stored_task_id_keeps_the_first_input_file() {
    let h = Harness::build(Setup::default());
    let first = h
        .runtime
        .create_task(&principal(ISSUER), create_request(82))
        .await
        .expect("the task is created");
    let before = std::fs::read(h.input_path(&task_id(82))).expect("the input file reads");
    let error = h
        .runtime
        .create_task(&principal(ISSUER), other_input(82))
        .await
        .expect_err("a second create with the same identifier is refused");
    assert_eq!(error.reason_code, ReasonCode::InputAmbiguous);
    assert_eq!(h.task(&task_id(82)), Some(first.clone()));
    let after = std::fs::read(h.input_path(&task_id(82))).expect("the input file still exists");
    assert_eq!(after, before);
    assert_eq!(expected_input_digest(&after), first.input_digest);
}

/// The number of attempts of the concurrent create test. Each attempt starts with a new store.
const CONCURRENT_ATTEMPTS: usize = 20;

/// Two creates of one task identifier at the same time store one task, and the input file of that
/// task holds the bytes that the task digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_creates_of_one_task_id_keep_the_winner_input_file() {
    for _attempt in 0..CONCURRENT_ATTEMPTS {
        let h = Harness::build(Setup::default());
        let mut handles = Vec::new();
        for request in [create_request(83), other_input(83)] {
            let runtime = h.runtime.clone();
            handles.push(tokio::spawn(async move {
                runtime.create_task(&principal(ISSUER), request).await
            }));
        }
        let mut winners = Vec::new();
        let mut refusals = 0;
        for handle in handles {
            match handle.await.expect("the create call finishes") {
                Ok(task) => winners.push(task),
                Err(_) => refusals += 1,
            }
        }
        assert_eq!(winners.len(), 1, "exactly one create succeeds");
        assert_eq!(refusals, 1, "exactly one create is refused");
        let winner = winners.remove(0);
        let stored = std::fs::read(h.input_path(&task_id(83))).expect("the input file reads");
        assert_eq!(expected_input_digest(&stored), winner.input_digest);
        assert_eq!(h.task(&task_id(83)), Some(winner));
    }
}

#[tokio::test]
async fn a_principal_without_the_issuer_role_cannot_create_a_task() {
    let h = Harness::build(Setup::default());
    let error = h
        .runtime
        .create_task(&principal(RUNTIME_ADMIN), create_request(5))
        .await
        .expect_err("a runtime administrator cannot create a task");
    assert_eq!(reason(error), ReasonCode::AuthRoleDenied);
    assert!(h.task(&task_id(5)).is_none());
}

#[tokio::test]
async fn an_issuer_for_another_org_cannot_create_a_task() {
    let h = Harness::build(Setup::default());
    let mut request = create_request(6);
    request.org_id = id(OTHER_ORG);
    let error = h
        .runtime
        .create_task(&principal(ISSUER), request)
        .await
        .expect_err("an issuer of another org is refused");
    assert_eq!(reason(error), ReasonCode::AuthRoleDenied);
    assert!(h.task(&task_id(6)).is_none());
}

#[tokio::test]
async fn an_approver_cannot_start_a_task() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(7))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(APPROVER), &task_id(7))
        .await
        .err()
        .expect("an approver cannot start a task");
    assert_eq!(reason(error), ReasonCode::AuthRoleDenied);
    assert_eq!(h.task(&task_id(7)).expect("stored").state, TaskState::Ready);
}

#[tokio::test]
async fn an_unmapped_uid_is_refused() {
    let h = Harness::build(Setup::default());
    let error = h
        .runtime
        .create_task(&principal(UNMAPPED), create_request(8))
        .await
        .expect_err("an unmapped uid is refused");
    assert_eq!(reason(error), ReasonCode::AuthPeerUnmapped);
}

/// An unmapped peer is refused as unmapped before a record is read, so the refusal is the same for
/// an identifier that is stored and one that is not.
#[tokio::test]
async fn an_unmapped_peer_learns_nothing_about_stored_records() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(24))
        .await
        .expect("the task is created");
    let stored = task_id(24);
    let unknown = task_id(99);
    for task in [&stored, &unknown] {
        let start = match h.runtime.start_task(&principal(UNMAPPED), task).await {
            Err(error) => error,
            Ok(_) => panic!("an unmapped peer cannot start"),
        };
        assert_eq!(reason(start), ReasonCode::AuthPeerUnmapped);
        let cancel = match h.runtime.cancel_task(&principal(UNMAPPED), task).await {
            Err(error) => error,
            Ok(_) => panic!("an unmapped peer cannot cancel"),
        };
        assert_eq!(reason(cancel), ReasonCode::AuthPeerUnmapped);
    }
}

/// A mapped peer without the role of a call is refused as lacking the role before a record is read,
/// so an unknown identifier and a stored one give the same refusal.
#[tokio::test]
async fn a_peer_without_the_role_learns_nothing_about_stored_records() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(25))
        .await
        .expect("the task is created");
    for task in [task_id(25), task_id(98)] {
        let start = match h.runtime.start_task(&principal(APPROVER), &task).await {
            Err(error) => error,
            Ok(_) => panic!("an approver cannot start a task"),
        };
        assert_eq!(reason(start), ReasonCode::AuthRoleDenied);
        let cancel = match h.runtime.cancel_task(&principal(APPROVER), &task).await {
            Err(error) => error,
            Ok(_) => panic!("an approver cannot cancel a task"),
        };
        assert_eq!(reason(cancel), ReasonCode::AuthRoleDenied);
    }
}

#[tokio::test]
async fn a_role_entry_without_a_person_subject_cannot_create_a_task() {
    let h = Harness::build(Setup::default());
    h.write_role_map(&role_map_without_subject(ISSUER));
    let error = h
        .runtime
        .create_task(&principal(ISSUER), create_request(16))
        .await
        .expect_err("an issuer without a person subject is refused");
    assert_eq!(reason(error), ReasonCode::AuthRoleDenied);
    assert!(h.task(&task_id(16)).is_none());
}

#[tokio::test]
async fn issue_grant_stores_the_grant_its_ledger_and_lists_it_on_the_task() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(9))
        .await
        .expect("the task is created");
    let request = grant_request(9, 1);
    let grant_id = request.grant_id.clone();
    let grant = h
        .runtime
        .issue_grant(&principal(ISSUER), &task_id(9), request)
        .await
        .expect("the grant is issued");
    let stored = h
        .admin
        .read(|tx| tx.get_grant(&grant_id, 1))
        .expect("the grant reads")
        .expect("the grant is stored");
    assert_eq!(stored, grant);
    let ledger = h
        .admin
        .read(|tx| tx.get_ledger_versioned(&id(ORG), &grant_id))
        .expect("the ledger reads");
    assert!(ledger.is_some());
    let task = h.task(&task_id(9)).expect("the task is stored");
    assert!(task.grant_ids.contains(&grant_id));
}

#[tokio::test]
async fn issue_grant_computes_the_digest_and_the_local_acceptance_ref() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(10))
        .await
        .expect("the task is created");
    let request = grant_request(10, 2);
    let grant_id = request.grant_id.clone();
    let grant = h
        .runtime
        .issue_grant(&principal(ISSUER), &task_id(10), request)
        .await
        .expect("the grant is issued");
    assert_eq!(
        grant.grant_digest,
        grant.digest().expect("the digest computes")
    );
    let preimage = serde_json::json!({
        "domain": "task-runtime.local-grant-issue",
        "grant_id": grant_id.as_str(),
        "grant_version": 1,
        "issuer_subject": "local:operator-1",
        "issued_at": NOW,
    });
    let hex =
        Digest::sha256(&task_runtime_core::canonical::bytes(&preimage).expect("canonical bytes"))
            .to_string();
    let hex = hex.trim_start_matches("sha-256:");
    assert_eq!(
        grant.acceptance_ref,
        format!("{}@1#{hex}", grant_id.as_str())
    );
    assert_eq!(grant.revocation_source, "local");
    assert_eq!(grant.revocation_version, 3);
}

#[tokio::test]
async fn start_commits_admission_lease_and_epoch_before_the_workspace_starts() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lanes: Some(Arc::clone(&lanes)),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(11))
        .await
        .expect("the task is created");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(11))
        .await
        .expect("the task starts");
    let _lane = lanes.take_lane();
    assert_eq!(started.task.state, TaskState::Running);
    assert_eq!(started.task.run_epoch, 1);
    let seen = h.workspace.seen.lock().expect("the seen list").clone();
    assert_eq!(
        seen,
        vec![(true, Some(1))],
        "the lease and epoch are stored at start"
    );
    let stored = h.task(&task_id(11)).expect("the task is stored");
    assert_eq!(stored.state, TaskState::Running);
    assert_eq!(stored.run_epoch, 1);
    let lease = lease_of(&h, &stored).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::None);
    assert_eq!(lease.task_id, task_id(11));
    let admission = h
        .admin
        .read(|tx| {
            tx.get_admission_evidence(&stored.execution_admission_ref.as_ref().expect("ref").id)
        })
        .expect("the admission reads")
        .expect("the admission is stored");
    assert_eq!(admission.run_epoch, 1);
    started.run.abort();
}

#[tokio::test]
async fn start_against_an_incompatible_profile_fails_before_the_workspace_starts() {
    fn wrong_architecture(value: &mut serde_json::Value) {
        value["runtime_capabilities"]["architecture"] = serde_json::json!("aarch64");
    }
    let h = Harness::build(Setup {
        profile_mutation: Some(wrong_architecture),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(12))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(12))
        .await
        .err()
        .expect("an incompatible profile refuses the start");
    assert_eq!(reason(error), ReasonCode::ProfileIncompatible);
    assert!(h.workspace.seen.lock().expect("seen").is_empty());
    assert_eq!(
        h.task(&task_id(12)).expect("stored").state,
        TaskState::Ready
    );
}

#[tokio::test]
async fn start_against_a_withdrawn_profile_fails_before_the_workspace_starts() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(13))
        .await
        .expect("the task is created");
    h.withdraw_profile();
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(13))
        .await
        .err()
        .expect("a withdrawn profile refuses the start");
    assert_eq!(reason(error), ReasonCode::ProfileWithdrawn);
    assert!(h.workspace.seen.lock().expect("seen").is_empty());
}

#[tokio::test]
async fn an_instance_without_a_required_field_is_denied_and_the_task_stays_ready() {
    let h = Harness::build(Setup {
        observations: Some(Vec::new()),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(14))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(14))
        .await
        .err()
        .expect("a missing observation denies the start");
    assert_eq!(reason(error), ReasonCode::ProfileEvidenceStale);
    let stored = h.task(&task_id(14)).expect("stored");
    assert_eq!(stored.state, TaskState::Ready);
    assert_eq!(stored.run_epoch, 0);
    assert!(stored.execution_admission_ref.is_none());
    let rows = h.admin.evidence_walk(0).expect("the chain reads");
    assert!(rows
        .iter()
        .any(|row| row.entry.kind == "admission.denied"
            && row.entry.object.kind == ObjectKind::Tasks));
}

#[tokio::test]
async fn a_denied_admission_does_not_block_a_later_admission() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_observations("[]");
    h.runtime
        .create_task(&principal(ISSUER), create_request(21))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(21))
        .await
        .err()
        .expect("a missing observation denies the start");
    assert_eq!(reason(error), ReasonCode::ProfileEvidenceStale);
    h.write_observations(&observations_fixture());
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(21))
        .await
        .expect("the later start is admitted");
    let _lane = lanes.take_lane();
    assert_eq!(started.task.run_epoch, 1);
    let stored = h.task(&task_id(21)).expect("the task is stored");
    let reference = stored
        .execution_admission_ref
        .expect("the start names its admission");
    let admission = h
        .admin
        .read(|tx| tx.get_admission_evidence(&reference.id))
        .expect("the admission reads")
        .expect("the admission is stored");
    assert_eq!(admission.run_epoch, 1);
    assert_eq!(admission.admission_result, AdmissionResult::Admitted);
}

#[tokio::test]
async fn a_drain_request_refuses_start() {
    let h = Harness::build(Setup {
        drain: true,
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(15))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(15))
        .await
        .err()
        .expect("a drain request refuses the start");
    assert_eq!(reason(error), ReasonCode::LifecycleDrainRequired);
    assert!(h.workspace.seen.lock().expect("seen").is_empty());
}

#[tokio::test]
async fn a_failed_workspace_start_stops_the_lease_and_pauses_the_task() {
    let h = Harness::build(Setup {
        fail_start: true,
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(16))
        .await
        .expect("the task is created");
    let error = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(16))
        .await
        .err()
        .expect("the failed start is reported");
    assert_eq!(reason(error), ReasonCode::DependencyUnavailable);
    let stored = h.task(&task_id(16)).expect("stored");
    assert_eq!(stored.state, TaskState::PausedDependency);
    assert_eq!(stored.run_epoch, 1);
    let lease = lease_of(&h, &stored).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert!(lease.stopped_at.is_some());
    assert_eq!(lease.reason_code, ReasonCode::DependencyUnavailable);
}

#[tokio::test]
async fn cancel_of_a_ready_task_records_the_request_and_cancels() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(17))
        .await
        .expect("the task is created");
    let task = h
        .runtime
        .cancel_task(&principal(ISSUER), &task_id(17))
        .await
        .expect("the task is cancelled");
    assert_eq!(task.state, TaskState::Cancelled);
    assert!(task.cancel_requested_at.is_some());
    assert!(task.cancel_requested_by.is_some());
    assert!(task.terminal_at.is_some());
    assert_eq!(h.task(&task_id(17)).expect("stored"), task);
}

#[tokio::test]
async fn cancel_of_a_running_task_stops_the_lease_and_the_workspace() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lanes: Some(Arc::clone(&lanes)),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(18))
        .await
        .expect("the task is created");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(18))
        .await
        .expect("the task starts");
    let _lane = lanes.take_lane();
    let task = h
        .runtime
        .cancel_task(&principal(ISSUER), &task_id(18))
        .await
        .expect("the task is cancelled");
    assert_eq!(task.state, TaskState::Cancelled);
    let finished = started
        .run
        .await
        .expect("the run loop ends")
        .expect("the run loop returns the task");
    assert_eq!(finished.state, TaskState::Cancelled);
    let lease = lease_of(&h, &task).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::NormalStop);
    assert_eq!(lanes.stops(), 1, "the workspace is stopped once");
}

#[tokio::test]
async fn every_write_is_chained() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(Setup {
        lanes: Some(Arc::clone(&lanes)),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(19))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(19), grant_request(19, 3))
        .await
        .expect("the grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(19))
        .await
        .expect("the task starts");
    let _lane = lanes.take_lane();
    h.runtime
        .cancel_task(&principal(ISSUER), &task_id(19))
        .await
        .expect("the task is cancelled");
    started
        .run
        .await
        .expect("the run loop ends")
        .expect("the task is returned");
    let rows = h.admin.evidence_walk(0).expect("the chain reads");
    assert!(!rows.is_empty());
    evidence_verify(&rows).expect("the chain verifies");
    assert_latest_entries_match(&h.admin);
}

#[tokio::test]
async fn revoke_grant_removes_the_identifier_and_keeps_the_grant_row() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(20))
        .await
        .expect("the task is created");
    let request = grant_request(20, 4);
    let grant_id = request.grant_id.clone();
    let grant = h
        .runtime
        .issue_grant(&principal(ISSUER), &task_id(20), request)
        .await
        .expect("the grant is issued");
    let task = h
        .runtime
        .revoke_grant(&principal(ISSUER), &task_id(20), &grant_id)
        .await
        .expect("the grant is revoked from the task");
    assert!(!task.grant_ids.contains(&grant_id));
    assert_eq!(h.task(&task_id(20)).expect("stored"), task);
    let stored = h
        .admin
        .read(|tx| tx.get_grant(&grant_id, 1))
        .expect("the grant reads");
    assert_eq!(stored, Some(grant));
}

/// A workspace whose start waits for the test. Its handle records the stop.
struct GatedWorkspace {
    inner: ScriptedWorkspace,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

#[async_trait]
impl WorkspaceAdapter for GatedWorkspace {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        self.inner.instance()
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        self.entered.notify_one();
        self.release.notified().await;
        let handle = self.inner.start(spec).await?;
        Ok(Box::new(ObservedHandle {
            inner: handle,
            stopped: Arc::clone(&self.stopped),
        }))
    }
}

struct ObservedHandle {
    inner: Box<dyn WorkspaceHandle>,
    stopped: Arc<AtomicBool>,
}

#[async_trait]
impl WorkspaceHandle for ObservedHandle {
    fn instance(&self) -> &InstanceIdentity {
        self.inner.instance()
    }

    fn channel(&mut self) -> &mut dyn Channel {
        self.inner.channel()
    }

    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        let this = *self;
        this.stopped.store(true, Ordering::SeqCst);
        this.inner.stop().await
    }
}

#[tokio::test]
async fn a_cancel_during_workspace_start_stops_the_workspace() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let stopped = Arc::new(AtomicBool::new(false));
    let gate: Arc<dyn WorkspaceAdapter> = Arc::new(GatedWorkspace {
        inner: ScriptedWorkspace::new(boot_instance(), Vec::new()),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        stopped: Arc::clone(&stopped),
    });
    let h = Harness::build(Setup {
        workspace: Some(gate),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(20))
        .await
        .expect("the task is created");
    let runtime = h.runtime.clone();
    let start = tokio::spawn(async move {
        runtime
            .start_task(&principal(ISSUER), &task_id(20))
            .await
            .map(|started| started.task)
    });
    entered.notified().await;
    h.runtime
        .cancel_task(&principal(ISSUER), &task_id(20))
        .await
        .expect("the task is cancelled during the start");
    release.notify_one();
    let outcome = start.await.expect("the start ends");
    assert!(outcome.is_err(), "the start must not report a running task");
    assert!(
        stopped.load(Ordering::SeqCst),
        "the workspace must be stopped"
    );
    let task = h.task(&task_id(20)).expect("the task is stored");
    assert_eq!(task.state, TaskState::Cancelled);
}

#[tokio::test]
async fn a_new_grant_version_lists_the_grant_once() {
    let h = Harness::build(Setup::default());
    h.runtime
        .create_task(&principal(ISSUER), create_request(21))
        .await
        .expect("the task is created");
    let first = grant_request(21, 5);
    let grant_id = first.grant_id.clone();
    let mut second = grant_request(21, 5);
    second.grant_version = 2;
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(21), first)
        .await
        .expect("version one is issued");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(21), second)
        .await
        .expect("version two is issued");
    let task = h.task(&task_id(21)).expect("the task is stored");
    let listed = task
        .grant_ids
        .iter()
        .filter(|listed| **listed == grant_id)
        .count();
    assert_eq!(listed, 1, "the grant is listed once across its versions");
}

/// A workspace whose start waits for the test. Then it refuses the start, or starts its lane
/// workspace, so that the run is held open until the test drops its lane.
struct HeldStart {
    inner: Arc<LaneWorkspace>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    refuse: bool,
}

#[async_trait]
impl WorkspaceAdapter for HeldStart {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        self.inner.instance()
    }

    async fn start(&self, spec: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        self.entered.notify_one();
        self.release.notified().await;
        if self.refuse {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.inner.start(spec).await
    }
}

/// Starts a task whose workspace start is held. A grant is issued while the start waits. Returns
/// the start result, the stored task, and the lane workspace.
async fn start_with_a_grant_issued_during_the_start(
    refuse: bool,
    n: u32,
) -> (
    Result<task_runtime_runtime::runtime::Started, task_runtime_core::error::RuntimeError>,
    Arc<LaneWorkspace>,
    Harness,
) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let gate: Arc<dyn WorkspaceAdapter> = Arc::new(HeldStart {
        inner: Arc::clone(&lanes),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        refuse,
    });
    let h = Harness::build(Setup {
        workspace: Some(gate),
        ..Setup::default()
    });
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    let runtime = h.runtime.clone();
    let start =
        tokio::spawn(async move { runtime.start_task(&principal(ISSUER), &task_id(n)).await });
    entered.notified().await;
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), grant_request(n, 6))
        .await
        .expect("the grant is issued while the start waits");
    release.notify_one();
    let outcome = start.await.expect("the start ends");
    (outcome, lanes, h)
}

#[tokio::test]
async fn a_grant_issued_during_workspace_start_does_not_orphan_the_run() {
    let (outcome, lanes, h) = start_with_a_grant_issued_during_the_start(false, 22).await;
    let started = outcome.expect("the start that succeeds is served");
    assert_eq!(started.task.state, TaskState::Running);
    assert_eq!(started.task.run_epoch, 1);
    let _lane = lanes.take_lane();
    assert!(!started.run.is_finished(), "the run loop must be serving");
    h.runtime
        .cancel_task(&principal(ISSUER), &task_id(22))
        .await
        .expect("the task is cancelled");
    let finished = started
        .run
        .await
        .expect("the run loop ends")
        .expect("the run loop returns the task");
    assert_eq!(finished.state, TaskState::Cancelled);
}

#[tokio::test]
async fn a_grant_issued_during_a_failing_workspace_start_pauses_the_task() {
    let (outcome, _lanes, h) = start_with_a_grant_issued_during_the_start(true, 23).await;
    let Err(error) = outcome else {
        panic!("the refused start is reported");
    };
    assert_eq!(reason(error), ReasonCode::DependencyUnavailable);
    let stored = h.task(&task_id(23)).expect("the task is stored");
    assert_eq!(stored.state, TaskState::PausedDependency);
    assert_eq!(stored.run_epoch, 1);
    let lease = lease_of(&h, &stored).expect("the lease is stored");
    assert_eq!(lease.drain_state, DrainState::Stopped);
    assert_eq!(lease.reason_code, ReasonCode::DependencyUnavailable);
}

/// A cancel of an action whose intent is recorded settles every unit that the reservation holds,
/// even when the current grant version names fewer units than the reservation.
#[tokio::test]
async fn cancelling_an_intent_settles_every_reserved_unit() {
    fn not_required(value: &mut serde_json::Value) {
        value["rules"][0]["approval"] = serde_json::json!("not_required");
    }
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    h.write_policy(not_required);
    h.runtime
        .create_task(&principal(ISSUER), create_request(65))
        .await
        .expect("the task is created");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(65), grant_request(65, 65))
        .await
        .expect("the grant is issued");
    h.runtime
        .start_task(&principal(ISSUER), &task_id(65))
        .await
        .expect("the task starts");
    let _lane = lanes.take_lane();
    let attempt = h
        .runtime
        .propose_action(
            &task_id(65),
            1,
            serde_json::json!({
                "repository": "group/project",
                "change_number": 42,
                "head_revision": HEAD,
                "merge_method": "squash",
            }),
            "merge_change",
            "req-65",
        )
        .await
        .expect("the action is proposed");
    let (stored, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&attempt.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let task = h.task(&task_id(65)).expect("the task is stored");
    let units = |tokens: u64| {
        task_runtime_core::records::grant::BudgetValues::new(vec![
            task_runtime_core::records::grant::BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            task_runtime_core::records::grant::BudgetValue {
                unit: "tokens".to_owned(),
                amount: tokens,
            },
        ])
        .expect("the budget values are unique")
    };
    let intent = task_runtime_store::IntentRequest {
        action_id: stored.action_id.clone(),
        attempt_id: stored.attempt_id.clone(),
        expected_attempt_version: version,
        expected_task_version: task.state_version,
        approval: None,
        reservation: task_runtime_core::budget::ReservationRequest {
            mode: task_runtime_core::records::policy::BudgetMode::HardCap,
            values: units(5),
            enforceable_bound: true,
            estimate_opted_in: false,
        },
        actor: "runtime".to_owned(),
        now: at(NOW),
    };
    h.admin
        .record_intent(&intent)
        .expect("the intent is recorded");
    let mut narrower = grant_request(65, 65);
    narrower.grant_version = 2;
    narrower.budget_limits = task_runtime_core::records::grant::BudgetValues::new(vec![
        task_runtime_core::records::grant::BudgetValue {
            unit: "operations".to_owned(),
            amount: 1,
        },
    ])
    .expect("the budget values are unique");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(65), narrower)
        .await
        .expect("the narrower grant version is issued");
    h.runtime
        .cancel_task(&principal(ISSUER), &task_id(65))
        .await
        .expect("the task is cancelled");
    let (settled, _) = h
        .admin
        .read(|tx| tx.get_action_versioned(&attempt.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    assert_eq!(settled.state, ActionState::KnownNoEffect);
    let reservation = h
        .admin
        .read(|tx| tx.get_reservation(&settled.budget_reservation_id))
        .expect("the reservation reads")
        .expect("the reservation is stored");
    assert_eq!(reservation.held.get("tokens"), 0, "every unit settles");
    assert_eq!(reservation.held.get("operations"), 0);
}

fn estimate_without_approval(value: &mut serde_json::Value) {
    value["rules"][0]["approval"] = serde_json::json!("not_required");
    value["rules"][0]["budget_mode"] = serde_json::json!("estimate");
}

/// Starts task `n` under an estimate rule over a grant that limits no unit, proposes one merge, and
/// records its intent, so the attempt is `IntentRecorded` and its reservation names no unit.
async fn intent_over_an_empty_reservation(
    h: &Harness,
    lanes: &LaneWorkspace,
    n: u32,
) -> (
    Lane,
    Run,
    task_runtime_core::records::action_intent::ActionIntent,
) {
    h.write_policy(estimate_without_approval);
    h.runtime
        .create_task(&principal(ISSUER), create_request(n))
        .await
        .expect("the task is created");
    let mut grant = grant_request(n, n);
    grant.budget_limits =
        task_runtime_core::records::grant::BudgetValues::new(Vec::new()).expect("no units");
    h.runtime
        .issue_grant(&principal(ISSUER), &task_id(n), grant)
        .await
        .expect("the grant is issued");
    let started = h
        .runtime
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .expect("the task starts");
    let lane = lanes.take_lane();
    let attempt = ready_attempt(h, n, 42).await;
    let (stored, version) = h
        .admin
        .read(|tx| tx.get_action_versioned(&attempt.action_id))
        .expect("the attempt reads")
        .expect("the attempt is stored");
    let task = h.task(&task_id(n)).expect("the task is stored");
    h.admin
        .record_intent(&task_runtime_store::IntentRequest {
            action_id: stored.action_id.clone(),
            attempt_id: stored.attempt_id.clone(),
            expected_attempt_version: version,
            expected_task_version: task.state_version,
            approval: None,
            reservation: task_runtime_core::budget::ReservationRequest {
                mode: task_runtime_core::records::policy::BudgetMode::Estimate,
                values: task_runtime_core::records::grant::BudgetValues::new(Vec::new())
                    .expect("no units"),
                enforceable_bound: false,
                estimate_opted_in: true,
            },
            actor: "runtime".to_owned(),
            now: at(NOW),
        })
        .expect("the intent is recorded");
    (lane, started.run, stored)
}

#[tokio::test]
async fn cancelling_an_intent_over_an_empty_reservation_cancels_the_task() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (_lane, _run, attempt) = intent_over_an_empty_reservation(&h, &lanes, 84).await;

    let cancelled = h
        .runtime
        .cancel_task(&principal(ISSUER), &task_id(84))
        .await
        .expect("the task is cancelled");

    assert_eq!(cancelled.state, TaskState::Cancelled);
    let closed = h.attempt(&attempt.action_id);
    assert_eq!(closed.state, ActionState::KnownNoEffect);
    assert!(h.receipt_of(&closed).is_some(), "the close has a receipt");
}

#[tokio::test]
async fn a_harness_that_ends_over_an_empty_reservation_fails_the_task_and_closes_the_attempt() {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let h = Harness::build(lane_setup(&lanes));
    let (lane, run, attempt) = intent_over_an_empty_reservation(&h, &lanes, 85).await;
    drop(lane);

    let finished = run
        .await
        .expect("the run ends")
        .expect("the task is returned");

    assert_eq!(finished.state, TaskState::Failed);
    let closed = h.attempt(&attempt.action_id);
    assert_eq!(closed.state, ActionState::KnownNoEffect);
    assert!(h.receipt_of(&closed).is_some(), "the close has a receipt");
}
