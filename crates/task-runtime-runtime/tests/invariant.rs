//! No request reaches a target without a committed dispatch marker. Each case below runs one
//! dispatch to its end, and then the target's sends are compared with the markers in the store.

mod support;

use serde_json::{json, Value};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::fakes::target::Script;
use task_runtime_adapters::traits::{ActionAdapter, DispatchError};
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::tasks::GrantRequest;

/// One negative or fault fixture of the dispatch path.
#[derive(Clone, Copy, Debug)]
enum Case {
    Accepted,
    AlreadyMerged,
    HeadMoved,
    Denied,
    TimedOut,
    LostAnswer,
    WithdrawnBeforeDispatch,
    WithdrawnBeforeMarker,
    WithdrawnAfterMarker,
    ExpiredGrant,
    CredentialFileMissing,
    CredentialReferenceMissing,
    CredentialUnresolvable,
    ChangedPolicy,
    UnenforceableBound,
    SecondDispatch,
    AdapterSendsNothing,
    RetryAfterNoEffect,
    #[cfg(feature = "fault-injection")]
    FaultBeforeIntent,
    #[cfg(feature = "fault-injection")]
    FaultAfterIntent,
    #[cfg(feature = "fault-injection")]
    FaultBeforeMarker,
    #[cfg(feature = "fault-injection")]
    FaultAfterMarker,
    #[cfg(feature = "fault-injection")]
    FaultBeforeReceipt,
}

impl Case {
    fn all() -> Vec<Case> {
        #[allow(unused_mut)]
        let mut cases = vec![
            Case::Accepted,
            Case::AlreadyMerged,
            Case::HeadMoved,
            Case::Denied,
            Case::TimedOut,
            Case::LostAnswer,
            Case::WithdrawnBeforeDispatch,
            Case::WithdrawnBeforeMarker,
            Case::WithdrawnAfterMarker,
            Case::ExpiredGrant,
            Case::CredentialFileMissing,
            Case::CredentialReferenceMissing,
            Case::CredentialUnresolvable,
            Case::ChangedPolicy,
            Case::UnenforceableBound,
            Case::SecondDispatch,
            Case::AdapterSendsNothing,
            Case::RetryAfterNoEffect,
        ];
        #[cfg(feature = "fault-injection")]
        cases.extend([
            Case::FaultBeforeIntent,
            Case::FaultAfterIntent,
            Case::FaultBeforeMarker,
            Case::FaultAfterMarker,
            Case::FaultBeforeReceipt,
        ]);
        cases
    }

    /// The sends that the target counts and the markers that the store holds after the case. A
    /// marker that commits and then sends nothing, such as a failed credential load, a stop right
    /// after the marker, or an adapter that sends nothing, has no send. A retry after such a close
    /// adds a second marker.
    fn expected(self) -> (u64, usize) {
        match self {
            Case::Accepted
            | Case::AlreadyMerged
            | Case::HeadMoved
            | Case::Denied
            | Case::TimedOut
            | Case::LostAnswer
            | Case::WithdrawnAfterMarker
            | Case::SecondDispatch => (1, 1),
            Case::WithdrawnBeforeDispatch
            | Case::WithdrawnBeforeMarker
            | Case::ExpiredGrant
            | Case::CredentialFileMissing
            | Case::CredentialReferenceMissing
            | Case::ChangedPolicy
            | Case::UnenforceableBound => (0, 0),
            Case::CredentialUnresolvable | Case::AdapterSendsNothing => (0, 1),
            Case::RetryAfterNoEffect => (1, 2),
            #[cfg(feature = "fault-injection")]
            Case::FaultBeforeIntent | Case::FaultAfterIntent | Case::FaultBeforeMarker => (0, 0),
            #[cfg(feature = "fault-injection")]
            Case::FaultAfterMarker => (0, 1),
            #[cfg(feature = "fault-injection")]
            Case::FaultBeforeReceipt => (1, 1),
        }
    }
}

fn tokens_only(grant: &mut GrantRequest) {
    grant.budget_limits = units(&[("tokens", 1000)]);
}

fn other_target(value: &mut Value) {
    value["rules"][0]["targets"] = json!(["https://changes.example.com/group/project/43"]);
}

/// Runs one case to its end and returns its fixture.
async fn run(case: Case, n: u32) -> Fixture {
    match case {
        Case::Accepted
        | Case::AlreadyMerged
        | Case::HeadMoved
        | Case::Denied
        | Case::TimedOut
        | Case::LostAnswer => {
            let f = plain(n).await;
            f.h.target.set_script(match case {
                Case::AlreadyMerged => Script::AlreadyMerged,
                Case::HeadMoved => Script::HeadMoved,
                Case::Denied => Script::Deny,
                Case::TimedOut => Script::Timeout,
                Case::LostAnswer => Script::LostResponseAfterAccept,
                _ => Script::Accept,
            });
            let attempt = f.approved().await;
            f.dispatch(&attempt).await.expect("the target answers");
            f
        }
        Case::WithdrawnBeforeDispatch => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.h.withdraw_profile();
            expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileWithdrawn);
            f
        }
        Case::WithdrawnBeforeMarker => {
            let hook = Arc::new(Hook::default());
            let setup = Setup {
                lifecycle_hook: Some(Arc::clone(&hook)),
                ..Setup::default()
            };
            let f = world(n, setup, None, None).await;
            let attempt = f.approved().await;
            hook.arm(2, f.h.withdrawer());
            expect_refusal(f.dispatch(&attempt).await, ReasonCode::ProfileWithdrawn);
            f
        }
        Case::WithdrawnAfterMarker => {
            let hook = Arc::new(Hook::default());
            let wrapped = Arc::clone(&hook);
            let setup = Setup {
                wrap_action: Some(Box::new(move |target| {
                    Arc::new(HookedAdapter {
                        inner: target,
                        hook: wrapped,
                    }) as Arc<dyn ActionAdapter>
                })),
                ..Setup::default()
            };
            let f = world(n, setup, None, None).await;
            let attempt = f.approved().await;
            hook.arm(1, f.h.withdrawer());
            f.dispatch(&attempt).await.expect("the target answers");
            f
        }
        Case::ExpiredGrant => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.h.clock
                .set(at("2026-10-31T13:30:00.000+00:00"), 5_400_000, 1);
            expect_refusal(f.dispatch(&attempt).await, ReasonCode::GrantExpired);
            f
        }
        Case::CredentialFileMissing => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            std::fs::remove_file(f.h.dir.path().join("secrets").join(CREDENTIAL))
                .expect("the credential file is removed");
            expect_refusal(
                f.dispatch(&attempt).await,
                ReasonCode::DependencyUnavailable,
            );
            f
        }
        Case::CredentialReferenceMissing => {
            let setup = Setup {
                without_action_credential_refs: true,
                ..Setup::default()
            };
            let f = world(n, setup, None, None).await;
            let attempt = f.approved().await;
            expect_refusal(
                f.dispatch(&attempt).await,
                ReasonCode::DependencyUnavailable,
            );
            f
        }
        Case::CredentialUnresolvable => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.h.secrets.fail_resolves();
            f.dispatch(&attempt).await.expect("the close is recorded");
            f
        }
        Case::ChangedPolicy => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.h.write_policy(other_target);
            expect_refusal(f.dispatch(&attempt).await, ReasonCode::PolicyChanged);
            f
        }
        Case::UnenforceableBound => {
            let f = world(n, Setup::default(), None, Some(tokens_only)).await;
            let attempt = f.approved().await;
            expect_refusal(
                f.dispatch(&attempt).await,
                ReasonCode::UsageBoundUnenforceable,
            );
            f
        }
        Case::SecondDispatch => {
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.dispatch(&attempt).await.expect("the target answers");
            expect_refusal(f.dispatch(&attempt).await, ReasonCode::InputAmbiguous);
            f
        }
        Case::AdapterSendsNothing => {
            let adapter = ScriptedAdapter::new(Err(DispatchError::NotSent(
                ReasonCode::DependencyUnavailable,
            )));
            let setup = Setup {
                action_adapter: Some(adapter as Arc<dyn ActionAdapter>),
                ..Setup::default()
            };
            let f = world(n, setup, None, None).await;
            let attempt = f.approved().await;
            f.dispatch(&attempt).await.expect("the close is recorded");
            f
        }
        Case::RetryAfterNoEffect => {
            let f = world(n, Setup::default(), Some(not_required), None).await;
            let attempt = ready_attempt(&f.h, n, 42).await;
            f.h.secrets.fail_resolves();
            f.dispatch(&attempt).await.expect("the close is recorded");
            f.h.secrets.allow_resolves();
            f.h.runtime
                .retry(&attempt.task_id, &attempt.action_id)
                .await
                .expect("the retry dispatches");
            f
        }
        #[cfg(feature = "fault-injection")]
        Case::FaultBeforeIntent
        | Case::FaultAfterIntent
        | Case::FaultBeforeMarker
        | Case::FaultAfterMarker
        | Case::FaultBeforeReceipt => {
            use task_runtime_store::FaultPoint;
            let f = plain(n).await;
            let attempt = f.approved().await;
            f.h.runtime.set_fault(Some(match case {
                Case::FaultBeforeIntent => FaultPoint::BeforeIntentCommit,
                Case::FaultAfterIntent => FaultPoint::AfterIntentCommit,
                Case::FaultBeforeMarker => FaultPoint::BeforeMarkerCommit,
                Case::FaultAfterMarker => FaultPoint::AfterMarkerCommit,
                _ => FaultPoint::BeforeReceiptCommit,
            }));
            let refused = f.dispatch(&attempt).await;
            assert!(refused.is_err(), "{case:?} ends with an error");
            f
        }
    }
}

#[tokio::test]
async fn every_send_has_a_marker_and_every_marker_names_a_valid_acceptance() {
    for (index, case) in Case::all().into_iter().enumerate() {
        let n = 100 + u32::try_from(index).expect("few cases");
        let f = run(case, n).await;
        let log = f.h.dispatch_log();
        assert_eq!(
            (log.sent, log.marked),
            case.expected(),
            "{case:?}: sends and markers"
        );
        assert!(
            log.unsound.is_empty(),
            "{case:?}: markers without a valid acceptance: {:?}",
            log.unsound
        );
    }
}

/// The log is not vacuous: a dispatch that succeeds counts one send and one marker.
#[tokio::test]
async fn a_dispatch_that_succeeds_counts_one_send_and_one_marker() {
    let f = plain(90).await;
    let attempt = f.approved().await;
    f.dispatch(&attempt).await.expect("the dispatch succeeds");
    let log = f.h.dispatch_log();
    assert_eq!((log.sent, log.marked), (1, 1));
    assert!(log.unsound.is_empty());
}
