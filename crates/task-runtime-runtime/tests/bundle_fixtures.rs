//! The committed evidence bundles. Each one is written by the real export over a task that ran
//! one approved dispatch, with every reading of the clock fixed. An ignored test writes them
//! again. A normal test exports each scenario fresh and checks that the offline verifier gives
//! the same report for it as for the committed bundle, apart from identifiers.

mod support;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::*;
use task_runtime_adapters::capabilities::Capabilities;
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, LifecycleStatus, ResolvedAction, Secret,
};
use task_runtime_conformance::verifier::{verify, VerifierInputs};
use task_runtime_core::ids::Id;
use task_runtime_core::profile::LifecycleStatusRead;
use task_runtime_core::reason::ReasonCode;
use task_runtime_runtime::export::{ExportOptions, RedactionClass};

/// The audit consumer of the first organization, in the fixture role map.
const AUDIT: u32 = 1007;
/// The seed of the first test key of RFC 8032.
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const SEED_REF: &str = "bundle-seed";

/// The time at which the committed reports are read.
const EVALUATION: &str = "2026-11-28T12:00:00.000+00:00";

/// One committed bundle and how it is made.
struct Scenario {
    name: &'static str,
    /// The task number of the scenario. Each scenario has its own.
    task: u32,
    /// Signs the profile as the reference publisher, or accepts it as the administrator.
    publisher: bool,
    /// Signs the manifest of the bundle.
    signed: bool,
    /// Drains the lease after the dispatch.
    drained: bool,
}

const SCENARIOS: [Scenario; 4] = [
    Scenario {
        name: "signed-dispatch",
        task: 1,
        publisher: true,
        signed: true,
        drained: false,
    },
    Scenario {
        name: "unsigned-dispatch",
        task: 2,
        publisher: true,
        signed: false,
        drained: false,
    },
    Scenario {
        name: "admin-dispatch",
        task: 3,
        publisher: false,
        signed: false,
        drained: false,
    },
    Scenario {
        name: "drained-dispatch",
        task: 4,
        publisher: true,
        signed: false,
        drained: true,
    },
];

/// The name of the bundle that the unsigned scenario writes before its dispatch. It holds an older
/// state of the same task, so the head of `unsigned-dispatch` lies past its end.
const BEFORE: &str = "unsigned-before-dispatch";

fn fixtures_root() -> PathBuf {
    fixture("bundles")
}

fn options(signed: bool) -> ExportOptions {
    ExportOptions {
        redaction_class: RedactionClass::Default,
        sign_with: signed.then(|| "audit-key-1".to_owned()),
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the directory is made");
    for entry in std::fs::read_dir(from).expect("the directory reads") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("the file is copied");
        }
    }
}

/// Runs one scenario and copies every bundle that it exports below `out`.
async fn run(scenario: &Scenario, out: &Path) {
    let source = RecordingLifecycle::new(4);
    let setup = Setup {
        publisher_signed: scenario.publisher,
        lifecycle: Some(Arc::clone(&source) as Arc<dyn LifecycleStatus>),
        ..Setup::default()
    };
    let f = world(scenario.task, setup, None, None).await;
    write_secret(&f.h.dir.path().join("secrets"), SEED_REF, SEED);
    let attempt = f.approved().await;
    let task = task_id(scenario.task);
    let export = |name: &'static str, signed: bool| {
        let runtime = &f.h.runtime;
        let task = task.clone();
        async move {
            runtime
                .export_evidence(&principal(AUDIT), &task, name, options(signed))
                .await
                .expect("the export succeeds")
        }
    };
    if scenario.name == "unsigned-dispatch" {
        let before = export(BEFORE, false).await;
        copy_tree(&before.path, &out.join(BEFORE));
    }
    f.dispatch(&attempt).await.expect("the dispatch succeeds");
    if scenario.drained {
        source.report(5, LifecycleStatusRead::Compatible, true);
        f.h.runtime
            .lifecycle_poll()
            .await
            .expect("the drain poll runs");
    }
    let bundle = export(scenario.name, scenario.signed).await;
    copy_tree(&bundle.path, &out.join(scenario.name));
}

fn inputs() -> VerifierInputs {
    VerifierInputs {
        evaluation_time: at(EVALUATION),
        trust_store: Some(fixture("trust/keys.toml")),
        status_history: Some(fixture("trust/status-history.json")),
        verifier_policy: Some(fixture("trust/verifier-policy.json")),
        expected_head: None,
    }
}

/// Replaces every identifier and every digest by its shape, so two exports of one scenario compare.
fn shape(value: &mut Value) {
    match value {
        Value::String(text) => {
            let identifier = text.len() > 33
                && text.as_bytes()[text.len() - 33] == b'_'
                && text[text.len() - 32..]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if identifier {
                *text = format!("{}_*", &text[..text.len() - 33]);
            } else if text.starts_with("sha-256:") {
                *text = "sha-256:*".to_owned();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(shape),
        Value::Object(members) => members.values_mut().for_each(shape),
        _ => {}
    }
}

fn shaped_report(bundle: &Path) -> Value {
    let report = verify(bundle, &inputs());
    let mut value = serde_json::to_value(&report).expect("the report serializes");
    shape(&mut value);
    value
}

#[tokio::test]
#[ignore = "writes the committed bundles; run it after a change of the bundle format"]
async fn write_the_committed_bundles() {
    let root = fixtures_root();
    let _ = std::fs::remove_dir_all(&root);
    for scenario in &SCENARIOS {
        run(scenario, &root).await;
    }
}

#[tokio::test]
async fn a_fresh_export_of_each_scenario_verifies_like_the_committed_bundle() {
    for scenario in &SCENARIOS {
        let fresh = tempfile::tempdir().expect("a temporary directory");
        run(scenario, fresh.path()).await;
        let mut names = vec![scenario.name];
        if scenario.name == "unsigned-dispatch" {
            names.push(BEFORE);
        }
        for name in names {
            let committed = shaped_report(&fixtures_root().join(name));
            let now = shaped_report(&fresh.path().join(name));
            assert_eq!(
                committed, now,
                "the report of {name} differs from the committed one"
            );
            assert_eq!(committed["exit_status"], 0, "{name} verifies");
        }
    }
}

/// The members that the adapter adds to the parameters of each action: text that has the form of
/// a digest of another suite, as an image digest or a commit does.
const IMAGE: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const REVISION: &str = "commit:0123456789abcdef0123456789abcdef01234567";

/// An action adapter that resolves each action with two more free members in its parameters, and
/// sends the action to the target without them.
struct FreeText(Arc<ShiftingAdapter>);

#[async_trait::async_trait]
impl ActionAdapter for FreeText {
    fn id(&self) -> &str {
        ActionAdapter::id(self.0.as_ref())
    }

    fn version(&self) -> &str {
        ActionAdapter::version(self.0.as_ref())
    }

    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(self.0.as_ref())
    }

    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let mut resolved = ActionAdapter::resolve(self.0.as_ref(), raw)?;
        resolved
            .parameters
            .insert("image".to_owned(), serde_json::json!(IMAGE));
        resolved
            .parameters
            .insert("rev".to_owned(), serde_json::json!(REVISION));
        Ok(resolved)
    }

    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation_id: &Id,
        attempt_id: &Id,
        credential: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        let mut plain = resolved.clone();
        plain.parameters.remove("image");
        plain.parameters.remove("rev");
        self.0
            .dispatch(&plain, operation_id, attempt_id, credential)
            .await
    }
}

#[tokio::test]
async fn a_bundle_with_text_in_the_form_of_a_digest_in_the_parameters_verifies() {
    let setup = Setup {
        publisher_signed: true,
        action_adapter: Some(Arc::new(FreeText(ShiftingAdapter::new())) as Arc<dyn ActionAdapter>),
        ..Setup::default()
    };
    let f = world(5, setup, None, None).await;
    let attempt = f.approved().await;
    let parameters = serde_json::to_string(&attempt.canonical_parameters).expect("parameters");
    assert!(
        parameters.contains(IMAGE) && parameters.contains(REVISION),
        "{parameters}"
    );
    let bundle =
        f.h.runtime
            .export_evidence(&principal(AUDIT), &task_id(5), "free-text", options(false))
            .await
            .expect("the export succeeds");
    let report = verify(&bundle.path, &inputs());
    assert_eq!(report.exit_status, 0, "{:?}", report.schema);
    assert_eq!(
        report.chain.result,
        task_runtime_conformance::verifier::report::AxisResult::Valid
    );
}
