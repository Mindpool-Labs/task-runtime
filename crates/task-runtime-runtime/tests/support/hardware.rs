use crate::support::*;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use serde_json::json;
use std::{fs, sync::Arc};
use task_runtime_core::{
    base64::url_encode,
    ed25519::{Signer, SigningKey},
    records::action_intent::ActionIntent,
    roles::Role,
};
use task_runtime_runtime::runtime::Runtime;
use task_runtime_runtime::*;
pub(crate) const SECOND: u32 = 2011;
pub(crate) fn public(n: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
}
pub(crate) enum Key {
    Ed(u8),
    Ec(EcdsaKeyPair),
}
impl Key {
    fn new(ec: bool, n: u8) -> Self {
        if ec {
            Self::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
        } else {
            Self::Ed(n)
        }
    }
    pub(crate) fn enrollment(
        &self,
        name: &str,
        owner: &str,
        role: Role,
    ) -> (String, EnrolledHardwareKey) {
        let (algorithm, public_key) = match self {
            Self::Ed(n) => (HardwareKeyAlgorithm::Ed25519, public(*n).to_vec()),
            Self::Ec(k) => (
                HardwareKeyAlgorithm::Es256,
                k.public_key().as_ref().to_vec(),
            ),
        };
        (
            name.into(),
            EnrolledHardwareKey {
                credential_id: name.into(),
                owner_subject: owner.into(),
                algorithm,
                public_key,
                allowed_roles: [role].into(),
            },
        )
    }
    pub(crate) fn assertion(&self, id: &str, c: [u8; 32], count: u32) -> HardwareKeySubmission {
        let client_data_json=serde_json::to_vec(&json!({"type":"webauthn.get","origin":"https://runtime.example","challenge":url_encode(&c)})).unwrap();
        let mut authenticator_data = FipsHasher.sha256(b"runtime.example").to_vec();
        authenticator_data.push(5);
        authenticator_data.extend(count.to_be_bytes());
        let signed = [
            authenticator_data.as_slice(),
            &FipsHasher.sha256(&client_data_json),
        ]
        .concat();
        let signature = match self {
            Self::Ed(n) => SigningKey::from_bytes(&[*n; 32])
                .sign(&signed)
                .to_bytes()
                .to_vec(),
            Self::Ec(k) => k
                .sign(&SystemRandom::new(), &signed)
                .unwrap()
                .as_ref()
                .to_vec(),
        };
        HardwareKeySubmission {
            credential_id: id.into(),
            authenticator_data,
            client_data_json,
            signature,
        }
    }
}
pub(crate) fn setup(
    ec: bool,
    adapter: Option<Arc<ShiftingAdapter>>,
) -> (Harness, Arc<LaneWorkspace>, Key, Key) {
    setup_with_hook(ec, adapter, None)
}
pub(crate) fn setup_with_hook(
    ec: bool,
    adapter: Option<Arc<ShiftingAdapter>>,
    hook: Option<Arc<Hook>>,
) -> (Harness, Arc<LaneWorkspace>, Key, Key) {
    let lanes = Arc::new(LaneWorkspace::new(boot_instance()));
    let mut setup = lane_setup(&lanes);
    setup.lifecycle_hook = hook;
    if let Some(adapter) = adapter {
        setup.action_adapter = Some(adapter)
    }
    let mut h = Harness::build(setup);
    let (issuer, approver) = enable_strict(&mut h, ec);
    (h, lanes, issuer, approver)
}
pub(crate) fn enable_strict(h: &mut Harness, ec: bool) -> (Key, Key) {
    let roles = fs::read_to_string(fixture("config/role-map.toml")).unwrap();
    let roles = roles.replace("local:operator-5", "local:operator-1");
    h.write_role_map(&format!("{roles}\n[[entries]]\nuid = {SECOND}\nroles = [\"issuer\"]\nperson_subject = \"local:issuer\"\norg_ids = [\"{ORG}\"]\n"));
    let (ledger, epoch) = h.runtime.hardware_identity().unwrap();
    let sink = FileExternalCheckpointSink::provision_new(
        h.dir.path().join("checkpoint"),
        &h.state_dir,
        "checkpoint".into(),
        SecretBytes::new(vec![31; 32]),
        &ledger,
        &epoch,
    )
    .unwrap();
    let issuer = Key::new(ec, 8);
    let approver = Key::new(!ec, 9);
    let mut own = Key::Ed(10).enrollment("self", "local:operator-1", Role::Issuer);
    own.1.allowed_roles.insert(Role::Approver);
    let cfg = NeuronEdgeOsStrictConfig::new(
        "runtime.example".into(),
        "https://runtime.example".into(),
        [
            issuer.enrollment("issue", "local:issuer", Role::Issuer),
            approver.enrollment("approve", "local:operator-4", Role::Approver),
            own,
        ]
        .into(),
        Arc::new(sink),
        "writer".into(),
        SecretBytes::new(vec![30; 32]),
        "checkpoint".into(),
        public(31),
    );
    h.config.authority_hardening = AuthorityHardening::NeuronEdgeOsStrict(cfg);
    h.runtime = h.restart();
    (issuer, approver)
}
#[allow(dead_code)] // Some integration suites create tasks with external references.
pub(crate) async fn issue(h: &Harness, rt: &Runtime, n: u32, count: u32, unit: Option<&str>) {
    rt.create_task(&principal(ISSUER), create_request(n))
        .await
        .unwrap();
    let mut request = grant_request(n, n);
    request.org_unit_id = unit.map(str::to_owned);
    issue_request(h, rt, n, count, request).await;
}
pub(crate) async fn issue_request(
    h: &Harness,
    rt: &Runtime,
    n: u32,
    count: u32,
    request: tasks::GrantRequest,
) {
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let policy = h.parts.policy.current(&request.org_id).await.unwrap();
    let nonce = format!("grant-{n}");
    let c =
        grant_hardware_challenge(&request, &policy.policy_digest, &ledger, &epoch, &nonce).unwrap();
    rt.issue_grant_with_hardware_key(
        &principal(SECOND),
        request,
        &nonce,
        &Key::Ed(8).assertion("issue", c, count),
    )
    .await
    .unwrap();
}
pub(crate) async fn propose(
    rt: &Runtime,
    lanes: &LaneWorkspace,
    n: u32,
) -> (Run, Lane, ActionIntent) {
    let run = rt
        .start_task(&principal(ISSUER), &task_id(n))
        .await
        .unwrap()
        .run;
    let lane = lanes.take_lane();
    let a = rt
        .propose_action(
            &task_id(n),
            1,
            merge_action(42),
            "merge_change",
            &format!("proposal-{n}"),
        )
        .await
        .unwrap();
    (run, lane, a)
}
