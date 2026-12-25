//! The command line arguments.
//!
//! Each subcommand that reaches the daemon names one method of the local API. The `evidence
//! verify`, `backup verify`, and `restore prepare` subcommands run offline and open no socket.

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// The default socket path of the daemon.
pub const DEFAULT_SOCKET: &str = "/run/task-runtime/api.sock";

/// The Task Runtime command line.
#[derive(Debug, Parser)]
#[command(name = "task-runtime", version)]
pub struct Cli {
    /// The socket path of the daemon.
    #[arg(long, env = "TASK_RUNTIME_SOCKET", default_value = DEFAULT_SOCKET, global = true)]
    pub socket: PathBuf,
    /// The user that must serve the socket. The default is the user of this process.
    #[arg(long, env = "TASK_RUNTIME_DAEMON_UID", global = true)]
    pub daemon_uid: Option<u32>,
    /// Writes each result as one JSON line.
    #[arg(long, global = true)]
    pub json: bool,
    /// The subcommand.
    #[command(subcommand)]
    pub command: Command,
}

/// A subcommand.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage signed organization policies.
    #[command(subcommand)]
    OrgPolicy(OrgPolicyCommand),
    /// Inspect monthly operations.
    #[command(subcommand)]
    OrgBudget(OrgBudgetCommand),
    /// Checks that the daemon serves.
    Health,
    /// Shows the state of the runtime and the roles of this user.
    Status,
    /// Execution profiles.
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// The optional external coordinator.
    #[command(subcommand)]
    Coordinator(CoordinatorCommand),
    /// Tasks.
    #[command(subcommand)]
    Task(TaskCommand),
    /// Approval requests.
    #[command(subcommand)]
    Approval(ApprovalCommand),
    /// The authority of a task.
    #[command(subcommand)]
    Authority(AuthorityCommand),
    /// Evidence bundles.
    #[command(subcommand)]
    Evidence(EvidenceCommand),
    /// Writes a backup of the state, or verifies one offline.
    Backup(BackupArgs),
    /// Prepares a restore offline, or begins a prepared restore.
    #[command(subcommand)]
    Restore(RestoreCommand),
    /// Attempts in reconciliation, and restore quarantines.
    #[command(subcommand)]
    Reconcile(ReconcileCommand),
    /// Resolves the work that a stopped process left open.
    Recover,
}

/// Names one profile version.
#[derive(Debug, Args)]
pub struct ProfileRef {
    /// The profile identifier.
    pub profile_id: String,
    /// The profile version.
    pub profile_version: String,
}

/// How the administrator establishes the publisher of a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Provenance {
    /// Accept the publisher claim without a signature check.
    Administrator,
    /// Verify the publisher signature against the trust source.
    Publisher,
}

/// The signature algorithm of a coordinator credential key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeyAlgorithmArg {
    /// Ed25519, with a 32-byte key.
    Ed25519,
    /// ES256, with a P-256 SEC1 point.
    Es256,
}

/// A coordinator subcommand.
#[derive(Debug, Subcommand)]
pub enum CoordinatorCommand {
    /// Shows the feed position and the number of stored credentials.
    Status,
    /// Reads the coordinator feed once.
    Poll,
    /// Lists the stored credentials.
    ListCredentials,
    /// Accepts one credential. The public key is URL-safe base64 without padding.
    AcceptCredential {
        /// The credential identifier.
        #[arg(long)]
        credential_id: String,
        /// The identity source of the person.
        #[arg(long)]
        identity_source: String,
        /// The subject of the person that owns the credential.
        #[arg(long)]
        person_subject: String,
        /// The signature algorithm of the key.
        #[arg(long, value_enum)]
        key_algorithm: KeyAlgorithmArg,
        /// The public key, in URL-safe base64 without padding.
        #[arg(long)]
        public_key: String,
        /// The relying party identifier of the ceremony.
        #[arg(long)]
        rp_id: String,
        /// The origin of the ceremony.
        #[arg(long)]
        origin: String,
    },
    /// Withdraws one credential. Its non-terminal work is cancelled.
    WithdrawCredential {
        /// The credential identifier.
        #[arg(long)]
        credential_id: String,
    },
}

/// A profile subcommand.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// Lists the profiles of the configured workflows.
    List,
    /// Shows one profile version and its decisions.
    Show(ProfileRef),
    /// Accepts one profile version.
    Accept {
        /// The profile version.
        #[command(flatten)]
        profile: ProfileRef,
        /// How the publisher is established.
        #[arg(long, value_enum)]
        provenance: Provenance,
        /// The idempotency key of the request.
        #[arg(long)]
        key: String,
    },
    /// Withdraws the current acceptance of one profile version.
    Withdraw {
        /// The profile version.
        #[command(flatten)]
        profile: ProfileRef,
        /// The idempotency key of the request.
        #[arg(long)]
        key: String,
    },
}

/// How a task was triggered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TriggerKind {
    /// A person started the task.
    Person,
    /// An authenticated event started the task.
    Event,
    /// An authenticated schedule started the task.
    Schedule,
}

/// A task subcommand.
#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// Creates a task.
    Create {
        /// The identifier of the new task.
        #[arg(long)]
        task_id: String,
        /// The organization that owns the task.
        #[arg(long)]
        org: String,
        /// The workflow that the task runs.
        #[arg(long)]
        workflow: String,
        /// The workflow version that the task pins.
        #[arg(long)]
        workflow_version: u64,
        /// The file that holds the strict JSON input of the workflow.
        #[arg(long)]
        input: PathBuf,
        /// A JSON file that holds the list of context references, if any.
        #[arg(long)]
        context_refs: Option<PathBuf>,
        /// How the task was triggered.
        #[arg(long, value_enum)]
        trigger_kind: TriggerKind,
        /// The trigger reference.
        #[arg(long)]
        trigger_ref: String,
        /// The customer retention class of the task.
        #[arg(long)]
        retention_class: String,
        /// Optional external coordinator identifier to bind this task to.
        #[arg(long)]
        coordinator: Option<String>,
        /// Optional external proposal reference (requires `--coordinator`).
        #[arg(long, requires = "coordinator")]
        proposal_ref: Option<String>,
    },
    /// Issues an authority grant, read from a JSON file of the `task.grant` parameters.
    Grant {
        /// The grant file.
        #[arg(long)]
        file: PathBuf,
    },
    /// Removes a grant from a task.
    Revoke {
        /// The task identifier.
        task_id: String,
        /// The grant identifier.
        grant_id: String,
    },
    /// Starts a ready task.
    Start {
        /// The task identifier.
        task_id: String,
    },
    /// Resumes a task that is paused on a dependency.
    Resume {
        /// The task identifier.
        task_id: String,
    },
    /// Cancels a task.
    Cancel {
        /// The task identifier.
        task_id: String,
    },
    /// Lists the tasks of an organization.
    List {
        /// The organization identifier.
        #[arg(long)]
        org: String,
    },
    /// Shows one task with its attempts, grants, and open quarantines.
    Show {
        /// The task identifier.
        task_id: String,
    },
}

/// An approval subcommand.
#[derive(Debug, Subcommand)]
pub enum ApprovalCommand {
    /// Lists the requests of an organization that wait for a decision.
    List {
        /// The organization identifier.
        #[arg(long)]
        org: String,
    },
    /// Shows one request, its nonce, and the binding that it covers.
    Show {
        /// The approval identifier.
        approval_id: String,
    },
    /// Approves a request.
    Approve {
        /// The approval identifier.
        approval_id: String,
        /// The nonce that `approval show` gave.
        #[arg(long)]
        nonce: String,
        /// The idempotency key of the request.
        #[arg(long)]
        key: String,
    },
    /// Denies a request.
    Deny {
        /// The approval identifier.
        approval_id: String,
        /// The nonce that `approval show` gave.
        #[arg(long)]
        nonce: String,
    },
}

/// An authority subcommand.
#[derive(Debug, Subcommand)]
pub enum AuthorityCommand {
    /// Evaluates a proposed action against the authority of its task, and writes nothing.
    Evaluate {
        /// The task identifier.
        task_id: String,
        /// The action adapter that resolves the proposal.
        #[arg(long)]
        adapter: String,
        /// The JSON file of the proposed action.
        #[arg(long)]
        proposal: PathBuf,
    },
    /// Rebuilds the approval binding of an action.
    Binding {
        /// The task identifier.
        task_id: String,
        /// The action identifier.
        action_id: String,
    },
}

/// An evidence subcommand.
#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    /// Sign a disclosure with the hex seed in TASK_RUNTIME_DISCLOSURE_KEY_FILE.
    ExportCounterparty {
        /// Verified local input and output paths.
        #[command(flatten)]
        source: ExportArgs,
        /// Trusted disclosure key identifier.
        #[arg(long)]
        sign_with: String,
    },
    /// Verify a signed disclosure offline.
    VerifyCounterparty {
        /// Canonical disclosure file.
        #[arg(long)]
        disclosure: PathBuf,
        /// External signer table.
        #[arg(long)]
        trust: PathBuf,
        /// Expected sequence and hash.
        #[arg(long)]
        expected_head: Option<String>,
    },
    /// Export OCSF 1.3.0 events from signed evidence.
    ExportOcsf(ExportArgs),
    /// Writes the evidence bundle of one task in the export directory of the daemon.
    Export {
        /// The task identifier.
        task_id: String,
        /// The name of the bundle directory.
        #[arg(long)]
        name: String,
        /// The identifier of the key that signs the manifest.
        #[arg(long)]
        sign_with: Option<String>,
    },
    /// Verifies a bundle offline. The exit status is the exit status of the report.
    Verify(VerifyArgs),
}

/// Files for a verified offline export.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Source bundle directory.
    #[arg(long)]
    pub bundle: PathBuf,
    /// External signer table.
    #[arg(long)]
    pub trust: PathBuf,
    /// Profile and trust source history.
    #[arg(long)]
    pub history: PathBuf,
    /// RFC 3339 evaluation time.
    #[arg(long)]
    pub at: String,
    /// New output file.
    #[arg(long)]
    pub out: PathBuf,
}

/// The inputs of an offline verification.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The bundle directory.
    pub bundle: PathBuf,
    /// The time at which the current status is read, as `YYYY-MM-DDTHH:MM:SS.mmm+00:00`.
    #[arg(long)]
    pub at: String,
    /// The trust store: a flat TOML table of key identifiers and public keys.
    #[arg(long)]
    pub trust: Option<PathBuf>,
    /// The status history: a JSON file of profile intervals and trust source windows.
    #[arg(long)]
    pub history: Option<PathBuf>,
    /// The verifier policy file.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// A row that the reader kept outside the bundle, as `<seq>:sha-256:<64 hex>`.
    #[arg(long)]
    pub expected_head: Option<String>,
}

/// The arguments of `backup`.
#[derive(Debug, Args)]
pub struct BackupArgs {
    /// The backup directory. It must not exist. A relative path is taken from the current
    /// directory.
    pub dest: PathBuf,
    /// Verifies an existing backup directory offline instead of writing one.
    #[arg(long)]
    pub verify: bool,
}

/// A restore subcommand.
#[derive(Debug, Subcommand)]
pub enum RestoreCommand {
    /// Copies a verified backup into a state directory while the daemon is stopped.
    Prepare {
        /// The backup directory.
        #[arg(long)]
        backup: PathBuf,
        /// The state directory of the stopped daemon.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Begins the restore that `restore prepare` left for the daemon.
    Begin,
}

/// The outcome that a reconciler records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Outcome {
    /// The action succeeded.
    Succeeded,
    /// The action failed.
    Failed,
}

/// A reconcile subcommand.
#[derive(Debug, Subcommand)]
pub enum ReconcileCommand {
    /// Asks the target about an attempt in reconciliation.
    Query {
        /// The action identifier.
        action_id: String,
    },
    /// Records the outcome that a reconciler established.
    Record {
        /// The action identifier.
        action_id: String,
        /// The outcome.
        #[arg(long, value_enum)]
        outcome: Outcome,
        /// A reference to the evidence of the reconciler.
        #[arg(long)]
        evidence_ref: String,
    },
    /// Releases an attempt as known to have had no effect.
    Release {
        /// The action identifier.
        action_id: String,
        /// A JSON file of the authoritative usage of every reserved unit. Without it, the usage
        /// is unknown.
        #[arg(long)]
        usage: Option<PathBuf>,
    },
    /// Clears the open restore quarantine of a task.
    ClearQuarantine {
        /// The task identifier.
        task_id: String,
    },
}

/// Local policy commands.
#[derive(Debug, Subcommand)]
pub enum OrgPolicyCommand {
    /// Verify and install a policy.
    Apply {
        /// Original JSON payload.
        #[arg(long)]
        file: PathBuf,
        /// Detached signature file.
        #[arg(long)]
        sig: PathBuf,
    },
    /// Show the latest policy.
    Show {
        /// Organization for a peer with several scopes.
        #[arg(long)]
        org_id: Option<String>,
    },
}
/// Monthly operation counters.
#[derive(Debug, Subcommand)]
pub enum OrgBudgetCommand {
    /// Show reserved, settled and available operations.
    Status {
        /// Organization for a peer with several scopes.
        #[arg(long)]
        org_id: Option<String>,
        /// Limit the result to one unit.
        #[arg(long)]
        unit: Option<String>,
        /// Limit the result to one UTC month.
        #[arg(long)]
        period: Option<String>,
    },
}
