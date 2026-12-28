//! The Task Runtime daemon.
//!
//! It owns the local state, the single database writer, and every privileged dispatch. It runs
//! the recovery once, binds the local API socket, checks the leases and the lifecycle status on
//! each tick, and stops on `SIGINT` or `SIGTERM`.
#![forbid(unsafe_code)]

use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use task_runtime_daemon::config::DaemonConfig;
use task_runtime_daemon::server::{bind, serve, ServeOptions};
use task_runtime_runtime::runtime::Runtime;
use tokio::signal::unix::{signal, SignalKind};

/// Serves the local API of the Task Runtime.
#[derive(Parser)]
#[command(name = "task-runtimed", version)]
struct Cli {
    /// The daemon configuration file.
    #[arg(long)]
    config: PathBuf,
}

async fn wait_for_signal() {
    let (Ok(mut interrupt), Ok(mut terminate)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        tracing::error!("the signal handlers cannot be installed");
        return;
    };
    tokio::select! {
        _ = interrupt.recv() => tracing::info!("SIGINT received"),
        _ = terminate.recv() => tracing::info!("SIGTERM received"),
    }
}

async fn tick(runtime: Runtime, every: Duration) {
    let mut interval = tokio::time::interval(every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if let Err(failure) = runtime.lease_tick() {
            tracing::warn!(reason = %failure.reason_code, "the lease check failed");
        }
        if let Err(failure) = runtime.authority_tick().await {
            tracing::warn!(reason = %failure.reason_code, "the grant check failed");
        }
        if let Err(failure) = runtime.lifecycle_poll().await {
            tracing::warn!(reason = %failure.reason_code, "the lifecycle poll failed");
        }
    }
}

async fn run(config: DaemonConfig) -> Result<(), String> {
    let runtime = config
        .build_runtime()
        .map_err(|failure| failure.to_string())?;
    config
        .attach_coordinator(&runtime)
        .await
        .map_err(|failure| failure.to_string())?;
    let report = runtime
        .recover()
        .await
        .map_err(|failure| format!("the recovery failed: {}", failure.reason_code))?;
    tracing::info!(
        closed = report.closed.len(),
        quarantined = report.quarantined.len(),
        manual = report.manual.len(),
        "recovery finished"
    );
    if let Ok(service) = runtime.coordinator() {
        let applied = service
            .drain_pending_cancellations()
            .await
            .map_err(|failure| format!("the coordinator drain failed: {}", failure.reason_code))?;
        tracing::info!(applied, "pending coordinator cancellations applied");
    }
    let listener =
        bind(&config.socket_path, config.socket_mode).map_err(|failure| failure.to_string())?;
    tracing::info!(socket = %config.socket_path.display(), "serving");
    let ticker = tokio::spawn(tick(runtime.clone(), Duration::from_millis(config.tick_ms)));
    let served = serve(
        listener,
        runtime,
        ServeOptions::new(config.socket_path.clone()),
        wait_for_signal(),
    )
    .await;
    ticker.abort();
    served.map_err(|failure| failure.to_string())?;
    tracing::info!("stopped");
    Ok(())
}

fn disable_dumps() -> rustix::io::Result<()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(())
}

fn main() -> ExitCode {
    if let Err(error) = disable_dumps() {
        eprintln!("Cannot disable process dumps: {error}");
        return ExitCode::FAILURE;
    }
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let config = match DaemonConfig::load(&cli.config) {
        Ok(config) => config,
        Err(failure) => {
            tracing::error!(error = %failure, "the configuration is refused");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(failure) => {
            tracing::error!(error = %failure, "the async runtime cannot start");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            tracing::error!(error = %failure, "the daemon stopped");
            ExitCode::FAILURE
        }
    }
}
