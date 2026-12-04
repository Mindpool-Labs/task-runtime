//! A local stand-in for the approved model endpoint.
//!
//! It binds only to `127.0.0.1`, prints `listening on http://<address>` once it serves, and
//! stops on an interrupt. The bearer credential is read from a file, so it never appears in the
//! process arguments.
#![forbid(unsafe_code)]

use clap::Parser;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use task_runtime_conformance::fake_inference::{FakeInference, MAX_BODY_BYTES};
use task_runtime_conformance::http::{bind_loopback, serve};
use task_runtime_conformance::standin::read_token;

/// Serves the chat-completion route of the reference target contract.
#[derive(Parser)]
#[command(name = "task-runtime-fake-inference", version)]
struct Cli {
    /// The address to bind. Only `127.0.0.1:<port>` is accepted; port 0 picks a free port.
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: String,
    /// A file that holds the bearer credential the stand-in accepts.
    #[arg(long)]
    token_file: PathBuf,
}

fn fail(text: &str) -> ExitCode {
    let _ = writeln!(
        std::io::stderr().lock(),
        "task-runtime-fake-inference: {text}"
    );
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let token = match read_token(&cli.token_file) {
        Ok(token) => token,
        Err(text) => return fail(&text),
    };
    let listener = match bind_loopback(&cli.bind).await {
        Ok(listener) => listener,
        Err(failure) => return fail(&format!("cannot bind: {failure}")),
    };
    let Ok(address) = listener.local_addr() else {
        return fail("the bound address cannot be read");
    };
    let endpoint = Arc::new(FakeInference::new(&token));
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "listening on http://{address}");
        let _ = out.flush();
    }
    let handler = Arc::new(move |request| endpoint.handle(&request));
    serve(listener, MAX_BODY_BYTES, handler, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    ExitCode::SUCCESS
}
