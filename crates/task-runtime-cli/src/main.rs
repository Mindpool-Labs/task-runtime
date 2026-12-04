//! The Task Runtime command line.
#![forbid(unsafe_code)]

use clap::Parser;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use task_runtime_cli::args::Cli;
use task_runtime_cli::commands::{run, EXIT_USAGE};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(failure) => {
            let help = !failure.use_stderr();
            let _ = failure.print();
            return if help {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_USAGE)
            };
        }
    };
    let status = run(
        cli,
        &|path| UnixStream::connect(path),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    ExitCode::from(status)
}
