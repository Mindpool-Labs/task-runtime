//! The local profile guard.
//!
//! It reads a persisted execution lease, runs the workspace as its child, and stops that
//! child at the lease bound whether or not the daemon is alive. The arguments and exit statuses
//! are in `docs/guard-program.md`.
#![forbid(unsafe_code)]

use std::io::Write;

fn main() {
    let mut arguments = Vec::new();
    for argument in std::env::args_os().skip(1) {
        match argument.into_string() {
            Ok(text) => arguments.push(text),
            Err(_) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "task-runtime-guard: an argument is not valid UTF-8"
                );
                std::process::exit(task_runtime_daemon::guard::EXIT_USAGE);
            }
        }
    }
    std::process::exit(task_runtime_daemon::guard::main_with(&arguments));
}
