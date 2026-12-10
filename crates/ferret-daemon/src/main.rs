//! `ferret`: see `ferret_daemon::cli`.

use clap::Parser;

fn main() {
    // Hidden single-threaded helper entrypoint for Linux Bubblewrap loopback relay and Landlock
    // confinement (`ferret __ferret-sandbox <bwrap-relay|landlock> ...`). Dispatched before
    // building the multi-threaded Tokio runtime so Landlock `fork()` runs cleanly single-threaded.
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "__ferret-sandbox") {
        std::process::exit(ferret_tools::sandbox::run_helper());
    }
    let cli = ferret_daemon::cli::Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("ferret: cannot start the async runtime: {e}");
            std::process::exit(1);
        }
    };
    let code = runtime.block_on(ferret_daemon::cli::run(cli));
    std::process::exit(code);
}
