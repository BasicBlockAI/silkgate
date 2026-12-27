//! `SilkGate` single-binary CLI entrypoint backed by `mimalloc` and bounded Tokio I/O workers.

use std::env;
use std::process::ExitCode;

#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn resolve_worker_threads() -> usize {
    if let Ok(raw) = env::var("SILKGATE_WORKERS")
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && (1..=256).contains(&parsed)
    {
        return parsed;
    }
    std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 8))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(resolve_worker_threads())
        .enable_all()
        .build()
    else {
        eprintln!("fatal: failed to initialize Tokio async runtime");
        return ExitCode::FAILURE;
    };
    runtime.block_on(silkgate::cli::run_cli(&args))
}
