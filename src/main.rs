use std::{
    net::{SocketAddr, ToSocketAddrs},
    process::ExitCode,
};

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::Parser;
use http_reverse_proxy::{Config, Proxy, shutdown_signal};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// Asynchronous HTTP reverse proxy.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Configuration file (TOML).
    #[arg(short, long, default_value = "proxy.toml")]
    config: String,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Runtime worker threads (default: one per CPU the process may run on).
    #[arg(long)]
    workers: Option<usize>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let config = match Config::from_file(&args.config) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("http-reverse-proxy: {error}");
            return ExitCode::from(2);
        }
    };
    if args.check {
        println!(
            "{}: configuration is valid ({} pool(s), {} route(s))",
            args.config,
            config.pools.len() + usize::from(!config.backends.is_empty()),
            config.routes.len().max(1)
        );
        return ExitCode::SUCCESS;
    }

    let (writer, _flush_guard) = tracing_appender::non_blocking(std::io::stdout());
    tracing_subscriber::fmt()
        .json()
        .with_writer(writer)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match rlimit::increase_nofile_limit(u64::MAX) {
        Ok(limit) => info!(
            nofile = limit,
            "file descriptor limit raised to the hard limit"
        ),
        Err(error) => warn!(%error, "could not raise the file descriptor limit"),
    }

    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if let Some(workers) = args.workers {
        runtime.worker_threads(workers.max(1));
    }
    let runtime = match runtime.build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("http-reverse-proxy: failed to start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(feature = "profiling")]
    let profiler = profiling::start();
    let result = runtime.block_on(run(config, args.config));
    #[cfg(feature = "profiling")]
    profiling::finish(profiler);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            error!(error = %failure, "proxy exited with an error");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config, path: String) -> Result<(), Box<dyn std::error::Error>> {
    let listener = bind(&config.listen)?;
    let admin = bind(&config.admin_listen)?;
    info!(
        address = %config.listen,
        admin_address = %config.admin_listen,
        tls = config.tls.is_some(),
        "proxy listening"
    );
    Proxy::new(config)
        .await?
        .with_config_path(path)
        .run(listener, admin, shutdown_signal())
        .await?;
    info!("proxy stopped");
    Ok(())
}

/// Binds with SO_REUSEADDR and a deep accept backlog.
fn bind(address: &str) -> std::io::Result<TcpListener> {
    let address: SocketAddr = address.to_socket_addrs()?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{address} did not resolve"),
        )
    })?;
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into())
}

/// Signal-based sampling (SIGPROF), so it works where perf_event_open is not permitted.
#[cfg(feature = "profiling")]
mod profiling {
    use std::{fmt::Write as _, fs::File};

    pub struct Profile {
        prefix: String,
        guard: pprof::ProfilerGuard<'static>,
    }

    pub fn start() -> Option<Profile> {
        let prefix = std::env::var("PROXY_PROFILE").ok()?;
        let guard = pprof::ProfilerGuardBuilder::default()
            .frequency(997)
            .blocklist(&["libc", "libgcc", "pthread", "vdso"])
            .build()
            .ok()?;
        Some(Profile { prefix, guard })
    }

    pub fn finish(profile: Option<Profile>) {
        let Some(profile) = profile else { return };
        let Ok(report) = profile.guard.report().build() else {
            return;
        };
        if let Ok(file) = File::create(format!("{}.svg", profile.prefix)) {
            let _ = report.flamegraph(file);
        }
        let mut folded = String::new();
        for (frames, count) in &report.data {
            let mut stack: Vec<String> = Vec::new();
            for frame in frames.frames.iter().rev() {
                for symbol in frame.iter().rev() {
                    stack.push(symbol.name());
                }
            }
            let _ = writeln!(folded, "{};{} {count}", frames.thread_name, stack.join(";"));
        }
        let _ = std::fs::write(format!("{}.folded", profile.prefix), folded);
    }
}
