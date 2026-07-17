use clap::Parser;
use rust_proxy::Config;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
struct Args {
    #[arg(short, long, default_value = "proxy.toml")]
    config: String,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    let config = Config::from_file(&args.config)?;
    let listener = TcpListener::bind(&config.listen).await?;
    let admin_listener = TcpListener::bind(&config.admin_listen).await?;
    info!(address = %config.listen, admin_address = %config.admin_listen, backends = config.backends.len(), "proxy listening");
    rust_proxy::serve(config, listener, admin_listener).await?;
    Ok(())
}
