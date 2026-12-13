//! The floor for a hyper-based proxy: accept, forward to one upstream with hyper-util's pooled
//! client, stream the response back. No routing, health, retries, limits, metrics or header
//! handling. The benchmarks run it next to the proxy to separate the cost of the proxy's features from
//! the cost of the HTTP stack both are built on.

use std::{convert::Infallible, net::SocketAddr};

use bytes::Bytes;
use clap::Parser;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, combinators::UnsyncBoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::net::TcpListener;

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:18082")]
    listen: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:19001")]
    upstream: String,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(512)
        .build(connector);
    let listener = TcpListener::bind(args.listen).await.expect("bind");
    let upstream: &'static str = Box::leak(args.upstream.into_boxed_str());
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let client = client.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let client = client.clone();
                async move {
                    let (mut parts, body) = req.into_parts();
                    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
                    parts.uri = format!("http://{upstream}{path}").parse::<Uri>().unwrap();
                    let request = Request::from_parts(parts, body.boxed_unsync());
                    let response = match client.request(request).await {
                        Ok(response) => response.map(|body| body.boxed_unsync()),
                        Err(_) => Response::builder()
                            .status(502)
                            .body(
                                http_body_util::Empty::new()
                                    .map_err(|never| match never {})
                                    .boxed_unsync(),
                            )
                            .unwrap(),
                    };
                    Ok::<_, Infallible>(response)
                }
            });
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
