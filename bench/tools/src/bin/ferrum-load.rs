//! Open-loop, constant-rate HTTP load generator with a per-second timeline.
//!
//! Requests are scheduled at fixed intervals regardless of how fast responses come back, and
//! latency is measured from each request's *intended* send time. A slow or stalled server
//! therefore shows up as latency instead of silently lowering the offered load (coordinated
//! omission). At most `--connections` requests are in flight; a request that has to wait for a
//! slot is still timed from its intended start.
//!
//! The JSON report has totals, latency percentiles and a per-second timeline of successes and
//! failures, which is what the failover experiments plot.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use clap::Parser;
use hdrhistogram::Histogram;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    url: String,
    /// Requests per second.
    #[arg(long)]
    rate: u64,
    /// Measured duration in seconds.
    #[arg(long, default_value_t = 30)]
    duration: u64,
    /// Unrecorded warm-up before the measured run, in seconds.
    #[arg(long, default_value_t = 0)]
    warmup: u64,
    /// Maximum requests in flight (and pooled connections).
    #[arg(long, default_value_t = 256)]
    connections: usize,
    #[arg(long, default_value_t = 2000)]
    timeout_ms: u64,
    #[arg(long)]
    threads: Option<usize>,
    /// Free-form label copied into the report.
    #[arg(long, default_value = "")]
    label: String,
    /// Write the JSON report here (stdout when omitted).
    #[arg(long)]
    out: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ok,
    Status(u16),
    ConnectError,
    OtherError,
    Timeout,
}

struct Record {
    second: usize,
    latency_us: u64,
    kind: Kind,
}

#[derive(Default, Serialize, Clone)]
struct Second {
    t: usize,
    sent: u64,
    ok: u64,
    non_2xx: u64,
    errors: u64,
    timeouts: u64,
    p50_ms: f64,
    p99_ms: f64,
}

#[derive(Serialize)]
struct Latency {
    p50_ms: f64,
    p90_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    max_ms: f64,
    mean_ms: f64,
}

#[derive(Serialize)]
struct Report {
    label: String,
    url: String,
    rate: u64,
    duration_s: u64,
    connections: usize,
    timeout_ms: u64,
    sent: u64,
    ok: u64,
    non_2xx: u64,
    connect_errors: u64,
    other_errors: u64,
    timeouts: u64,
    success_rate: f64,
    achieved_rps: f64,
    status_counts: std::collections::BTreeMap<u16, u64>,
    latency_ok: Latency,
    latency_all: Latency,
    timeline: Vec<Second>,
}

fn latency(histogram: &Histogram<u64>) -> Latency {
    let ms = |us: u64| us as f64 / 1e3;
    Latency {
        p50_ms: ms(histogram.value_at_quantile(0.50)),
        p90_ms: ms(histogram.value_at_quantile(0.90)),
        p99_ms: ms(histogram.value_at_quantile(0.99)),
        p999_ms: ms(histogram.value_at_quantile(0.999)),
        max_ms: ms(histogram.max()),
        mean_ms: histogram.mean() / 1e3,
    }
}

fn new_histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 120_000_000, 3).unwrap()
}

type LoadClient = Client<HttpConnector, Empty<Bytes>>;

async fn run_phase(
    client: &LoadClient,
    args: &Args,
    seconds: u64,
    records: Option<mpsc::UnboundedSender<Record>>,
) {
    let slots = Arc::new(Semaphore::new(args.connections));
    let interval_ns = 1e9 / args.rate as f64;
    let total = args.rate * seconds;
    let start = Instant::now();
    let timeout = Duration::from_millis(args.timeout_ms);
    let mut ticker = tokio::time::interval(Duration::from_millis(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut issued = 0u64;
    let mut tasks = tokio::task::JoinSet::new();
    while issued < total {
        ticker.tick().await;
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        let due = ((elapsed_ns / interval_ns) as u64 + 1).min(total);
        while issued < due {
            let intended = start + Duration::from_nanos((issued as f64 * interval_ns) as u64);
            let second = (issued as f64 * interval_ns / 1e9) as usize;
            let (client, slots, records, url) = (
                client.clone(),
                slots.clone(),
                records.clone(),
                args.url.clone(),
            );
            tasks.spawn(async move {
                let _slot = slots.acquire_owned().await.unwrap();
                let request = Request::get(url.as_str()).body(Empty::new()).unwrap();
                let outcome = tokio::time::timeout(timeout, async {
                    let response = client.request(request).await?;
                    let status = response.status();
                    response.into_body().collect().await?;
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(status)
                })
                .await;
                let kind = match outcome {
                    Ok(Ok(status)) if status.is_success() => Kind::Ok,
                    Ok(Ok(status)) => Kind::Status(status.as_u16()),
                    Ok(Err(error)) => {
                        let connect = error
                            .downcast_ref::<hyper_util::client::legacy::Error>()
                            .is_some_and(|e| e.is_connect());
                        if connect {
                            Kind::ConnectError
                        } else {
                            Kind::OtherError
                        }
                    }
                    Err(_) => Kind::Timeout,
                };
                if let Some(records) = records {
                    let _ = records.send(Record {
                        second,
                        latency_us: intended.elapsed().as_micros() as u64,
                        kind,
                    });
                }
            });
            issued += 1;
        }
        while tasks.try_join_next().is_some() {}
    }
    while tasks.join_next().await.is_some() {}
}

fn main() {
    let args = Args::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if let Some(threads) = args.threads {
        runtime.worker_threads(threads);
    }
    let report = runtime.build().unwrap().block_on(async {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_millis(args.timeout_ms)));
        let client: LoadClient = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(args.connections)
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_timer(TokioTimer::new())
            .build(connector);
        if args.warmup > 0 {
            run_phase(&client, &args, args.warmup, None).await;
        }
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let collector = tokio::spawn(async move {
            let mut records = Vec::new();
            while let Some(record) = receiver.recv().await {
                records.push(record);
            }
            records
        });
        let started = Instant::now();
        run_phase(&client, &args, args.duration, Some(sender)).await;
        let wall = started.elapsed();
        let records = collector.await.unwrap();
        summarize(&args, records, wall)
    });
    let json = serde_json::to_string_pretty(&report).unwrap();
    match &args.out {
        Some(path) => std::fs::write(path, json + "\n").unwrap(),
        None => println!("{json}"),
    }
    eprintln!(
        "{} sent={} ok={} success={:.4}% p50={:.2}ms p99={:.2}ms p99.9={:.2}ms",
        report.label,
        report.sent,
        report.ok,
        report.success_rate * 100.0,
        report.latency_ok.p50_ms,
        report.latency_ok.p99_ms,
        report.latency_ok.p999_ms
    );
}

fn summarize(args: &Args, records: Vec<Record>, wall: Duration) -> Report {
    let seconds = args.duration as usize;
    let mut timeline: Vec<Second> = (0..seconds)
        .map(|t| Second {
            t,
            ..Default::default()
        })
        .collect();
    let mut per_second: Vec<Histogram<u64>> = (0..seconds).map(|_| new_histogram()).collect();
    let (mut ok_hist, mut all_hist) = (new_histogram(), new_histogram());
    let mut status_counts = std::collections::BTreeMap::new();
    let (mut ok, mut non_2xx, mut connect_errors, mut other_errors, mut timeouts) = (0, 0, 0, 0, 0);
    for record in &records {
        let second = record.second.min(seconds - 1);
        let bucket = &mut timeline[second];
        bucket.sent += 1;
        let latency = record.latency_us.max(1);
        all_hist.saturating_record(latency);
        match record.kind {
            Kind::Ok => {
                ok += 1;
                bucket.ok += 1;
                ok_hist.saturating_record(latency);
                per_second[second].saturating_record(latency);
            }
            Kind::Status(code) => {
                non_2xx += 1;
                bucket.non_2xx += 1;
                *status_counts.entry(code).or_insert(0) += 1;
            }
            Kind::ConnectError => {
                connect_errors += 1;
                bucket.errors += 1;
            }
            Kind::OtherError => {
                other_errors += 1;
                bucket.errors += 1;
            }
            Kind::Timeout => {
                timeouts += 1;
                bucket.timeouts += 1;
            }
        }
    }
    status_counts.retain(|_, count| *count > 0);
    for (bucket, histogram) in timeline.iter_mut().zip(&per_second) {
        if !histogram.is_empty() {
            bucket.p50_ms = histogram.value_at_quantile(0.5) as f64 / 1e3;
            bucket.p99_ms = histogram.value_at_quantile(0.99) as f64 / 1e3;
        }
    }
    let sent = records.len() as u64;
    Report {
        label: args.label.clone(),
        url: args.url.clone(),
        rate: args.rate,
        duration_s: args.duration,
        connections: args.connections,
        timeout_ms: args.timeout_ms,
        sent,
        ok,
        non_2xx,
        connect_errors,
        other_errors,
        timeouts,
        success_rate: if sent == 0 {
            0.0
        } else {
            ok as f64 / sent as f64
        },
        achieved_rps: sent as f64 / wall.as_secs_f64(),
        status_counts,
        latency_ok: latency(&ok_hist),
        latency_all: latency(&all_hist),
        timeline,
    }
}
