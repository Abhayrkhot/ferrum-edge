//! Dynamic DNS A/AAAA and RFC 2782 SRV service discovery.
//!
//! Resolves pool endpoints asynchronously via `hickory-resolver`, respects record TTLs clamped to
//! `[min_ttl, max_ttl]`, falls back safely to static endpoints on transient failures when enabled,
//! and publishes updated [`ResolvedBackend`] sets through [`Shared::apply_discovered_backends`]
//! while preserving surviving backend health/circuit-breaker/EWMA state.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{RData, RecordType},
};
use http::uri::{Authority, Scheme};
use tokio::{sync::watch, task::JoinHandle, time};
use tracing::{debug, info, warn};

use crate::{
    config::{DiscoveryKind, DiscoverySpec, ResolvedBackend, ResolvedPool},
    runtime::{Shared, stopped},
};

/// Builds the default OS-configured async DNS resolver.
pub(crate) fn build_system_resolver() -> Result<TokioResolver, String> {
    let builder = TokioResolver::builder_tokio()
        .map_err(|e| format!("failed to initialize system DNS config: {e}"))?;
    builder
        .build()
        .map_err(|e| format!("failed to build resolver: {e}"))
}

/// Builds a custom UDP resolver targeting `nameserver` (used in tests and custom embeds).
pub(crate) fn build_udp_resolver(nameserver: SocketAddr) -> Result<TokioResolver, String> {
    let mut conn = ConnectionConfig::udp();
    conn.port = nameserver.port();
    let ns = NameServerConfig::new(nameserver.ip(), true, vec![conn]);
    let cfg = ResolverConfig::from_name_servers(vec![ns]);
    let mut builder = TokioResolver::builder_with_config(cfg, TokioRuntimeProvider::default());
    let opts = ResolverOpts::default();
    *builder.options_mut() = opts;
    builder
        .build()
        .map_err(|e| format!("failed to build custom DNS resolver: {e}"))
}

/// Runs one DNS resolution cycle for `spec`, returning normalized backends and clamped TTL.
pub(crate) async fn resolve_pool_once(
    resolver: &TokioResolver,
    spec: &DiscoverySpec,
    static_backends: &[ResolvedBackend],
) -> Result<(Vec<ResolvedBackend>, Duration), String> {
    let resolved = match spec.kind {
        DiscoveryKind::A | DiscoveryKind::Aaaa => resolve_a_or_aaaa(resolver, spec).await,
        DiscoveryKind::Srv => resolve_srv(resolver, spec).await,
    };

    match resolved {
        Ok((backends, raw_ttl)) => {
            let ttl = raw_ttl.clamp(spec.min_ttl, spec.max_ttl);
            if backends.is_empty() && spec.fallback_to_static && !static_backends.is_empty() {
                return Ok((static_backends.to_vec(), ttl));
            }
            Ok((backends, ttl))
        }
        Err(err) => Err(err),
    }
}

async fn resolve_a_or_aaaa(
    resolver: &TokioResolver,
    spec: &DiscoverySpec,
) -> Result<(Vec<ResolvedBackend>, Duration), String> {
    let lookup = resolver
        .lookup_ip(spec.target.as_str())
        .await
        .map_err(|e| format!("DNS lookup failed for {}: {e}", spec.target))?;

    let now = Instant::now();
    let ttl = lookup.valid_until().saturating_duration_since(now);
    let want_v4 = spec.kind == DiscoveryKind::A;

    let mut urls: BTreeMap<String, ResolvedBackend> = BTreeMap::new();
    for ip in lookup.iter() {
        if (want_v4 && !ip.is_ipv4()) || (!want_v4 && !ip.is_ipv6()) {
            continue;
        }
        if let Some(backend) = make_backend(&spec.scheme, &ip.to_string(), spec.default_port, 1) {
            urls.entry(backend.url.clone()).or_insert(backend);
        }
    }
    Ok((urls.into_values().collect(), ttl))
}

async fn resolve_srv(
    resolver: &TokioResolver,
    spec: &DiscoverySpec,
) -> Result<(Vec<ResolvedBackend>, Duration), String> {
    let lookup = resolver
        .lookup(spec.target.as_str(), RecordType::SRV)
        .await
        .map_err(|e| format!("SRV lookup failed for {}: {e}", spec.target))?;

    let now = Instant::now();
    let mut min_ttl = lookup.valid_until().saturating_duration_since(now);

    // Index any glue A/AAAA records provided in the additional section.
    let mut glue: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for record in lookup.additionals() {
        if let Some(ip) = record.data.ip_addr() {
            let key = record
                .name
                .to_string()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            glue.entry(key).or_default().push(ip);
        }
    }

    let mut srv_records = Vec::new();
    for record in lookup.answers() {
        if let RData::SRV(srv) = &record.data {
            srv_records.push(srv);
        }
    }
    if srv_records.is_empty() {
        return Ok((Vec::new(), min_ttl));
    }

    // RFC 2782: prefer lowest priority tier.
    let best_priority = srv_records.iter().map(|s| s.priority).min().unwrap_or(0);
    let mut merged: BTreeMap<String, ResolvedBackend> = BTreeMap::new();
    let mut seen_targets = HashSet::new();

    for srv in srv_records
        .into_iter()
        .filter(|s| s.priority == best_priority)
    {
        let raw_target = srv.target.to_string();
        let host = raw_target.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || srv.port == 0 {
            continue;
        }
        // RFC 2782 allows weight=0, while weighted RR requires positive weight >= 1.
        let weight = u32::from(srv.weight.max(1));
        if let Some(ips) = glue.get(&host) {
            for ip in ips {
                if let Some(b) = make_backend(&spec.scheme, &ip.to_string(), srv.port, weight) {
                    merged
                        .entry(b.url.clone())
                        .and_modify(|existing| {
                            existing.weight = existing.weight.saturating_add(weight)
                        })
                        .or_insert(b);
                }
            }
            continue;
        }

        // Fall back to resolving the SRV target if literal IP or no glue was included.
        if let Ok(ip) = IpAddr::from_str(&host) {
            if let Some(b) = make_backend(&spec.scheme, &ip.to_string(), srv.port, weight) {
                merged.entry(b.url.clone()).or_insert(b);
            }
            continue;
        }

        if seen_targets.insert((host.clone(), srv.port)) {
            match resolver.lookup_ip(raw_target.as_str()).await {
                Ok(ip_lookup) => {
                    let ip_ttl = ip_lookup
                        .valid_until()
                        .saturating_duration_since(Instant::now());
                    if !ip_ttl.is_zero() {
                        min_ttl = min_ttl.min(ip_ttl);
                    }
                    let ips: Vec<IpAddr> = ip_lookup.iter().collect();
                    if ips.is_empty() {
                        if let Some(b) = make_backend(&spec.scheme, &host, srv.port, weight) {
                            merged.entry(b.url.clone()).or_insert(b);
                        }
                    } else {
                        for ip in ips {
                            if let Some(b) =
                                make_backend(&spec.scheme, &ip.to_string(), srv.port, weight)
                            {
                                merged.entry(b.url.clone()).or_insert(b);
                            }
                        }
                    }
                }
                Err(_) => {
                    if let Some(b) = make_backend(&spec.scheme, &host, srv.port, weight) {
                        merged.entry(b.url.clone()).or_insert(b);
                    }
                }
            }
        }
    }

    Ok((merged.into_values().collect(), min_ttl))
}

fn make_backend(scheme: &Scheme, host: &str, port: u16, weight: u32) -> Option<ResolvedBackend> {
    let is_v6 = host.contains(':') && !host.starts_with('[');
    let formatted_host = if is_v6 {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let default_port = if *scheme == Scheme::HTTPS { 443 } else { 80 };
    let authority_str = if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    };
    let authority: Authority = authority_str.parse().ok()?;
    let url = format!("{scheme}://{authority}");
    Some(ResolvedBackend {
        url,
        scheme: scheme.clone(),
        authority,
        weight,
    })
}

/// Spawns one background refresh loop per pool configured with `discovery`.
pub(crate) fn spawn_pool_workers(
    shared: &Arc<Shared>,
    pools: &[ResolvedPool],
    resolver: &TokioResolver,
    stop: watch::Receiver<bool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    for pool in pools {
        let Some(spec) = pool.discovery.clone() else {
            continue;
        };
        let shared = shared.clone();
        let pool_name = pool.name.clone();
        let static_backends = pool.static_backends.clone();
        let resolver = resolver.clone();
        let mut stop_rx = stop.clone();

        handles.push(tokio::spawn(async move {
            let mut next_delay = spec.min_ttl;
            loop {
                tokio::select! {
                    biased;
                    _ = stopped(&mut stop_rx) => return,
                    _ = time::sleep(next_delay) => {}
                }
                if *stop_rx.borrow() {
                    return;
                }
                match resolve_pool_once(&resolver, &spec, &static_backends).await {
                    Ok((backends, ttl)) => {
                        next_delay = ttl;
                        if let Some(pool_ref) = shared.snapshot.load().pools.iter().find(|p| *p.name == *pool_name) {
                            pool_ref
                                .state
                                .metrics
                                .discovery_refreshes_ok
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        if let Err(err) = shared
                            .apply_discovered_backends(&pool_name, backends)
                            .await
                        {
                            warn!(pool = %pool_name, %err, "failed to apply discovered backends");
                        } else {
                            debug!(pool = %pool_name, ttl_s = ttl.as_secs(), "DNS discovery refreshed pool");
                        }
                    }
                    Err(err) => {
                        next_delay = spec.min_ttl;
                        if let Some(pool_ref) = shared.snapshot.load().pools.iter().find(|p| *p.name == *pool_name) {
                            pool_ref
                                .state
                                .metrics
                                .discovery_refreshes_failed
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        warn!(pool = %pool_name, %err, "DNS discovery lookup failed; retaining existing endpoints");
                    }
                }
            }
        }));
    }
    if !handles.is_empty() {
        info!(
            workers = handles.len(),
            "started dynamic DNS service discovery"
        );
    }
    handles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_localhost_ipv4_works() {
        let resolver = build_system_resolver().unwrap();
        let spec = DiscoverySpec {
            kind: DiscoveryKind::A,
            target: "localhost".into(),
            scheme: Scheme::HTTP,
            default_port: 8080,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(60),
            fallback_to_static: true,
        };
        let (backends, ttl) = resolve_pool_once(&resolver, &spec, &[]).await.unwrap();
        assert!(!backends.is_empty());
        assert_eq!(backends[0].url, "http://127.0.0.1:8080");
        assert!(ttl >= Duration::from_secs(5) && ttl <= Duration::from_secs(60));
    }
}
