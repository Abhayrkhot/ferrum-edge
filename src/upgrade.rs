//! HTTP/1.1 protocol upgrades (WebSocket and friends).
//!
//! When the upstream answers `101 Switching Protocols`, the proxy hands the 101 to the client and
//! then splices the two upgraded connections together with `copy_bidirectional`. The tunnel keeps
//! its backend's in-flight count (so least-connections sees long-lived sockets) but releases the
//! request admission permits once the 101 is sent. Tunnels are tracked so graceful shutdown waits
//! for them, and are closed when the shutdown grace period expires.

use std::sync::{Arc, atomic::Ordering};

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tracing::debug;

use crate::{
    proxy::ActiveGuard,
    runtime::{Shared, stopped},
};

pub(crate) fn spawn_tunnel(
    shared: Arc<Shared>,
    downstream: OnUpgrade,
    upstream: OnUpgrade,
    active: ActiveGuard,
) {
    let token = shared.tunnels.token();
    shared
        .metrics
        .upgrades_total
        .fetch_add(1, Ordering::Relaxed);
    shared
        .metrics
        .upgrades_active
        .fetch_add(1, Ordering::Relaxed);
    let mut hard_stop = shared.hard_stop_receiver();
    tokio::spawn(async move {
        let tunnel = async {
            let (downstream, upstream) = tokio::try_join!(downstream, upstream)?;
            let mut downstream = TokioIo::new(downstream);
            let mut upstream = TokioIo::new(upstream);
            let copied = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(copied)
        };
        tokio::select! {
            result = tunnel => match result {
                Ok((to_upstream, to_client)) => debug!(to_upstream, to_client, "upgraded tunnel closed"),
                Err(error) => debug!(%error, "upgraded tunnel failed"),
            },
            _ = stopped(&mut hard_stop) => debug!("upgraded tunnel closed at shutdown deadline"),
        }
        shared
            .metrics
            .upgrades_active
            .fetch_sub(1, Ordering::Relaxed);
        drop(active);
        drop(token);
    });
}
