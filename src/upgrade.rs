//! HTTP/1.1 protocol upgrades (WebSocket and friends).
//!
//! When the upstream answers `101 Switching Protocols`, the proxy hands the 101 to the client and
//! then splices the two upgraded connections together with `copy_bidirectional`. The tunnel keeps
//! its backend's in-flight count (so least-connections sees long-lived sockets) but releases the
//! request's admission slot once the 101 is sent. Tunnels are tracked so graceful shutdown waits
//! for them, and are closed when the shutdown grace period expires.

use std::sync::{Arc, atomic::Ordering};

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tracing::debug;

use crate::runtime::{Snapshot, stopped};

/// Holds one in-flight count on a backend until dropped.
pub(crate) struct ActiveSlot {
    snapshot: Arc<Snapshot>,
    route: usize,
    member: usize,
}

impl ActiveSlot {
    /// Takes over an in-flight count that the caller already incremented.
    pub fn new(snapshot: Arc<Snapshot>, route: usize, member: usize) -> Self {
        Self {
            snapshot,
            route,
            member,
        }
    }
}

impl Drop for ActiveSlot {
    fn drop(&mut self) {
        self.snapshot.routes[self.route].pool.members[self.member]
            .backend
            .active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) fn spawn_tunnel(active: ActiveSlot, downstream: OnUpgrade, upstream: OnUpgrade) {
    let snapshot = active.snapshot.clone();
    let token = snapshot.tunnels.token();
    let metrics = snapshot.metrics.clone();
    metrics.upgrades_total.fetch_add(1, Ordering::Relaxed);
    metrics.upgrades_active.fetch_add(1, Ordering::Relaxed);
    let mut hard_stop = snapshot.hard_stop.clone();
    drop(snapshot);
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
        metrics.upgrades_active.fetch_sub(1, Ordering::Relaxed);
        drop(active);
        drop(token);
    });
}
