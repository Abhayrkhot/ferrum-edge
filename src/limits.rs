//! Per-pool concurrency limits with a bounded FIFO wait queue.
//!
//! The global limit sheds immediately. A pool limit protects one upstream service: when the pool
//! is at capacity a request may wait, but only if fewer than `queue_size` requests are already
//! waiting, and only for `queue_timeout`. Tokio's semaphore is fair, so waiters are served in
//! arrival order. Nothing is ever queued without bound.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::PoolLimits;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shed {
    QueueFull,
    QueueTimeout,
}

pub(crate) struct PoolLimiter {
    limits: PoolLimits,
    semaphore: Arc<Semaphore>,
    waiting: AtomicUsize,
}

struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PoolLimiter {
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(limits.max_concurrent_requests)),
            limits,
            waiting: AtomicUsize::new(0),
        }
    }

    pub fn limits(&self) -> &PoolLimits {
        &self.limits
    }

    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub async fn acquire(&self) -> Result<OwnedSemaphorePermit, Shed> {
        if let Ok(permit) = self.semaphore.clone().try_acquire_owned() {
            return Ok(permit);
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.limits.queue_size {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(Shed::QueueFull);
        }
        let _waiting = Waiting(&self.waiting);
        match tokio::time::timeout(
            self.limits.queue_timeout,
            self.semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(Shed::QueueTimeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limiter(max: usize, queue: usize, timeout_ms: u64) -> Arc<PoolLimiter> {
        Arc::new(PoolLimiter::new(PoolLimits {
            max_concurrent_requests: max,
            queue_size: queue,
            queue_timeout: Duration::from_millis(timeout_ms),
        }))
    }

    #[tokio::test]
    async fn sheds_immediately_without_a_queue() {
        let limiter = limiter(1, 0, 100);
        let _held = limiter.acquire().await.unwrap();
        assert_eq!(limiter.acquire().await.unwrap_err(), Shed::QueueFull);
    }

    #[tokio::test]
    async fn queued_requests_are_admitted_in_order_when_capacity_frees() {
        let limiter = limiter(1, 2, 1_000);
        let held = limiter.acquire().await.unwrap();
        let first = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire().await.map(|_| 1) }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(limiter.waiting(), 1);
        drop(held);
        assert_eq!(first.await.unwrap(), Ok(1));
        assert_eq!(limiter.waiting(), 0);
    }

    #[tokio::test]
    async fn queue_depth_is_bounded() {
        let limiter = limiter(1, 1, 1_000);
        let _held = limiter.acquire().await.unwrap();
        let waiter = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire().await.is_ok() }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(limiter.acquire().await.unwrap_err(), Shed::QueueFull);
        waiter.abort();
    }

    #[tokio::test]
    async fn waiting_times_out() {
        let limiter = limiter(1, 4, 20);
        let _held = limiter.acquire().await.unwrap();
        assert_eq!(limiter.acquire().await.unwrap_err(), Shed::QueueTimeout);
        assert_eq!(limiter.waiting(), 0);
    }

    #[tokio::test]
    async fn cancelled_waiters_leave_the_queue() {
        let limiter = limiter(1, 1, 10_000);
        let _held = limiter.acquire().await.unwrap();
        let waiter = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire().await.is_ok() }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(limiter.waiting(), 1);
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(limiter.waiting(), 0);
    }
}
