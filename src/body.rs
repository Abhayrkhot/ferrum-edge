//! Body types shared by the data plane.

use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use pin_project_lite::pin_project;

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// One body type for every request and response the proxy produces, so streamed upstream
/// bodies, replayed buffers and locally generated errors flow through the same code.
pub(crate) type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

pub(crate) fn empty() -> ProxyBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

pub(crate) fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// Receives callbacks as a guarded body is streamed. Dropping the observer marks completion, so
/// the request's permits and counters are released on every path: end of stream, error, or the
/// client disconnecting mid-body.
pub(crate) trait BodyObserver: Send + 'static {
    fn on_data(&mut self, bytes: usize);
    fn on_error(&mut self) {}
}

pin_project! {
    pub(crate) struct GuardedBody<B, G> {
        #[pin]
        inner: B,
        guard: G,
    }
}

impl<B, G> GuardedBody<B, G> {
    pub fn new(inner: B, guard: G) -> Self {
        Self { inner, guard }
    }
}

impl<B, G> Body for GuardedBody<B, G>
where
    B: Body<Data = Bytes>,
    G: BodyObserver,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let frame = ready!(this.inner.poll_frame(cx));
        match &frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    this.guard.on_data(data.len());
                }
            }
            Some(Err(_)) => this.guard.on_error(),
            None => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    struct Probe {
        bytes: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }
    impl BodyObserver for Probe {
        fn on_data(&mut self, bytes: usize) {
            self.bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn observer_counts_bytes_and_is_dropped_with_the_body() {
        let bytes = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let body = GuardedBody::new(
            full("hello world"),
            Probe {
                bytes: bytes.clone(),
                dropped: dropped.clone(),
            },
        );
        assert_eq!(body.size_hint().exact(), Some(11));
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, "hello world");
        assert_eq!(bytes.load(Ordering::Relaxed), 11);
        assert!(dropped.load(Ordering::Relaxed));
    }
}
