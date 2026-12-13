//! Body types shared by the data plane.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use pin_project_lite::pin_project;
use tokio::sync::Notify;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadState {
    Sending,
    Sent,
    Failed,
    PayloadTooLarge,
}

#[derive(Debug)]
pub(crate) struct PayloadTooLargeError;

impl std::fmt::Display for PayloadTooLargeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body exceeded max_request_body_bytes")
    }
}

impl std::error::Error for PayloadTooLargeError {}

/// How far a streamed request body has been handed to the upstream connection.
pub(crate) struct UploadProgress {
    state: AtomicU8,
    chunks: AtomicU64,
    notify: Notify,
}

impl UploadProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: AtomicU8::new(0),
            chunks: AtomicU64::new(0),
            notify: Notify::new(),
        })
    }

    pub fn state(&self) -> UploadState {
        match self.state.load(Ordering::Acquire) {
            0 => UploadState::Sending,
            1 => UploadState::Sent,
            3 => UploadState::PayloadTooLarge,
            _ => UploadState::Failed,
        }
    }

    pub fn chunks(&self) -> u64 {
        self.chunks.load(Ordering::Acquire)
    }

    /// Resolves after the next chunk or state change.
    pub fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    fn chunk(&self) {
        self.chunks.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    pub(crate) fn finish(&self, state: UploadState) {
        let value = match state {
            UploadState::Sending => 0,
            UploadState::Sent => 1,
            UploadState::Failed => 2,
            UploadState::PayloadTooLarge => 3,
        };
        if self
            .state
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.notify.notify_waiters();
        }
    }
}

pin_project! {
    /// Enforces a hard cumulative byte cap on a streamed request body.
    pub(crate) struct BoundedBody<B> {
        #[pin]
        inner: B,
        progress: Arc<UploadProgress>,
        max_bytes: usize,
        seen: usize,
    }
}

impl<B> BoundedBody<B> {
    pub fn new(inner: B, progress: Arc<UploadProgress>, max_bytes: usize) -> Self {
        Self {
            inner,
            progress,
            max_bytes,
            seen: 0,
        }
    }
}

impl<B> Body for BoundedBody<B>
where
    B: Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match ready!(this.inner.poll_frame(cx)) {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let next = this.seen.saturating_add(data.len());
                    if next > *this.max_bytes {
                        this.progress.finish(UploadState::PayloadTooLarge);
                        return Poll::Ready(Some(Err(Box::new(PayloadTooLargeError))));
                    }
                    *this.seen = next;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(err)) => Poll::Ready(Some(Err(err.into()))),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Reports upload progress of a streamed request body.
    pub(crate) struct TrackedBody<B> {
        #[pin]
        inner: B,
        progress: Arc<UploadProgress>,
    }
}

impl<B> TrackedBody<B> {
    pub fn new(inner: B, progress: Arc<UploadProgress>) -> Self {
        Self { inner, progress }
    }
}

impl<B> Body for TrackedBody<B>
where
    B: Body<Data = Bytes>,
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
            Some(Ok(_)) => this.progress.chunk(),
            Some(Err(_)) => this.progress.finish(UploadState::Failed),
            None => this.progress.finish(UploadState::Sent),
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        let end = self.inner.is_end_stream();
        if end {
            self.progress.finish(UploadState::Sent);
        }
        end
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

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

    #[tokio::test]
    async fn tracked_bodies_report_chunks_completion_and_failure() {
        let progress = UploadProgress::new();
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
        let body = TrackedBody::new(
            http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(receiver)),
            progress.clone(),
        );
        sender
            .send(Ok(Frame::data(Bytes::from_static(b"a"))))
            .await
            .unwrap();
        sender
            .send(Ok(Frame::data(Bytes::from_static(b"b"))))
            .await
            .unwrap();
        drop(sender);
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, "ab");
        assert_eq!(progress.chunks(), 2);
        assert_eq!(progress.state(), UploadState::Sent);

        let failing = UploadProgress::new();
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(1);
        let body = TrackedBody::new(
            http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(receiver)),
            failing.clone(),
        );
        sender.send(Err("client went away".into())).await.unwrap();
        assert!(body.collect().await.is_err());
        assert_eq!(failing.state(), UploadState::Failed);
    }
}
