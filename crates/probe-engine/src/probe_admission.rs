//! Per-assessment aggregate admission, rate limiting, and cancellation.
use std::{sync::{atomic::{AtomicU32, Ordering}, Arc}, time::Duration};
use tokio::sync::{watch, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep_until, Instant};
use stovecoil_core::{LiveProbeRequest, NetworkAuthorization};
use crate::{execute_live_probe, LiveProbeEvidence, LiveTransportError};

/// Admission failures are explicit; no request is sent after cancellation or budget exhaustion.
#[derive(Debug)]
pub enum ProbeAdmissionError {
    /// The assessment was cancelled before or during the request.
    Cancelled,
    /// The authorization's aggregate request budget has been consumed.
    RequestBudgetExhausted,
    /// The scheduler's semaphore unexpectedly closed.
    SchedulerClosed,
    /// The underlying authorized HTTP transport failed.
    Transport(LiveTransportError),
}
impl std::fmt::Display for ProbeAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("assessment cancelled"),
            Self::RequestBudgetExhausted => f.write_str("assessment request budget exhausted"),
            Self::SchedulerClosed => f.write_str("assessment scheduler closed"),
            Self::Transport(error) => write!(f, "{error}"),
        }
    }
}
impl std::error::Error for ProbeAdmissionError {}

/// Invalid aggregate scheduling limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeAdmissionConfigError;
impl std::fmt::Display for ProbeAdmissionConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authorization contains invalid aggregate scheduling limits")
    }
}
impl std::error::Error for ProbeAdmissionConfigError {}

/// One assessment's bounded request scheduler.
///
/// The request budget also bounds the number of tasks that can reserve admission.
/// Concurrency is enforced with an owned semaphore permit, and request starts are
/// paced across the entire assessment rather than independently per task.
#[derive(Clone)]
pub struct AssessmentProbeScheduler {
    inner: Arc<SchedulerInner>,
}
struct SchedulerInner {
    permits: Arc<Semaphore>,
    authorization: NetworkAuthorization,
    max_requests: u32,
    reserved_requests: AtomicU32,
    interval: Duration,
    next_request: Mutex<Instant>,
    cancel_tx: watch::Sender<bool>,
}
struct AdmissionLease {
    _permit: OwnedSemaphorePermit,
    cancellation: watch::Receiver<bool>,
}
impl AdmissionLease {
    async fn cancelled(&mut self) {
        if *self.cancellation.borrow() {
            return;
        }
        let _ = self.cancellation.changed().await;
    }
}
impl AssessmentProbeScheduler {
    /// Build a scheduler using the aggregate limits in one validated authorization.
    /// Hard ceilings mirror the core policy: 1,000 requests, 16 concurrent, 10/sec.
    pub fn new(authorization: &NetworkAuthorization) -> Result<Self, ProbeAdmissionConfigError> {
        if authorization.max_requests == 0 || authorization.max_requests > 1_000
            || authorization.max_concurrency == 0 || authorization.max_concurrency > 16
            || authorization.requests_per_second == 0 || authorization.requests_per_second > 10 {
            return Err(ProbeAdmissionConfigError);
        }
        let (cancel_tx, _) = watch::channel(false);
        Ok(Self { inner: Arc::new(SchedulerInner {
            permits: Arc::new(Semaphore::new(usize::from(authorization.max_concurrency))),
            authorization: authorization.clone(),
            max_requests: authorization.max_requests,
            reserved_requests: AtomicU32::new(0),
            interval: Duration::from_secs_f64(1.0 / f64::from(authorization.requests_per_second)),
            next_request: Mutex::new(Instant::now()),
            cancel_tx,
        }) })
    }

    /// Cancel this assessment. Waiting and in-flight execute calls observe cancellation.
    pub fn cancel(&self) {
        self.inner.cancel_tx.send_replace(true);
    }

    /// Number of request slots reserved, including work cancelled after reservation.
    pub fn reserved_requests(&self) -> u32 {
        self.inner.reserved_requests.load(Ordering::Acquire)
    }

    async fn acquire(&self) -> Result<AdmissionLease, ProbeAdmissionError> {
        let mut cancellation = self.inner.cancel_tx.subscribe();
        if *cancellation.borrow() {
            return Err(ProbeAdmissionError::Cancelled);
        }
        let mut reserved = self.inner.reserved_requests.load(Ordering::Acquire);
        loop {
            if reserved >= self.inner.max_requests {
                return Err(ProbeAdmissionError::RequestBudgetExhausted);
            }
            match self.inner.reserved_requests.compare_exchange_weak(
                reserved, reserved + 1, Ordering::AcqRel, Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => reserved = actual,
            }
        }

        let permit = tokio::select! {
            _ = cancellation.changed() => return Err(ProbeAdmissionError::Cancelled),
            result = self.inner.permits.clone().acquire_owned() => {
                result.map_err(|_| ProbeAdmissionError::SchedulerClosed)?
            }
        };

        let mut next = tokio::select! {
            _ = cancellation.changed() => return Err(ProbeAdmissionError::Cancelled),
            guard = self.inner.next_request.lock() => guard,
        };
        let now = Instant::now();
        if *next > now {
            tokio::select! {
                _ = cancellation.changed() => return Err(ProbeAdmissionError::Cancelled),
                _ = sleep_until(*next) => {}
            }
        }
        *next = Instant::now() + self.inner.interval;
        drop(next);
        Ok(AdmissionLease { _permit: permit, cancellation })
    }

    /// Admit and execute one request under aggregate budget, concurrency, rate, and cancellation controls.
    pub async fn execute(
        &self,
        request: &LiveProbeRequest,
        pinned_addresses: &[std::net::IpAddr],
    ) -> Result<LiveProbeEvidence, ProbeAdmissionError> {
        let mut lease = self.acquire().await?;
        tokio::select! {
            _ = lease.cancelled() => Err(ProbeAdmissionError::Cancelled),
            result = execute_live_probe(request, &self.inner.authorization, pinned_addresses) =>
                result.map_err(ProbeAdmissionError::Transport),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stovecoil_core::ProbeMethod;

    fn authorization() -> NetworkAuthorization {
        NetworkAuthorization {
            principal: "operator:test".into(),
            allowed_authorities: vec!["example.test".into()],
            allowed_paths: vec!["/".into()],
            approved_addresses: vec!["192.0.2.1".into()],
            permitted_methods: vec![ProbeMethod::Head],
            expires_at_unix: u64::MAX,
            audit_id: "audit-test".into(),
            max_requests: 2,
            max_concurrency: 1,
            requests_per_second: 10,
            timeout_ms: 1_000,
            max_response_bytes: 1_024,
            max_redirects: 0,
        }
    }

    #[tokio::test]
    async fn aggregate_request_budget_is_shared_and_hard_bounded() {
        let mut policy = authorization();
        policy.max_concurrency = 2;
        let scheduler = AssessmentProbeScheduler::new(&policy).unwrap();
        let _first = scheduler.acquire().await.unwrap();
        let _second = scheduler.acquire().await.unwrap();
        assert!(matches!(scheduler.acquire().await, Err(ProbeAdmissionError::RequestBudgetExhausted)));
        assert_eq!(scheduler.reserved_requests(), 2);
    }

    #[tokio::test]
    async fn cancellation_rejects_new_admission() {
        let scheduler = AssessmentProbeScheduler::new(&authorization()).unwrap();
        scheduler.cancel();
        assert!(matches!(scheduler.acquire().await, Err(ProbeAdmissionError::Cancelled)));
        assert_eq!(scheduler.reserved_requests(), 0);
    }

    #[tokio::test]
    async fn cancellation_interrupts_a_task_waiting_for_capacity() {
        let scheduler = AssessmentProbeScheduler::new(&authorization()).unwrap();
        let _held = scheduler.acquire().await.unwrap();
        let waiting = scheduler.clone();
        let task = tokio::spawn(async move { waiting.acquire().await });
        tokio::task::yield_now().await;
        scheduler.cancel();
        assert!(matches!(task.await.unwrap(), Err(ProbeAdmissionError::Cancelled)));
    }

    #[test]
    fn rejects_limits_above_policy_hard_ceilings() {
        let mut policy = authorization();
        policy.max_concurrency = 17;
        assert!(AssessmentProbeScheduler::new(&policy).is_err());
    }
}
