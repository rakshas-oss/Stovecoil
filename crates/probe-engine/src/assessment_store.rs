//! Bounded, crash-conscious local persistence for assessment lifecycle and probe attempts.
use crate::LiveAssessmentReceipt;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use stovecoil_core::NetworkAuthorization;

const SCHEMA_VERSION: u16 = 1;
const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ASSESSMENTS: usize = 10_000;
const MAX_EVENTS: usize = 100_000;
const MAX_ATTEMPTS_PER_ASSESSMENT: usize = 10_000;
const MAX_ID_BYTES: usize = 256;
const MAX_DETAIL_BYTES: usize = 2_048;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Durable state of one assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssessmentStatus {
    /// Created but not yet executing.
    Created,
    /// At least one authorized probe may be running.
    Running,
    /// All work was completed by the orchestrator.
    Completed,
    /// The assessment terminated after an execution or persistence failure.
    Failed,
    /// The assessment was cancelled by its operator or controlling job.
    Cancelled,
}

/// Terminal result of one probe attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProbeAttemptOutcome {
    /// Attempt was durably admitted for execution but has not reached a terminal outcome.
    Started,
    /// Probe completed and a validated receipt was retained.
    Completed,
    /// Probe execution failed.
    Failed,
    /// Policy or authorization rejected the probe before successful execution.
    Rejected,
    /// Probe was cancelled.
    Cancelled,
}

/// One durable record of a probe attempt, including non-success outcomes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeAttemptRecord {
    /// Unique attempt identifier within the assessment.
    pub attempt_id: String,
    /// Probe job identifier.
    pub job_id: String,
    /// Terminal attempt outcome.
    pub outcome: ProbeAttemptOutcome,
    /// Unix timestamp in milliseconds when the attempt began or was rejected.
    pub started_at_unix_ms: u64,
    /// Unix timestamp in milliseconds when the attempt reached a terminal outcome.
    pub completed_at_unix_ms: u64,
    /// Bounded operator-safe diagnostic; callers must redact secrets.
    pub detail: Option<String>,
    /// Validated receipt for a completed probe; absent for all other outcomes.
    pub receipt: Option<LiveAssessmentReceipt>,
}

/// Current durable record for one assessment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssessmentRecord {
    /// Stable assessment identifier.
    pub assessment_id: String,
    /// SHA-256 fingerprint of the authorization snapshot used at creation.
    pub authorization_sha256: String,
    /// Current lifecycle state.
    pub status: AssessmentStatus,
    /// Unix creation timestamp in milliseconds.
    pub created_at_unix_ms: u64,
    /// Unix timestamp in milliseconds of the latest lifecycle/attempt update.
    pub updated_at_unix_ms: u64,
    /// All retained terminal attempts in insertion order.
    pub attempts: Vec<ProbeAttemptRecord>,
}

/// Typed audit event retained in the same atomic snapshot as its state change.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssessmentAuditKind {
    /// Assessment was created.
    Created,
    /// Assessment lifecycle state changed.
    StatusChanged { from: AssessmentStatus, to: AssessmentStatus },
    /// A probe attempt reached a terminal outcome.
    AttemptRecorded { attempt_id: String, outcome: ProbeAttemptOutcome },
}

/// Monotonically sequenced assessment audit event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssessmentAuditEvent {
    /// Monotonic sequence number within this store.
    pub sequence: u64,
    /// Assessment associated with the event.
    pub assessment_id: String,
    /// Unix timestamp in milliseconds.
    pub at_unix_ms: u64,
    /// Typed event payload.
    pub kind: AssessmentAuditKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct AssessmentSnapshot {
    schema_version: u16,
    next_sequence: u64,
    assessments: BTreeMap<String, AssessmentRecord>,
    events: Vec<AssessmentAuditEvent>,
}

impl Default for AssessmentSnapshot {
    fn default() -> Self {
        Self { schema_version: SCHEMA_VERSION, next_sequence: 1, assessments: BTreeMap::new(), events: Vec::new() }
    }
}

impl AssessmentSnapshot {
    fn validate(&self) -> Result<(), AssessmentStoreError> {
        if self.schema_version != SCHEMA_VERSION
            || self.assessments.len() > MAX_ASSESSMENTS
            || self.events.len() > MAX_EVENTS
            || self.next_sequence != self.events.len() as u64 + 1 {
            return Err(AssessmentStoreError::InvalidSnapshot);
        }
        let mut previous = 0;
        let mut previous_time = 0;
        for event in &self.events {
            if event.sequence != previous + 1
                || !self.assessments.contains_key(&event.assessment_id)
                || event.at_unix_ms == 0 || event.at_unix_ms < previous_time {
                return Err(AssessmentStoreError::InvalidSnapshot);
            }
            previous = event.sequence;
            previous_time = event.at_unix_ms;
        }
        for (key, record) in &self.assessments {
            if key != &record.assessment_id
                || key.is_empty() || key.len() > MAX_ID_BYTES
                || record.authorization_sha256.len() != 64
                || !record.authorization_sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || record.created_at_unix_ms == 0
                || record.updated_at_unix_ms < record.created_at_unix_ms
                || record.attempts.len() > MAX_ATTEMPTS_PER_ASSESSMENT {
                return Err(AssessmentStoreError::InvalidSnapshot);
            }
            let mut ids = std::collections::BTreeSet::new();
            for attempt in &record.attempts {
                if attempt.attempt_id.is_empty() || attempt.attempt_id.len() > MAX_ID_BYTES
                    || attempt.job_id.is_empty() || attempt.job_id.len() > MAX_ID_BYTES
                    || !ids.insert(&attempt.attempt_id)
                    || attempt.started_at_unix_ms == 0
                    || attempt.completed_at_unix_ms < attempt.started_at_unix_ms
                    || attempt.detail.as_ref().is_some_and(|v| v.len() > MAX_DETAIL_BYTES)
                    || (attempt.outcome == ProbeAttemptOutcome::Completed) != attempt.receipt.is_some()
                    || (attempt.outcome == ProbeAttemptOutcome::Started && attempt.completed_at_unix_ms != attempt.started_at_unix_ms) {
                    return Err(AssessmentStoreError::InvalidSnapshot);
                }
                if let Some(receipt) = &attempt.receipt {
                    if receipt.assessment_id != record.assessment_id
                        || receipt.authorization_sha256 != record.authorization_sha256
                        || receipt.job_id != attempt.job_id
                        || receipt.started_at_unix_ms != attempt.started_at_unix_ms
                        || receipt.completed_at_unix_ms != attempt.completed_at_unix_ms {
                        return Err(AssessmentStoreError::InvalidSnapshot);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Bounded local assessment store with an exclusive writer lock and atomic snapshot commits.
///
/// This is a single-host store. It is not a distributed database or a tamper-proof log.
pub struct AssessmentStore {
    path: PathBuf,
    _lock_file: File,
    snapshot: AssessmentSnapshot,
}

impl AssessmentStore {
    /// Open or create the store, acquiring an exclusive advisory writer lock.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AssessmentStoreError> {
        let path = path.into();
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
        let name = path.file_name().ok_or(AssessmentStoreError::InvalidPath)?.to_string_lossy();
        let lock_path = parent.join(format!("{name}.lock"));
        let lock_file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(lock_path).map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
        lock_file.try_lock_exclusive().map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock { AssessmentStoreError::StoreLocked }
            else { AssessmentStoreError::Io(e.to_string()) }
        })?;
        let mut store = Self { path, _lock_file: lock_file, snapshot: AssessmentSnapshot::default() };
        store.snapshot = store.load_snapshot()?;
        Ok(store)
    }

    /// Return a read-only view of all current assessment records.
    pub fn assessments(&self) -> &BTreeMap<String, AssessmentRecord> { &self.snapshot.assessments }

    /// Return the monotonically sequenced audit events.
    pub fn events(&self) -> &[AssessmentAuditEvent] { &self.snapshot.events }

    /// Create an assessment bound to the exact authorization snapshot.
    pub fn create_assessment(
        &mut self,
        assessment_id: impl Into<String>,
        authorization: &NetworkAuthorization,
        now_unix_ms: u64,
    ) -> Result<(), AssessmentStoreError> {
        let assessment_id = assessment_id.into();
        if assessment_id.is_empty() || assessment_id.len() > MAX_ID_BYTES || now_unix_ms == 0 {
            return Err(AssessmentStoreError::InvalidIdentity);
        }
        if self.snapshot.assessments.contains_key(&assessment_id) {
            return Err(AssessmentStoreError::AlreadyExists);
        }
        if self.snapshot.assessments.len() >= MAX_ASSESSMENTS || self.snapshot.events.len() >= MAX_EVENTS {
            return Err(AssessmentStoreError::CapacityExceeded);
        }
        let encoded = serde_json::to_vec(authorization).map_err(|_| AssessmentStoreError::Serialization)?;
        let digest = Sha256::digest(encoded);
        let fingerprint = digest.iter().map(|b| format!("{b:02x}")).collect();
        let mut candidate = self.snapshot.clone();
        candidate.assessments.insert(assessment_id.clone(), AssessmentRecord {
            assessment_id: assessment_id.clone(),
            authorization_sha256: fingerprint,
            status: AssessmentStatus::Created,
            created_at_unix_ms: now_unix_ms,
            updated_at_unix_ms: now_unix_ms,
            attempts: Vec::new(),
        });
        Self::append_event(&mut candidate, assessment_id, now_unix_ms, AssessmentAuditKind::Created)?;
        self.commit_candidate(candidate)
    }

    /// Advance an assessment through an allowed lifecycle transition.
    pub fn transition(
        &mut self,
        assessment_id: &str,
        to: AssessmentStatus,
        now_unix_ms: u64,
    ) -> Result<(), AssessmentStoreError> {
        if now_unix_ms == 0 { return Err(AssessmentStoreError::InvalidTimestamp); }
        let mut candidate = self.snapshot.clone();
        let record = candidate.assessments.get_mut(assessment_id).ok_or(AssessmentStoreError::NotFound)?;
        let from = record.status;
        let allowed = matches!(
            (from, to),
            (AssessmentStatus::Created, AssessmentStatus::Running)
                | (AssessmentStatus::Created, AssessmentStatus::Failed)
                | (AssessmentStatus::Created, AssessmentStatus::Cancelled)
                | (AssessmentStatus::Running, AssessmentStatus::Completed)
                | (AssessmentStatus::Running, AssessmentStatus::Failed)
                | (AssessmentStatus::Running, AssessmentStatus::Cancelled)
        );
        if !allowed { return Err(AssessmentStoreError::InvalidTransition); }
        if now_unix_ms < record.updated_at_unix_ms { return Err(AssessmentStoreError::InvalidTimestamp); }
        record.status = to;
        record.updated_at_unix_ms = now_unix_ms;
        Self::append_event(&mut candidate, assessment_id.to_owned(), now_unix_ms, AssessmentAuditKind::StatusChanged { from, to })?;
        self.commit_candidate(candidate)
    }

    /// Persist an in-flight marker before dispatching a probe. A process restart can
    /// then classify the attempt as interrupted instead of silently losing it.
    pub fn begin_attempt(
        &mut self,
        assessment_id: &str,
        authorization: &NetworkAuthorization,
        attempt_id: impl Into<String>,
        job_id: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<(), AssessmentStoreError> {
        let attempt_id = attempt_id.into();
        let job_id = job_id.into();
        if attempt_id.is_empty() || attempt_id.len() > MAX_ID_BYTES
            || job_id.is_empty() || job_id.len() > MAX_ID_BYTES || now_unix_ms == 0 {
            return Err(AssessmentStoreError::InvalidAttempt);
        }
        let mut candidate = self.snapshot.clone();
        let record = candidate.assessments.get_mut(assessment_id).ok_or(AssessmentStoreError::NotFound)?;
        if record.status != AssessmentStatus::Running { return Err(AssessmentStoreError::NotRunning); }
        if record.attempts.len() >= MAX_ATTEMPTS_PER_ASSESSMENT { return Err(AssessmentStoreError::CapacityExceeded); }
        let encoded = serde_json::to_vec(authorization).map_err(|_| AssessmentStoreError::Serialization)?;
        let digest = Sha256::digest(encoded);
        let fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if fingerprint != record.authorization_sha256 { return Err(AssessmentStoreError::AuthorizationMismatch); }
        if record.attempts.iter().any(|a| a.attempt_id == attempt_id) {
            return Err(AssessmentStoreError::AlreadyExists);
        }
        if now_unix_ms < record.updated_at_unix_ms { return Err(AssessmentStoreError::InvalidTimestamp); }
        record.updated_at_unix_ms = now_unix_ms;
        record.attempts.push(ProbeAttemptRecord {
            attempt_id: attempt_id.clone(),
            job_id,
            outcome: ProbeAttemptOutcome::Started,
            started_at_unix_ms: now_unix_ms,
            completed_at_unix_ms: now_unix_ms,
            detail: None,
            receipt: None,
        });
        Self::append_event(&mut candidate, assessment_id.to_owned(), now_unix_ms,
            AssessmentAuditKind::AttemptRecorded { attempt_id, outcome: ProbeAttemptOutcome::Started })?;
        self.commit_candidate(candidate)
    }

    /// Mark attempts left in progress by a crashed process as failed and fail the
    /// assessment. This is an explicit recovery decision, never a success inference.
    pub fn recover_interrupted(&mut self, assessment_id: &str, now_unix_ms: u64) -> Result<usize, AssessmentStoreError> {
        if now_unix_ms == 0 { return Err(AssessmentStoreError::InvalidTimestamp); }
        let mut candidate = self.snapshot.clone();
        let record = candidate.assessments.get_mut(assessment_id).ok_or(AssessmentStoreError::NotFound)?;
        if record.status != AssessmentStatus::Running { return Ok(0); }
        if now_unix_ms < record.updated_at_unix_ms { return Err(AssessmentStoreError::InvalidTimestamp); }
        let mut recovered = Vec::new();
        let recovery_time = record.attempts.iter().filter(|a| a.outcome == ProbeAttemptOutcome::Started)
            .map(|a| a.started_at_unix_ms).fold(now_unix_ms.max(record.updated_at_unix_ms), u64::max);
        for attempt in &mut record.attempts {
            if attempt.outcome == ProbeAttemptOutcome::Started {
                attempt.outcome = ProbeAttemptOutcome::Failed;
                attempt.completed_at_unix_ms = recovery_time;
                attempt.detail = Some("process interrupted before a terminal outcome was persisted".into());
                recovered.push((attempt.attempt_id.clone(), attempt.completed_at_unix_ms));
            }
        }
        record.updated_at_unix_ms = recovery_time;
        record.status = AssessmentStatus::Failed;
        let count = recovered.len();
        for (attempt_id, at) in recovered {
            Self::append_event(&mut candidate, assessment_id.to_owned(), at,
                AssessmentAuditKind::AttemptRecorded { attempt_id, outcome: ProbeAttemptOutcome::Failed })?;
        }
        Self::append_event(&mut candidate, assessment_id.to_owned(), recovery_time,
            AssessmentAuditKind::StatusChanged { from: AssessmentStatus::Running, to: AssessmentStatus::Failed })?;
        self.commit_candidate(candidate)?;
        Ok(count)
    }

    /// Retain a terminal attempt. Completed attempts must include a receipt validated against
    /// the same authorization snapshot used to create the assessment.
    pub fn record_attempt(
        &mut self,
        assessment_id: &str,
        authorization: &NetworkAuthorization,
        attempt: ProbeAttemptRecord,
    ) -> Result<(), AssessmentStoreError> {
        if attempt.outcome == ProbeAttemptOutcome::Started { return Err(AssessmentStoreError::InvalidAttempt); }
        if attempt.outcome == ProbeAttemptOutcome::Started { return Err(AssessmentStoreError::InvalidAttempt); }
        if attempt.attempt_id.is_empty() || attempt.attempt_id.len() > MAX_ID_BYTES
            || attempt.job_id.is_empty() || attempt.job_id.len() > MAX_ID_BYTES
            || attempt.started_at_unix_ms == 0
            || attempt.completed_at_unix_ms < attempt.started_at_unix_ms
            || attempt.detail.as_ref().is_some_and(|v| v.len() > MAX_DETAIL_BYTES)
            || attempt.outcome == ProbeAttemptOutcome::Started
            || (attempt.outcome == ProbeAttemptOutcome::Completed) != attempt.receipt.is_some() {
            return Err(AssessmentStoreError::InvalidAttempt);
        }
        if let Some(receipt) = &attempt.receipt {
            receipt.validate_against(authorization).map_err(|_| AssessmentStoreError::InvalidReceipt)?;
            if receipt.assessment_id != assessment_id || receipt.job_id != attempt.job_id
                || receipt.started_at_unix_ms != attempt.started_at_unix_ms
                || receipt.completed_at_unix_ms != attempt.completed_at_unix_ms {
                return Err(AssessmentStoreError::InvalidReceipt);
            }
        }
        if self.snapshot.events.len() >= MAX_EVENTS { return Err(AssessmentStoreError::CapacityExceeded); }
        let mut candidate = self.snapshot.clone();
        let record = candidate.assessments.get_mut(assessment_id).ok_or(AssessmentStoreError::NotFound)?;
        if record.status != AssessmentStatus::Running { return Err(AssessmentStoreError::NotRunning); }
        if record.attempts.len() >= MAX_ATTEMPTS_PER_ASSESSMENT { return Err(AssessmentStoreError::CapacityExceeded); }
        let encoded = serde_json::to_vec(authorization).map_err(|_| AssessmentStoreError::Serialization)?;
        let digest = Sha256::digest(encoded);
        let fingerprint: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if fingerprint != record.authorization_sha256 { return Err(AssessmentStoreError::AuthorizationMismatch); }
        let existing = record.attempts.iter().position(|a| a.attempt_id == attempt.attempt_id);
        if existing.is_some_and(|index| record.attempts[index].outcome != ProbeAttemptOutcome::Started) {
            return Err(AssessmentStoreError::AlreadyExists);
        }
        let attempt_id = attempt.attempt_id.clone();
        let outcome = attempt.outcome;
        let at = attempt.completed_at_unix_ms.max(record.updated_at_unix_ms);
        record.updated_at_unix_ms = at;
        if let Some(index) = existing {
            if record.attempts[index].job_id != attempt.job_id
                || attempt.started_at_unix_ms < record.attempts[index].started_at_unix_ms {
                return Err(AssessmentStoreError::InvalidAttempt);
            }
            record.attempts[index] = attempt;
        } else {
            record.attempts.push(attempt);
        }
        Self::append_event(&mut candidate, assessment_id.to_owned(), at, AssessmentAuditKind::AttemptRecorded { attempt_id, outcome })?;
        self.commit_candidate(candidate)
    }

    fn append_event(
        snapshot: &mut AssessmentSnapshot,
        assessment_id: String,
        at_unix_ms: u64,
        kind: AssessmentAuditKind,
    ) -> Result<(), AssessmentStoreError> {
        if snapshot.events.len() >= MAX_EVENTS { return Err(AssessmentStoreError::CapacityExceeded); }
        let sequence = snapshot.next_sequence;
        snapshot.next_sequence = sequence.checked_add(1).ok_or(AssessmentStoreError::CapacityExceeded)?;
        snapshot.events.push(AssessmentAuditEvent { sequence, assessment_id, at_unix_ms, kind });
        Ok(())
    }

    fn commit_candidate(&mut self, candidate: AssessmentSnapshot) -> Result<(), AssessmentStoreError> {
        candidate.validate()?;
        match self.persist_snapshot(&candidate) {
            Ok(()) => { self.snapshot = candidate; Ok(()) }
            Err(error @ AssessmentStoreError::CommittedButDurabilityUnconfirmed(_)) => {
                // Rename is the commit point; keep memory aligned with the visible snapshot.
                self.snapshot = candidate;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn load_snapshot(&self) -> Result<AssessmentSnapshot, AssessmentStoreError> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AssessmentSnapshot::default()),
            Err(e) => return Err(AssessmentStoreError::Io(e.to_string())),
        };
        let size = file.metadata().map_err(|e| AssessmentStoreError::Io(e.to_string()))?.len();
        if size > MAX_STORE_BYTES { return Err(AssessmentStoreError::StoreTooLarge); }
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes).map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_STORE_BYTES { return Err(AssessmentStoreError::StoreTooLarge); }
        let snapshot: AssessmentSnapshot = serde_json::from_slice(&bytes).map_err(|_| AssessmentStoreError::CorruptStore)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    fn persist_snapshot(&self, snapshot: &AssessmentSnapshot) -> Result<(), AssessmentStoreError> {
        let bytes = serde_json::to_vec(snapshot).map_err(|_| AssessmentStoreError::Serialization)?;
        if bytes.len() as u64 > MAX_STORE_BYTES { return Err(AssessmentStoreError::StoreTooLarge); }
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
        let name = self.path.file_name().ok_or(AssessmentStoreError::InvalidPath)?.to_string_lossy();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".{name}.assessment-tmp-{}-{sequence}", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)
                .map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
            file.write_all(&bytes).and_then(|()| file.sync_all())
                .map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
            drop(file);
            fs::rename(&temp, &self.path).map_err(|e| AssessmentStoreError::Io(e.to_string()))?;
            #[cfg(unix)]
            File::open(parent).and_then(|directory| directory.sync_all()).map_err(|e| {
                AssessmentStoreError::CommittedButDurabilityUnconfirmed(e.to_string())
            })?;
            Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(&temp); }
        result
    }
}

/// Failure while opening, validating or updating the assessment store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssessmentStoreError {
    /// Filesystem operation failed.
    Io(String),
    /// Store file is malformed or truncated.
    CorruptStore,
    /// Store exceeds its hard byte ceiling.
    StoreTooLarge,
    /// Store schema, sequence, or record invariants are invalid.
    InvalidSnapshot,
    /// Store path has no file name.
    InvalidPath,
    /// Another process currently owns the exclusive writer lock.
    StoreLocked,
    /// Assessment or attempt identity is malformed.
    InvalidIdentity,
    /// Assessment does not exist.
    NotFound,
    /// Assessment identifier or attempt identifier already exists.
    AlreadyExists,
    /// Requested lifecycle transition is not permitted.
    InvalidTransition,
    /// Attempt cannot be retained due to invalid fields or outcome/receipt mismatch.
    InvalidAttempt,
    /// Receipt is invalid or does not match its assessment and attempt.
    InvalidReceipt,
    /// Authorization differs from the immutable snapshot used at assessment creation.
    AuthorizationMismatch,
    /// Probe attempts can only be recorded while the assessment is running.
    NotRunning,
    /// Timestamp is zero, regresses, or is otherwise invalid.
    InvalidTimestamp,
    /// A collection or sequence reached its configured finite ceiling.
    CapacityExceeded,
    /// Snapshot serialization failed.
    Serialization,
    /// Atomic rename committed, but parent-directory durability could not be confirmed.
    CommittedButDurabilityUnconfirmed(String),
}
impl std::fmt::Display for AssessmentStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for AssessmentStoreError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use stovecoil_core::ProbeMethod;

    fn path() -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("stovecoil-assessment-{}-{nonce}.json", std::process::id()))
    }

    fn authorization() -> NetworkAuthorization {
        NetworkAuthorization {
            principal: "operator:test".into(),
            allowed_authorities: vec!["probe.test:8080".into()],
            allowed_paths: vec!["/probe".into()],
            approved_addresses: vec!["127.0.0.1".into()],
            permitted_methods: vec![ProbeMethod::Head],
            expires_at_unix: u64::MAX,
            audit_id: "audit-assessment-store".into(),
            max_requests: 2,
            max_concurrency: 1,
            requests_per_second: 1,
            timeout_ms: 1_000,
            max_response_bytes: 64,
            max_redirects: 0,
        }
    }

    #[test]
    fn lifecycle_and_non_success_attempts_survive_reopen() {
        let path = path();
        let auth = authorization();
        {
            let mut store = AssessmentStore::open(&path).unwrap();
            store.create_assessment("assessment-1", &auth, 1_000).unwrap();
            store.transition("assessment-1", AssessmentStatus::Running, 1_001).unwrap();
            store.record_attempt("assessment-1", &auth, ProbeAttemptRecord {
                attempt_id: "attempt-1".into(),
                job_id: "job-1".into(),
                outcome: ProbeAttemptOutcome::Rejected,
                started_at_unix_ms: 1_002,
                completed_at_unix_ms: 1_003,
                detail: Some("policy rejected target".into()),
                receipt: None,
            }).unwrap();
            store.transition("assessment-1", AssessmentStatus::Cancelled, 1_004).unwrap();
            assert_eq!(store.events().len(), 4);
        }
        let store = AssessmentStore::open(&path).unwrap();
        let record = &store.assessments()["assessment-1"];
        assert_eq!(record.status, AssessmentStatus::Cancelled);
        assert_eq!(record.attempts.len(), 1);
        assert_eq!(record.attempts[0].outcome, ProbeAttemptOutcome::Rejected);
        assert_eq!(store.events().last().unwrap().sequence, 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }

    #[test]
    fn invalid_transition_and_duplicate_attempt_are_rejected() {
        let path = path();
        let auth = authorization();
        let mut store = AssessmentStore::open(&path).unwrap();
        store.create_assessment("assessment-2", &auth, 2_000).unwrap();
        assert_eq!(store.transition("assessment-2", AssessmentStatus::Completed, 2_001), Err(AssessmentStoreError::InvalidTransition));
        store.transition("assessment-2", AssessmentStatus::Running, 2_001).unwrap();
        let attempt = ProbeAttemptRecord {
            attempt_id: "attempt-dup".into(),
            job_id: "job-dup".into(),
            outcome: ProbeAttemptOutcome::Failed,
            started_at_unix_ms: 2_002,
            completed_at_unix_ms: 2_003,
            detail: None,
            receipt: None,
        };
        store.record_attempt("assessment-2", &auth, attempt.clone()).unwrap();
        assert_eq!(store.record_attempt("assessment-2", &auth, attempt), Err(AssessmentStoreError::AlreadyExists));
        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }

    #[test]
    fn refuses_a_changed_authorization_snapshot() {
        let path = path();
        let auth = authorization();
        let mut store = AssessmentStore::open(&path).unwrap();
        store.create_assessment("assessment-3", &auth, 3_000).unwrap();
        store.transition("assessment-3", AssessmentStatus::Running, 3_001).unwrap();
        let mut changed = authorization();
        changed.allowed_paths.push("/other".into());
        let attempt = ProbeAttemptRecord {
            attempt_id: "attempt-auth".into(),
            job_id: "job-auth".into(),
            outcome: ProbeAttemptOutcome::Failed,
            started_at_unix_ms: 3_002,
            completed_at_unix_ms: 3_003,
            detail: None,
            receipt: None,
        };
        assert_eq!(store.record_attempt("assessment-3", &changed, attempt), Err(AssessmentStoreError::AuthorizationMismatch));
        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_file_name(format!("{}.lock", path.file_name().unwrap().to_string_lossy())));
    }
}
