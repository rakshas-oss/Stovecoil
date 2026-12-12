//! Durable bounded crawler observation queue and operator-reviewed asset promotion.
use crate::{CrawlerObservation, CrawlerObservationKind, CrawlerSource, MAX_CRAWLER_OBSERVATION_BYTES, MAX_CRAWLER_OBSERVATIONS};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SNAPSHOT_SCHEMA: u16 = 1;
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REVIEWER_BYTES: usize = 128;
const MAX_RATIONALE_BYTES: usize = 2_048;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// A candidate's operator review state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetReview {
    /// Awaiting an operator decision.
    Pending,
    /// Explicitly approved for inventory promotion only.
    Approved { reviewer: String, reviewed_at_unix_ms: u64, rationale: String },
    /// Explicitly rejected.
    Rejected { reviewer: String, reviewed_at_unix_ms: u64, rationale: String },
    /// Deferred for later review.
    Deferred { reviewer: String, reviewed_at_unix_ms: u64, rationale: String },
}

/// A durable queue record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueuedCrawlerObservation {
    /// Monotonic sequence within this queue.
    pub sequence: u64,
    /// Original source-attributed observation.
    pub observation: CrawlerObservation,
    /// Operator decision; None means pending.
    pub review: Option<AssetReview>,
}

/// Explicit operator decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetReviewDecision { Approve, Reject, Defer }

/// An approved inventory entry. This is not an assessment authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromotedAsset {
    /// Queue sequence from which this entry was promoted.
    pub queue_sequence: u64,
    /// Original observation, including crawler provenance.
    pub observation: CrawlerObservation,
    /// Operator who approved the promotion.
    pub reviewer: String,
    /// Approval time in Unix milliseconds.
    pub reviewed_at_unix_ms: u64,
    /// Operator rationale.
    pub rationale: String,
}

/// Queue operation failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CrawlerQueueError {
    /// Queue is already exclusively open by another process.
    AlreadyOpen,
    /// Snapshot is malformed, corrupt, unsupported, or inconsistent.
    CorruptSnapshot,
    /// Snapshot exceeds the 64 MiB safety ceiling.
    SnapshotTooLarge,
    /// Queue is at capacity; no record was evicted.
    CapacityExceeded,
    /// Observation is malformed or exceeds wire bounds.
    InvalidObservation,
    /// Requested sequence does not exist.
    NotFound,
    /// Only production asset/service/endpoint candidates are promotable.
    IneligibleForPromotion,
    /// Record already has a terminal review decision.
    AlreadyReviewed,
    /// Reviewer, timestamp, or rationale is invalid.
    InvalidReview,
    /// Write failed before snapshot commit.
    Io,
    /// Rename committed but parent-directory durability is unconfirmed.
    CommittedButDurabilityUnconfirmed,
    /// Backup path is invalid or aliases the active queue snapshot.
    InvalidPath,
}
impl std::fmt::Display for CrawlerQueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for CrawlerQueueError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QueueSnapshot {
    schema_version: u16,
    next_sequence: u64,
    records: Vec<QueuedCrawlerObservation>,
}

/// Local single-host queue. An exclusive advisory lock is held for its lifetime.
pub struct DurableCrawlerQueue {
    path: PathBuf,
    _lock: File,
    snapshot: QueueSnapshot,
}

impl DurableCrawlerQueue {
    /// Open or create a queue snapshot and acquire its exclusive process lock.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CrawlerQueueError> {
        let path = path.as_ref().to_path_buf();
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|_| CrawlerQueueError::Io)?;
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let lock = OpenOptions::new().create(true).read(true).write(true).truncate(false)
            .open(lock_path).map_err(|_| CrawlerQueueError::Io)?;
        lock.try_lock_exclusive().map_err(|_| CrawlerQueueError::AlreadyOpen)?;

        let snapshot = if path.exists() {
            let metadata = fs::metadata(&path).map_err(|_| CrawlerQueueError::Io)?;
            if metadata.len() > MAX_SNAPSHOT_BYTES { return Err(CrawlerQueueError::SnapshotTooLarge); }
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            File::open(&path).and_then(|mut file| file.read_to_end(&mut bytes))
                .map_err(|_| CrawlerQueueError::Io)?;
            let parsed: QueueSnapshot = serde_json::from_slice(&bytes)
                .map_err(|_| CrawlerQueueError::CorruptSnapshot)?;
            validate_snapshot(&parsed)?;
            parsed
        } else {
            QueueSnapshot { schema_version: SNAPSHOT_SCHEMA, next_sequence: 1, records: Vec::new() }
        };
        Ok(Self { path, _lock: lock, snapshot })
    }

    /// Add an observation; success means the complete snapshot has been synced.
    /// Replays of the same source/instance/observation identity return the original sequence.
    pub fn enqueue(&mut self, observation: CrawlerObservation) -> Result<u64, CrawlerQueueError> {
        validate_observation(&observation)?;
        let key = identity_key(&observation);
        if let Some(record) = self.snapshot.records.iter()
            .find(|record| identity_key(&record.observation) == key) {
            return Ok(record.sequence);
        }
        if self.snapshot.records.len() >= MAX_CRAWLER_OBSERVATIONS {
            return Err(CrawlerQueueError::CapacityExceeded);
        }
        let sequence = self.snapshot.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(CrawlerQueueError::CorruptSnapshot)?;
        let mut next = self.snapshot.clone();
        next.next_sequence = next_sequence;
        next.records.push(QueuedCrawlerObservation { sequence, observation, review: None });
        self.commit(next)?;
        Ok(sequence)
    }

    /// Return all queued records in admission order.
    pub fn records(&self) -> Vec<QueuedCrawlerObservation> { self.snapshot.records.clone() }

    /// Return one approved inventory entry by queue sequence, preserving its provenance.
    pub fn promoted_asset(&self, sequence: u64) -> Option<PromotedAsset> {
        self.snapshot.records.iter().find(|record| record.sequence == sequence)
            .and_then(promoted_asset_from_record)
    }

    /// Return only approved inventory entries, preserving original provenance.
    pub fn promoted_assets(&self) -> Vec<PromotedAsset> {
        self.snapshot.records.iter().filter_map(promoted_asset_from_record).collect()
    }

    /// Publish a validated snapshot backup without overwriting an existing destination.
    /// The active queue is unchanged. The backup is linked into place only after its
    /// temporary file has been fully written and synced.
    pub fn backup_to(&self, backup_path: impl AsRef<Path>) -> Result<(), CrawlerQueueError> {
        let backup_path = backup_path.as_ref();
        if backup_path == self.path { return Err(CrawlerQueueError::InvalidPath); }
        validate_snapshot(&self.snapshot)?;
        let bytes = serde_json::to_vec(&self.snapshot).map_err(|_| CrawlerQueueError::Io)?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES { return Err(CrawlerQueueError::SnapshotTooLarge); }
        let parent = backup_path.parent().filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|_| CrawlerQueueError::Io)?;
        let name = backup_path.file_name().and_then(|value| value.to_str())
            .ok_or(CrawlerQueueError::InvalidPath)?;
        let mut temp_path = PathBuf::new();
        let mut temp_file = None;
        for _ in 0..32 {
            let suffix = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{name}.{}.{}.backup-tmp", std::process::id(), suffix));
            match OpenOptions::new().write(true).create_new(true).open(&candidate) {
                Ok(file) => { temp_path = candidate; temp_file = Some(file); break; }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(CrawlerQueueError::Io),
            }
        }
        let mut file = temp_file.ok_or(CrawlerQueueError::Io)?;
        if file.write_all(&bytes).and_then(|_| file.sync_all()).is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(CrawlerQueueError::Io);
        }
        drop(file);
        if fs::hard_link(&temp_path, backup_path).is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(CrawlerQueueError::Io);
        }
        if fs::remove_file(&temp_path).is_err() {
            return Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed);
        }
        #[cfg(unix)]
        if File::open(parent).and_then(|directory| directory.sync_all()).is_err() {
            return Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed);
        }
        Ok(())
    }

    /// Restore a validated backup into this queue using the normal atomic commit path.
    /// The destination queue's exclusive writer lock must already be held by this instance.
    pub fn restore_from(&mut self, backup_path: impl AsRef<Path>) -> Result<(), CrawlerQueueError> {
        let backup_path = backup_path.as_ref();
        if backup_path == self.path { return Err(CrawlerQueueError::InvalidPath); }
        let file = File::open(backup_path).map_err(|_| CrawlerQueueError::Io)?;
        let length = file.metadata().map_err(|_| CrawlerQueueError::Io)?.len();
        if length > MAX_SNAPSHOT_BYTES { return Err(CrawlerQueueError::SnapshotTooLarge); }
        let mut bytes = Vec::with_capacity(length as usize);
        file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes).map_err(|_| CrawlerQueueError::Io)?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES { return Err(CrawlerQueueError::SnapshotTooLarge); }
        let snapshot: QueueSnapshot = serde_json::from_slice(&bytes)
            .map_err(|_| CrawlerQueueError::CorruptSnapshot)?;
        validate_snapshot(&snapshot)?;
        self.commit(snapshot)
    }

    /// Apply one explicit review decision. Approval never creates assessment authorization.
    pub fn review(&mut self, sequence: u64, decision: AssetReviewDecision, reviewer: &str,
        reviewed_at_unix_ms: u64, rationale: &str) -> Result<(), CrawlerQueueError> {
        if reviewer.trim().is_empty() || reviewer.len() > MAX_REVIEWER_BYTES
            || reviewed_at_unix_ms == 0 || rationale.trim().is_empty()
            || rationale.len() > MAX_RATIONALE_BYTES {
            return Err(CrawlerQueueError::InvalidReview);
        }
        let mut next = self.snapshot.clone();
        let record = next.records.iter_mut().find(|record| record.sequence == sequence)
            .ok_or(CrawlerQueueError::NotFound)?;
        if record.review.is_some() { return Err(CrawlerQueueError::AlreadyReviewed); }
        if decision == AssetReviewDecision::Approve && !is_promotable(&record.observation) {
            return Err(CrawlerQueueError::IneligibleForPromotion);
        }
        let reviewer = reviewer.to_owned();
        let rationale = rationale.to_owned();
        record.review = Some(match decision {
            AssetReviewDecision::Approve => AssetReview::Approved { reviewer, reviewed_at_unix_ms, rationale },
            AssetReviewDecision::Reject => AssetReview::Rejected { reviewer, reviewed_at_unix_ms, rationale },
            AssetReviewDecision::Defer => AssetReview::Deferred { reviewer, reviewed_at_unix_ms, rationale },
        });
        self.commit(next)
    }

    fn commit(&mut self, next: QueueSnapshot) -> Result<(), CrawlerQueueError> {
        match persist_snapshot(&self.path, &next) {
            Ok(()) => { self.snapshot = next; Ok(()) }
            Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed) => {
                self.snapshot = next;
                Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed)
            }
            Err(error) => Err(error),
        }
    }
}

fn promoted_asset_from_record(record: &QueuedCrawlerObservation) -> Option<PromotedAsset> {
    match &record.review {
        Some(AssetReview::Approved { reviewer, reviewed_at_unix_ms, rationale }) => Some(PromotedAsset {
            queue_sequence: record.sequence,
            observation: record.observation.clone(),
            reviewer: reviewer.clone(),
            reviewed_at_unix_ms: *reviewed_at_unix_ms,
            rationale: rationale.clone(),
        }),
        _ => None,
    }
}

fn identity_key(observation: &CrawlerObservation) -> (CrawlerSource, String, String) {
    (observation.source, observation.source_instance.clone(), observation.observation_id.clone())
}

fn is_promotable(observation: &CrawlerObservation) -> bool {
    observation.source == CrawlerSource::ProductionHttp
        && matches!(observation.kind, CrawlerObservationKind::AssetCandidate
            | CrawlerObservationKind::ServiceCandidate | CrawlerObservationKind::EndpointCandidate)
}

fn validate_observation(observation: &CrawlerObservation) -> Result<(), CrawlerQueueError> {
    if observation.schema_version != crate::CRAWLER_OBSERVATION_SCHEMA_VERSION
        || observation.source_instance.is_empty() || observation.source_instance.len() > 128
        || observation.observation_id.is_empty() || observation.observation_id.len() > 256
        || observation.observed_at_unix_ms == 0 || observation.target.is_empty()
        || observation.target.len() > 2_048 || observation.summary.is_empty()
        || observation.summary.len() > 2_048
        || observation.endpoint.as_ref().is_some_and(|value| value.len() > 2_048)
        || observation.metadata.len() > 32
        || observation.metadata.iter().any(|(key, value)| key.is_empty() || key.len() > 128 || value.len() > 1_024)
        || serde_json::to_vec(observation).map_or(true, |bytes| bytes.len() > MAX_CRAWLER_OBSERVATION_BYTES) {
        return Err(CrawlerQueueError::InvalidObservation);
    }
    Ok(())
}

fn validate_snapshot(snapshot: &QueueSnapshot) -> Result<(), CrawlerQueueError> {
    if snapshot.schema_version != SNAPSHOT_SCHEMA || snapshot.records.len() > MAX_CRAWLER_OBSERVATIONS {
        return Err(CrawlerQueueError::CorruptSnapshot);
    }
    let mut identities = BTreeSet::new();
    let mut expected = 1u64;
    for record in &snapshot.records {
        validate_observation(&record.observation).map_err(|_| CrawlerQueueError::CorruptSnapshot)?;
        if record.sequence != expected || !identities.insert(identity_key(&record.observation)) {
            return Err(CrawlerQueueError::CorruptSnapshot);
        }
        if let Some(review) = &record.review {
            let (reviewer, timestamp, rationale) = match review {
                AssetReview::Pending => return Err(CrawlerQueueError::CorruptSnapshot),
                AssetReview::Approved { reviewer, reviewed_at_unix_ms, rationale }
                | AssetReview::Rejected { reviewer, reviewed_at_unix_ms, rationale }
                | AssetReview::Deferred { reviewer, reviewed_at_unix_ms, rationale } =>
                    (reviewer, reviewed_at_unix_ms, rationale),
            };
            if reviewer.trim().is_empty() || reviewer.len() > MAX_REVIEWER_BYTES || *timestamp == 0
                || rationale.trim().is_empty() || rationale.len() > MAX_RATIONALE_BYTES
                || matches!(review, AssetReview::Approved { .. }) && !is_promotable(&record.observation) {
                return Err(CrawlerQueueError::CorruptSnapshot);
            }
        }
        expected = expected.checked_add(1).ok_or(CrawlerQueueError::CorruptSnapshot)?;
    }
    if snapshot.next_sequence != expected { return Err(CrawlerQueueError::CorruptSnapshot); }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PersistFault {
    None,
    /// Simulate process loss after the temporary file is synced but before rename.
    BeforeRename,
    /// Simulate process loss after rename but before parent-directory sync.
    AfterRename,
}

fn persist_snapshot(path: &Path, snapshot: &QueueSnapshot) -> Result<(), CrawlerQueueError> {
    persist_snapshot_with_fault(path, snapshot, PersistFault::None)
}

fn persist_snapshot_with_fault(
    path: &Path,
    snapshot: &QueueSnapshot,
    fault: PersistFault,
) -> Result<(), CrawlerQueueError> {
    let bytes = serde_json::to_vec(snapshot).map_err(|_| CrawlerQueueError::Io)?;
    if bytes.len() as u64 > MAX_SNAPSHOT_BYTES { return Err(CrawlerQueueError::SnapshotTooLarge); }
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|value| value.to_str()).ok_or(CrawlerQueueError::Io)?;
    let mut temp_path = PathBuf::new();
    let mut temp_file = None;
    for _ in 0..32 {
        let suffix = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), suffix));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => { temp_path = candidate; temp_file = Some(file); break; }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(CrawlerQueueError::Io),
        }
    }
    let mut file = temp_file.ok_or(CrawlerQueueError::Io)?;
    if file.write_all(&bytes).and_then(|_| file.sync_all()).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(CrawlerQueueError::Io);
    }
    drop(file);
    if fault == PersistFault::BeforeRename {
        // Deliberately leave the synced orphan in place, as a terminated process would.
        return Err(CrawlerQueueError::Io);
    }
    if fs::rename(&temp_path, path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(CrawlerQueueError::Io);
    }
    if fault == PersistFault::AfterRename {
        return Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed);
    }
    #[cfg(unix)]
    if File::open(parent).and_then(|directory| directory.sync_all()).is_err() {
        return Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CRAWLER_OBSERVATION_SCHEMA_VERSION;
    use std::collections::BTreeMap;

    fn observation(source: CrawlerSource, kind: CrawlerObservationKind, id: &str) -> CrawlerObservation {
        CrawlerObservation { schema_version: CRAWLER_OBSERVATION_SCHEMA_VERSION, source,
            source_instance: "fixture-emitter".into(), observation_id: id.into(),
            observed_at_unix_ms: 1_800_000_000_000, kind, target: "asset:fixture-1".into(),
            endpoint: None, summary: "fixture observation".into(), metadata: BTreeMap::new() }
    }

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("stovecoil-{label}-{}-{}.json", std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)))
    }

    #[test]
    fn queue_recovers_deduplicates_and_keeps_reviews_durable() {
        let path = temp_path("queue-recovery");
        {
            let mut queue = DurableCrawlerQueue::open(&path).unwrap();
            let item = observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::AssetCandidate, "a1");
            assert_eq!(queue.enqueue(item.clone()).unwrap(), 1);
            assert_eq!(queue.enqueue(item).unwrap(), 1);
            queue.review(1, AssetReviewDecision::Approve, "operator-1", 1_800_000_000_100,
                "Verified ownership and inventory relevance").unwrap();
            assert_eq!(queue.promoted_assets().len(), 1);
        }
        {
            let queue = DurableCrawlerQueue::open(&path).unwrap();
            assert_eq!(queue.records().len(), 1);
            assert_eq!(queue.promoted_assets().len(), 1);
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn backup_restore_preserves_sequences_provenance_and_reviews() {
        let source = temp_path("backup-source");
        let backup = temp_path("backup-copy");
        let restored = temp_path("backup-restored");
        {
            let mut queue = DurableCrawlerQueue::open(&source).unwrap();
            queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::AssetCandidate, "backup-a1")).unwrap();
            queue.review(1, AssetReviewDecision::Approve, "operator-backup", 1_800_000_000_100,
                "verified before backup").unwrap();
            queue.enqueue(observation(CrawlerSource::Chaos, CrawlerObservationKind::SyntheticScenario, "backup-c1")).unwrap();
            queue.backup_to(&backup).unwrap();
            assert_eq!(queue.records().len(), 2);
        }
        {
            let mut queue = DurableCrawlerQueue::open(&restored).unwrap();
            queue.restore_from(&backup).unwrap();
            let records = queue.records();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].sequence, 1);
            assert_eq!(records[0].observation.source_instance, "fixture-emitter");
            assert!(matches!(records[0].review, Some(AssetReview::Approved { .. })));
            assert_eq!(records[1].sequence, 2);
            assert_eq!(queue.promoted_assets().len(), 1);
            assert_eq!(queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::AssetCandidate, "backup-a1")).unwrap(), 1);
        }
        let _ = fs::remove_file(&source);
        let _ = fs::remove_file(format!("{}.lock", source.display()));
        let _ = fs::remove_file(&backup);
        let _ = fs::remove_file(&restored);
        let _ = fs::remove_file(format!("{}.lock", restored.display()));
    }

    #[test]
    fn backup_refuses_to_overwrite_and_restore_rejects_corruption() {
        let source = temp_path("backup-guard-source");
        let backup = temp_path("backup-guard-copy");
        let restored = temp_path("backup-guard-restored");
        let mut queue = DurableCrawlerQueue::open(&source).unwrap();
        queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::EndpointCandidate, "guard-1")).unwrap();
        queue.backup_to(&backup).unwrap();
        assert_eq!(queue.backup_to(&backup), Err(CrawlerQueueError::Io));
        fs::write(&backup, b"not a queue snapshot").unwrap();
        let mut destination = DurableCrawlerQueue::open(&restored).unwrap();
        assert_eq!(destination.restore_from(&backup), Err(CrawlerQueueError::CorruptSnapshot));
        assert!(destination.records().is_empty());
        drop(destination);
        drop(queue);
        let _ = fs::remove_file(&source);
        let _ = fs::remove_file(format!("{}.lock", source.display()));
        let _ = fs::remove_file(&backup);
        let _ = fs::remove_file(&restored);
        let _ = fs::remove_file(format!("{}.lock", restored.display()));
    }

    #[test]
    fn crash_before_rename_keeps_previous_snapshot_and_ignores_orphan_temp() {
        let path = temp_path("crash-before-rename");
        {
            let mut queue = DurableCrawlerQueue::open(&path).unwrap();
            queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::AssetCandidate, "before-1")).unwrap();
            let mut next = queue.snapshot.clone();
            next.records.push(QueuedCrawlerObservation { sequence: 2,
                observation: observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::EndpointCandidate, "before-2"),
                review: None });
            next.next_sequence = 3;
            assert_eq!(persist_snapshot_with_fault(&path, &next, PersistFault::BeforeRename), Err(CrawlerQueueError::Io));
            assert_eq!(queue.records().len(), 1);
        }
        {
            let queue = DurableCrawlerQueue::open(&path).unwrap();
            assert_eq!(queue.records().len(), 1);
            assert_eq!(queue.records()[0].observation.observation_id, "before-1");
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let prefix = format!(".{}.", path.file_name().unwrap().to_string_lossy());
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&prefix) { let _ = fs::remove_file(entry.path()); }
            }
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn crash_after_rename_reports_uncertain_commit_and_recovers_new_snapshot() {
        let path = temp_path("crash-after-rename");
        {
            let mut queue = DurableCrawlerQueue::open(&path).unwrap();
            queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::AssetCandidate, "after-1")).unwrap();
            let mut next = queue.snapshot.clone();
            next.records.push(QueuedCrawlerObservation { sequence: 2,
                observation: observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::EndpointCandidate, "after-2"),
                review: None });
            next.next_sequence = 3;
            assert_eq!(persist_snapshot_with_fault(&path, &next, PersistFault::AfterRename),
                Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed));
        }
        {
            let queue = DurableCrawlerQueue::open(&path).unwrap();
            assert_eq!(queue.records().len(), 2);
            assert_eq!(queue.records()[1].observation.observation_id, "after-2");
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn chaos_and_numa_records_cannot_be_promoted() {
        let path = temp_path("queue-source-boundary");
        let mut queue = DurableCrawlerQueue::open(&path).unwrap();
        assert_eq!(queue.enqueue(observation(CrawlerSource::Chaos, CrawlerObservationKind::SyntheticScenario, "c1")).unwrap(), 1);
        assert_eq!(queue.enqueue(observation(CrawlerSource::NumaAware, CrawlerObservationKind::PlacementTelemetry, "n1")).unwrap(), 2);
        assert_eq!(queue.review(1, AssetReviewDecision::Approve, "operator", 1, "not eligible"),
            Err(CrawlerQueueError::IneligibleForPromotion));
        assert_eq!(queue.review(2, AssetReviewDecision::Approve, "operator", 1, "not eligible"),
            Err(CrawlerQueueError::IneligibleForPromotion));
        drop(queue);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn review_is_one_way_and_rejects_invalid_metadata() {
        let path = temp_path("queue-review");
        let mut queue = DurableCrawlerQueue::open(&path).unwrap();
        queue.enqueue(observation(CrawlerSource::ProductionHttp, CrawlerObservationKind::ServiceCandidate, "s1")).unwrap();
        assert_eq!(queue.review(1, AssetReviewDecision::Approve, "", 1, "reason"),
            Err(CrawlerQueueError::InvalidReview));
        queue.review(1, AssetReviewDecision::Defer, "operator", 1, "needs corroboration").unwrap();
        assert_eq!(queue.review(1, AssetReviewDecision::Approve, "operator", 2, "approved"),
            Err(CrawlerQueueError::AlreadyReviewed));
        drop(queue);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }
}
