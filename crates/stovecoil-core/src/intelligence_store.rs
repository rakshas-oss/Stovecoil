//! Crash-conscious, bounded local persistence for normalized intelligence snapshots.
use crate::{valid_cve_id, CveRecord, CyberCentreSyncIndex, FeedSyncCheckpoint};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const SCHEMA_VERSION: u32 = 1;
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CVE_RECORDS: usize = 250_000;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Feed whose last successful synchronization contributes to snapshot freshness.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum IntelligenceFeed {
    /// National Vulnerability Database incremental CVE feed.
    Nvd,
    /// CISA Known Exploited Vulnerabilities catalog.
    CisaKev,
    /// Canadian Centre for Cyber Security advisories.
    CyberCentre,
}

/// Explicit freshness classification. Unknown is used until a successful sync is recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FreshnessState {
    /// Latest successful sync is within the caller's freshness policy.
    Current,
    /// A successful sync exists, but it is outside the caller's freshness policy.
    Stale,
    /// No trustworthy successful-sync time is available.
    Unknown,
}

/// Freshness metadata evaluated by the synchronizer, not inferred from feed content.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeedFreshness {
    /// Current, stale or unknown classification.
    pub state: FreshnessState,
    /// Time at which the classification was evaluated, preferably RFC 3339 UTC.
    pub evaluated_at: Option<String>,
    /// Time of the last fully committed successful synchronization.
    pub last_successful_sync: Option<String>,
}

impl Default for FeedFreshness {
    fn default() -> Self {
        Self { state: FreshnessState::Unknown, evaluated_at: None, last_successful_sync: None }
    }
}

/// NVD incremental cursor. The end bound is committed only with its reconciled records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NvdSyncCheckpoint {
    /// End timestamp of the last completely reconciled modification window.
    pub last_modified_end: String,
    /// Caller-supplied time at which that window was committed.
    pub committed_at: String,
}

/// One versioned, serializable intelligence transaction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IntelligenceSnapshot {
    /// On-disk schema version.
    pub schema_version: u32,
    /// Normalized CVE records keyed by their canonical CVE identifier.
    pub cve_records: BTreeMap<String, CveRecord>,
    /// Reconciled Cyber Centre advisory index and its feed checkpoint.
    pub cyber_centre: CyberCentreSyncIndex,
    /// Last committed CISA KEV HTTP validators and successful-fetch time.
    pub cisa_kev_checkpoint: Option<FeedSyncCheckpoint>,
    /// Last committed NVD modification-window cursor.
    pub nvd_checkpoint: Option<NvdSyncCheckpoint>,
    /// Per-source freshness, explicitly supplied by the synchronization layer.
    pub freshness: BTreeMap<IntelligenceFeed, FeedFreshness>,
}

impl Default for IntelligenceSnapshot {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            cve_records: BTreeMap::new(),
            cyber_centre: CyberCentreSyncIndex::new(),
            cisa_kev_checkpoint: None,
            nvd_checkpoint: None,
            freshness: [
                (IntelligenceFeed::Nvd, FeedFreshness::default()),
                (IntelligenceFeed::CisaKev, FeedFreshness::default()),
                (IntelligenceFeed::CyberCentre, FeedFreshness::default()),
            ].into_iter().collect(),
        }
    }
}

impl IntelligenceSnapshot {
    /// Insert or replace a normalized CVE after validating its canonical identity.
    pub fn upsert_cve(&mut self, record: CveRecord) -> Result<(), IntelligenceStoreError> {
        if !valid_cve_id(&record.id) { return Err(IntelligenceStoreError::InvalidRecord); }
        self.cve_records.insert(record.id.clone(), record);
        Ok(())
    }

    /// Set the freshness result computed by the synchronizer's age policy.
    pub fn set_freshness(&mut self, feed: IntelligenceFeed, freshness: FeedFreshness) -> Result<(), IntelligenceStoreError> {
        if freshness.evaluated_at.as_ref().is_some_and(|v| v.trim().is_empty() || v.len() > 128)
            || freshness.last_successful_sync.as_ref().is_some_and(|v| v.trim().is_empty() || v.len() > 128)
            || (freshness.state == FreshnessState::Unknown && freshness.last_successful_sync.is_some())
            || (freshness.state != FreshnessState::Unknown && freshness.last_successful_sync.is_none()) {
            return Err(IntelligenceStoreError::InvalidFreshness);
        }
        self.freshness.insert(feed, freshness);
        Ok(())
    }

    fn validate(&self) -> Result<(), IntelligenceStoreError> {
        if self.schema_version != SCHEMA_VERSION || self.cve_records.len() > MAX_CVE_RECORDS {
            return Err(IntelligenceStoreError::InvalidSnapshot);
        }
        for (key, record) in &self.cve_records {
            if key != &record.id || !valid_cve_id(key) { return Err(IntelligenceStoreError::InvalidRecord); }
        }
        if self.freshness.len() > 3 { return Err(IntelligenceStoreError::InvalidFreshness); }
        for freshness in self.freshness.values() {
            if freshness.evaluated_at.as_ref().is_some_and(|v| v.trim().is_empty() || v.len() > 128)
                || freshness.last_successful_sync.as_ref().is_some_and(|v| v.trim().is_empty() || v.len() > 128)
                || (freshness.state == FreshnessState::Unknown && freshness.last_successful_sync.is_some())
                || (freshness.state != FreshnessState::Unknown && freshness.last_successful_sync.is_none()) {
                return Err(IntelligenceStoreError::InvalidFreshness);
            }
        }
        if let Some(checkpoint) = &self.nvd_checkpoint {
            if checkpoint.last_modified_end.trim().is_empty() || checkpoint.last_modified_end.len() > 64
                || checkpoint.committed_at.trim().is_empty() || checkpoint.committed_at.len() > 128 {
                return Err(IntelligenceStoreError::InvalidCheckpoint);
            }
        }
        if let Some(checkpoint) = &self.cisa_kev_checkpoint {
            if checkpoint.fetched_at.trim().is_empty() || checkpoint.fetched_at.len() > 128
                || checkpoint.etag.as_ref().is_some_and(|v| v.len() > 1024)
                || checkpoint.last_modified.as_ref().is_some_and(|v| v.len() > 256) {
                return Err(IntelligenceStoreError::InvalidCheckpoint);
            }
        }
        Ok(())
    }
}

/// Bounded local snapshot store using write-sync-rename commits.
pub struct IntelligenceStore {
    path: PathBuf,
    // The operating system releases this advisory lock when the process exits.
    _lock_file: File,
}

impl IntelligenceStore {
    /// Open an existing store, or create an in-memory empty snapshot at a new path.
    pub fn open(path: impl Into<PathBuf>) -> Result<(Self, IntelligenceSnapshot), IntelligenceStoreError> {
        let path = path.into();
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
        let file_name = path.file_name().ok_or(IntelligenceStoreError::InvalidPath)?.to_string_lossy();
        let lock_path = parent.join(format!("{file_name}.lock"));
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
        lock_file.try_lock_exclusive().map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                IntelligenceStoreError::StoreLocked
            } else {
                IntelligenceStoreError::Io(error.to_string())
            }
        })?;
        let store = Self { path, _lock_file: lock_file };
        let snapshot = store.load()?;
        Ok((store, snapshot))
    }

    /// Load and validate the committed snapshot. A missing file means an empty store.
    pub fn load(&self) -> Result<IntelligenceSnapshot, IntelligenceStoreError> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(IntelligenceSnapshot::default()),
            Err(error) => return Err(IntelligenceStoreError::Io(error.to_string())),
        };
        let length = file.metadata().map_err(|e| IntelligenceStoreError::Io(e.to_string()))?.len();
        if length > MAX_SNAPSHOT_BYTES { return Err(IntelligenceStoreError::SnapshotTooLarge); }
        let mut bytes = Vec::with_capacity(length as usize);
        file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes).map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES { return Err(IntelligenceStoreError::SnapshotTooLarge); }
        let snapshot: IntelligenceSnapshot = serde_json::from_slice(&bytes).map_err(|_| IntelligenceStoreError::CorruptSnapshot)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Create a validated, bounded backup without overwriting an existing destination.
    ///
    /// The backup is written and synced before success is reported. An interrupted write may
    /// leave an incomplete destination; such a file is rejected by restore and must be removed
    /// by the operator. The committed store is never modified by this operation.
    pub fn backup_to(&self, backup_path: impl AsRef<Path>) -> Result<(), IntelligenceStoreError> {
        let backup_path = backup_path.as_ref();
        if backup_path == self.path {
            return Err(IntelligenceStoreError::InvalidPath);
        }
        let snapshot = self.load()?;
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| IntelligenceStoreError::Serialization)?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(IntelligenceStoreError::SnapshotTooLarge);
        }
        let parent = backup_path.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
        let name = backup_path.file_name().ok_or(IntelligenceStoreError::InvalidPath)?.to_string_lossy();
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".{name}.backup-tmp-{}-{sequence}", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)
                .map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
            file.write_all(&bytes).and_then(|()| file.sync_all())
                .map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
            drop(file);
            // A hard link publishes the fully synced file atomically and fails if the
            // destination already exists; unlike writing the destination directly,
            // readers can never observe a partially written backup.
            fs::hard_link(&temp, backup_path)
                .map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
            fs::remove_file(&temp).map_err(|error| {
                IntelligenceStoreError::BackupPublishedButDurabilityUnconfirmed(error.to_string())
            })?;
            #[cfg(unix)]
            File::open(parent).and_then(|directory| directory.sync_all()).map_err(|error| {
                IntelligenceStoreError::BackupPublishedButDurabilityUnconfirmed(error.to_string())
            })?;
            Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(&temp); }
        result
    }

    /// Validate a bounded backup and restore it through the normal atomic commit path.
    pub fn restore_from(&self, backup_path: impl AsRef<Path>) -> Result<(), IntelligenceStoreError> {
        let mut file = File::open(backup_path)
            .map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
        let length = file.metadata().map_err(|error| IntelligenceStoreError::Io(error.to_string()))?.len();
        if length > MAX_SNAPSHOT_BYTES {
            return Err(IntelligenceStoreError::SnapshotTooLarge);
        }
        let mut bytes = Vec::with_capacity(length as usize);
        file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes)
            .map_err(|error| IntelligenceStoreError::Io(error.to_string()))?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(IntelligenceStoreError::SnapshotTooLarge);
        }
        let snapshot: IntelligenceSnapshot = serde_json::from_slice(&bytes)
            .map_err(|_| IntelligenceStoreError::CorruptSnapshot)?;
        snapshot.validate()?;
        self.commit(&snapshot)
    }

    /// Atomically replace the committed snapshot after validating and syncing a bounded temp file.
    pub fn commit(&self, snapshot: &IntelligenceSnapshot) -> Result<(), IntelligenceStoreError> {
        self.commit_with_hooks(snapshot, || Ok(()), || Ok(()))
    }

    // Private hooks let tests exercise both sides of the atomic rename boundary.
    // Production callers always use no-op hooks.
    fn commit_with_hooks<F, G>(
        &self,
        snapshot: &IntelligenceSnapshot,
        before_rename: F,
        after_rename: G,
    ) -> Result<(), IntelligenceStoreError>
    where
        F: FnOnce() -> std::io::Result<()>,
        G: FnOnce() -> std::io::Result<()>,
    {
        snapshot.validate()?;
        let bytes = serde_json::to_vec(snapshot).map_err(|_| IntelligenceStoreError::Serialization)?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES { return Err(IntelligenceStoreError::SnapshotTooLarge); }
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let file_name = self.path.file_name().ok_or(IntelligenceStoreError::InvalidPath)?.to_string_lossy();
        let temp = parent.join(format!(".{file_name}.tmp-{}-{sequence}", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)
                .map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
            file.write_all(&bytes).map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
            drop(file);
            before_rename().map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
            fs::rename(&temp, &self.path).map_err(|e| IntelligenceStoreError::Io(e.to_string()))?;
            after_rename().map_err(|e| {
                IntelligenceStoreError::CommittedButDurabilityUnconfirmed(e.to_string())
            })?;
            #[cfg(unix)]
            File::open(parent).and_then(|directory| directory.sync_all()).map_err(|e| {
                IntelligenceStoreError::CommittedButDurabilityUnconfirmed(e.to_string())
            })?;
            Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(&temp); }
        result
    }
}

/// Failure while loading, validating or committing durable intelligence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntelligenceStoreError {
    /// Filesystem operation failed.
    Io(String),
    /// Serialized snapshot is malformed or truncated.
    CorruptSnapshot,
    /// Snapshot exceeds its hard byte ceiling.
    SnapshotTooLarge,
    /// Snapshot schema or collection bounds are invalid.
    InvalidSnapshot,
    /// A CVE record key is invalid or does not match its record identifier.
    InvalidRecord,
    /// Freshness metadata is internally inconsistent or oversized.
    InvalidFreshness,
    /// A synchronization checkpoint is malformed or oversized.
    InvalidCheckpoint,
    /// Snapshot serialization failed.
    Serialization,
    /// Store path has no file name.
    InvalidPath,
    /// Another process or open store currently owns the exclusive writer lock.
    StoreLocked,
    /// Rename committed the new snapshot, but post-rename durability could not be confirmed.
    /// Reload before deciding whether a retry is necessary.
    CommittedButDurabilityUnconfirmed(String),
    /// Backup destination was published, but cleanup or directory durability confirmation failed.
    BackupPublishedButDurabilityUnconfirmed(String),
}

impl std::fmt::Display for IntelligenceStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for IntelligenceStoreError {}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("stovecoil-intel-{}-{nonce}.json", std::process::id()))
    }

    fn sample() -> CveRecord {
        CveRecord {
            id: "CVE-2026-12345".into(), description: Some("test".into()), cvss_score: None,
            cvss_vector: None, cvss_version: None, published: None, last_modified: None,
            affected_cpe: vec![], references: vec![], in_cisa_kev: false,
            kev_required_action: None, kev_due_date: None, cyber_centre_advisories: vec![],
            sources: vec![crate::IntelligenceSource::Nvd],
        }
    }

    #[test]
    fn commits_and_reloads_a_complete_snapshot() {
        let path = path();
        let (store, mut snapshot) = IntelligenceStore::open(&path).unwrap();
        snapshot.upsert_cve(sample()).unwrap();
        snapshot.nvd_checkpoint = Some(NvdSyncCheckpoint {
            last_modified_end: "2026-12-11T00:00:00Z".into(),
            committed_at: "2026-12-11T00:01:00Z".into(),
        });
        snapshot.set_freshness(IntelligenceFeed::Nvd, FeedFreshness {
            state: FreshnessState::Current,
            evaluated_at: Some("2026-12-11T00:01:00Z".into()),
            last_successful_sync: Some("2026-12-11T00:01:00Z".into()),
        }).unwrap();
        store.commit(&snapshot).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded, snapshot);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn failed_pre_rename_commit_preserves_last_committed_snapshot() {
        let path = path();
        let (store, mut original) = IntelligenceStore::open(&path).unwrap();
        original.upsert_cve(sample()).unwrap();
        store.commit(&original).unwrap();

        let mut replacement = original.clone();
        replacement.cve_records.clear();
        replacement.nvd_checkpoint = Some(NvdSyncCheckpoint {
            last_modified_end: "2026-12-12T00:00:00Z".into(),
            committed_at: "2026-12-12T00:01:00Z".into(),
        });

        let result = store.commit_with_hooks(&replacement, || {
            Err(std::io::Error::other("injected pre-rename failure"))
        }, || Ok(()));
        assert!(matches!(result, Err(IntelligenceStoreError::Io(_))));
        assert_eq!(store.load().unwrap(), original);

        let file_name = path.file_name().unwrap().to_string_lossy();
        let temp_prefix = format!(".{file_name}.tmp-");
        let leftovers = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&temp_prefix))
            .count();
        assert_eq!(leftovers, 0, "failed commit should clean up its temporary file");

        drop(store);
        let _ = fs::remove_file(&path);
        let lock_path = path.with_file_name(format!("{file_name}.lock"));
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn post_rename_failure_reports_commit_with_uncertain_durability() {
        let path = path();
        let (store, mut original) = IntelligenceStore::open(&path).unwrap();
        original.upsert_cve(sample()).unwrap();
        store.commit(&original).unwrap();

        let mut replacement = original.clone();
        replacement.cve_records.clear();
        replacement.nvd_checkpoint = Some(NvdSyncCheckpoint {
            last_modified_end: "2026-12-13T00:00:00Z".into(),
            committed_at: "2026-12-13T00:01:00Z".into(),
        });

        let result = store.commit_with_hooks(&replacement, || Ok(()), || {
            Err(std::io::Error::other("injected post-rename directory-sync failure"))
        });
        assert!(matches!(
            result,
            Err(IntelligenceStoreError::CommittedButDurabilityUnconfirmed(_))
        ));
        // Rename is the commit point: the replacement is visible despite uncertain durability.
        assert_eq!(store.load().unwrap(), replacement);

        drop(store);
        let _ = fs::remove_file(&path);
        let file_name = path.file_name().unwrap().to_string_lossy();
        let _ = fs::remove_file(path.with_file_name(format!("{file_name}.lock")));
    }

    #[test]
    fn backup_restore_round_trip_preserves_snapshot_and_refuses_overwrite() {
        let path = path();
        let backup = path.with_extension("backup.json");
        let (store, mut snapshot) = IntelligenceStore::open(&path).unwrap();
        snapshot.upsert_cve(sample()).unwrap();
        store.commit(&snapshot).unwrap();

        store.backup_to(&backup).unwrap();
        assert!(matches!(store.backup_to(&backup), Err(IntelligenceStoreError::Io(_))));

        let mut replacement = IntelligenceSnapshot::default();
        replacement.nvd_checkpoint = Some(NvdSyncCheckpoint {
            last_modified_end: "2026-12-14T00:00:00Z".into(),
            committed_at: "2026-12-14T00:01:00Z".into(),
        });
        store.commit(&replacement).unwrap();
        store.restore_from(&backup).unwrap();
        assert_eq!(store.load().unwrap(), snapshot);

        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);
        let file_name = path.file_name().unwrap().to_string_lossy();
        let _ = fs::remove_file(path.with_file_name(format!("{file_name}.lock")));
    }

    #[test]
    fn backup_publication_never_overwrites_and_leaves_no_staging_file() {
        let path = path();
        let backup = path.with_extension("atomic-backup.json");
        let (store, mut snapshot) = IntelligenceStore::open(&path).unwrap();
        snapshot.upsert_cve(sample()).unwrap();
        store.commit(&snapshot).unwrap();

        store.backup_to(&backup).unwrap();
        assert_eq!(store.restore_from(&backup), Ok(()));
        assert!(matches!(store.backup_to(&backup), Err(IntelligenceStoreError::Io(_))));

        let name = backup.file_name().unwrap().to_string_lossy();
        let prefix = format!(".{name}.backup-tmp-");
        let leftovers = fs::read_dir(backup.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .count();
        assert_eq!(leftovers, 0, "successful backup should remove staging file");

        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);
        let file_name = path.file_name().unwrap().to_string_lossy();
        let _ = fs::remove_file(path.with_file_name(format!("{file_name}.lock")));
    }

    #[test]
    fn invalid_backup_does_not_replace_committed_snapshot() {
        let path = path();
        let backup = path.with_extension("bad-backup.json");
        let (store, mut snapshot) = IntelligenceStore::open(&path).unwrap();
        snapshot.upsert_cve(sample()).unwrap();
        store.commit(&snapshot).unwrap();
        fs::write(&backup, b"{truncated").unwrap();

        assert_eq!(store.restore_from(&backup), Err(IntelligenceStoreError::CorruptSnapshot));
        assert_eq!(store.load().unwrap(), snapshot);

        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);
        let file_name = path.file_name().unwrap().to_string_lossy();
        let _ = fs::remove_file(path.with_file_name(format!("{file_name}.lock")));
    }

    #[test]
    fn rejects_mismatched_record_keys_before_writing() {
        let path = path();
        let (store, mut snapshot) = IntelligenceStore::open(&path).unwrap();
        snapshot.cve_records.insert("CVE-2026-99999".into(), sample());
        assert_eq!(store.commit(&snapshot), Err(IntelligenceStoreError::InvalidRecord));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn lock_probe_child_process() {
        let Ok(path) = std::env::var("STOVECOIL_INTELLIGENCE_LOCK_PROBE") else {
            return;
        };
        assert!(matches!(
            IntelligenceStore::open(PathBuf::from(path)),
            Err(IntelligenceStoreError::StoreLocked)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_second_writer_until_the_first_store_is_dropped() {
        let path = path();
        let (first, _) = IntelligenceStore::open(&path).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "intelligence_store::tests::lock_probe_child_process",
                "--nocapture",
            ])
            .env("STOVECOIL_INTELLIGENCE_LOCK_PROBE", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child lock probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        drop(first);
        let (second, _) = IntelligenceStore::open(&path).unwrap();
        drop(second);
        let _ = fs::remove_file(&path);
        let lock_path = path.with_file_name(format!(
            "{}.lock",
            path.file_name().unwrap().to_string_lossy()
        ));
        let _ = fs::remove_file(lock_path);
    }

    #[test]
    fn rejects_inconsistent_freshness() {
        let mut snapshot = IntelligenceSnapshot::default();
        assert_eq!(snapshot.set_freshness(IntelligenceFeed::Nvd, FeedFreshness {
            state: FreshnessState::Current, evaluated_at: None, last_successful_sync: None,
        }), Err(IntelligenceStoreError::InvalidFreshness));
    }
}
