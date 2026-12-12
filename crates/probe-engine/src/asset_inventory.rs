//! Durable operator-curated asset inventory derived only from approved crawler observations.
use crate::{CrawlerObservation, CrawlerObservationKind, CrawlerSource, DurableCrawlerQueue, PromotedAsset};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use stovecoil_core::{InventoryAsset, TargetId};

const INVENTORY_SCHEMA_VERSION: u16 = 2;
const MAX_LIFECYCLE_EVENTS: usize = 500_000;
const MAX_INVENTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INVENTORY_ASSETS: usize = 100_000;
const MAX_ASSET_ID_BYTES: usize = 256;
const MAX_REVIEWER_BYTES: usize = 128;
const MAX_RATIONALE_BYTES: usize = 2_048;
const MAX_CPE_BYTES: usize = 4_096;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Provenance retained for an operator-approved inventory asset.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssetInventoryProvenance {
    /// Original crawler observation, including source identity and descriptive metadata.
    pub observation: CrawlerObservation,
    /// Durable crawler queue sequence that was reviewed.
    pub queue_sequence: u64,
    /// Operator who approved inventory promotion.
    pub reviewer: String,
    /// Approval time in Unix milliseconds.
    pub reviewed_at_unix_ms: u64,
    /// Operator's approval rationale.
    pub rationale: String,
}

/// One durable inventory record. It is not an authorization or permission to probe.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssetInventoryRecord {
    /// Normalized software asset fields used by conservative CVE correlation.
    pub asset: InventoryAsset,
    /// Source and operator provenance for this inventory record.
    pub provenance: AssetInventoryProvenance,
}

/// An append-only operator decision affecting an inventory asset's lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssetLifecycleEvent {
    /// Monotonically increasing event sequence within this inventory.
    pub sequence: u64,
    /// Stable operator-assigned asset identifier.
    pub asset_id: String,
    /// Explicit lifecycle operation and, for changes, the complete replacement asset data.
    pub action: AssetLifecycleAction,
    /// Operator identity responsible for the decision.
    pub actor: String,
    /// Event time in Unix milliseconds.
    pub occurred_at_unix_ms: u64,
    /// Required operator rationale.
    pub rationale: String,
}

/// Supported append-only lifecycle actions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssetLifecycleAction {
    Reconfirmed,
    Changed { asset: InventoryAsset },
    Retired,
    Reactivated,
}

/// Current lifecycle status derived from the retained event history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetLifecycleStatus {
    Active,
    Retired,
}

/// Result of importing an approved crawler observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InventoryImportOutcome {
    /// A new inventory record was durably committed.
    Imported,
    /// The same source identity and identical inventory metadata already exist.
    AlreadyPresent,
}

/// Durable inventory failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssetInventoryError {
    /// Another process already holds the exclusive inventory writer lock.
    AlreadyOpen,
    /// Inventory snapshot is malformed, unsupported, or inconsistent.
    CorruptSnapshot,
    /// Inventory snapshot exceeds the 64 MiB bound.
    SnapshotTooLarge,
    /// Inventory has reached its fixed record capacity.
    CapacityExceeded,
    /// The supplied asset fields or provenance are invalid.
    InvalidRecord,
    /// The requested lifecycle transition is invalid for the current state.
    InvalidLifecycleTransition,
    /// The append-only lifecycle event ledger reached its fixed capacity.
    LifecycleCapacityExceeded,
    /// The referenced queue record has not been approved for inventory promotion.
    NotApproved,
    /// A source observation identity already exists with different inventory metadata.
    IdentityConflict,
    /// An asset ID is already assigned to a different source observation.
    AssetIdConflict,
    /// Filesystem operation failed before commit.
    Io,
    /// Rename committed but parent-directory durability could not be confirmed.
    CommittedButDurabilityUnconfirmed,
}

impl std::fmt::Display for AssetInventoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AssetInventoryError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InventorySnapshot {
    schema_version: u16,
    records: BTreeMap<String, AssetInventoryRecord>,
    #[serde(default)]
    lifecycle_events: Vec<AssetLifecycleEvent>,
}

impl Default for InventorySnapshot {
    fn default() -> Self {
        Self { schema_version: INVENTORY_SCHEMA_VERSION, records: BTreeMap::new(), lifecycle_events: Vec::new() }
    }
}

/// Local single-host asset inventory. An exclusive advisory lock is held for its lifetime.
pub struct AssetInventoryStore {
    path: PathBuf,
    _lock: File,
    snapshot: InventorySnapshot,
}

impl AssetInventoryStore {
    /// Open or create a bounded inventory snapshot and acquire its exclusive writer lock.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AssetInventoryError> {
        let path = path.as_ref().to_path_buf();
        let parent = path.parent().filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|_| AssetInventoryError::Io)?;
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let lock = OpenOptions::new().create(true).read(true).write(true)
            .truncate(false).open(lock_path).map_err(|_| AssetInventoryError::Io)?;
        lock.try_lock_exclusive().map_err(|_| AssetInventoryError::AlreadyOpen)?;

        let store = Self { path, _lock: lock, snapshot: InventorySnapshot::default() };
        let snapshot = store.load()?;
        Ok(Self { snapshot, ..store })
    }

    /// Return inventory records in stable asset-ID order, with explicit changes applied.
    pub fn records(&self) -> Vec<AssetInventoryRecord> {
        let mut latest_assets = BTreeMap::<&str, &InventoryAsset>::new();
        for event in &self.snapshot.lifecycle_events {
            if let AssetLifecycleAction::Changed { asset } = &event.action {
                latest_assets.insert(event.asset_id.as_str(), asset);
            }
        }
        self.snapshot.records.values().map(|record| {
            let mut current = record.clone();
            if let Some(asset) = latest_assets.get(record.asset.asset_id.as_str()) {
                current.asset = (*asset).clone();
            }
            current
        }).collect()
    }

    /// Derive all lifecycle states in one bounded pass over the event ledger.
    pub fn lifecycle_statuses(&self) -> BTreeMap<String, AssetLifecycleStatus> {
        let mut states: BTreeMap<String, AssetLifecycleStatus> = self.snapshot.records.values()
            .map(|record| (record.asset.asset_id.clone(), AssetLifecycleStatus::Active))
            .collect();
        for event in &self.snapshot.lifecycle_events {
            match &event.action {
                AssetLifecycleAction::Retired => { states.insert(event.asset_id.clone(), AssetLifecycleStatus::Retired); }
                AssetLifecycleAction::Reactivated => { states.insert(event.asset_id.clone(), AssetLifecycleStatus::Active); }
                _ => {}
            }
        }
        states
    }

    /// Return the complete append-only lifecycle history in commit order.
    pub fn lifecycle_events(&self) -> &[AssetLifecycleEvent] {
        &self.snapshot.lifecycle_events
    }

    /// Derive the current active/retired state from retained events.
    pub fn lifecycle_status(&self, asset_id: &str) -> Option<AssetLifecycleStatus> {
        self.snapshot.records.values().find(|record| record.asset.asset_id == asset_id)?;
        let mut status = AssetLifecycleStatus::Active;
        for event in self.snapshot.lifecycle_events.iter().filter(|event| event.asset_id == asset_id) {
            match &event.action {
                AssetLifecycleAction::Retired => status = AssetLifecycleStatus::Retired,
                AssetLifecycleAction::Reactivated => status = AssetLifecycleStatus::Active,
                _ => {}
            }
        }
        Some(status)
    }

    /// Append an explicit operator lifecycle decision. Existing history is never rewritten.
    pub fn record_lifecycle_event(
        &mut self,
        asset_id: &str,
        action: AssetLifecycleAction,
        actor: &str,
        occurred_at_unix_ms: u64,
        rationale: &str,
    ) -> Result<u64, AssetInventoryError> {
        if asset_id.trim().is_empty() || asset_id.len() > MAX_ASSET_ID_BYTES
            || asset_id.chars().any(char::is_control)
            || actor.trim().is_empty() || actor.len() > MAX_REVIEWER_BYTES
            || actor.chars().any(char::is_control)
            || rationale.trim().is_empty() || rationale.len() > MAX_RATIONALE_BYTES
            || rationale.chars().any(char::is_control) || occurred_at_unix_ms == 0
        {
            return Err(AssetInventoryError::InvalidRecord);
        }
        let current = self.records().into_iter().find(|record| record.asset.asset_id == asset_id)
            .ok_or(AssetInventoryError::InvalidRecord)?;
        let status = self.lifecycle_status(asset_id).ok_or(AssetInventoryError::InvalidRecord)?;
        match &action {
            AssetLifecycleAction::Reconfirmed if status == AssetLifecycleStatus::Active => {}
            AssetLifecycleAction::Changed { asset } if status == AssetLifecycleStatus::Active => {
                validate_lifecycle_asset(asset)?;
                if asset.asset_id != current.asset.asset_id {
                    return Err(AssetInventoryError::InvalidRecord);
                }
            }
            AssetLifecycleAction::Retired if status == AssetLifecycleStatus::Active => {}
            AssetLifecycleAction::Reactivated if status == AssetLifecycleStatus::Retired => {}
            _ => return Err(AssetInventoryError::InvalidLifecycleTransition),
        }
        if self.snapshot.lifecycle_events.len() >= MAX_LIFECYCLE_EVENTS {
            return Err(AssetInventoryError::LifecycleCapacityExceeded);
        }
        let sequence = u64::try_from(self.snapshot.lifecycle_events.len() + 1)
            .map_err(|_| AssetInventoryError::LifecycleCapacityExceeded)?;
        let event = AssetLifecycleEvent {
            sequence, asset_id: asset_id.to_owned(), action, actor: actor.to_owned(),
            occurred_at_unix_ms, rationale: rationale.to_owned(),
        };
        let mut next = self.snapshot.clone();
        next.lifecycle_events.push(event);
        self.commit(next)?;
        Ok(sequence)
    }

    /// Import an already-approved production HTTP observation.
    ///
    /// CPE and criticality are supplied by the operator; they are never inferred from
    /// crawler free text. The import is idempotent for an identical source identity.
    pub fn import_approved(
        &mut self,
        queue: &DurableCrawlerQueue,
        queue_sequence: u64,
        asset_id: &str,
        cpe23: &str,
        criticality: u8,
    ) -> Result<InventoryImportOutcome, AssetInventoryError> {
        let promoted = queue.promoted_asset(queue_sequence)
            .ok_or(AssetInventoryError::NotApproved)?;
        self.import_promoted(&promoted, asset_id, cpe23, criticality)
    }

    fn import_promoted(
        &mut self,
        promoted: &PromotedAsset,
        asset_id: &str,
        cpe23: &str,
        criticality: u8,
    ) -> Result<InventoryImportOutcome, AssetInventoryError> {
        validate_promoted(promoted)?;
        if asset_id.trim().is_empty() || asset_id.len() > MAX_ASSET_ID_BYTES
            || asset_id.chars().any(char::is_control)
            || criticality > 100 || !valid_cpe23(cpe23)
        {
            return Err(AssetInventoryError::InvalidRecord);
        }
        TargetId::new(promoted.observation.target.clone())
            .map_err(|_| AssetInventoryError::InvalidRecord)?;

        let asset = InventoryAsset {
            asset_id: asset_id.to_owned(),
            target_id: promoted.observation.target.clone(),
            cpe23: cpe23.to_owned(),
            criticality,
        };
        let record = AssetInventoryRecord {
            asset,
            provenance: AssetInventoryProvenance {
                observation: promoted.observation.clone(),
                queue_sequence: promoted.queue_sequence,
                reviewer: promoted.reviewer.clone(),
                reviewed_at_unix_ms: promoted.reviewed_at_unix_ms,
                rationale: promoted.rationale.clone(),
            },
        };
        let key = identity_key(&record.provenance.observation);
        if let Some(existing) = self.snapshot.records.get(&key) {
            return if existing == &record {
                Ok(InventoryImportOutcome::AlreadyPresent)
            } else {
                Err(AssetInventoryError::IdentityConflict)
            };
        }
        if self.snapshot.records.values().any(|existing| existing.asset.asset_id == asset_id) {
            return Err(AssetInventoryError::AssetIdConflict);
        }
        if self.snapshot.records.len() >= MAX_INVENTORY_ASSETS {
            return Err(AssetInventoryError::CapacityExceeded);
        }

        let mut next = self.snapshot.clone();
        next.records.insert(key, record);
        self.commit(next)?;
        Ok(InventoryImportOutcome::Imported)
    }

    fn load(&self) -> Result<InventorySnapshot, AssetInventoryError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(InventorySnapshot::default());
            }
            Err(_) => return Err(AssetInventoryError::Io),
        };
        let length = file.metadata().map_err(|_| AssetInventoryError::Io)?.len();
        if length > MAX_INVENTORY_BYTES { return Err(AssetInventoryError::SnapshotTooLarge); }
        let mut bytes = Vec::with_capacity(length as usize);
        file.take(MAX_INVENTORY_BYTES + 1).read_to_end(&mut bytes)
            .map_err(|_| AssetInventoryError::Io)?;
        if bytes.len() as u64 > MAX_INVENTORY_BYTES {
            return Err(AssetInventoryError::SnapshotTooLarge);
        }
        let mut snapshot: InventorySnapshot = serde_json::from_slice(&bytes)
            .map_err(|_| AssetInventoryError::CorruptSnapshot)?;
        if snapshot.schema_version == 1 { snapshot.schema_version = INVENTORY_SCHEMA_VERSION; }
        validate_snapshot(&snapshot)?;
        Ok(snapshot)
    }

    fn commit(&mut self, next: InventorySnapshot) -> Result<(), AssetInventoryError> {
        validate_snapshot(&next)?;
        let bytes = serde_json::to_vec(&next).map_err(|_| AssetInventoryError::Io)?;
        if bytes.len() as u64 > MAX_INVENTORY_BYTES {
            return Err(AssetInventoryError::SnapshotTooLarge);
        }
        let parent = self.path.parent().filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = self.path.file_name().and_then(|value| value.to_str())
            .ok_or(AssetInventoryError::Io)?;
        let mut staged_path = None;
        let mut staged_file = None;
        for _ in 0..32 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{name}.{}.{}.inventory-tmp", std::process::id(), sequence));
            match OpenOptions::new().write(true).create_new(true).open(&candidate) {
                Ok(file) => { staged_path = Some(candidate); staged_file = Some(file); break; }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(AssetInventoryError::Io),
            }
        }
        let path = staged_path.ok_or(AssetInventoryError::Io)?;
        let mut file = staged_file.ok_or(AssetInventoryError::Io)?;
        if file.write_all(&bytes).and_then(|_| file.sync_all()).is_err() {
            let _ = fs::remove_file(&path);
            return Err(AssetInventoryError::Io);
        }
        drop(file);
        if fs::rename(&path, &self.path).is_err() {
            let _ = fs::remove_file(&path);
            return Err(AssetInventoryError::Io);
        }
        self.snapshot = next;
        #[cfg(unix)]
        if File::open(parent).and_then(|directory| directory.sync_all()).is_err() {
            return Err(AssetInventoryError::CommittedButDurabilityUnconfirmed);
        }
        Ok(())
    }
}

fn validate_promoted(promoted: &PromotedAsset) -> Result<(), AssetInventoryError> {
    let observation = &promoted.observation;
    if observation.schema_version != crate::CRAWLER_OBSERVATION_SCHEMA_VERSION
        || observation.source != CrawlerSource::ProductionHttp
        || !matches!(observation.kind,
            CrawlerObservationKind::AssetCandidate
            | CrawlerObservationKind::ServiceCandidate
            | CrawlerObservationKind::EndpointCandidate)
        || promoted.queue_sequence == 0
        || promoted.reviewer.trim().is_empty()
        || promoted.reviewer.len() > MAX_REVIEWER_BYTES
        || promoted.reviewed_at_unix_ms == 0
        || promoted.rationale.trim().is_empty()
        || promoted.rationale.len() > MAX_RATIONALE_BYTES
        || observation.source_instance.trim().is_empty()
        || observation.source_instance.len() > 128
        || observation.observation_id.trim().is_empty()
        || observation.observation_id.len() > 256
        || observation.target.trim().is_empty()
        || observation.target.len() > 2_048
        || observation.target.chars().any(char::is_control)
        || observation.observed_at_unix_ms == 0
        || observation.summary.trim().is_empty()
        || observation.summary.len() > 2_048
        || observation.metadata.len() > 32
        || observation.metadata.iter().any(|(key, value)| key.trim().is_empty()
            || key.len() > 128 || value.len() > 1_024
            || key.chars().any(char::is_control) || value.chars().any(char::is_control))
        || observation.endpoint.as_ref().is_some_and(|endpoint|
            endpoint.is_empty() || endpoint.len() > 2_048 || endpoint.chars().any(char::is_control))
    {
        return Err(AssetInventoryError::InvalidRecord);
    }
    Ok(())
}

fn valid_cpe23(value: &str) -> bool {
    if value.len() > MAX_CPE_BYTES || !value.starts_with("cpe:2.3:") {
        return false;
    }
    let mut separators = 0usize;
    let mut escaped = false;
    let mut component_has_content = false;
    for ch in value.chars() {
        if escaped {
            escaped = false;
            component_has_content = true;
        } else if ch == '\\' {
            escaped = true;
            component_has_content = true;
        } else if ch == ':' {
            if !component_has_content { return false; }
            separators += 1;
            component_has_content = false;
        } else if ch.is_control() || ch.is_whitespace() {
            return false;
        } else {
            component_has_content = true;
        }
    }
    !escaped && component_has_content && separators == 12
}

fn identity_key(observation: &CrawlerObservation) -> String {
    format!("production_http:{}:{}{}:{}",
        observation.source_instance.len(), observation.source_instance,
        observation.observation_id.len(), observation.observation_id)
}

fn validate_snapshot(snapshot: &InventorySnapshot) -> Result<(), AssetInventoryError> {
    if snapshot.schema_version != INVENTORY_SCHEMA_VERSION
        || snapshot.records.len() > MAX_INVENTORY_ASSETS
        || snapshot.lifecycle_events.len() > MAX_LIFECYCLE_EVENTS
    {
        return Err(AssetInventoryError::CorruptSnapshot);
    }
    let mut asset_ids = BTreeSet::new();
    for (key, record) in &snapshot.records {
        validate_record(record)?;
        if key != &identity_key(&record.provenance.observation)
            || !asset_ids.insert(record.asset.asset_id.as_str())
        {
            return Err(AssetInventoryError::CorruptSnapshot);
        }
    }
    let mut expected_sequence = 1u64;
    let mut states = BTreeMap::<String, AssetLifecycleStatus>::new();
    for event in &snapshot.lifecycle_events {
        if event.sequence != expected_sequence
            || !snapshot.records.values().any(|record| record.asset.asset_id == event.asset_id)
            || event.actor.trim().is_empty() || event.actor.len() > MAX_REVIEWER_BYTES
            || event.rationale.trim().is_empty() || event.rationale.len() > MAX_RATIONALE_BYTES
            || event.actor.chars().any(char::is_control) || event.rationale.chars().any(char::is_control)
            || event.occurred_at_unix_ms == 0
        {
            return Err(AssetInventoryError::CorruptSnapshot);
        }
        let state = states.entry(event.asset_id.clone()).or_insert(AssetLifecycleStatus::Active);
        match &event.action {
            AssetLifecycleAction::Reconfirmed if *state == AssetLifecycleStatus::Active => {}
            AssetLifecycleAction::Changed { asset } if *state == AssetLifecycleStatus::Active => {
                validate_lifecycle_asset(asset)?;
                if asset.asset_id != event.asset_id { return Err(AssetInventoryError::CorruptSnapshot); }
            }
            AssetLifecycleAction::Retired if *state == AssetLifecycleStatus::Active => *state = AssetLifecycleStatus::Retired,
            AssetLifecycleAction::Reactivated if *state == AssetLifecycleStatus::Retired => *state = AssetLifecycleStatus::Active,
            _ => return Err(AssetInventoryError::CorruptSnapshot),
        }
        expected_sequence += 1;
    }
    Ok(())
}

fn validate_lifecycle_asset(asset: &InventoryAsset) -> Result<(), AssetInventoryError> {
    if asset.asset_id.trim().is_empty() || asset.asset_id.len() > MAX_ASSET_ID_BYTES
        || asset.asset_id.chars().any(char::is_control)
        || asset.criticality > 100 || !valid_cpe23(&asset.cpe23)
    {
        return Err(AssetInventoryError::InvalidRecord);
    }
    TargetId::new(asset.target_id.clone()).map_err(|_| AssetInventoryError::InvalidRecord)?;
    Ok(())
}

fn validate_record(record: &AssetInventoryRecord) -> Result<(), AssetInventoryError> {
    validate_promoted(&PromotedAsset {
        queue_sequence: record.provenance.queue_sequence,
        observation: record.provenance.observation.clone(),
        reviewer: record.provenance.reviewer.clone(),
        reviewed_at_unix_ms: record.provenance.reviewed_at_unix_ms,
        rationale: record.provenance.rationale.clone(),
    })?;
    if record.asset.asset_id.trim().is_empty()
        || record.asset.asset_id.len() > MAX_ASSET_ID_BYTES
        || record.asset.asset_id.chars().any(char::is_control)
        || record.asset.target_id != record.provenance.observation.target
        || record.asset.criticality > 100
        || !valid_cpe23(&record.asset.cpe23)
    {
        return Err(AssetInventoryError::InvalidRecord);
    }
    TargetId::new(record.asset.target_id.clone())
        .map_err(|_| AssetInventoryError::InvalidRecord)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CRAWLER_OBSERVATION_SCHEMA_VERSION;
    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("stovecoil-inventory-{label}-{}-{}.json",
            std::process::id(), TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)))
    }

    fn promoted() -> PromotedAsset {
        PromotedAsset {
            queue_sequence: 7,
            observation: CrawlerObservation {
                schema_version: CRAWLER_OBSERVATION_SCHEMA_VERSION,
                source: CrawlerSource::ProductionHttp,
                source_instance: "http-worker-1".into(),
                observation_id: "obs-7".into(),
                observed_at_unix_ms: 1_800_000_000_000,
                kind: CrawlerObservationKind::AssetCandidate,
                target: "asset:example".into(),
                endpoint: None,
                summary: "approved production asset".into(),
                metadata: BTreeMap::new(),
            },
            reviewer: "operator-1".into(),
            reviewed_at_unix_ms: 1_800_000_000_100,
            rationale: "Confirmed against approved inventory source".into(),
        }
    }

    #[test]
    fn public_import_requires_a_durable_operator_approval() {
        let queue_path = path("approval-queue");
        let inventory_path = path("approval-inventory");
        let mut queue = DurableCrawlerQueue::open(&queue_path).unwrap();
        let observation = CrawlerObservation {
            schema_version: CRAWLER_OBSERVATION_SCHEMA_VERSION,
            source: CrawlerSource::ProductionHttp,
            source_instance: "http-worker-approval".into(),
            observation_id: "obs-pending".into(),
            observed_at_unix_ms: 1_800_000_000_000,
            kind: CrawlerObservationKind::AssetCandidate,
            target: "asset:pending".into(),
            endpoint: None,
            summary: "candidate awaiting review".into(),
            metadata: BTreeMap::new(),
        };
        queue.enqueue(observation).unwrap();
        let mut inventory = AssetInventoryStore::open(&inventory_path).unwrap();
        let cpe = "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*";
        assert_eq!(inventory.import_approved(&queue, 1, "asset-pending", cpe, 50),
            Err(AssetInventoryError::NotApproved));
        queue.review(1, crate::AssetReviewDecision::Approve, "operator-1",
            1_800_000_000_100, "verified for inventory").unwrap();
        assert_eq!(inventory.import_approved(&queue, 1, "asset-pending", cpe, 50),
            Ok(InventoryImportOutcome::Imported));
        drop(inventory);
        drop(queue);
        let _ = fs::remove_file(&queue_path);
        let _ = fs::remove_file(format!("{}.lock", queue_path.display()));
        let _ = fs::remove_file(&inventory_path);
        let _ = fs::remove_file(format!("{}.lock", inventory_path.display()));
    }

    #[test]
    fn imports_only_reviewed_production_assets_and_recovers_provenance() {
        let path = path("recovery");
        {
            let mut store = AssetInventoryStore::open(&path).unwrap();
            assert_eq!(store.import_promoted(&promoted(), "asset-7",
                "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", 80),
                Ok(InventoryImportOutcome::Imported));
            assert_eq!(store.records().len(), 1);
            assert_eq!(store.records()[0].provenance.reviewer, "operator-1");
        }
        {
            let store = AssetInventoryStore::open(&path).unwrap();
            let records = store.records();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].asset.asset_id, "asset-7");
            assert_eq!(records[0].provenance.observation.source, CrawlerSource::ProductionHttp);
            assert_eq!(records[0].provenance.queue_sequence, 7);
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn duplicate_import_is_idempotent_but_conflicting_metadata_is_rejected() {
        let path = path("duplicate");
        let mut store = AssetInventoryStore::open(&path).unwrap();
        let approved = promoted();
        let cpe = "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*";
        assert_eq!(store.import_promoted(&approved, "asset-7", cpe, 80),
            Ok(InventoryImportOutcome::Imported));
        assert_eq!(store.import_promoted(&approved, "asset-7", cpe, 80),
            Ok(InventoryImportOutcome::AlreadyPresent));
        assert_eq!(store.import_promoted(&approved, "asset-7", cpe, 90),
            Err(AssetInventoryError::IdentityConflict));
        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn rejects_invalid_cpe_and_duplicate_asset_id() {
        let path = path("validation");
        let mut store = AssetInventoryStore::open(&path).unwrap();
        let approved = promoted();
        assert_eq!(store.import_promoted(&approved, "asset-7", "not-a-cpe", 80),
            Err(AssetInventoryError::InvalidRecord));
        assert_eq!(store.import_promoted(&approved, "asset-7", "cpe:2.3:a::product:1.2.3:*:*:*:*:*:*:*", 80),
            Err(AssetInventoryError::InvalidRecord));
        assert!(valid_cpe23("cpe:2.3:a:vendor:product\\ name:1.2.3:*:*:*:*:*:*:*"));
        assert_eq!(store.import_promoted(&approved, "asset-7",
            "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", 80),
            Ok(InventoryImportOutcome::Imported));
        let mut other = promoted();
        other.observation.observation_id = "obs-8".into();
        other.queue_sequence = 8;
        assert_eq!(store.import_promoted(&other, "asset-7",
            "cpe:2.3:a:vendor:product:1.2.4:*:*:*:*:*:*:*", 80),
            Err(AssetInventoryError::AssetIdConflict));
        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }


    #[test]
    fn lifecycle_events_are_append_only_and_enforce_transitions() {
        let path = path("lifecycle");
        let mut store = AssetInventoryStore::open(&path).unwrap();
        store.import_promoted(&promoted(), "asset-7",
            "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", 80).unwrap();

        let updated = InventoryAsset {
            asset_id: "asset-7".into(),
            target_id: "asset:example".into(),
            cpe23: "cpe:2.3:a:vendor:product:1.2.4:*:*:*:*:*:*:*".into(),
            criticality: 90,
        };
        assert_eq!(store.record_lifecycle_event("asset-7",
            AssetLifecycleAction::Changed { asset: updated.clone() },
            "operator-2", 1_800_000_001_000, "Verified updated product version"), Ok(1));
        assert_eq!(store.records()[0].asset, updated);
        assert_eq!(store.record_lifecycle_event("asset-7", AssetLifecycleAction::Retired,
            "operator-2", 1_800_000_002_000, "Asset decommissioned"), Ok(2));
        assert_eq!(store.lifecycle_status("asset-7"), Some(AssetLifecycleStatus::Retired));
        assert_eq!(store.record_lifecycle_event("asset-7", AssetLifecycleAction::Retired,
            "operator-2", 1_800_000_003_000, "Duplicate retirement"),
            Err(AssetInventoryError::InvalidLifecycleTransition));
        assert_eq!(store.record_lifecycle_event("asset-7", AssetLifecycleAction::Reactivated,
            "operator-3", 1_800_000_004_000, "Asset returned to service"), Ok(3));
        assert_eq!(store.lifecycle_status("asset-7"), Some(AssetLifecycleStatus::Active));
        assert_eq!(store.lifecycle_events().len(), 3);
        drop(store);

        let reopened = AssetInventoryStore::open(&path).unwrap();
        assert_eq!(reopened.lifecycle_events().len(), 3);
        assert_eq!(reopened.records()[0].asset.cpe23, updated.cpe23);
        assert_eq!(reopened.lifecycle_status("asset-7"), Some(AssetLifecycleStatus::Active));
        drop(reopened);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn refuses_second_writer() {
        let path = path("lock");
        let first = AssetInventoryStore::open(&path).unwrap();
        assert!(matches!(AssetInventoryStore::open(&path), Err(AssetInventoryError::AlreadyOpen)));
        drop(first);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{}.lock", path.display()));
    }
}
