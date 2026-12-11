//! Persistence-neutral reconciliation for full Cyber Centre feed snapshots.
use crate::CyberCentreAdvisory;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Validators and timestamp from the last successfully processed feed response.
///
/// Applications may persist this value and send the validators on the next
/// request. This type does not perform network requests or persistence itself.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeedSyncCheckpoint {
    /// HTTP ETag, when supplied by the feed server.
    pub etag: Option<String>,
    /// HTTP Last-Modified value, when supplied by the feed server.
    pub last_modified: Option<String>,
    /// Caller-supplied timestamp for the successful fetch, preferably RFC 3339.
    pub fetched_at: String,
}

/// Reconciliation counters for one complete feed snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdvisorySyncSummary {
    /// Previously unseen advisory identities.
    pub inserted: usize,
    /// Existing identities whose normalized content changed.
    pub updated: usize,
    /// Existing identities with identical normalized content.
    pub unchanged: usize,
    /// Identical duplicate identities within the incoming snapshot.
    pub duplicate_entries: usize,
    /// Existing advisories omitted by this snapshot and deliberately retained.
    pub retained_missing: usize,
}

/// A serializable, in-memory index that callers can persist between sync runs.
///
/// Missing entries are never deleted: public feeds may be truncated or retain
/// only a rolling window. A caller must use an explicit tombstone/deletion
/// contract before removing previously observed advisories.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CyberCentreSyncIndex {
    entries: BTreeMap<String, CyberCentreAdvisory>,
    checkpoint: Option<FeedSyncCheckpoint>,
}

impl CyberCentreSyncIndex {
    /// Create an empty advisory index.
    pub fn new() -> Self { Self::default() }

    /// Read the most recently committed checkpoint.
    pub fn checkpoint(&self) -> Option<&FeedSyncCheckpoint> { self.checkpoint.as_ref() }

    /// Iterate over advisories in deterministic identity order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &CyberCentreAdvisory)> {
        self.entries.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// Reconcile one successfully fetched full snapshot.
    ///
    /// Identity uses the feed entry ID, then advisory serial, then canonical
    /// advisory URL. Conflicting duplicate identities reject the whole update.
    /// The checkpoint is committed only after the entire snapshot is validated.
    pub fn reconcile_snapshot(
        &mut self,
        incoming: impl IntoIterator<Item = CyberCentreAdvisory>,
        checkpoint: FeedSyncCheckpoint,
    ) -> Result<AdvisorySyncSummary, AdvisorySyncError> {
        validate_checkpoint(&checkpoint)?;
        let mut normalized = BTreeMap::new();
        let mut duplicates = 0usize;

        for advisory in incoming {
            let key = advisory_identity(&advisory)?;
            if let Some(previous) = normalized.get(&key) {
                if previous == &advisory {
                    duplicates = duplicates.saturating_add(1);
                    continue;
                }
                return Err(AdvisorySyncError::ConflictingDuplicateIdentity);
            }
            normalized.insert(key, advisory);
        }

        let mut summary = AdvisorySyncSummary {
            duplicate_entries: duplicates,
            ..AdvisorySyncSummary::default()
        };
        for (key, advisory) in normalized {
            match self.entries.get(&key) {
                None => {
                    self.entries.insert(key, advisory);
                    summary.inserted += 1;
                }
                Some(existing) if existing == &advisory => {
                    summary.unchanged += 1;
                }
                Some(_) => {
                    self.entries.insert(key, advisory);
                    summary.updated += 1;
                }
            }
        }
        summary.retained_missing = self.entries.len()
            .saturating_sub(summary.inserted + summary.updated + summary.unchanged);
        self.checkpoint = Some(checkpoint);
        Ok(summary)
    }
}

fn advisory_identity(advisory: &CyberCentreAdvisory) -> Result<String, AdvisorySyncError> {
    if !advisory.entry_id.trim().is_empty() {
        return Ok(format!("entry:{}", advisory.entry_id.trim()));
    }
    if let Some(serial) = advisory.serial_number.as_deref().filter(|value| !value.trim().is_empty()) {
        return Ok(format!("serial:{}", serial.trim().to_ascii_uppercase()));
    }
    if !advisory.url.trim().is_empty() {
        return Ok(format!("url:{}", advisory.url.trim()));
    }
    Err(AdvisorySyncError::MissingStableIdentity)
}

fn validate_checkpoint(checkpoint: &FeedSyncCheckpoint) -> Result<(), AdvisorySyncError> {
    if checkpoint.fetched_at.trim().is_empty()
        || checkpoint.fetched_at.len() > 128
        || checkpoint.etag.as_ref().is_some_and(|value| value.len() > 1024)
        || checkpoint.last_modified.as_ref().is_some_and(|value| value.len() > 256)
    {
        return Err(AdvisorySyncError::InvalidCheckpoint);
    }
    Ok(())
}

/// Errors while reconciling a Cyber Centre snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdvisorySyncError {
    /// An advisory has no feed ID, serial number or URL usable as identity.
    MissingStableIdentity,
    /// The same identity appeared with conflicting content in one snapshot.
    ConflictingDuplicateIdentity,
    /// Checkpoint metadata is empty or exceeds its field bound.
    InvalidCheckpoint,
}

impl std::fmt::Display for AdvisorySyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AdvisorySyncError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CyberCentreAdvisoryType;

    fn advisory(id: &str, title: &str, updated: Option<&str>) -> CyberCentreAdvisory {
        CyberCentreAdvisory {
            entry_id: id.into(),
            serial_number: Some("AL26-030".into()),
            kind: CyberCentreAdvisoryType::Alert,
            title: title.into(),
            url: "https://www.cyber.gc.ca/en/alerts-advisories/al26-030".into(),
            published: Some("2026-12-01T00:00:00Z".into()),
            updated: updated.map(str::to_owned),
            summary: "Example advisory".into(),
            cve_ids: vec!["CVE-2026-12345".into()],
        }
    }

    fn checkpoint(at: &str) -> FeedSyncCheckpoint {
        FeedSyncCheckpoint {
            etag: Some("\"snapshot-v1\"".into()),
            last_modified: None,
            fetched_at: at.into(),
        }
    }

    #[test]
    fn inserts_then_recognizes_unchanged_entries() {
        let mut index = CyberCentreSyncIndex::new();
        let first = index.reconcile_snapshot([advisory("id-1", "Alert", None)], checkpoint("2026-12-10T00:00:00Z")).unwrap();
        assert_eq!(first.inserted, 1);
        let second = index.reconcile_snapshot([advisory("id-1", "Alert", None)], checkpoint("2026-12-11T00:00:00Z")).unwrap();
        assert_eq!(second.unchanged, 1);
        assert_eq!(index.entries().count(), 1);
    }

    #[test]
    fn updates_existing_entry_without_changing_its_identity() {
        let mut index = CyberCentreSyncIndex::new();
        index.reconcile_snapshot([advisory("id-1", "Alert", None)], checkpoint("2026-12-10T00:00:00Z")).unwrap();
        let result = index.reconcile_snapshot([advisory("id-1", "Updated alert", Some("2026-12-11T00:00:00Z"))], checkpoint("2026-12-11T00:00:00Z")).unwrap();
        assert_eq!(result.updated, 1);
        assert_eq!(index.entries().next().unwrap().1.title, "Updated alert");
    }

    #[test]
    fn omitted_entries_are_retained_not_deleted() {
        let mut index = CyberCentreSyncIndex::new();
        index.reconcile_snapshot([advisory("id-1", "One", None), advisory("id-2", "Two", None)], checkpoint("2026-12-10T00:00:00Z")).unwrap();
        let result = index.reconcile_snapshot([advisory("id-1", "One", None)], checkpoint("2026-12-11T00:00:00Z")).unwrap();
        assert_eq!(result.retained_missing, 1);
        assert_eq!(index.entries().count(), 2);
    }

    #[test]
    fn identical_duplicates_are_counted_but_conflicts_reject_snapshot() {
        let mut index = CyberCentreSyncIndex::new();
        let same = advisory("id-1", "Alert", None);
        let result = index.reconcile_snapshot([same.clone(), same], checkpoint("2026-12-10T00:00:00Z")).unwrap();
        assert_eq!(result.duplicate_entries, 1);
        let before = index.checkpoint().cloned();
        let result = index.reconcile_snapshot([advisory("id-2", "A", None), advisory("id-2", "B", None)], checkpoint("2026-12-11T00:00:00Z"));
        assert_eq!(result, Err(AdvisorySyncError::ConflictingDuplicateIdentity));
        assert_eq!(index.entries().count(), 1);
        assert_eq!(index.checkpoint(), before.as_ref());
    }

    #[test]
    fn rejects_unbounded_or_empty_checkpoint_metadata() {
        let mut index = CyberCentreSyncIndex::new();
        assert_eq!(index.reconcile_snapshot([], checkpoint("")), Err(AdvisorySyncError::InvalidCheckpoint));
    }
}
