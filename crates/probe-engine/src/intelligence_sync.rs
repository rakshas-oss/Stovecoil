//! Transactional reconciliation of completed feed results into durable intelligence state.
use stovecoil_core::{
    AdvisorySyncSummary, CyberCentreAdvisory, CveRecord, FeedFreshness, FeedSyncCheckpoint,
    FreshnessState, IntelligenceFeed, IntelligenceSnapshot, IntelligenceStore,
    IntelligenceStoreError, NvdSyncCheckpoint,
};
use crate::{CisaKevCatalog, CveFeedError, NvdModifiedWindow};
use std::collections::BTreeSet;

/// Counts the records changed by one committed multi-feed reconciliation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IntelligenceCommitSummary {
    /// Number of NVD records inserted or refreshed.
    pub nvd_records_upserted: usize,
    /// Number of existing CVE records enriched from the supplied KEV catalog.
    pub kev_records_enriched: usize,
    /// Cyber Centre full-snapshot reconciliation counters.
    pub cyber_centre: Option<AdvisorySyncSummary>,
}

/// One complete feed update. Omitted feeds retain their prior records and checkpoints.
#[derive(Default)]
pub struct IntelligenceFeedUpdates {
    /// Fully fetched and validated NVD modification window.
    pub nvd: Option<NvdModifiedWindow>,
    /// A changed KEV catalog and its matching response checkpoint; 304 means None.
    pub cisa_kev: Option<(CisaKevCatalog, FeedSyncCheckpoint)>,
    /// A changed Cyber Centre full snapshot and its matching response checkpoint; 304 means None.
    pub cyber_centre: Option<(Vec<CyberCentreAdvisory>, FeedSyncCheckpoint)>,
    /// Freshness evaluations for feeds that were unchanged or failed this run.
    pub freshness_updates: std::collections::BTreeMap<IntelligenceFeed, FeedFreshness>,
}

/// Errors from applying completed feed results and committing one durable snapshot.
#[derive(Debug)]
pub enum IntelligenceSyncError {
    /// No feed supplied a changed snapshot.
    NoUpdates,
    /// A normalized CVE record failed core validation.
    InvalidCveRecord,
    /// Feed timestamp or checkpoint metadata was invalid.
    InvalidCheckpoint,
    /// Cyber Centre reconciliation rejected the supplied snapshot.
    CyberCentre(String),
    /// Durable snapshot validation, serialization or filesystem commit failed.
    Store(IntelligenceStoreError),
    /// CISA catalog enrichment failed unexpectedly.
    Kev(String),
}

impl std::fmt::Display for IntelligenceSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for IntelligenceSyncError {}

/// Reconcile completed feed results and commit them as one transaction.
///
/// The input snapshot is cloned first. No durable state or checkpoint is changed if any
/// validation, reconciliation or filesystem commit fails. A 304 response is represented
/// by omitting that feed from updates; its previous records and validators remain intact.
/// This function never authorizes or launches an assessment.
pub fn reconcile_and_commit(
    store: &IntelligenceStore,
    current: &IntelligenceSnapshot,
    updates: IntelligenceFeedUpdates,
    committed_at: &str,
) -> Result<(IntelligenceSnapshot, IntelligenceCommitSummary), IntelligenceSyncError> {
    if updates.nvd.is_none() && updates.cisa_kev.is_none() && updates.cyber_centre.is_none() && updates.freshness_updates.is_empty() {
        return Err(IntelligenceSyncError::NoUpdates);
    }
    if committed_at.trim().is_empty() || committed_at.len() > 128 {
        return Err(IntelligenceSyncError::InvalidCheckpoint);
    }

    let mut candidate = current.clone();
    let mut summary = IntelligenceCommitSummary::default();

    if let Some(window) = updates.nvd {
        if window.end.trim().is_empty() || window.end.len() > 64 {
            return Err(IntelligenceSyncError::InvalidCheckpoint);
        }
        for incoming in window.records {
            if !stovecoil_core::valid_cve_id(&incoming.id) {
                return Err(IntelligenceSyncError::InvalidCveRecord);
            }
            let mut merged = incoming;
            if let Some(previous) = candidate.cve_records.get(&merged.id) {
                merged.in_cisa_kev = previous.in_cisa_kev;
                merged.kev_required_action = previous.kev_required_action.clone();
                merged.kev_due_date = previous.kev_due_date.clone();
                merged.cyber_centre_advisories = previous.cyber_centre_advisories.clone();
                for source in &previous.sources {
                    if !merged.sources.contains(source) { merged.sources.push(source.clone()); }
                }
            }
            candidate.upsert_cve(merged).map_err(|_| IntelligenceSyncError::InvalidCveRecord)?;
            summary.nvd_records_upserted += 1;
        }
        candidate.nvd_checkpoint = Some(NvdSyncCheckpoint {
            last_modified_end: window.end,
            committed_at: committed_at.to_owned(),
        });
        candidate.set_freshness(IntelligenceFeed::Nvd, FeedFreshness {
            state: FreshnessState::Current,
            evaluated_at: Some(committed_at.to_owned()),
            last_successful_sync: Some(committed_at.to_owned()),
        }).map_err(IntelligenceSyncError::Store)?;
    }

    if let Some((catalog, checkpoint)) = updates.cisa_kev {
        validate_checkpoint(&checkpoint)?;
        // Preserve the full KEV catalog, including entries not yet present in NVD.
        for id in catalog.cve_ids() {
            if !candidate.cve_records.contains_key(id) {
                candidate.upsert_cve(CveRecord {
                    id: id.to_owned(), description: None, cvss_score: None,
                    cvss_vector: None, cvss_version: None, published: None,
                    last_modified: None, affected_cpe: Vec::new(), references: Vec::new(),
                    in_cisa_kev: false, kev_required_action: None, kev_due_date: None,
                    cyber_centre_advisories: Vec::new(),
                    sources: vec![stovecoil_core::IntelligenceSource::CisaKev],
                }).map_err(|_| IntelligenceSyncError::InvalidCveRecord)?;
            }
        }
        for record in candidate.cve_records.values_mut() {
            if catalog.enrich(record).map_err(|error: CveFeedError| IntelligenceSyncError::Kev(error.to_string()))? {
                summary.kev_records_enriched += 1;
            }
        }
        candidate.cisa_kev_checkpoint = Some(checkpoint);
        candidate.set_freshness(IntelligenceFeed::CisaKev, FeedFreshness {
            state: FreshnessState::Current,
            evaluated_at: Some(committed_at.to_owned()),
            last_successful_sync: Some(committed_at.to_owned()),
        }).map_err(IntelligenceSyncError::Store)?;
    }

    if let Some((advisories, checkpoint)) = updates.cyber_centre {
        validate_checkpoint(&checkpoint)?;
        let advisory_summary = candidate.cyber_centre
            .reconcile_snapshot(advisories, checkpoint)
            .map_err(|error| IntelligenceSyncError::CyberCentre(error.to_string()))?;
        for record in candidate.cve_records.values_mut() {
            let mut serials: BTreeSet<String> = record.cyber_centre_advisories.iter().cloned().collect();
            for (_, advisory) in candidate.cyber_centre.entries() {
                if advisory.cve_ids.iter().any(|id| id == &record.id) {
                    if let Some(serial) = advisory.serial_number.as_deref().filter(|value| !value.trim().is_empty()) {
                        serials.insert(serial.trim().to_ascii_uppercase());
                    }
                }
            }
            if !serials.is_empty() {
                record.cyber_centre_advisories = serials.into_iter().collect();
                if !record.sources.contains(&stovecoil_core::IntelligenceSource::CyberCentre) {
                    record.sources.push(stovecoil_core::IntelligenceSource::CyberCentre);
                }
            }
        }
        candidate.set_freshness(IntelligenceFeed::CyberCentre, FeedFreshness {
            state: FreshnessState::Current,
            evaluated_at: Some(committed_at.to_owned()),
            last_successful_sync: Some(committed_at.to_owned()),
        }).map_err(IntelligenceSyncError::Store)?;
        summary.cyber_centre = Some(advisory_summary);
    }

    for (feed, freshness) in updates.freshness_updates {
        candidate.set_freshness(feed, freshness).map_err(IntelligenceSyncError::Store)?;
    }

    store.commit(&candidate).map_err(IntelligenceSyncError::Store)?;
    Ok((candidate, summary))
}

fn validate_checkpoint(checkpoint: &FeedSyncCheckpoint) -> Result<(), IntelligenceSyncError> {
    if checkpoint.fetched_at.trim().is_empty() || checkpoint.fetched_at.len() > 128
        || checkpoint.etag.as_ref().is_some_and(|value| value.len() > 1024)
        || checkpoint.last_modified.as_ref().is_some_and(|value| value.len() > 256) {
        return Err(IntelligenceSyncError::InvalidCheckpoint);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, time::{SystemTime, UNIX_EPOCH}};
    use stovecoil_core::{CveRecord, IntelligenceSource};

    fn store_path() -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("stovecoil-reconcile-{}-{nonce}.json", std::process::id()))
    }

    fn record() -> CveRecord {
        CveRecord {
            id: "CVE-2026-12345".into(), description: Some("NVD refreshed".into()),
            cvss_score: None, cvss_vector: None, cvss_version: None, published: None,
            last_modified: None, affected_cpe: vec![], references: vec![],
            in_cisa_kev: true, kev_required_action: Some("Patch".into()),
            kev_due_date: Some("2026-12-31".into()),
            cyber_centre_advisories: vec!["AL26-030".into()],
            sources: vec![IntelligenceSource::Nvd],
        }
    }

    #[test]
    fn failed_validation_does_not_commit_or_advance_checkpoint() {
        let path = store_path();
        let (store, current) = IntelligenceStore::open(&path).unwrap();
        let result = reconcile_and_commit(&store, &current, IntelligenceFeedUpdates {
            nvd: Some(NvdModifiedWindow { start: "2026-12-10T00:00:00Z".into(), end: "".into(), records: vec![] }),
            ..Default::default()
        }, "2026-12-11T00:00:00Z");
        assert!(matches!(result, Err(IntelligenceSyncError::InvalidCheckpoint)));
        assert!(!path.exists());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn nvd_refresh_preserves_other_feed_enrichments_and_commits_cursor() {
        let path = store_path();
        let (store, mut current) = IntelligenceStore::open(&path).unwrap();
        current.upsert_cve(record()).unwrap();
        let (committed, summary) = reconcile_and_commit(&store, &current, IntelligenceFeedUpdates {
            nvd: Some(NvdModifiedWindow {
                start: "2026-12-10T00:00:00Z".into(),
                end: "2026-12-11T00:00:00Z".into(),
                records: vec![CveRecord {
                    id: "CVE-2026-12345".into(), description: Some("new NVD data".into()),
                    cvss_score: Some(8.0), cvss_vector: None, cvss_version: None,
                    published: None, last_modified: None, affected_cpe: vec![], references: vec![],
                    in_cisa_kev: false, kev_required_action: None, kev_due_date: None,
                    cyber_centre_advisories: vec![], sources: vec![IntelligenceSource::Nvd],
                }],
            }),
            ..Default::default()
        }, "2026-12-11T00:01:00Z").unwrap();
        let merged = &committed.cve_records["CVE-2026-12345"];
        assert!(merged.in_cisa_kev);
        assert_eq!(merged.kev_required_action.as_deref(), Some("Patch"));
        assert_eq!(merged.cyber_centre_advisories, vec!["AL26-030"]);
        assert_eq!(summary.nvd_records_upserted, 1);
        assert_eq!(committed.nvd_checkpoint.as_ref().unwrap().last_modified_end, "2026-12-11T00:00:00Z");
        assert_eq!(store.load().unwrap(), committed);
        let _ = fs::remove_file(path);
    }
}
