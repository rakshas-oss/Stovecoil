//! Bounded one-shot coordinator for official vulnerability-intelligence feeds.
//!
//! The host application invokes this function on its chosen schedule. This crate does not
//! create a background task, daemon, or implicit network schedule.
use crate::{
    CisaKevFetchResult, CveFeedError, CveIntelligenceClient, CyberCentreClientError,
    CyberCentreFetchResult, CyberCentreFeedClient, IntelligenceCommitSummary,
    IntelligenceFeedUpdates, IntelligenceSyncError, reconcile_and_commit,
};
use std::{collections::BTreeMap, future::Future, pin::Pin, time::Duration};
use stovecoil_core::{
    FeedFreshness, FreshnessState, IntelligenceFeed, IntelligenceSnapshot, IntelligenceStore,
};

const MAX_ATTEMPTS: usize = 3;
const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(2);

/// Outcome of one source poll during a synchronization run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FeedRunOutcome {
    /// A changed feed snapshot was fetched and included in the durable commit.
    Updated,
    /// The server returned HTTP 304; previous records and validators were retained.
    NotModified,
    /// The bounded retry budget was exhausted or a non-retryable error occurred.
    Failed(String),
}

/// Results of one complete synchronization attempt.
#[derive(Clone, Debug)]
pub struct IntelligenceSyncReport {
    /// Snapshot after the durable transaction.
    pub snapshot: IntelligenceSnapshot,
    /// Counts of records updated by the transaction.
    pub commit_summary: IntelligenceCommitSummary,
    /// Per-feed fetch outcomes.
    pub outcomes: BTreeMap<IntelligenceFeed, FeedRunOutcome>,
}

/// Run one bounded synchronization cycle over the official NVD, CISA KEV and Cyber Centre feeds.
///
/// now and bootstrap_nvd_start must be UTC timestamps ending in Z. After the first
/// successful NVD window, the committed NVD cursor determines the next start. The caller
/// controls cadence by invoking this function from its scheduler; there is no hidden daemon.
///
/// Each feed gets at most three attempts. Only transport failures and HTTP 429/5xx responses
/// are retried, with bounded exponential backoff. Successful updates are reconciled and
/// persisted together. A failed source is marked Stale if it has prior successful data,
/// otherwise Unknown; a 304 refreshes evaluation time without advancing its checkpoint.
///
/// This service only retrieves vulnerability intelligence. It never authorizes targets,
/// schedules assessment probes, or executes network tests against discovered assets.
pub async fn run_intelligence_sync_once(
    store: &IntelligenceStore,
    nvd: &CveIntelligenceClient,
    cyber_centre: &CyberCentreFeedClient,
    now: &str,
    bootstrap_nvd_start: &str,
) -> Result<IntelligenceSyncReport, IntelligenceSyncError> {
    if now.trim().is_empty() || now.len() > 64
        || bootstrap_nvd_start.trim().is_empty() || bootstrap_nvd_start.len() > 64
        || now <= bootstrap_nvd_start {
        return Err(IntelligenceSyncError::InvalidCheckpoint);
    }

    let current = store.load().map_err(IntelligenceSyncError::Store)?;
    let nvd_start = current.nvd_checkpoint.as_ref()
        .map(|checkpoint| checkpoint.last_modified_end.as_str())
        .unwrap_or(bootstrap_nvd_start);

    let mut updates = IntelligenceFeedUpdates::default();
    let mut outcomes = BTreeMap::new();

    match retry_bounded(
        || Box::pin(nvd.fetch_nvd_modified_window(nvd_start, now)),
        retryable_cve_error,
    ).await {
        Ok(window) => {
            updates.nvd = Some(window);
            outcomes.insert(IntelligenceFeed::Nvd, FeedRunOutcome::Updated);
        }
        Err(error) => {
            updates.freshness_updates.insert(
                IntelligenceFeed::Nvd,
                failed_freshness(&current, IntelligenceFeed::Nvd, now),
            );
            outcomes.insert(IntelligenceFeed::Nvd, FeedRunOutcome::Failed(error.to_string()));
        }
    }

    match retry_bounded(
        || Box::pin(nvd.fetch_cisa_kev_catalog_conditional(current.cisa_kev_checkpoint.as_ref(), now.to_owned())),
        retryable_cve_error,
    ).await {
        Ok(CisaKevFetchResult::Modified { catalog, checkpoint }) => {
            updates.cisa_kev = Some((catalog, checkpoint));
            outcomes.insert(IntelligenceFeed::CisaKev, FeedRunOutcome::Updated);
        }
        Ok(CisaKevFetchResult::NotModified) => {
            updates.freshness_updates.insert(
                IntelligenceFeed::CisaKev,
                unchanged_freshness(&current, IntelligenceFeed::CisaKev, now),
            );
            outcomes.insert(IntelligenceFeed::CisaKev, FeedRunOutcome::NotModified);
        }
        Err(error) => {
            updates.freshness_updates.insert(
                IntelligenceFeed::CisaKev,
                failed_freshness(&current, IntelligenceFeed::CisaKev, now),
            );
            outcomes.insert(IntelligenceFeed::CisaKev, FeedRunOutcome::Failed(error.to_string()));
        }
    }

    match retry_bounded(
        || Box::pin(cyber_centre.fetch_advisories_conditional(current.cyber_centre.checkpoint(), now.to_owned())),
        retryable_cyber_error,
    ).await {
        Ok(CyberCentreFetchResult::Modified { advisories, checkpoint }) => {
            updates.cyber_centre = Some((advisories, checkpoint));
            outcomes.insert(IntelligenceFeed::CyberCentre, FeedRunOutcome::Updated);
        }
        Ok(CyberCentreFetchResult::NotModified) => {
            updates.freshness_updates.insert(
                IntelligenceFeed::CyberCentre,
                unchanged_freshness(&current, IntelligenceFeed::CyberCentre, now),
            );
            outcomes.insert(IntelligenceFeed::CyberCentre, FeedRunOutcome::NotModified);
        }
        Err(error) => {
            updates.freshness_updates.insert(
                IntelligenceFeed::CyberCentre,
                failed_freshness(&current, IntelligenceFeed::CyberCentre, now),
            );
            outcomes.insert(IntelligenceFeed::CyberCentre, FeedRunOutcome::Failed(error.to_string()));
        }
    }

    let (snapshot, commit_summary) = reconcile_and_commit(store, &current, updates, now)?;
    Ok(IntelligenceSyncReport { snapshot, commit_summary, outcomes })
}

async fn retry_bounded<'a, T, E, F, P>(
    mut operation: F,
    mut retryable: P,
) -> Result<T, E>
where
    F: FnMut() -> Pin<Box<dyn Future<Output = Result<T, E>> + 'a>>,
    T: 'a,
    E: 'a,
    P: FnMut(&E) -> bool,
{
    let mut delay = INITIAL_BACKOFF;
    for attempt in 1..=MAX_ATTEMPTS {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error) if attempt < MAX_ATTEMPTS && retryable(&error) => {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_BACKOFF);
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("bounded retry loop always returns on its final attempt")
}

fn retryable_cve_error(error: &CveFeedError) -> bool {
    matches!(error, CveFeedError::Transport(_) | CveFeedError::HttpStatus(429 | 500..=599))
}

fn retryable_cyber_error(error: &CyberCentreClientError) -> bool {
    matches!(error, CyberCentreClientError::Transport(_) | CyberCentreClientError::HttpStatus(429 | 500..=599))
}

fn previous_freshness(snapshot: &IntelligenceSnapshot, feed: IntelligenceFeed) -> FeedFreshness {
    snapshot.freshness.get(&feed).cloned().unwrap_or_default()
}

fn unchanged_freshness(snapshot: &IntelligenceSnapshot, feed: IntelligenceFeed, now: &str) -> FeedFreshness {
    let previous = previous_freshness(snapshot, feed);
    FeedFreshness {
        state: if previous.last_successful_sync.is_some() { FreshnessState::Current } else { FreshnessState::Unknown },
        evaluated_at: Some(now.to_owned()),
        last_successful_sync: previous.last_successful_sync,
    }
}

fn failed_freshness(snapshot: &IntelligenceSnapshot, feed: IntelligenceFeed, now: &str) -> FeedFreshness {
    let previous = previous_freshness(snapshot, feed);
    FeedFreshness {
        state: if previous.last_successful_sync.is_some() { FreshnessState::Stale } else { FreshnessState::Unknown },
        evaluated_at: Some(now.to_owned()),
        last_successful_sync: previous.last_successful_sync,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_poll_marks_feed_stale_without_erasing_last_success() {
        let mut snapshot = IntelligenceSnapshot::default();
        snapshot.set_freshness(IntelligenceFeed::Nvd, FeedFreshness {
            state: FreshnessState::Current,
            evaluated_at: Some("2026-12-10T00:00:00Z".into()),
            last_successful_sync: Some("2026-12-09T00:00:00Z".into()),
        }).unwrap();
        let stale = failed_freshness(&snapshot, IntelligenceFeed::Nvd, "2026-12-11T00:00:00Z");
        assert_eq!(stale.state, FreshnessState::Stale);
        assert_eq!(stale.last_successful_sync.as_deref(), Some("2026-12-09T00:00:00Z"));
    }

    #[test]
    fn failed_first_poll_remains_unknown() {
        let snapshot = IntelligenceSnapshot::default();
        let freshness = failed_freshness(&snapshot, IntelligenceFeed::CisaKev, "2026-12-11T00:00:00Z");
        assert_eq!(freshness.state, FreshnessState::Unknown);
        assert!(freshness.last_successful_sync.is_none());
    }
}
