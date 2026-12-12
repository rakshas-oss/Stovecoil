//! Bounded EPSS ingestion, provenance-preserving local snapshots, and explainable ranking.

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
const MAX_CSV_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 500_000;
const MAX_CVE_ID_BYTES: usize = 32;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// One EPSS observation. Values are probabilities/percentiles in the inclusive 0..=1 range.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EpssRecord {
    /// Canonical CVE identifier.
    pub cve_id: String,
    /// FIRST EPSS probability for exploitation in the next 30 days.
    pub score: f64,
    /// FIRST percentile rank for this score.
    pub percentile: f64,
}

/// A complete imported EPSS dataset with explicit source and retrieval dates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EpssSnapshot {
    /// On-disk schema version.
    pub schema_version: u32,
    /// Dataset publication date from the CSV metadata/header context.
    pub source_date: String,
    /// Operator-supplied UTC retrieval timestamp (RFC 3339).
    pub fetched_at: String,
    /// Records keyed by canonical CVE ID.
    pub records: BTreeMap<String, EpssRecord>,
}

/// Explicit freshness result; no record is treated as a zero EPSS score.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpssFreshness {
    Current,
    Stale,
    Unknown,
}

/// EPSS import, validation, storage, or ranking error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EpssError {
    InvalidCsv,
    InvalidDate,
    InvalidTimestamp,
    InvalidCveId,
    InvalidScore,
    DuplicateCveId,
    TooManyRecords,
    SnapshotTooLarge,
    CorruptSnapshot,
    StoreLocked,
    Io,
}

impl std::fmt::Display for EpssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for EpssError {}

/// Parse the official FIRST EPSS CSV shape (comment metadata followed by cve,epss,percentile).
/// The complete file is validated before a caller can replace a committed snapshot.
pub fn parse_epss_csv(
    input: &str,
    source_date: &str,
    fetched_at: &str,
) -> Result<EpssSnapshot, EpssError> {
    if input.len() > MAX_CSV_BYTES {
        return Err(EpssError::SnapshotTooLarge);
    }
    validate_date(source_date)?;
    validate_timestamp(fetched_at)?;
    if source_date > &fetched_at[..10] {
        return Err(EpssError::InvalidDate);
    }

    let mut lines = input
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'));
    let header = lines.next().ok_or(EpssError::InvalidCsv)?;
    if header.trim() != "cve,epss,percentile" {
        return Err(EpssError::InvalidCsv);
    }

    let mut records = BTreeMap::new();
    for line in lines {
        if records.len() >= MAX_RECORDS {
            return Err(EpssError::TooManyRecords);
        }
        let mut fields = line.split(',');
        let cve = fields.next().ok_or(EpssError::InvalidCsv)?.trim();
        let score = fields
            .next()
            .ok_or(EpssError::InvalidCsv)?
            .trim()
            .parse::<f64>()
            .map_err(|_| EpssError::InvalidScore)?;
        let percentile = fields
            .next()
            .ok_or(EpssError::InvalidCsv)?
            .trim()
            .parse::<f64>()
            .map_err(|_| EpssError::InvalidScore)?;

        if fields.next().is_some() {
            return Err(EpssError::InvalidCsv);
        }
        if !valid_cve(cve) {
            return Err(EpssError::InvalidCveId);
        }
        if !score.is_finite()
            || !percentile.is_finite()
            || !(0.0..=1.0).contains(&score)
            || !(0.0..=1.0).contains(&percentile)
        {
            return Err(EpssError::InvalidScore);
        }

        let record = EpssRecord {
            cve_id: cve.to_owned(),
            score,
            percentile,
        };
        if records.insert(cve.to_owned(), record).is_some() {
            return Err(EpssError::DuplicateCveId);
        }
    }

    if records.is_empty() {
        return Err(EpssError::InvalidCsv);
    }

    Ok(EpssSnapshot {
        schema_version: SCHEMA_VERSION,
        source_date: source_date.to_owned(),
        fetched_at: fetched_at.to_owned(),
        records,
    })
}

impl EpssSnapshot {
    /// Look up one CVE. Missing records remain absent, never an implicit score of zero.
    pub fn get(&self, cve_id: &str) -> Option<&EpssRecord> {
        self.records.get(cve_id)
    }

    /// Classify source-data age against an operator-supplied date and maximum age.
    pub fn freshness(&self, today: &str, max_age_days: u32) -> Result<EpssFreshness, EpssError> {
        validate_date(today)?;
        let age = days_from_date(today)
            .checked_sub(days_from_date(&self.source_date))
            .ok_or(EpssError::InvalidDate)?;
        if age < 0 {
            return Err(EpssError::InvalidDate);
        }
        Ok(if age as u32 <= max_age_days {
            EpssFreshness::Current
        } else {
            EpssFreshness::Stale
        })
    }
}

/// Independent source signals used for review ordering. The components remain visible.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EpssRiskSignals {
    /// EPSS 30-day exploitation probability, if available.
    pub epss: Option<f64>,
    /// EPSS percentile, if available.
    pub epss_percentile: Option<f64>,
    /// CISA KEV membership.
    pub in_kev: bool,
    /// CVSS base score, if available.
    pub cvss: Option<f64>,
    /// Operator-assigned asset criticality (0..=100).
    pub asset_criticality: u8,
}

/// Deterministic 0..=1000 review-ordering score, not exploitability probability.
/// Weights: EPSS 40%, KEV 30%, CVSS 20%, asset criticality 10%; missing signals
/// contribute no points and are not represented as evidence of low risk.
pub fn epss_review_order_score(signals: EpssRiskSignals) -> Result<u16, EpssError> {
    if signals.asset_criticality > 100
        || signals
            .epss
            .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
        || signals
            .epss_percentile
            .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
        || signals
            .cvss
            .is_some_and(|v| !v.is_finite() || !(0.0..=10.0).contains(&v))
    {
        return Err(EpssError::InvalidScore);
    }

    let score = signals.epss.unwrap_or(0.0) * 400.0
        + if signals.in_kev { 300.0 } else { 0.0 }
        + signals.cvss.unwrap_or(0.0) * 20.0
        + f64::from(signals.asset_criticality);
    Ok(score.round() as u16)
}

/// Single-writer bounded local EPSS snapshot store. Import is whole-snapshot replacement.
pub struct EpssStore {
    path: PathBuf,
    _lock: File,
}

impl EpssStore {
    /// Open a store and acquire its exclusive writer lock.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EpssError> {
        let path = path.as_ref().to_path_buf();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|_| EpssError::Io)?;
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(format!("{}.lock", path.display()))
            .map_err(|_| EpssError::Io)?;
        lock.try_lock_exclusive()
            .map_err(|_| EpssError::StoreLocked)?;
        Ok(Self { path, _lock: lock })
    }

    /// Load and validate the committed snapshot.
    pub fn load(&self) -> Result<Option<EpssSnapshot>, EpssError> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(EpssError::Io),
        };
        if file.metadata().map_err(|_| EpssError::Io)?.len() > MAX_CSV_BYTES as u64 {
            return Err(EpssError::SnapshotTooLarge);
        }
        let mut bytes = Vec::new();
        file.take(MAX_CSV_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| EpssError::Io)?;
        if bytes.len() > MAX_CSV_BYTES {
            return Err(EpssError::SnapshotTooLarge);
        }
        let snapshot: EpssSnapshot =
            serde_json::from_slice(&bytes).map_err(|_| EpssError::CorruptSnapshot)?;
        validate_snapshot(&snapshot)?;
        Ok(Some(snapshot))
    }

    /// Atomically replace the snapshot only after the entire CSV has passed validation.
    pub fn import_csv(
        &self,
        csv: &str,
        source_date: &str,
        fetched_at: &str,
    ) -> Result<usize, EpssError> {
        let snapshot = parse_epss_csv(csv, source_date, fetched_at)?;
        validate_snapshot(&snapshot)?;
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| EpssError::Io)?;
        if bytes.len() > MAX_CSV_BYTES {
            return Err(EpssError::SnapshotTooLarge);
        }

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(EpssError::Io)?;
        let mut staged = None;
        for _ in 0..32 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".{name}.{}.{}.epss-tmp",
                std::process::id(),
                sequence
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    staged = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(EpssError::Io),
            }
        }

        let (temp, mut file) = staged.ok_or(EpssError::Io)?;
        let result = (|| {
            file.write_all(&bytes).map_err(|_| EpssError::Io)?;
            file.sync_all().map_err(|_| EpssError::Io)?;
            drop(file);
            fs::rename(&temp, &self.path).map_err(|_| EpssError::Io)?;
            #[cfg(unix)]
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| EpssError::Io)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result?;
        Ok(snapshot.records.len())
    }
}

fn validate_snapshot(snapshot: &EpssSnapshot) -> Result<(), EpssError> {
    if snapshot.schema_version != SCHEMA_VERSION
        || snapshot.records.is_empty()
        || snapshot.records.len() > MAX_RECORDS
    {
        return Err(EpssError::CorruptSnapshot);
    }
    validate_date(&snapshot.source_date)?;
    validate_timestamp(&snapshot.fetched_at)?;
    if snapshot.source_date.as_str() > &snapshot.fetched_at[..10] {
        return Err(EpssError::CorruptSnapshot);
    }
    for (key, value) in &snapshot.records {
        if !valid_cve(key)
            || key != &value.cve_id
            || !value.score.is_finite()
            || !value.percentile.is_finite()
            || !(0.0..=1.0).contains(&value.score)
            || !(0.0..=1.0).contains(&value.percentile)
        {
            return Err(EpssError::CorruptSnapshot);
        }
    }
    Ok(())
}

fn valid_cve(value: &str) -> bool {
    if value.len() > MAX_CVE_ID_BYTES {
        return false;
    }
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|byte| byte.is_ascii_digit())
        && (4..=19).contains(&number.len())
        && number.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_date(value: &str) -> Result<(), EpssError> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(EpssError::InvalidDate);
    }

    let year = value[0..4]
        .parse::<i64>()
        .map_err(|_| EpssError::InvalidDate)?;
    let month = value[5..7]
        .parse::<i64>()
        .map_err(|_| EpssError::InvalidDate)?;
    let day = value[8..10]
        .parse::<i64>()
        .map_err(|_| EpssError::InvalidDate)?;
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => 0,
    };
    if day < 1 || day > days_in_month {
        return Err(EpssError::InvalidDate);
    }
    Ok(())
}

fn validate_timestamp(value: &str) -> Result<(), EpssError> {
    let bytes = value.as_bytes();
    if !bytes.is_ascii()
        || !(20..=40).contains(&bytes.len())
        || bytes.get(10) != Some(&b'T')
        || bytes.last() != Some(&b'Z')
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(EpssError::InvalidTimestamp);
    }
    validate_date(&value[..10]).map_err(|_| EpssError::InvalidTimestamp)?;
    for range in [11..13, 14..16, 17..19] {
        if !bytes[range].iter().all(u8::is_ascii_digit) {
            return Err(EpssError::InvalidTimestamp);
        }
    }

    let hour = value[11..13]
        .parse::<u8>()
        .map_err(|_| EpssError::InvalidTimestamp)?;
    let minute = value[14..16]
        .parse::<u8>()
        .map_err(|_| EpssError::InvalidTimestamp)?;
    let second = value[17..19]
        .parse::<u8>()
        .map_err(|_| EpssError::InvalidTimestamp)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(EpssError::InvalidTimestamp);
    }
    if bytes.len() > 20
        && (bytes[19] != b'.'
            || bytes.len() == 21
            || !bytes[20..bytes.len() - 1].iter().all(u8::is_ascii_digit))
    {
        return Err(EpssError::InvalidTimestamp);
    }
    Ok(())
}

fn days_from_date(value: &str) -> i64 {
    let year = value[0..4].parse::<i64>().unwrap_or(0);
    let month = value[5..7].parse::<i64>().unwrap_or(1);
    let day = value[8..10].parse::<i64>().unwrap_or(1);
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "#model_version: 2026-12-10\ncve,epss,percentile\nCVE-2026-12345,0.75,0.98\nCVE-2026-54321,0.01,0.20\n";

    #[test]
    fn parses_and_preserves_epss_signals() {
        let snapshot = parse_epss_csv(CSV, "2026-12-10", "2026-12-11T12:00:00Z").unwrap();
        assert_eq!(snapshot.get("CVE-2026-12345").unwrap().score, 0.75);
        assert_eq!(
            snapshot.freshness("2026-12-11", 7).unwrap(),
            EpssFreshness::Current
        );
        assert_eq!(
            snapshot.freshness("2026-12-25", 7).unwrap(),
            EpssFreshness::Stale
        );
    }

    #[test]
    fn rejects_bad_scores_duplicate_ids_and_invalid_dates() {
        assert_eq!(
            parse_epss_csv(
                "cve,epss,percentile\nCVE-2026-12345,1.1,0.5",
                "2026-12-10",
                "2026-12-11T12:00:00Z"
            )
            .unwrap_err(),
            EpssError::InvalidScore
        );
        assert_eq!(
            parse_epss_csv(
                "cve,epss,percentile\nCVE-2026-12345,0.1,0.5\nCVE-2026-12345,0.2,0.6",
                "2026-12-10",
                "2026-12-11T12:00:00Z"
            )
            .unwrap_err(),
            EpssError::DuplicateCveId
        );

        let snapshot =
            parse_epss_csv(CSV, "2026-12-10", "2026-12-11T12:00:00Z").unwrap();
        assert_eq!(
            snapshot.freshness("2026-12-09", 7),
            Err(EpssError::InvalidDate)
        );
        assert_eq!(
            parse_epss_csv(CSV, "2026-12-12", "2026-12-11T12:00:00Z").unwrap_err(),
            EpssError::InvalidDate
        );
    }

    #[test]
    fn rejects_malformed_and_non_utc_timestamps_without_panicking() {
        for timestamp in [
            "not-a-timestamp-☃",
            "2026-12-11T29:00:00Z",
            "2026-12-11T12:60:00Z",
            "2026-12-11T12:00:00+00:00",
            "2026-12-11T12:00:00.Z",
        ] {
            assert_eq!(
                parse_epss_csv(CSV, "2026-12-10", timestamp).unwrap_err(),
                EpssError::InvalidTimestamp
            );
        }
    }

    #[test]
    fn ranking_keeps_missing_signals_distinct_and_is_bounded() {
        let score = epss_review_order_score(EpssRiskSignals {
            epss: Some(0.5),
            epss_percentile: Some(0.9),
            in_kev: true,
            cvss: Some(8.0),
            asset_criticality: 80,
        })
        .unwrap();
        assert_eq!(score, 740);

        assert_eq!(
            epss_review_order_score(EpssRiskSignals {
                epss: None,
                epss_percentile: None,
                in_kev: false,
                cvss: None,
                asset_criticality: 10,
            })
            .unwrap(),
            10
        );
        assert!(
            epss_review_order_score(EpssRiskSignals {
                epss: Some(1.1),
                epss_percentile: None,
                in_kev: false,
                cvss: None,
                asset_criticality: 0,
            })
            .is_err()
        );
    }

    fn test_store_path(label: &str) -> (PathBuf, PathBuf) {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "stovecoil-epss-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        (directory.join("snapshot.json"), directory)
    }

    #[test]
    fn store_round_trips_snapshot_and_rejects_invalid_import_without_replacing_it() {
        let (path, directory) = test_store_path("round-trip");
        {
            let store = EpssStore::open(&path).unwrap();
            assert_eq!(store.load().unwrap(), None);
            assert_eq!(
                store
                    .import_csv(CSV, "2026-12-10", "2026-12-11T12:00:00Z")
                    .unwrap(),
                2
            );
            let committed = store.load().unwrap().unwrap();
            assert_eq!(committed.get("CVE-2026-12345").unwrap().score, 0.75);

            let invalid = "cve,epss,percentile\nCVE-2026-12345,1.5,0.5";
            assert_eq!(
                store
                    .import_csv(invalid, "2026-12-10", "2026-12-11T12:00:00Z")
                    .unwrap_err(),
                EpssError::InvalidScore
            );
            assert_eq!(store.load().unwrap().unwrap(), committed);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn store_rejects_a_second_writer_until_the_first_writer_is_dropped() {
        let (path, directory) = test_store_path("writer-lock");
        {
            let store = EpssStore::open(&path).unwrap();
            assert!(matches!(
                EpssStore::open(&path),
                Err(EpssError::StoreLocked)
            ));
            drop(store);
            let second_writer = EpssStore::open(&path).unwrap();
            assert!(second_writer.load().unwrap().is_none());
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn store_rejects_corrupt_and_oversized_snapshots() {
        let (path, directory) = test_store_path("corrupt");
        fs::write(&path, b"{not-json").unwrap();
        {
            let store = EpssStore::open(&path).unwrap();
            assert_eq!(store.load().unwrap_err(), EpssError::CorruptSnapshot);
        }

        fs::write(&path, vec![b'x'; MAX_CSV_BYTES + 1]).unwrap();
        {
            let store = EpssStore::open(&path).unwrap();
            assert_eq!(store.load().unwrap_err(), EpssError::SnapshotTooLarge);
        }
        fs::remove_dir_all(directory).unwrap();
    }

}
