//! Bounded clients for official CVE and exploited-vulnerability feeds.
use reqwest::{header, redirect::Policy, Client};
use serde_json::Value;
use stovecoil_core::{
    apply_cisa_kev_entry, apply_nvd_match_criteria_response, parse_nvd_cve_response,
    valid_cve_id, CveRecord, FeedSyncCheckpoint, IntelligenceError,
};

const NVD_CVE_ENDPOINT: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const NVD_CPE_MATCH_ENDPOINT: &str = "https://services.nvd.nist.gov/rest/json/cpematch/2.0";
const CISA_KEV_ENDPOINT: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_NVD_BYTES: usize = 2 * 1024 * 1024;
const MAX_KEV_BYTES: usize = 24 * 1024 * 1024;
const MAX_MATCH_CRITERIA_BYTES: usize = 8 * 1024 * 1024;
const MAX_MATCH_CRITERIA_RESULTS: &str = "500";

/// Bounded read-only client for official vulnerability intelligence sources.
///
/// Only fixed official endpoints are contacted. URLs found inside advisory
/// references are treated as untrusted metadata and are never fetched.
pub struct CveIntelligenceClient {
    client: Client,
    nvd_last_request: tokio::sync::Mutex<Option<std::time::Instant>>,
}

/// Result of a conditional CISA KEV catalog request.
#[derive(Debug)]
pub enum CisaKevFetchResult {
    /// The server confirmed that the cached catalog is still current.
    NotModified,
    /// A new validated catalog and its response validators.
    Modified {
        catalog: CisaKevCatalog,
        checkpoint: FeedSyncCheckpoint,
    },
}

impl CveIntelligenceClient {
    /// Construct a client with a finite timeout and no redirects or proxy inheritance.
    pub fn new() -> Result<Self, CveFeedError> {
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("Stovecoil-CVE-Intelligence/0.1")
            .build()
            .map_err(|error| CveFeedError::Transport(error.to_string()))?;
        Ok(Self {
            client,
            nvd_last_request: tokio::sync::Mutex::new(None),
        })
    }

    /// Fetch and normalize one CVE from the official NVD 2.0 API.
    pub async fn fetch_cve(&self, cve_id: &str) -> Result<CveRecord, CveFeedError> {
        if !valid_cve_id(cve_id) {
            return Err(CveFeedError::InvalidCveId);
        }
        self.wait_for_nvd_slot().await;
        let response = self.client.get(NVD_CVE_ENDPOINT)
            .query(&[("cveId", cve_id)])
            .send().await.map_err(|error| CveFeedError::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(CveFeedError::HttpStatus(response.status().as_u16()));
        }
        let body = bounded_body(response, MAX_NVD_BYTES).await?;
        let text = std::str::from_utf8(&body).map_err(|_| CveFeedError::InvalidUtf8)?;
        parse_nvd_cve_response(text).map_err(CveFeedError::Intelligence)
    }

    /// Fetch a complete, bounded NVD last-modified window.
    /// Timestamps must be UTC RFC 3339 values ending in Z; windows are at most 120 days.
    /// At most 5,000 records and 2,000 records per page are accepted. Any inconsistent
    /// or incomplete page fails closed. Persist the returned end only after reconciliation.
    pub async fn fetch_nvd_modified_window(&self, start: &str, end: &str) -> Result<NvdModifiedWindow, CveFeedError> {
        validate_nvd_timestamp(start)?; validate_nvd_timestamp(end)?;
        let a = parse_nvd_timestamp_seconds(start).ok_or(CveFeedError::InvalidNvdWindow)?;
        let b = parse_nvd_timestamp_seconds(end).ok_or(CveFeedError::InvalidNvdWindow)?;
        if start >= end || b.saturating_sub(a) > 120 * 86_400 { return Err(CveFeedError::InvalidNvdWindow); }
        const PAGE: u64 = 2_000; const MAX: u64 = 5_000; const BYTES: usize = 8 * 1024 * 1024;
        let mut offset = 0u64; let mut total_expected = None; let mut records = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            self.wait_for_nvd_slot().await;
            let response = self.client.get(NVD_CVE_ENDPOINT)
                .query(&[("lastModStartDate", start), ("lastModEndDate", end)])
                .query(&[("resultsPerPage", PAGE.to_string()), ("startIndex", offset.to_string())])
                .send().await.map_err(|e| CveFeedError::Transport(e.to_string()))?;
            if !response.status().is_success() { return Err(CveFeedError::HttpStatus(response.status().as_u16())); }
            let body = bounded_body(response, BYTES).await?;
            let root: Value = serde_json::from_slice(&body).map_err(|_| CveFeedError::InvalidJson)?;
            let total = root.get("totalResults").and_then(Value::as_u64).ok_or(CveFeedError::InvalidNvdPage)?;
            let page_start = root.get("startIndex").and_then(Value::as_u64).ok_or(CveFeedError::InvalidNvdPage)?;
            let page_size = root.get("resultsPerPage").and_then(Value::as_u64).ok_or(CveFeedError::InvalidNvdPage)?;
            let items = root.get("vulnerabilities").and_then(Value::as_array).ok_or(CveFeedError::InvalidNvdPage)?;
            if total > MAX || page_start != offset || page_size > PAGE || items.len() as u64 != page_size.min(total.saturating_sub(offset)) || total_expected.is_some_and(|v| v != total) { return Err(CveFeedError::InvalidNvdPage); }
            total_expected = Some(total);
            for item in items {
                let wrapped = serde_json::json!({"vulnerabilities":[item]});
                let record = parse_nvd_cve_response(&wrapped.to_string()).map_err(CveFeedError::Intelligence)?;
                if !seen.insert(record.id.clone()) { return Err(CveFeedError::DuplicateCveId); }
                records.push(record);
            }
            offset += items.len() as u64;
            if offset >= total { break; }
            if items.is_empty() { return Err(CveFeedError::InvalidNvdPage); }
        }
        Ok(NvdModifiedWindow { start: start.to_owned(), end: end.to_owned(), records })
    }

    /// Resolve a CVE's NVD match criteria to the concrete CPE dictionary names.
    ///
    /// This uses one bounded page (maximum 500 criteria). If NVD reports more
    /// results, the operation fails closed and leaves unresolved criteria untouched.
    pub async fn resolve_cpe_match_criteria(
        &self,
        record: &mut CveRecord,
    ) -> Result<(), CveFeedError> {
        if !valid_cve_id(&record.id) {
            return Err(CveFeedError::InvalidCveId);
        }
        self.wait_for_nvd_slot().await;
        let response = self
            .client
            .get(NVD_CPE_MATCH_ENDPOINT)
            .query(&[
                ("cveIds", record.id.as_str()),
                ("resultsPerPage", MAX_MATCH_CRITERIA_RESULTS),
                ("startIndex", "0"),
            ])
            .send()
            .await
            .map_err(|error| CveFeedError::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(CveFeedError::HttpStatus(response.status().as_u16()));
        }
        let body = bounded_body(response, MAX_MATCH_CRITERIA_BYTES).await?;
        let text = std::str::from_utf8(&body).map_err(|_| CveFeedError::InvalidUtf8)?;
        apply_nvd_match_criteria_response(record, text).map_err(CveFeedError::Intelligence)
    }

    /// Pace NVD requests at no more than one every six seconds per client.
    async fn wait_for_nvd_slot(&self) {
        let mut last = self.nvd_last_request.lock().await;
        if let Some(previous) = *last {
            let interval = std::time::Duration::from_secs(6);
            let elapsed = previous.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        *last = Some(std::time::Instant::now());
    }

    /// Fetch the CISA KEV catalog once for reuse across many CVE records.
    pub async fn fetch_cisa_kev_catalog(&self) -> Result<CisaKevCatalog, CveFeedError> {
        match self.fetch_cisa_kev_catalog_conditional(None, "unspecified".to_owned()).await? {
            CisaKevFetchResult::Modified { catalog, .. } => Ok(catalog),
            CisaKevFetchResult::NotModified => Err(CveFeedError::NotModifiedWithoutCheckpoint),
        }
    }

    /// Fetch the official CISA KEV catalog using the last committed HTTP validators.
    ///
    /// A 304 response is a no-op: callers retain their existing catalog and checkpoint.
    /// A 200 response returns a validated catalog and checkpoint candidate. Persist both
    /// atomically after successful reconciliation; this method does not persist state.
    pub async fn fetch_cisa_kev_catalog_conditional(
        &self,
        previous: Option<&FeedSyncCheckpoint>,
        fetched_at: String,
    ) -> Result<CisaKevFetchResult, CveFeedError> {
        let mut request = self.client.get(CISA_KEV_ENDPOINT);
        if let Some(checkpoint) = previous {
            if let Some(etag) = checkpoint.etag.as_deref() {
                let value = header::HeaderValue::from_str(etag)
                    .map_err(|_| CveFeedError::InvalidValidator)?;
                request = request.header(header::IF_NONE_MATCH, value);
            }
            if let Some(last_modified) = checkpoint.last_modified.as_deref() {
                let value = header::HeaderValue::from_str(last_modified)
                    .map_err(|_| CveFeedError::InvalidValidator)?;
                request = request.header(header::IF_MODIFIED_SINCE, value);
            }
        }
        let response = request.send().await
            .map_err(|error| CveFeedError::Transport(error.to_string()))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return if previous.is_some() {
                Ok(CisaKevFetchResult::NotModified)
            } else {
                Err(CveFeedError::NotModifiedWithoutCheckpoint)
            };
        }
        if !response.status().is_success() {
            return Err(CveFeedError::HttpStatus(response.status().as_u16()));
        }
        let etag = bounded_response_header(&response, header::ETAG, 1024)?;
        let last_modified = bounded_response_header(&response, header::LAST_MODIFIED, 256)?;
        let body = bounded_body(response, MAX_KEV_BYTES).await?;
        if fetched_at.trim().is_empty() || fetched_at.len() > 128 {
            return Err(CveFeedError::InvalidFetchedAt);
        }
        let catalog = parse_cisa_kev_catalog(&body)?;
        Ok(CisaKevFetchResult::Modified {
            catalog,
            checkpoint: FeedSyncCheckpoint { etag, last_modified, fetched_at },
        })
    }
}

/// Complete bounded NVD modification window; commit its end only after durable reconciliation.
#[derive(Debug)]
pub struct NvdModifiedWindow { /// Query start timestamp.
    pub start: String, /// Query end timestamp / checkpoint candidate.
    pub end: String, /// Normalized records returned by NVD.
    pub records: Vec<CveRecord>, }

fn validate_nvd_timestamp(s: &str) -> Result<(), CveFeedError> {
    let b=s.as_bytes();
    let shape=b.len()>=20 && b.len()<=30 && b.get(4)==Some(&b'-') && b.get(7)==Some(&b'-') && b.get(10)==Some(&b'T') && b.get(13)==Some(&b':') && b.get(16)==Some(&b':') && b.last()==Some(&b'Z')
      && [0..4,5..7,8..10,11..13,14..16,17..19].iter().all(|r| b[r.clone()].iter().all(u8::is_ascii_digit))
      && (b.len()==20 || (b.len()>=22 && b[19]==b'.' && b[20..b.len()-1].iter().all(u8::is_ascii_digit)));
    if shape { Ok(()) } else { Err(CveFeedError::InvalidNvdWindow) }
}
fn parse_nvd_timestamp_seconds(s:&str)->Option<i64> {
    let n=|r:std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y,m,d,h,mi,se)=(n(0..4)?,n(5..7)?,n(8..10)?,n(11..13)?,n(14..16)?,n(17..19)?);
    if !(1..=12).contains(&m)||h>23||mi>59||se>59{return None;}
    let leap=y%4==0 && (y%100!=0 || y%400==0);
    let month_days=match m {1|3|5|7|8|10|12=>31,4|6|9|11=>30,2=>if leap{29}else{28},_=>return None};
    if d<1 || d>month_days{return None;}
    let y=y-i64::from(m<=2); let era=y.div_euclid(400); let yoe=y-era*400; let mp=m+if m>2{-3}else{9};
    let doy=(153*mp+2)/5+d-1; let doe=yoe*365+yoe/4-yoe/100+doy;
    Some((era*146097+doe-719468)*86400+h*3600+mi*60+se)
}

/// A reusable snapshot of the CISA Known Exploited Vulnerabilities catalog.
#[derive(Debug)]
pub struct CisaKevCatalog {
    entries: std::collections::BTreeMap<String, Value>,
}
impl CisaKevCatalog {
    /// Return whether CISA currently lists this CVE as exploited.
    pub fn contains(&self, cve_id: &str) -> bool { self.entries.contains_key(cve_id) }

    /// Enrich a matching normalized record without another network request.
    pub fn enrich(&self, record: &mut CveRecord) -> Result<bool, CveFeedError> {
        if let Some(entry) = self.entries.get(&record.id) {
            apply_cisa_kev_entry(record, entry).map_err(CveFeedError::Intelligence)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Iterate canonical CVE identifiers present in this complete catalog snapshot.
    pub fn cve_ids(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Number of distinct CVE entries in this catalog snapshot.
    pub fn len(&self) -> usize { self.entries.len() }

    /// Whether this catalog snapshot contains no entries.
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }
}

fn parse_cisa_kev_catalog(body: &[u8]) -> Result<CisaKevCatalog, CveFeedError> {
    let catalog: Value = serde_json::from_slice(body).map_err(|_| CveFeedError::InvalidJson)?;
    let entries = catalog.get("vulnerabilities").and_then(Value::as_array)
        .ok_or(CveFeedError::InvalidCatalog)?;
    let mut by_id = std::collections::BTreeMap::new();
    for entry in entries {
        let id = entry.get("cveID").and_then(Value::as_str)
            .filter(|id| valid_cve_id(id)).ok_or(CveFeedError::InvalidCatalog)?;
        if by_id.insert(id.to_owned(), entry.clone()).is_some() {
            return Err(CveFeedError::DuplicateCveId);
        }
    }
    Ok(CisaKevCatalog { entries: by_id })
}

fn bounded_response_header(
    response: &reqwest::Response,
    name: header::HeaderName,
    max_len: usize,
) -> Result<Option<String>, CveFeedError> {
    let Some(value) = response.headers().get(name) else { return Ok(None) };
    let value = value.to_str().map_err(|_| CveFeedError::InvalidValidator)?;
    if value.len() > max_len {
        return Err(CveFeedError::InvalidValidator);
    }
    Ok(Some(value.to_owned()))
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, CveFeedError> {
    if response.content_length().is_some_and(|length| length > limit as u64) {
        return Err(CveFeedError::ResponseTooLarge);
    }
    let mut body = Vec::with_capacity(response.content_length().unwrap_or(0).min(limit as u64) as usize);
    while let Some(chunk) = response.chunk().await.map_err(|error| CveFeedError::Transport(error.to_string()))? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(CveFeedError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Errors returned by the bounded CVE feed client.
#[derive(Debug)]
pub enum CveFeedError {
    /// CVE identifier failed canonical validation.
    InvalidCveId,
    /// Remote server returned a non-success status.
    HttpStatus(u16),
    /// Response exceeded the configured hard byte ceiling.
    ResponseTooLarge,
    /// Response body was not UTF-8 where text was required.
    InvalidUtf8,
    /// Response body was not valid JSON.
    InvalidJson,
    /// CISA response did not contain a vulnerabilities array.
    InvalidCatalog,
    /// CISA catalog contains duplicate CVE identifiers.
    DuplicateCveId,
    /// HTTP validator was malformed or exceeded its bound.
    InvalidValidator,
    /// A 304 response arrived without a prior checkpoint to validate.
    NotModifiedWithoutCheckpoint,
    /// Caller-supplied successful-fetch timestamp was empty or oversized.
    InvalidFetchedAt,
    /// NVD modification window timestamps are malformed, reversed or too wide.
    InvalidNvdWindow,
    /// NVD pagination is inconsistent, incomplete or exceeds the result ceiling.
    InvalidNvdPage,
    /// HTTP transport failed.
    Transport(String),
    /// Normalization or enrichment failed.
    Intelligence(IntelligenceError),
}
impl std::fmt::Display for CveFeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for CveFeedError {}

#[cfg(test)]
mod nvd_window_tests {
    use super::*;
    #[test]
    fn accepts_utc_nvd_timestamps_and_fractional_seconds() {
        assert!(validate_nvd_timestamp("2026-12-11T12:30:45Z").is_ok());
        assert!(validate_nvd_timestamp("2026-12-11T12:30:45.123456Z").is_ok());
    }
    #[test]
    fn rejects_non_utc_or_impossible_timestamps() {
        assert!(validate_nvd_timestamp("2026-12-11T12:30:45+00:00").is_err());
        assert!(validate_nvd_timestamp("2026-12-11T12:30:45.Z").is_err());
        assert!(parse_nvd_timestamp_seconds("2026-02-30T12:30:45Z").is_none());
        assert!(parse_nvd_timestamp_seconds("2026-02-29T12:30:45Z").is_none());
        assert!(parse_nvd_timestamp_seconds("2024-02-29T12:30:45Z").is_some());
    }
    #[test]
    fn converts_timestamps_to_monotonic_seconds() {
        let earlier = parse_nvd_timestamp_seconds("2026-12-11T12:30:45Z").unwrap();
        let later = parse_nvd_timestamp_seconds("2026-12-12T12:30:45Z").unwrap();
        assert_eq!(later - earlier, 86_400);
    }
}
