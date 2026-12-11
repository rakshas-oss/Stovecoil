//! Bounded clients for official CVE and exploited-vulnerability feeds.
use reqwest::{redirect::Policy, Client};
use serde_json::Value;
use stovecoil_core::{
    apply_cisa_kev_entry, apply_nvd_match_criteria_response, parse_nvd_cve_response,
    valid_cve_id, CveRecord, IntelligenceError,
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
        let response = self.client.get(CISA_KEV_ENDPOINT)
            .send().await.map_err(|error| CveFeedError::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(CveFeedError::HttpStatus(response.status().as_u16()));
        }
        let body = bounded_body(response, MAX_KEV_BYTES).await?;
        let catalog: Value = serde_json::from_slice(&body).map_err(|_| CveFeedError::InvalidJson)?;
        let entries = catalog.get("vulnerabilities").and_then(Value::as_array)
            .ok_or(CveFeedError::InvalidCatalog)?;
        let mut by_id = std::collections::BTreeMap::new();
        for entry in entries {
            let id = entry.get("cveID").and_then(Value::as_str)
                .filter(|id| valid_cve_id(id)).ok_or(CveFeedError::InvalidCatalog)?;
            by_id.insert(id.to_owned(), entry.clone());
        }
        Ok(CisaKevCatalog { entries: by_id })
    }
}


/// A reusable snapshot of the CISA Known Exploited Vulnerabilities catalog.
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
    /// HTTP transport failed.
    Transport(String),
    /// Normalization or enrichment failed.
    Intelligence(IntelligenceError),
}
impl std::fmt::Display for CveFeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for CveFeedError {}
