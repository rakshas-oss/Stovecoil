//! Normalized vulnerability intelligence records and NVD/CISA parsing.
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provenance of an imported vulnerability record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum IntelligenceSource {
    /// National Vulnerability Database CVE API 2.0.
    Nvd,
    /// CISA Known Exploited Vulnerabilities catalog.
    CisaKev,
    /// Canadian Centre for Cyber Security alerts and advisories.
    CyberCentre,
}

/// A normalized CVE record. Feed content is intelligence, never authorization.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CveRecord {
    /// Canonical CVE identifier.
    pub id: String,
    /// English description when supplied.
    pub description: Option<String>,
    /// CVSS base score when supplied by NVD.
    pub cvss_score: Option<f32>,
    /// CVSS vector string when supplied by NVD.
    pub cvss_vector: Option<String>,
    /// CVSS version label.
    pub cvss_version: Option<String>,
    /// Publication timestamp from NVD.
    pub published: Option<String>,
    /// Last-modified timestamp from NVD.
    pub last_modified: Option<String>,
    /// CPE match records from NVD, including vulnerability and version-bound metadata.
    pub affected_cpe: Vec<CpeMatch>,
    /// Reference URLs from the CVE record. Never fetched automatically.
    pub references: Vec<String>,
    /// Whether CISA lists this CVE as known exploited.
    pub in_cisa_kev: bool,
    /// CISA required action, if present.
    pub kev_required_action: Option<String>,
    /// CISA remediation due date, if present.
    pub kev_due_date: Option<String>,
    /// Cyber Centre advisory serials that explicitly mention this CVE.
    #[serde(default)]
    pub cyber_centre_advisories: Vec<String>,
    /// Source records contributing to this normalized record.
    pub sources: Vec<IntelligenceSource>,
}

/// One NVD CPE match, retaining range bounds rather than flattening them away.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CpeMatch {
    /// Formatted CPE 2.3 criteria string.
    pub criteria: String,
    /// NVD match-criteria UUID used to resolve concrete dictionary CPE names.
    pub match_criteria_id: Option<String>,
    /// Concrete CPE dictionary names returned by NVD. None means unresolved.
    pub resolved_cpe_names: Option<Vec<String>>,
    /// Whether NVD marks this component as vulnerable.
    pub vulnerable: bool,
    /// Inclusive lower version bound, if supplied.
    pub version_start_including: Option<String>,
    /// Exclusive lower version bound, if supplied.
    pub version_start_excluding: Option<String>,
    /// Inclusive upper version bound, if supplied.
    pub version_end_including: Option<String>,
    /// Exclusive upper version bound, if supplied.
    pub version_end_excluding: Option<String>,
}

/// Parse a single CVE from an NVD CVE API 2.0 response.
pub fn parse_nvd_cve_response(input: &str) -> Result<CveRecord, IntelligenceError> {
    let root: Value = serde_json::from_str(input).map_err(|_| IntelligenceError::InvalidJson)?;
    let cve = root.get("vulnerabilities")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("cve"))
        .ok_or(IntelligenceError::MissingCve)?;
    let id = cve.get("id").and_then(Value::as_str)
        .filter(|id| valid_cve_id(id)).ok_or(IntelligenceError::InvalidCveId)?.to_owned();
    let description = cve.get("descriptions").and_then(Value::as_array)
        .and_then(|items| items.iter().find(|item| item.get("lang").and_then(Value::as_str) == Some("en")))
        .and_then(|item| item.get("value")).and_then(Value::as_str).map(str::to_owned);

    let (cvss_score, cvss_vector, cvss_version) = extract_cvss(cve.get("metrics"));
    let mut affected_cpe = Vec::new();
    collect_cpe_matches(cve.get("configurations"), &mut affected_cpe);
    affected_cpe.sort_by(|a, b| a.criteria.cmp(&b.criteria));
    affected_cpe.dedup();
    let references = cve.get("references").and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|item| item.get("url").and_then(Value::as_str).map(str::to_owned)).collect())
        .unwrap_or_default();

    Ok(CveRecord {
        id,
        description,
        cvss_score,
        cvss_vector,
        cvss_version,
        published: cve.get("published").and_then(Value::as_str).map(str::to_owned),
        last_modified: cve.get("lastModified").and_then(Value::as_str).map(str::to_owned),
        affected_cpe,
        references,
        in_cisa_kev: false,
        kev_required_action: None,
        kev_due_date: None,
        cyber_centre_advisories: Vec::new(),
        sources: vec![IntelligenceSource::Nvd],
    })
}

/// Enrich an NVD record from a parsed CISA KEV catalog entry.
pub fn apply_cisa_kev_entry(record: &mut CveRecord, entry: &Value) -> Result<(), IntelligenceError> {
    let id = entry.get("cveID").and_then(Value::as_str)
        .filter(|id| valid_cve_id(id)).ok_or(IntelligenceError::InvalidCveId)?;
    if id != record.id {
        return Err(IntelligenceError::CveIdMismatch);
    }
    record.in_cisa_kev = true;
    record.kev_required_action = entry.get("requiredAction").and_then(Value::as_str).map(str::to_owned);
    record.kev_due_date = entry.get("dueDate").and_then(Value::as_str).map(str::to_owned);
    if !record.sources.contains(&IntelligenceSource::CisaKev) {
        record.sources.push(IntelligenceSource::CisaKev);
    }
    Ok(())
}

/// Validate the canonical CVE identifier shape before using it in a query or key.
pub fn valid_cve_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else { return false };
    let Some((year, number)) = rest.split_once('-') else { return false };
    year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=19).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit())
}

fn extract_cvss(metrics: Option<&Value>) -> (Option<f32>, Option<String>, Option<String>) {
    let Some(metrics) = metrics else { return (None, None, None) };
    for (key, version) in [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")] {
        if let Some(item) = metrics.get(key).and_then(Value::as_array).and_then(|items| items.first()) {
            let data = item.get("cvssData").unwrap_or(item);
            let score = data.get("baseScore").and_then(Value::as_f64).map(|v| v as f32);
            let vector = data.get("vectorString").and_then(Value::as_str).map(str::to_owned);
            if score.is_some() || vector.is_some() {
                return (score, vector, Some(version.to_owned()));
            }
        }
    }
    (None, None, None)
}

fn collect_cpe_matches(value: Option<&Value>, output: &mut Vec<CpeMatch>) {
    match value {
        Some(Value::Object(map)) => {
            if let Some(criteria) = map.get("criteria").and_then(Value::as_str) {
                output.push(CpeMatch {
                    criteria: criteria.to_owned(),
                    match_criteria_id: map.get("matchCriteriaId").and_then(Value::as_str).map(str::to_owned),
                    resolved_cpe_names: None,
                    vulnerable: map.get("vulnerable").and_then(Value::as_bool).unwrap_or(false),
                    version_start_including: map.get("versionStartIncluding").and_then(Value::as_str).map(str::to_owned),
                    version_start_excluding: map.get("versionStartExcluding").and_then(Value::as_str).map(str::to_owned),
                    version_end_including: map.get("versionEndIncluding").and_then(Value::as_str).map(str::to_owned),
                    version_end_excluding: map.get("versionEndExcluding").and_then(Value::as_str).map(str::to_owned),
                });
            }
            for child in map.values() { collect_cpe_matches(Some(child), output); }
        }
        Some(Value::Array(items)) => for child in items { collect_cpe_matches(Some(child), output); },
        _ => {}
    }
}

/// Apply a complete NVD CPE Match Criteria API response to a CVE record.
///
/// Incomplete pages, missing criteria and inactive criteria remain unresolved.
pub fn apply_nvd_match_criteria_response(
    record: &mut CveRecord,
    input: &str,
) -> Result<(), IntelligenceError> {
    let root: Value = serde_json::from_str(input)
        .map_err(|_| IntelligenceError::InvalidJson)?;
    let entries = root
        .get("matchStrings")
        .and_then(Value::as_array)
        .ok_or(IntelligenceError::MissingMatchCriteria)?;
    let total = root
        .get("totalResults")
        .and_then(Value::as_u64)
        .ok_or(IntelligenceError::MissingMatchCriteria)?;
    let start_index = root
        .get("startIndex")
        .and_then(Value::as_u64)
        .ok_or(IntelligenceError::MissingMatchCriteria)?;
    if start_index != 0 || total != entries.len() as u64 {
        return Err(IntelligenceError::IncompleteMatchCriteria);
    }

    for entry in entries {
        let Some(id) = entry.get("matchCriteriaId").and_then(Value::as_str) else {
            continue;
        };
        let Some(criterion) = record.affected_cpe.iter_mut().find(|item| {
            item.match_criteria_id
                .as_deref()
                .is_some_and(|known| known.eq_ignore_ascii_case(id))
        }) else {
            continue;
        };
        let Some(criteria) = entry.get("criteria").and_then(Value::as_str) else {
            continue;
        };
        if !criteria.eq_ignore_ascii_case(&criterion.criteria) {
            continue;
        }
        if entry.get("status").and_then(Value::as_str) != Some("Active") {
            continue;
        }
        let Some(matches) = entry.get("matches").and_then(Value::as_array) else {
            continue;
        };
        let mut names = Vec::with_capacity(matches.len());
        let mut valid = true;
        for item in matches {
            match item.get("cpeName").and_then(Value::as_str) {
                Some(name) if name.starts_with("cpe:2.3:") => names.push(name.to_owned()),
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            names.sort();
            names.dedup();
            criterion.resolved_cpe_names = Some(names);
        }
    }
    Ok(())
}

/// Errors while validating or parsing vulnerability intelligence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntelligenceError {
    /// Input is not valid JSON.
    InvalidJson,
    /// NVD response contains no CVE record.
    MissingCve,
    /// CVE identifier is not canonical.
    InvalidCveId,
    /// KEV entry belongs to a different CVE.
    CveIdMismatch,
    /// NVD response did not contain match criteria data.
    MissingMatchCriteria,
    /// NVD match criteria response was paginated and therefore incomplete.
    IncompleteMatchCriteria,
}
impl std::fmt::Display for IntelligenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for IntelligenceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvd_cve_and_cvss_with_provenance() {
        let json = r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-02T00:00:00.000","descriptions":[{"lang":"en","value":"Example flaw"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*","matchCriteriaId":"11111111-1111-4111-8111-111111111111","vulnerable":true}]}]}],"references":[{"url":"https://vendor.example/advisory"}]}}]}"#;
        let record = parse_nvd_cve_response(json).unwrap();
        assert_eq!(record.id, "CVE-2026-12345");
        assert_eq!(record.cvss_score, Some(9.8));
        assert_eq!(record.affected_cpe.len(), 1);
        assert_eq!(record.affected_cpe[0].match_criteria_id.as_deref(), Some("11111111-1111-4111-8111-111111111111"));
        assert_eq!(record.references.len(), 1);
        assert_eq!(record.sources, vec![IntelligenceSource::Nvd]);
        assert!(!record.in_cisa_kev);
    }

    #[test]
    fn kev_enrichment_requires_matching_cve() {
        let mut record = parse_nvd_cve_response(r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345"}}]}"#).unwrap();
        let entry = serde_json::json!({"cveID":"CVE-2026-12345","requiredAction":"Apply vendor mitigation","dueDate":"2026-12-31"});
        apply_cisa_kev_entry(&mut record, &entry).unwrap();
        assert!(record.in_cisa_kev);
        assert_eq!(record.kev_due_date.as_deref(), Some("2026-12-31"));
        let wrong = serde_json::json!({"cveID":"CVE-2026-99999"});
        assert_eq!(apply_cisa_kev_entry(&mut record, &wrong), Err(IntelligenceError::CveIdMismatch));
    }

    #[test]
    fn resolves_match_criteria_to_official_dictionary_names() {
        let json = r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*","matchCriteriaId":"11111111-1111-4111-8111-111111111111","vulnerable":true}]}]}]}}]}"#;
        let mut record = parse_nvd_cve_response(json).unwrap();
        let resolved = r#"{"startIndex":0,"totalResults":1,"matchStrings":[{"matchCriteriaId":"11111111-1111-4111-8111-111111111111","criteria":"cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*","status":"Active","matches":[{"cpeName":"cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*"}]}]}"#;
        apply_nvd_match_criteria_response(&mut record, resolved).unwrap();
        assert_eq!(record.affected_cpe[0].resolved_cpe_names.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn inactive_or_mismatched_criteria_are_not_resolved() {
        let json = r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*","matchCriteriaId":"11111111-1111-4111-8111-111111111111","vulnerable":true}]}]}]}}]}"#;
        let mut record = parse_nvd_cve_response(json).unwrap();
        let inactive = r#"{"startIndex":0,"totalResults":1,"matchStrings":[{"matchCriteriaId":"11111111-1111-4111-8111-111111111111","criteria":"cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*","status":"Inactive","matches":[{"cpeName":"cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*"}]}]}"#;
        apply_nvd_match_criteria_response(&mut record, inactive).unwrap();
        assert!(record.affected_cpe[0].resolved_cpe_names.is_none());
    }
    #[test]
    fn refuses_partial_match_criteria_pages() {
        let mut record = parse_nvd_cve_response(r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345"}}]}"#).unwrap();
        let partial = r#"{"startIndex":0,"totalResults":501,"matchStrings":[]}"#;
        assert_eq!(
            apply_nvd_match_criteria_response(&mut record, partial),
            Err(IntelligenceError::IncompleteMatchCriteria)
        );
    }

    #[test]
    fn rejects_malformed_cve_identifiers() {
        assert!(valid_cve_id("CVE-2026-12345"));
        assert!(!valid_cve_id("CVE-26-123"));
        assert!(!valid_cve_id("CVE-2026-ABC"));
    }
}
