//! Canadian Centre for Cyber Security (CSE) alerts and advisories.
use crate::{CveRecord, IntelligenceSource, valid_cve_id};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use url::Url;

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 5_000;
const MAX_TITLE_BYTES: usize = 1_024;
const MAX_SUMMARY_BYTES: usize = 16 * 1_024;
const MAX_LINK_BYTES: usize = 2_048;

/// Classification used by the Cyber Centre feed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CyberCentreAdvisoryType {
    /// Cyber Centre alert, usually designated ALxx-xxx.
    Alert,
    /// Vendor or product security advisory, usually designated AVxx-xxx.
    Advisory,
    /// Advisory explicitly marked for control systems.
    ControlSystemAdvisory,
    /// Feed entry that does not fit the known categories.
    Other,
}

/// A normalized Canadian Cyber Centre feed entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CyberCentreAdvisory {
    /// Stable Atom entry identifier.
    pub entry_id: String,
    /// Cyber Centre serial, such as AL26-030 or AV26-1252, when present.
    pub serial_number: Option<String>,
    /// Advisory category.
    pub kind: CyberCentreAdvisoryType,
    /// Human-readable title.
    pub title: String,
    /// Canonical Cyber Centre page URL. Only HTTPS cyber.gc.ca links are accepted.
    pub url: String,
    /// Publication timestamp supplied by the feed.
    pub published: Option<String>,
    /// Last update timestamp supplied by the feed.
    pub updated: Option<String>,
    /// Plain-text summary; treated as untrusted advisory content.
    pub summary: String,
    /// CVE identifiers explicitly mentioned in title or summary.
    pub cve_ids: Vec<String>,
}

impl CyberCentreAdvisory {
    /// Attach this advisory to a CVE only when the feed explicitly names that CVE.
    ///
    /// This records provenance and a source URL; it does not assert exploitability,
    /// create an asset match, authorize a target, or schedule a probe.
    pub fn enrich_cve_record(&self, record: &mut CveRecord) -> bool {
        if !self.cve_ids.iter().any(|id| id == &record.id) {
            return false;
        }
        if !record.sources.contains(&IntelligenceSource::CyberCentre) {
            record.sources.push(IntelligenceSource::CyberCentre);
        }
        if !record.references.contains(&self.url) {
            record.references.push(self.url.clone());
        }
        if let Some(serial) = &self.serial_number {
            if !record.cyber_centre_advisories.contains(serial) {
                record.cyber_centre_advisories.push(serial.clone());
            }
        }
        true
    }
}

/// Parse the official Cyber Centre Atom/RSS feed into bounded advisory records.
///
/// The parser does not follow entry links. It accepts only HTTPS links whose host
/// is cyber.gc.ca or www.cyber.gc.ca and extracts CVE identifiers as references.
pub fn parse_cyber_centre_feed(
    input: &str,
) -> Result<Vec<CyberCentreAdvisory>, CyberCentreFeedError> {
    if input.len() > MAX_FEED_BYTES {
        return Err(CyberCentreFeedError::FeedTooLarge);
    }

    let mut reader = Reader::from_str(input);
    reader.config_mut().trim_text(true);
    let mut entries = Vec::new();
    let mut current: Option<FeedEntry> = None;
    let mut active_field: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "entry" || name == "item" {
                    if current.is_some() {
                        return Err(CyberCentreFeedError::MalformedXml);
                    }
                    current = Some(FeedEntry::default());
                } else if current.is_some() {
                    if name == "link" {
                        capture_link_attributes(&event, current.as_mut().unwrap())?;
                    } else if is_text_field(&name) {
                        active_field = Some(name);
                    }
                }
            }
            Ok(Event::Empty(event)) => {
                if current.is_some() && local_name(event.name().as_ref()) == "link" {
                    capture_link_attributes(&event, current.as_mut().unwrap())?;
                }
            }
            Ok(Event::Text(event)) => {
                if let (Some(entry), Some(field)) = (current.as_mut(), active_field.as_deref()) {
                    entry.append(field, event.as_ref())?;
                }
            }
            Ok(Event::CData(event)) => {
                if let (Some(entry), Some(field)) = (current.as_mut(), active_field.as_deref()) {
                    entry.append(field, event.as_ref())?;
                }
            }
            Ok(Event::End(event)) => {
                let name = local_name(event.name().as_ref());
                if name == "entry" || name == "item" {
                    let entry = current.take().ok_or(CyberCentreFeedError::MalformedXml)?;
                    if let Some(advisory) = normalize_entry(entry)? {
                        entries.push(advisory);
                        if entries.len() > MAX_ENTRIES {
                            return Err(CyberCentreFeedError::TooManyEntries);
                        }
                    }
                    active_field = None;
                } else if is_text_field(&name) {
                    active_field = None;
                }
            }
            Ok(Event::GeneralRef(event)) => {
                if let (Some(entry), Some(field)) = (current.as_mut(), active_field.as_deref()) {
                    let reference = event.as_ref();
                    let resolved = quick_xml::escape::resolve_predefined_entity(reference)
                        .map(str::to_owned)
                        .or_else(|| {
                            event
                                .resolve_char_ref()
                                .ok()
                                .flatten()
                                .map(|c| c.to_string())
                        })
                        .ok_or(CyberCentreFeedError::MalformedXml)?;
                    entry.append(field, &resolved)?;
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(CyberCentreFeedError::MalformedXml),
        }
    }

    if current.is_some() {
        return Err(CyberCentreFeedError::MalformedXml);
    }
    Ok(entries)
}

#[derive(Default)]
struct FeedEntry {
    id: String,
    title: String,
    link: String,
    published: String,
    updated: String,
    summary: String,
}

impl FeedEntry {
    fn append(&mut self, field: &str, value: &str) -> Result<(), CyberCentreFeedError> {
        let target = match field {
            "id" | "guid" => &mut self.id,
            "title" => &mut self.title,
            "link" => &mut self.link,
            "published" | "pubDate" => &mut self.published,
            "updated" | "date" => &mut self.updated,
            "summary" | "description" | "content" => &mut self.summary,
            _ => return Ok(()),
        };
        let limit = match field {
            "title" => MAX_TITLE_BYTES,
            "link" => MAX_LINK_BYTES,
            "summary" | "description" | "content" => MAX_SUMMARY_BYTES,
            _ => MAX_LINK_BYTES,
        };
        if target.len().saturating_add(value.len()) > limit {
            return Err(CyberCentreFeedError::FieldTooLarge);
        }
        target.push_str(value);
        Ok(())
    }
}

fn is_text_field(name: &str) -> bool {
    matches!(
        name,
        "id" | "guid"
            | "title"
            | "link"
            | "published"
            | "pubDate"
            | "updated"
            | "date"
            | "summary"
            | "description"
            | "content"
    )
}

fn local_name(value: &str) -> String {
    value
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn capture_link_attributes(
    event: &quick_xml::events::BytesStart<'_>,
    entry: &mut FeedEntry,
) -> Result<(), CyberCentreFeedError> {
    let mut href = None;
    let mut rel = None;
    for attribute in event.attributes() {
        let attribute = attribute.map_err(|_| CyberCentreFeedError::MalformedXml)?;
        let key = local_name(attribute.key.as_ref());
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| CyberCentreFeedError::MalformedXml)?;
        match key.as_str() {
            "href" => href = Some(value.into_owned()),
            "rel" => rel = Some(value.into_owned()),
            _ => {}
        }
    }
    if rel.as_deref().is_none_or(|value| value == "alternate") {
        if let Some(href) = href {
            if href.len() > MAX_LINK_BYTES {
                return Err(CyberCentreFeedError::FieldTooLarge);
            }
            entry.link = href;
        }
    }
    Ok(())
}

fn normalize_entry(entry: FeedEntry) -> Result<Option<CyberCentreAdvisory>, CyberCentreFeedError> {
    let title = entry.title.trim().to_owned();
    if title.is_empty() {
        return Ok(None);
    }
    let url = validate_cyber_centre_url(&entry.link)?;
    let mut cve_ids = BTreeSet::new();
    for text in [&title, &entry.summary] {
        for candidate in extract_cve_ids(text) {
            cve_ids.insert(candidate);
        }
    }
    let serial_number = extract_serial(&title).or_else(|| extract_serial(&entry.summary));
    let kind = if title.to_ascii_lowercase().contains("[control systems]") {
        CyberCentreAdvisoryType::ControlSystemAdvisory
    } else if serial_number
        .as_deref()
        .is_some_and(|serial| serial.starts_with("AL"))
    {
        CyberCentreAdvisoryType::Alert
    } else if serial_number
        .as_deref()
        .is_some_and(|serial| serial.starts_with("AV"))
    {
        CyberCentreAdvisoryType::Advisory
    } else {
        CyberCentreAdvisoryType::Other
    };
    Ok(Some(CyberCentreAdvisory {
        entry_id: entry.id,
        serial_number,
        kind,
        title,
        url,
        published: nonempty(entry.published),
        updated: nonempty(entry.updated),
        summary: entry.summary,
        cve_ids: cve_ids.into_iter().collect(),
    }))
}

fn validate_cyber_centre_url(value: &str) -> Result<String, CyberCentreFeedError> {
    let parsed = Url::parse(value).map_err(|_| CyberCentreFeedError::InvalidAdvisoryUrl)?;
    if parsed.scheme() != "https"
        || !matches!(parsed.host_str(), Some("cyber.gc.ca" | "www.cyber.gc.ca"))
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return Err(CyberCentreFeedError::InvalidAdvisoryUrl);
    }
    Ok(parsed.to_string())
}

fn extract_cve_ids(text: &str) -> Vec<String> {
    let mut output = Vec::new();
    for (start, _) in text.match_indices("CVE-") {
        let tail = &text[start..];
        let bytes = tail.as_bytes();
        let mut index = 4;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'-' {
            index += 1;
            let number_start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            let candidate = &tail[..index];
            if index > number_start && valid_cve_id(candidate) {
                output.push(candidate.to_owned());
            }
        }
    }
    output
}

fn extract_serial(text: &str) -> Option<String> {
    for prefix in ["AL", "AV"] {
        for (start, _) in text.match_indices(prefix) {
            let tail = &text[start..];
            let bytes = tail.as_bytes();
            let mut index = 2;
            let year_start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() && index - year_start < 2 {
                index += 1;
            }
            if index - year_start != 2 || bytes.get(index) != Some(&b'-') {
                continue;
            }
            index += 1;
            let number_start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() && index - number_start < 4 {
                index += 1;
            }
            if index > number_start {
                return Some(tail[..index].to_owned());
            }
        }
    }
    None
}

fn nonempty(value: String) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Errors returned while parsing the official Cyber Centre feed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CyberCentreFeedError {
    /// Feed exceeded its byte ceiling.
    FeedTooLarge,
    /// Feed contains more entries than the parser accepts.
    TooManyEntries,
    /// A title, summary or link exceeded its field ceiling.
    FieldTooLarge,
    /// XML was malformed or could not be decoded.
    MalformedXml,
    /// Advisory URL was not an HTTPS Cyber Centre URL.
    InvalidAdvisoryUrl,
}

impl std::fmt::Display for CyberCentreFeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CyberCentreFeedError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cyber_centre_alert_and_cve_ids() {
        let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>tag:cyber.gc.ca,2026:AL26-030</id><title>AL26-030 - Critical vulnerability impacting Example - CVE-2026-12345</title><link rel="alternate" href="https://www.cyber.gc.ca/en/alerts-advisories/al26-030"/><published>2026-12-09T00:00:00Z</published><updated>2026-12-10T00:00:00Z</updated><summary>Update for CVE-2026-12345 and CVE-2026-54321.</summary></entry></feed>"#;
        let entries = parse_cyber_centre_feed(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].serial_number.as_deref(), Some("AL26-030"));
        assert_eq!(entries[0].kind, CyberCentreAdvisoryType::Alert);
        assert_eq!(entries[0].cve_ids, vec!["CVE-2026-12345", "CVE-2026-54321"]);
    }

    #[test]
    fn matching_advisory_enriches_cve_provenance_only() {
        let xml = r#"<feed><entry><id>x</id><title>AL26-030 Critical vulnerability CVE-2026-12345</title><link href="https://cyber.gc.ca/en/alerts-advisories/al26-030"/><summary>See CVE-2026-12345.</summary></entry></feed>"#;
        let advisory = parse_cyber_centre_feed(xml).unwrap().remove(0);
        let mut record = crate::parse_nvd_cve_response(
            r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-12345"}}]}"#,
        )
        .unwrap();
        assert!(advisory.enrich_cve_record(&mut record));
        assert!(record.sources.contains(&IntelligenceSource::CyberCentre));
        assert_eq!(record.cyber_centre_advisories, vec!["AL26-030"]);
        assert!(
            !advisory.enrich_cve_record(
                &mut crate::parse_nvd_cve_response(
                    r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-99999"}}]}"#
                )
                .unwrap()
            )
        );
    }
    #[test]
    fn rejects_non_cyber_centre_links() {
        let xml = r#"<feed><entry><id>x</id><title>AV26-001 Example</title><link href="https://attacker.example/advisory"/></entry></feed>"#;
        assert_eq!(
            parse_cyber_centre_feed(xml),
            Err(CyberCentreFeedError::InvalidAdvisoryUrl)
        );
    }

    #[test]
    fn ignores_advisories_without_cves_but_keeps_them_available() {
        let xml = r#"<feed><entry><id>x</id><title>AL26-002 Phishing campaign</title><link href="https://cyber.gc.ca/en/alerts-advisories/al26-002"/><summary>No CVE assigned.</summary></entry></feed>"#;
        let entries = parse_cyber_centre_feed(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].cve_ids.is_empty());
    }
}
