//! Conservative asset correlation and approval-gated advisory plan generation.
use crate::{CpeMatch, CveRecord};
use serde::{Deserialize, Serialize};

/// Operator-inventoried software asset. This record is not a network authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InventoryAsset {
    /// Stable operator-assigned asset identifier.
    pub asset_id: String,
    /// Stable assessment target identifier, resolved separately by authorization policy.
    pub target_id: String,
    /// Installed CPE 2.3 formatted string.
    pub cpe23: String,
    /// Operator-assigned business criticality from 0 (lowest) to 100 (highest).
    pub criticality: u8,
}

/// Conservative result of comparing an inventory asset with one CVE.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AssetMatchStatus {
    /// Exact CPE product identity and exact version match a vulnerable NVD CPE criterion.
    Affected,
    /// Exact CPE product identity is known, but a version range or wildcard prevents a decision.
    Indeterminate,
    /// All applicable vulnerable criteria are definitively inconsistent with this asset.
    NotAffected,
}

/// Result of correlating one CVE with one inventory asset.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AssetCveMatch {
    /// CVE identifier.
    pub cve_id: String,
    /// Operator inventory asset identifier.
    pub asset_id: String,
    /// Assessment target identifier, not a grant of permission.
    pub target_id: String,
    /// Conservative match outcome.
    pub status: AssetMatchStatus,
    /// Relative triage priority from 0 to 100; not exploitability probability.
    pub priority: u8,
}

/// A reviewed, low-impact test catalogue entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogueTest {
    /// Stable test identifier.
    pub test_id: String,
    /// CVEs this test is designed to help validate.
    pub cve_ids: Vec<String>,
    /// Exact path the test would request.
    pub path: String,
    /// Only safe first-tier HTTP methods are represented.
    pub method: crate::ProbeMethod,
}

/// One proposed test. It cannot be executed without separate authorization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProposedProbe {
    /// Related CVE identifier.
    pub cve_id: String,
    /// Operator inventory asset identifier.
    pub asset_id: String,
    /// Assessment target identifier.
    pub target_id: String,
    /// Catalogue test identifier.
    pub test_id: String,
    /// Exact catalogue path.
    pub path: String,
    /// Catalogue method.
    pub method: crate::ProbeMethod,
}

/// An approval-required assessment proposal. It contains no live authorization token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProposedAssessmentPlan {
    /// Stable proposal identifier supplied by the caller.
    pub plan_id: String,
    /// Ranked asset/CVE correlation results, including unresolved cases.
    pub matches: Vec<AssetCveMatch>,
    /// Tests proposed only for exact affected matches.
    pub probes: Vec<ProposedProbe>,
    /// Always true: an operator must approve and supply independent live authorization.
    pub operator_approval_required: bool,
}

/// Correlate an NVD record against one operator-inventoried CPE 2.3 asset.
pub fn correlate_asset(record: &CveRecord, asset: &InventoryAsset) -> AssetCveMatch {
    let mut saw_indeterminate = false;
    let mut saw_vulnerable_criterion = false;

    for criterion in &record.affected_cpe {
        if !criterion.vulnerable {
            continue;
        }
        saw_vulnerable_criterion = true;
        match compare_cpe(criterion, &asset.cpe23) {
            AssetMatchStatus::Affected => {
                return AssetCveMatch {
                    cve_id: record.id.clone(),
                    asset_id: asset.asset_id.clone(),
                    target_id: asset.target_id.clone(),
                    status: AssetMatchStatus::Affected,
                    priority: priority(record, asset),
                };
            }
            AssetMatchStatus::Indeterminate => saw_indeterminate = true,
            AssetMatchStatus::NotAffected => {}
        }
    }

    let status = if !saw_vulnerable_criterion || saw_indeterminate {
        AssetMatchStatus::Indeterminate
    } else {
        AssetMatchStatus::NotAffected
    };
    AssetCveMatch {
        cve_id: record.id.clone(),
        asset_id: asset.asset_id.clone(),
        target_id: asset.target_id.clone(),
        status,
        priority: priority(record, asset),
    }
}

/// Build a proposal from inventory, CVE records and reviewed catalogue tests.
/// Only exact affected matches receive proposed probes; indeterminate matches remain review-only.
pub fn build_assessment_plan(
    plan_id: impl Into<String>,
    records: &[CveRecord],
    assets: &[InventoryAsset],
    catalogue: &[CatalogueTest],
) -> ProposedAssessmentPlan {
    let mut matches = Vec::new();
    let mut probes = Vec::new();

    for record in records {
        for asset in assets {
            let matched = correlate_asset(record, asset);
            if matched.status == AssetMatchStatus::Affected {
                for test in catalogue.iter().filter(|test| test.cve_ids.iter().any(|id| id == &record.id)) {
                    probes.push(ProposedProbe {
                        cve_id: record.id.clone(),
                        asset_id: asset.asset_id.clone(),
                        target_id: asset.target_id.clone(),
                        test_id: test.test_id.clone(),
                        path: test.path.clone(),
                        method: test.method,
                    });
                }
            }
            matches.push(matched);
        }
    }

    matches.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.cve_id.cmp(&b.cve_id)).then_with(|| a.asset_id.cmp(&b.asset_id)));
    ProposedAssessmentPlan {
        plan_id: plan_id.into(),
        matches,
        probes,
        operator_approval_required: true,
    }
}

fn priority(record: &CveRecord, asset: &InventoryAsset) -> u8 {
    let cvss = record.cvss_score.unwrap_or(0.0).clamp(0.0, 10.0);
    let score = (cvss * 6.5).round() as u16
        + u16::from(asset.criticality.min(100)) * 15 / 100
        + if record.in_cisa_kev { 25 } else { 0 };
    score.min(100) as u8
}

fn compare_cpe(criterion: &CpeMatch, installed: &str) -> AssetMatchStatus {
    let Ok(installed_cpe) = installed.parse::<rune_cve::Cpe>() else { return AssetMatchStatus::Indeterminate; };
    if !installed.starts_with("cpe:2.3:") || installed_cpe.part().is_none() || installed_cpe.vendor().is_none() || installed_cpe.product().is_none() || installed_cpe.version().is_none() {
        return AssetMatchStatus::Indeterminate;
    }
    let Some(names) = &criterion.resolved_cpe_names else { return AssetMatchStatus::Indeterminate; };
    if names.is_empty() { return AssetMatchStatus::Indeterminate; }
    for name in names {
        let Ok(dictionary_cpe) = name.parse::<rune_cve::Cpe>() else { return AssetMatchStatus::Indeterminate; };
        if installed_cpe == dictionary_cpe { return AssetMatchStatus::Affected; }
    }
    if has_unescaped_wildcard(installed) { AssetMatchStatus::Indeterminate } else { AssetMatchStatus::NotAffected }
}

/// Detect wildcard syntax without treating escaped literal characters as patterns.
fn has_unescaped_wildcard(cpe: &str) -> bool {
    let mut escaped = false;
    for ch in cpe.chars() {
        if escaped { escaped = false; }
        else if ch == '\\' { escaped = true; }
        else if ch == '*' || ch == '?' { return true; }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CpeMatch, IntelligenceSource};

    fn record(criteria: &str, vulnerable: bool) -> CveRecord {
        CveRecord {
            id: "CVE-2026-12345".into(),
            description: None,
            cvss_score: Some(8.0),
            cvss_vector: None,
            cvss_version: Some("3.1".into()),
            published: None,
            last_modified: None,
            affected_cpe: vec![CpeMatch {
                criteria: criteria.into(),
                match_criteria_id: Some("11111111-1111-4111-8111-111111111111".into()),
                resolved_cpe_names: Some(vec![criteria.to_owned()]),
                vulnerable,
                version_start_including: None,
                version_start_excluding: None,
                version_end_including: None,
                version_end_excluding: None,
            }],
            references: vec![],
            in_cisa_kev: false,
            kev_required_action: None,
            kev_due_date: None,
            sources: vec![IntelligenceSource::Nvd],
        }
    }

    fn asset(version: &str) -> InventoryAsset {
        InventoryAsset {
            asset_id: "asset-1".into(),
            target_id: "target-1".into(),
            cpe23: format!("cpe:2.3:a:vendor:product:{version}:*:*:*:*:*:*:*"),
            criticality: 80,
        }
    }

    #[test]
    fn exact_product_and_version_is_affected() {
        let cve = record("cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", true);
        assert_eq!(correlate_asset(&cve, &asset("1.2.3")).status, AssetMatchStatus::Affected);
    }

    #[test]
    fn exact_version_mismatch_is_not_affected() {
        let cve = record("cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", true);
        assert_eq!(correlate_asset(&cve, &asset("1.2.4")).status, AssetMatchStatus::NotAffected);
    }

    #[test]
    fn version_wildcards_and_ranges_remain_indeterminate() {
        let mut wildcard = record("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", true);
        wildcard.affected_cpe[0].resolved_cpe_names = None;
        assert_eq!(correlate_asset(&wildcard, &asset("1.2.3")).status, AssetMatchStatus::Indeterminate);
        let mut ranged = record("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", true);
        ranged.affected_cpe[0].resolved_cpe_names = None;
        ranged.affected_cpe[0].version_end_including = Some("2.0".into());
        assert_eq!(correlate_asset(&ranged, &asset("1.2.3")).status, AssetMatchStatus::Indeterminate);
    }

    #[test]
    fn non_vulnerable_cpe_does_not_create_a_finding() {
        let cve = record("cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", false);
        assert_eq!(correlate_asset(&cve, &asset("1.2.3")).status, AssetMatchStatus::Indeterminate);
    }

    #[test]
    fn plans_require_approval_and_only_propose_exact_matches() {
        let cve = record("cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", true);
        let tests = vec![CatalogueTest {
            test_id: "http-head-check".into(),
            cve_ids: vec![cve.id.clone()],
            path: "/".into(),
            method: crate::ProbeMethod::Head,
        }];
        let plan = build_assessment_plan("proposal-1", &[cve], &[asset("1.2.3")], &tests);
        assert!(plan.operator_approval_required);
        assert_eq!(plan.probes.len(), 1);
        assert_eq!(plan.probes[0].test_id, "http-head-check");
    }
}
