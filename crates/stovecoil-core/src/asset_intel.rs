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
    /// Inventory CPE matches an active NVD dictionary name for a vulnerable criterion.
    Affected,
    /// CPE or NVD expansion data is insufficient or ambiguous.
    Indeterminate,
    /// The original vulnerable CPE criterion is definitely disjoint from this asset.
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

#[derive(Clone, Debug, Eq, PartialEq)]
enum CpeComponent {
    Any,
    NotApplicable,
    Pattern(Vec<CpeToken>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CpeToken {
    Literal(char),
    Star,
    One,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ComponentMatch {
    Match,
    Disjoint,
    Indeterminate,
}

fn compare_cpe(criterion: &CpeMatch, installed: &str) -> AssetMatchStatus {
    let Some(names) = &criterion.resolved_cpe_names else {
        return AssetMatchStatus::Indeterminate;
    };
    if names.is_empty() {
        return AssetMatchStatus::Indeterminate;
    }
    let Some(target) = parse_cpe(installed) else {
        return AssetMatchStatus::Indeterminate;
    };
    if !target[..3].iter().all(is_literal_component) {
        return AssetMatchStatus::Indeterminate;
    }

    let mut unresolved = false;
    for name in names {
        let Some(source) = parse_cpe(name) else {
            return AssetMatchStatus::Indeterminate;
        };
        if !source[..3].iter().all(is_literal_component) {
            return AssetMatchStatus::Indeterminate;
        }
        match compare_cpe_names(&source, &target) {
            ComponentMatch::Match => return AssetMatchStatus::Affected,
            ComponentMatch::Indeterminate => unresolved = true,
            ComponentMatch::Disjoint => {},
        }
    }
    if unresolved {
        return AssetMatchStatus::Indeterminate;
    }

    // A missing dictionary match is not proof of absence for wildcard/range
    // criteria: an inventory CPE may not yet exist in NVD's dictionary.
    let Some(criteria) = parse_cpe(&criterion.criteria) else {
        return AssetMatchStatus::Indeterminate;
    };
    let criteria_match = if criterion.version_start_including.is_some()
        || criterion.version_start_excluding.is_some()
        || criterion.version_end_including.is_some()
        || criterion.version_end_excluding.is_some()
    {
        compare_cpe_names_except_version(&criteria, &target)
    } else {
        compare_cpe_names(&criteria, &target)
    };
    match criteria_match {
        ComponentMatch::Disjoint => AssetMatchStatus::NotAffected,
        ComponentMatch::Match | ComponentMatch::Indeterminate => AssetMatchStatus::Indeterminate,
    }
}

fn compare_cpe_names(source: &[CpeComponent], target: &[CpeComponent]) -> ComponentMatch {
    let mut unresolved = false;
    for (source_component, target_component) in source.iter().zip(target) {
        match compare_component(source_component, target_component) {
            ComponentMatch::Match => {},
            ComponentMatch::Disjoint => return ComponentMatch::Disjoint,
            ComponentMatch::Indeterminate => unresolved = true,
        }
    }
    if unresolved {
        ComponentMatch::Indeterminate
    } else {
        ComponentMatch::Match
    }
}

fn compare_cpe_names_except_version(
    source: &[CpeComponent],
    target: &[CpeComponent],
) -> ComponentMatch {
    let mut unresolved = false;
    for (index, (source_component, target_component)) in source.iter().zip(target).enumerate() {
        if index == 3 {
            continue;
        }
        match compare_component(source_component, target_component) {
            ComponentMatch::Match => {},
            ComponentMatch::Disjoint => return ComponentMatch::Disjoint,
            ComponentMatch::Indeterminate => unresolved = true,
        }
    }
    if unresolved {
        ComponentMatch::Indeterminate
    } else {
        ComponentMatch::Match
    }
}
/// Parse a bounded CPE 2.3 formatted string into its eleven components.
fn parse_cpe(value: &str) -> Option<Vec<CpeComponent>> {
    if value.len() > 4096 || !value.starts_with("cpe:2.3:") {
        return None;
    }
    let mut fields = vec![String::new()];
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            fields.last_mut()?.push(ch);
            escaped = false;
        } else if ch == '\\' {
            fields.last_mut()?.push(ch);
            escaped = true;
        } else if ch == ':' {
            fields.push(String::new());
        } else {
            fields.last_mut()?.push(ch);
        }
    }
    if escaped || fields.len() != 13 || fields[0] != "cpe" || fields[1] != "2.3" {
        return None;
    }
    fields.into_iter().skip(2).map(|field| parse_component(&field)).collect()
}

fn parse_component(value: &str) -> Option<CpeComponent> {
    if value.is_empty() {
        return None;
    }
    if value == "*" {
        return Some(CpeComponent::Any);
    }
    if value == "-" {
        return Some(CpeComponent::NotApplicable);
    }

    let mut tokens = Vec::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => tokens.push(CpeToken::Literal(chars.next()?.to_ascii_lowercase())),
            '*' => tokens.push(CpeToken::Star),
            '?' => tokens.push(CpeToken::One),
            literal => tokens.push(CpeToken::Literal(literal.to_ascii_lowercase())),
        }
    }
    // NISTIR 7696 §5.2 permits unquoted wildcards only at the
    // beginning and/or end of an attribute value. At either edge, a
    // wildcard run is either one asterisk or one-or-more question marks;
    // mixed runs (for example "*?foo") are not conformant.
    let first_literal = tokens.iter().position(|token| matches!(token, CpeToken::Literal(_)));
    let last_literal = tokens.iter().rposition(|token| matches!(token, CpeToken::Literal(_)));
    let valid_edge = |edge: &[CpeToken]| {
        edge.is_empty()
            || edge.iter().all(|token| matches!(token, CpeToken::One))
            || (edge.len() == 1 && matches!(edge[0], CpeToken::Star))
    };
    let valid_wildcards = match (first_literal, last_literal) {
        (Some(first), Some(last)) => {
            valid_edge(&tokens[..first])
                && valid_edge(&tokens[last + 1..])
                && tokens[first..=last]
                    .iter()
                    .all(|token| matches!(token, CpeToken::Literal(_)))
        }
        (None, None) => valid_edge(&tokens),
        _ => false,
    };
    if !valid_wildcards {
        return None;
    }
    Some(CpeComponent::Pattern(tokens))
}

fn compare_component(source: &CpeComponent, target: &CpeComponent) -> ComponentMatch {
    match (source, target) {
        (CpeComponent::Any, CpeComponent::Pattern(tokens)) if contains_wildcard(tokens) => {
            ComponentMatch::Indeterminate
        }
        (CpeComponent::Any, _) => ComponentMatch::Match,
        (CpeComponent::NotApplicable, CpeComponent::NotApplicable) => ComponentMatch::Match,
        (CpeComponent::NotApplicable, CpeComponent::Any) => ComponentMatch::Indeterminate,
        (CpeComponent::NotApplicable, CpeComponent::Pattern(tokens))
            if contains_wildcard(tokens) => ComponentMatch::Indeterminate,
        (CpeComponent::NotApplicable, _) => ComponentMatch::Disjoint,
        (CpeComponent::Pattern(_), CpeComponent::Any) => ComponentMatch::Indeterminate,
        (CpeComponent::Pattern(_), CpeComponent::NotApplicable) => ComponentMatch::Disjoint,
        (CpeComponent::Pattern(source_tokens), CpeComponent::Pattern(target_tokens)) => {
            if contains_wildcard(target_tokens) {
                return ComponentMatch::Indeterminate;
            }
            let target: Vec<char> = target_tokens
                .iter()
                .filter_map(|token| match token {
                    CpeToken::Literal(ch) => Some(*ch),
                    CpeToken::Star | CpeToken::One => None,
                })
                .collect();
            if glob_matches(source_tokens, &target) {
                ComponentMatch::Match
            } else {
                ComponentMatch::Disjoint
            }
        }
    }
}

fn is_literal_component(component: &CpeComponent) -> bool {
    matches!(component, CpeComponent::Pattern(tokens) if !contains_wildcard(tokens))
}

fn contains_wildcard(tokens: &[CpeToken]) -> bool {
    tokens.iter().any(|token| matches!(token, CpeToken::Star | CpeToken::One))
}

fn glob_matches(pattern: &[CpeToken], target: &[char]) -> bool {
    let (mut pattern_index, mut target_index) = (0, 0);
    let mut last_star: Option<(usize, usize)> = None;
    while target_index < target.len() {
        match pattern.get(pattern_index) {
            Some(CpeToken::Literal(ch))
                if ch.to_ascii_lowercase() == target[target_index].to_ascii_lowercase() =>
            {
                pattern_index += 1;
                target_index += 1;
            }
            Some(CpeToken::One) => {
                pattern_index += 1;
                target_index += 1;
            }
            Some(CpeToken::Star) => {
                last_star = Some((pattern_index, target_index));
                pattern_index += 1;
            }
            _ => match last_star {
                Some((star, consumed)) => {
                    pattern_index = star + 1;
                    target_index = consumed + 1;
                    last_star = Some((star, target_index));
                }
                None => return false,
            },
        }
    }
    pattern[pattern_index..]
        .iter()
        .all(|token| matches!(token, CpeToken::Star))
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
            cyber_centre_advisories: Vec::new(),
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
        ranged.affected_cpe[0].resolved_cpe_names = Some(vec![
            "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*".into(),
        ]);
        ranged.affected_cpe[0].version_end_including = Some("2.0".into());
        assert_eq!(correlate_asset(&ranged, &asset("1.2.3")).status, AssetMatchStatus::Indeterminate);
    }

    #[test]
    fn nvd_expanded_range_keeps_unlisted_versions_indeterminate() {
        let mut cve = record("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", true);
        cve.affected_cpe[0].resolved_cpe_names = Some(vec!["cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*".into()]);
        assert_eq!(correlate_asset(&cve, &asset("1.2.3")).status, AssetMatchStatus::Affected);
        assert_eq!(correlate_asset(&cve, &asset("1.2.4")).status, AssetMatchStatus::Indeterminate);
    }

    #[test]
    fn cpe_source_wildcards_match_concrete_inventory_components() {
        let mut cve = record("cpe:2.3:a:vendor:product:1.*:*:*:*:*:*:*:*", true);
        cve.affected_cpe[0].resolved_cpe_names = Some(vec!["cpe:2.3:a:vendor:product:1.*:*:*:*:*:*:*:*".into()]);
        assert_eq!(correlate_asset(&cve, &asset("1.2.3")).status, AssetMatchStatus::Affected);
        assert_eq!(correlate_asset(&cve, &asset("2.0")).status, AssetMatchStatus::NotAffected);
    }

    #[test]
    fn escaped_colons_remain_inside_cpe_components() {
        let cpe = "cpe:2.3:a:vendor:product\\:edition:1.0:*:*:*:*:*:*:*";
        let cve = record(cpe, true);
        let inventory = InventoryAsset { asset_id: "asset-escaped".into(), target_id: "target-escaped".into(), cpe23: cpe.into(), criticality: 50 };
        assert_eq!(correlate_asset(&cve, &inventory).status, AssetMatchStatus::Affected);
    }

    #[test]
    fn malformed_internal_wildcards_are_indeterminate() {
        let mut cve = record("cpe:2.3:a:vendor:prod*uct:1.0:*:*:*:*:*:*:*", true);
        cve.affected_cpe[0].resolved_cpe_names = Some(vec!["cpe:2.3:a:vendor:prod*uct:1.0:*:*:*:*:*:*:*".into()]);
        assert_eq!(correlate_asset(&cve, &asset("1.0")).status, AssetMatchStatus::Indeterminate);
    }
    #[test]
    fn cpe_wildcard_edge_vectors_follow_nistir_7696() {
        let valid = [
            "?foo",
            "??foo",
            "foo?",
            "foo???",
            "?foo*",
            "*foo?",
            "*foo*",
            "??foo???",
            "??",
            "*",
            r"foo\\*bar",
            r"foo\\?bar",
        ];
        for value in valid {
            assert!(
                parse_component(value).is_some(),
                "expected valid CPE component: {value}"
            );
        }

        let invalid = [
            "foo?bar",
            "foo??bar",
            "q??x",
            "foo*bar",
            "**foo",
            "bar***",
            "*?foobar",
            "foobar*?",
            "?*foo",
            "foo?*",
        ];
        for value in invalid {
            assert!(
                parse_component(value).is_none(),
                "expected invalid CPE component: {value}"
            );
        }
    }

    #[test]
    fn cpe_parser_rejects_malformed_and_oversized_inputs() {
        assert!(parse_cpe("").is_none());
        assert!(parse_cpe("cpe:2.3:a:v:p:1:*:*:*:*:*:*").is_none());
        assert!(parse_cpe("cpe:2.3:a:v:p:1:*:*:*:*:*:*:*\\").is_none());
        assert!(parse_cpe(&format!("cpe:2.3:a:v:{}:*:*:*:*:*:*:*", "p".repeat(4100))).is_none());
    }

    #[test]
    fn cpe_literal_comparison_is_case_insensitive() {
        let cve = record("cpe:2.3:a:VENDOR:Product:Release-1:*:*:*:*:*:*:*", true);
        let installed = InventoryAsset {
            asset_id: "asset-case".into(),
            target_id: "target-case".into(),
            cpe23: "cpe:2.3:a:vendor:product:release-1:*:*:*:*:*:*:*".into(),
            criticality: 50,
        };
        assert_eq!(correlate_asset(&cve, &installed).status, AssetMatchStatus::Affected);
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
