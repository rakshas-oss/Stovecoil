//! Produce a single mail-ready report from local inventory and CVE snapshots.

use probe_engine::{AssetInventoryStore, AssetLifecycleStatus};
use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, Write};
use std::path::Path;
use stovecoil_core::{AssetCveMatch, AssetMatchStatus, IntelligenceStore, build_assessment_plan};

const MAX_PAIRS: usize = 100_000;
const MAX_ROWS: usize = 100;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [inventory, intelligence] = args.as_slice() else {
        return Err("usage: stovecoil-alerts INVENTORY.json INTELLIGENCE.json".into());
    };
    let report = collect(Path::new(inventory), Path::new(intelligence))?;
    let mut out = io::stdout().lock();
    out.write_all(report.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn collect(inventory: &Path, intelligence: &Path) -> Result<String, Box<dyn Error>> {
    // Store::open can initialize new stores. Never treat a typo as a clean result.
    for path in [inventory, intelligence] {
        if !path.is_file() || path.metadata()?.len() == 0 {
            return Err("missing or empty alert input snapshot".into());
        }
    }
    let inventory = AssetInventoryStore::open(inventory)?;
    let statuses = inventory.lifecycle_statuses();
    let assets: Vec<_> = inventory
        .records()
        .into_iter()
        .filter(|r| statuses.get(&r.asset.asset_id) == Some(&AssetLifecycleStatus::Active))
        .map(|r| r.asset)
        .collect();
    let (_store, snapshot) = IntelligenceStore::open(intelligence)?;
    if snapshot.cve_records.is_empty() {
        return Err("no CVE records available for alerting".into());
    }
    check_limit(assets.len(), snapshot.cve_records.len())?;
    let records: Vec<_> = snapshot.cve_records.values().cloned().collect();
    let plan = build_assessment_plan("admin-alerts", &records, &assets, &[]);
    Ok(digest(&plan.matches))
}

fn check_limit(assets: usize, records: usize) -> Result<(), &'static str> {
    match assets.checked_mul(records) {
        Some(n) if n <= MAX_PAIRS => Ok(()),
        _ => Err("alert triage exceeds 100,000 comparisons"),
    }
}

fn digest(matches: &[AssetCveMatch]) -> String {
    use std::fmt::Write as _;

    // The planner orders matches by descending review priority.
    let mut seen = BTreeSet::new();
    let mut rows = String::new();
    for m in matches {
        if m.status != AssetMatchStatus::Affected || !seen.insert((&m.asset_id, &m.cve_id)) {
            continue;
        }
        if seen.len() <= MAX_ROWS {
            writeln!(
                rows,
                "asset={:?} target={:?} cve={:?} priority={}",
                m.asset_id, m.target_id, m.cve_id, m.priority
            )
            .expect("writing to a String cannot fail");
        }
    }
    if seen.is_empty() {
        return String::new();
    }
    if seen.len() > MAX_ROWS {
        rows.push_str("Report truncated. Run inventory-triage for the complete list.\n");
    }
    format!(
        "Stovecoil ALERT: {} affected asset/CVE pairs\n\
         Verify installed versions. A match does not prove exploitability.\n\
         {rows}",
        seen.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(status: AssetMatchStatus) -> AssetCveMatch {
        AssetCveMatch {
            asset_id: "node-1".into(),
            target_id: "rack\n2".into(),
            cve_id: "CVE-2026-1234".into(),
            priority: 91,
            status,
        }
    }

    #[test]
    fn quiet_without_affected_assets() {
        assert!(digest(&[]).is_empty());
        let cases = [
            finding(AssetMatchStatus::Indeterminate),
            finding(AssetMatchStatus::NotAffected),
        ];
        assert!(digest(&cases).is_empty());
    }

    #[test]
    fn one_line_per_affected_pair() {
        let report = digest(&[
            finding(AssetMatchStatus::Affected),
            finding(AssetMatchStatus::Indeterminate),
            finding(AssetMatchStatus::Affected),
        ]);
        assert_eq!(report.lines().count(), 3);
        assert!(report.contains("1 affected"));
        let row = r#"asset="node-1" target="rack\n2" cve="CVE-2026-1234" priority=91"#;
        assert!(report.contains(row));
    }

    #[test]
    fn bounded_digest_and_workload() {
        let cases: Vec<_> = (0..=MAX_ROWS)
            .map(|i| AssetCveMatch {
                asset_id: format!("node-{i}"),
                ..finding(AssetMatchStatus::Affected)
            })
            .collect();
        let report = digest(&cases);
        assert_eq!(report.matches("asset=").count(), MAX_ROWS);
        assert!(report.contains("101 affected"));
        assert!(report.contains("truncated"));
        assert!(check_limit(100, 1000).is_ok());
        assert!(check_limit(101, 1000).is_err());
        assert!(check_limit(usize::MAX, 2).is_err());
    }
}
