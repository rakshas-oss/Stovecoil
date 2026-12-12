use probe_engine::{
    epss_review_order_score, AssetInventoryStore, AssetLifecycleStatus, EpssFreshness,
    EpssRiskSignals, EpssStore,
};
use std::{collections::BTreeMap, error::Error, fs, path::PathBuf};
use stovecoil_core::{build_assessment_plan, AssetMatchStatus, IntelligenceStore};

fn main() {
    if let Err(error) = run() {
        eprintln!("epss: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("import") => {
            let csv = PathBuf::from(args.next().ok_or("import requires CSV path")?);
            let store_path =
                PathBuf::from(args.next().ok_or("import requires snapshot path")?);
            let source_date = args
                .next()
                .ok_or("import requires source date YYYY-MM-DD")?;
            let fetched_at = args
                .next()
                .ok_or("import requires retrieval timestamp RFC3339 UTC")?;
            if args.next().is_some() {
                return Err("unexpected extra arguments".into());
            }

            let input = fs::read_to_string(csv)?;
            let store = EpssStore::open(store_path)?;
            let count = store.import_csv(&input, &source_date, &fetched_at)?;
            println!(
                "Committed {count} EPSS records; source_date={source_date}; fetched_at={fetched_at}"
            );
            println!(
                "Import replaces the EPSS snapshot only after complete validation.                  It does not modify NVD/KEV records or authorize assessments."
            );
        }
        Some("list") => {
            let store_path =
                PathBuf::from(args.next().ok_or("list requires snapshot path")?);
            let today = args
                .next()
                .ok_or("list requires today's date YYYY-MM-DD for freshness evaluation")?;
            let max_age = args
                .next()
                .unwrap_or_else(|| "14".to_owned())
                .parse::<u32>()?;
            if args.next().is_some() {
                return Err("unexpected extra arguments".into());
            }

            let store = EpssStore::open(store_path)?;
            let snapshot = store.load()?.ok_or("no EPSS snapshot is committed")?;
            let freshness = snapshot.freshness(&today, max_age)?;
            println!(
                "EPSS source_date={} fetched_at={} freshness={freshness:?} records={}",
                snapshot.source_date,
                snapshot.fetched_at,
                snapshot.records.len()
            );

            let mut records: Vec<_> = snapshot.records.values().collect();
            records.sort_by(|a, b| {
                b.score
                    .total_cmp(&a.score)
                    .then_with(|| b.percentile.total_cmp(&a.percentile))
                    .then_with(|| a.cve_id.cmp(&b.cve_id))
            });
            for record in records.into_iter().take(25) {
                println!(
                    "{} epss={:.6} percentile={:.6}",
                    record.cve_id, record.score, record.percentile
                );
            }
            if freshness != EpssFreshness::Current {
                println!(
                    "WARNING: EPSS data is not current under the supplied freshness policy;                      do not interpret absent/stale scores as low risk."
                );
            }
        }
        Some("rank") => {
            let epss_path =
                PathBuf::from(args.next().ok_or("rank requires EPSS snapshot path")?);
            let inventory_path =
                PathBuf::from(args.next().ok_or("rank requires inventory path")?);
            let intelligence_path =
                PathBuf::from(args.next().ok_or("rank requires intelligence snapshot path")?);
            let today = args
                .next()
                .ok_or("rank requires today's date YYYY-MM-DD")?;
            let max_age = args
                .next()
                .unwrap_or_else(|| "14".to_owned())
                .parse::<u32>()?;
            if args.next().is_some() {
                return Err("unexpected extra arguments".into());
            }

            let epss_store = EpssStore::open(epss_path)?;
            let epss = epss_store.load()?.ok_or("no EPSS snapshot is committed")?;
            let freshness = epss.freshness(&today, max_age)?;

            let inventory = AssetInventoryStore::open(inventory_path)?;
            let statuses = inventory.lifecycle_statuses();
            let assets: Vec<_> = inventory
                .records()
                .into_iter()
                .filter(|record| {
                    statuses.get(&record.asset.asset_id)
                        == Some(&AssetLifecycleStatus::Active)
                })
                .map(|record| record.asset)
                .collect();

            let (_intelligence_lock, intelligence) =
                IntelligenceStore::open(intelligence_path)?;
            let records: Vec<_> = intelligence.cve_records.values().cloned().collect();
            let plan = build_assessment_plan("epss-operator-review", &records, &assets, &[]);
            let by_asset: BTreeMap<_, _> = assets
                .iter()
                .map(|asset| (asset.asset_id.as_str(), asset))
                .collect();
            let by_cve: BTreeMap<_, _> = records
                .iter()
                .map(|record| (record.id.as_str(), record))
                .collect();

            let mut ranked = Vec::new();
            for matched in plan.matches {
                let asset = by_asset
                    .get(matched.asset_id.as_str())
                    .ok_or("asset correlation invariant failed")?;
                let cve = by_cve
                    .get(matched.cve_id.as_str())
                    .ok_or("CVE correlation invariant failed")?;
                let epss_record = epss.get(&matched.cve_id);
                let score = epss_review_order_score(EpssRiskSignals {
                    epss: epss_record.map(|record| record.score),
                    epss_percentile: epss_record.map(|record| record.percentile),
                    in_kev: cve.in_cisa_kev,
                    cvss: cve.cvss_score.map(f64::from),
                    asset_criticality: asset.criticality,
                })?;
                ranked.push((
                    score,
                    matched,
                    epss_record.map(|record| (record.score, record.percentile)),
                ));
            }
            ranked.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.cve_id.cmp(&b.1.cve_id))
                    .then_with(|| a.1.asset_id.cmp(&b.1.asset_id))
            });

            println!(
                "EPSS-assisted inventory review: freshness={freshness:?};                  active_assets={}; CVEs={}; correlations={}",
                assets.len(),
                records.len(),
                ranked.len()
            );
            for (score, matched, epss_value) in ranked.into_iter().take(100) {
                let status = match matched.status {
                    AssetMatchStatus::Affected => "affected",
                    AssetMatchStatus::Indeterminate => "indeterminate",
                    AssetMatchStatus::NotAffected => "not_affected",
                };
                match epss_value {
                    Some((value, percentile)) => println!(
                        "review_score={score:04} asset={} cve={} match={status}                          epss={value:.6} percentile={percentile:.6} base_priority={}",
                        matched.asset_id, matched.cve_id, matched.priority
                    ),
                    None => println!(
                        "review_score={score:04} asset={} cve={} match={status}                          epss=missing percentile=missing base_priority={}",
                        matched.asset_id, matched.cve_id, matched.priority
                    ),
                }
            }

            println!(
                "Score components remain separate: EPSS 40%, KEV 30%, CVSS 20%,                  operator criticality 10%. Missing EPSS contributes no EPSS points                  and is explicitly labelled missing."
            );
            if freshness != EpssFreshness::Current {
                println!(
                    "WARNING: EPSS snapshot is stale/unknown under this policy;                      ranking is provisional and must not be interpreted as low risk."
                );
            }
            println!(
                "Read-only ranking only: no DNS resolution, authorization,                  probe request, or assessment dispatch."
            );
        }
        _ => {
            println!("Stovecoil EPSS sidecar");
            println!(
                "  epss import <csv> <snapshot> <source-date YYYY-MM-DD>                  <fetched-at RFC3339-UTC>"
            );
            println!(
                "  epss list <snapshot> <today YYYY-MM-DD>                  [max-age-days; default 14]"
            );
            println!(
                "  epss rank <snapshot> <inventory> <intelligence-store>                  <today YYYY-MM-DD> [max-age-days; default 14]"
            );
        }
    }
    Ok(())
}
