use probe_engine::{EpssFreshness, EpssStore};
use std::{error::Error, fs, path::PathBuf};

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
            let store_path = PathBuf::from(args.next().ok_or("import requires snapshot path")?);
            let source_date = args.next().ok_or("import requires source date YYYY-MM-DD")?;
            let fetched_at = args.next().ok_or("import requires retrieval timestamp RFC3339 UTC")?;
            if args.next().is_some() { return Err("unexpected extra arguments".into()); }
            let input = fs::read_to_string(csv)?;
            let store = EpssStore::open(store_path)?;
            let count = store.import_csv(&input, &source_date, &fetched_at)?;
            println!("Committed {count} EPSS records; source_date={source_date}; fetched_at={fetched_at}");
            println!("Import replaces the EPSS snapshot only after complete validation. It does not modify NVD/KEV records or authorize assessments.");
        }
        Some("list") => {
            let store_path = PathBuf::from(args.next().ok_or("list requires snapshot path")?);
            let today = args.next().ok_or("list requires today's date YYYY-MM-DD for freshness evaluation")?;
            let max_age = args.next().unwrap_or_else(|| "14".to_owned()).parse::<u32>()?;
            if args.next().is_some() { return Err("unexpected extra arguments".into()); }
            let store = EpssStore::open(store_path)?;
            let snapshot = store.load()?.ok_or("no EPSS snapshot is committed")?;
            let freshness = snapshot.freshness(&today, max_age)?;
            println!("EPSS source_date={} fetched_at={} freshness={:?} records={}", snapshot.source_date, snapshot.fetched_at, freshness, snapshot.records.len());
            let mut records: Vec<_> = snapshot.records.values().collect();
            records.sort_by(|a,b| b.score.total_cmp(&a.score).then_with(|| b.percentile.total_cmp(&a.percentile)).then_with(|| a.cve_id.cmp(&b.cve_id)));
            for record in records.into_iter().take(25) {
                println!("{} epss={:.6} percentile={:.6}", record.cve_id, record.score, record.percentile);
            }
            if freshness != EpssFreshness::Current {
                println!("WARNING: EPSS data is not current under the supplied freshness policy; do not interpret absent/stale scores as low risk.");
            }
        }
        _ => {
            println!("Stovecoil EPSS sidecar");
            println!("  epss import <csv> <snapshot> <source-date YYYY-MM-DD> <fetched-at RFC3339-UTC>");
            println!("  epss list <snapshot> <today YYYY-MM-DD> [max-age-days; default 14]");
        }
    }
    Ok(())
}
