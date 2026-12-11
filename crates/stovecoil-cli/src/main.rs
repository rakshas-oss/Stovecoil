use probe_engine::{
    run_intelligence_sync_once, CveIntelligenceClient, CyberCentreFeedClient, FeedRunOutcome,
};
use std::{error::Error, path::PathBuf, time::Duration};
use stovecoil_core::{IntelligenceFeed, IntelligenceStore};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const DEFAULT_STORE: &str = "stovecoil-intelligence.json";
const DEFAULT_INTERVAL_SECONDS: u64 = 3_600;
const MIN_INTERVAL_SECONDS: u64 = 60;

#[derive(Debug)]
struct Config {
    command: String,
    store: PathBuf,
    bootstrap_start: Option<String>,
    interval: Duration,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("stovecoil: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let config = parse_args()?;
    if config.command == "demo" {
        demo();
        return Ok(());
    }
    if matches!(config.command.as_str(), "help" | "--help" | "-h") {
        print_help();
        return Ok(());
    }

    let (store, snapshot) = IntelligenceStore::open(&config.store)?;
    let nvd = CveIntelligenceClient::new()?;
    let cyber_centre = CyberCentreFeedClient::new()?;
    let bootstrap_start = match config.bootstrap_start {
        Some(value) => value,
        None => snapshot.nvd_checkpoint
            .map(|checkpoint| checkpoint.last_modified_end)
            .ok_or_else(|| input_error("a new store requires --bootstrap-start to avoid silently skipping historical NVD records"))?,
    };

    if config.command == "sync-once" {
        let report = run_cycle(&store, &nvd, &cyber_centre, &bootstrap_start).await?;
        if report {
            return Err("one or more intelligence feeds failed; inspect the per-feed report".into());
        }
        return Ok(());
    }

    loop {
        let failed = run_cycle(&store, &nvd, &cyber_centre, &bootstrap_start).await?;
        if failed {
            eprintln!("stovecoil: one or more feeds failed; retained prior committed data where applicable");
        }
        tokio::select! {
            _ = tokio::time::sleep(config.interval) => {}
            signal = tokio::signal::ctrl_c() => {
                signal?;
                println!("Shutdown requested; no new synchronization cycle will start.");
                break;
            }
        }
    }
    Ok(())
}

async fn run_cycle(
    store: &IntelligenceStore,
    nvd: &CveIntelligenceClient,
    cyber_centre: &CyberCentreFeedClient,
    bootstrap_start: &str,
) -> Result<bool, Box<dyn Error>> {
    let now = OffsetDateTime::now_utc().format(&Rfc3339)?;
    let report = run_intelligence_sync_once(store, nvd, cyber_centre, &now, bootstrap_start).await?;

    println!("Intelligence sync evaluated at {now}");
    for (feed, outcome) in &report.outcomes {
        println!("  {feed:?}: {outcome:?}");
    }
    for feed in [
        IntelligenceFeed::Nvd,
        IntelligenceFeed::CisaKev,
        IntelligenceFeed::CyberCentre,
    ] {
        if let Some(freshness) = report.snapshot.freshness.get(&feed) {
            println!(
                "  {feed:?} freshness: {:?}; last success: {}",
                freshness.state,
                freshness.last_successful_sync.as_deref().unwrap_or("never")
            );
        }
    }
    println!(
        "Committed snapshot: {} CVE records; NVD upserts: {}; KEV enrichments: {}",
        report.snapshot.cve_records.len(),
        report.commit_summary.nvd_records_upserted,
        report.commit_summary.kev_records_enriched
    );

    Ok(report.outcomes.values().any(|outcome| matches!(outcome, FeedRunOutcome::Failed(_))))
}

fn parse_args() -> Result<Config, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "help".to_owned());
    if !matches!(command.as_str(), "help" | "--help" | "-h" | "demo" | "sync-once" | "sync") {
        return Err(Box::new(input_error(format!("unknown command: {command}"))));
    }

    let mut store = PathBuf::from(DEFAULT_STORE);
    let mut bootstrap_start = None;
    let mut interval_seconds = DEFAULT_INTERVAL_SECONDS;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--store" => {
                store = PathBuf::from(args.next().ok_or_else(|| input_error("--store requires a path"))?);
            }
            "--bootstrap-start" => {
                bootstrap_start = Some(args.next().ok_or_else(|| input_error("--bootstrap-start requires a UTC timestamp"))?);
            }
            "--interval-seconds" => {
                interval_seconds = args.next()
                    .ok_or_else(|| input_error("--interval-seconds requires a positive integer"))?
                    .parse()
                    .map_err(|_| input_error("--interval-seconds must be an integer"))?;
            }
            _ => return Err(Box::new(input_error(format!("unknown argument: {argument}")))),
        }
    }

    if command == "sync" && interval_seconds < MIN_INTERVAL_SECONDS {
        return Err(Box::new(input_error(format!(
            "repeat interval must be at least {MIN_INTERVAL_SECONDS} seconds"
        ))));
    }

    Ok(Config {
        command,
        store,
        bootstrap_start,
        interval: Duration::from_secs(interval_seconds),
    })
}

fn input_error(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

fn print_help() {
    println!("Stovecoil — authorized security assessment and vulnerability intelligence");
    println!();
    println!("Commands:");
    println!("  demo                                      Run deterministic synthetic fixtures");
    println!("  sync-once [options]                      Run one official-feed synchronization");
    println!("  sync [options]                           Repeat synchronization until Ctrl-C");
    println!();
    println!("Options:");
    println!("  --store PATH                             Snapshot path (default: {DEFAULT_STORE})");
    println!("  --bootstrap-start RFC3339-UTC            Required for a new store; existing stores resume their saved cursor");
    println!("  --interval-seconds N                     Delay between cycles for 'sync' (default: {DEFAULT_INTERVAL_SECONDS}; minimum: {MIN_INTERVAL_SECONDS})");
    println!();
    println!("Only fixed official NVD, CISA KEV and Canadian Cyber Centre endpoints are contacted.");
    println!("This command retrieves intelligence only; it does not authorize or launch assessments.");
}

fn demo() {
    use probe_engine::{run_simulation, SyntheticTest};
    use stovecoil_core::{AuthorizationScope, TargetId};

    let target = TargetId::new("fixture:local-demo").expect("static target ID is valid");
    let scope = AuthorizationScope::new([target.clone()], 8).expect("static scope is valid");
    let tests = vec![
        SyntheticTest {
            id: "protocol-shape-001".into(),
            target: target.clone(),
            observation: "Synthetic service advertises an unexpected capability".into(),
            confidence: 72,
        },
        SyntheticTest {
            id: "defensive-header-001".into(),
            target,
            observation: "Synthetic fixture is missing a recommended defensive header".into(),
            confidence: 91,
        },
    ];

    match run_simulation(&scope, &tests) {
        Ok(findings) => {
            println!("Completed {} synthetic tests.", findings.len());
            for finding in findings {
                println!("[{}%] {}: {}", finding.confidence, finding.test_id, finding.observation);
            }
        }
        Err(error) => eprintln!("Assessment rejected by policy: {error}"),
    }
}
