use probe_engine::{
    run_intelligence_sync_once, AssetReview, AssetReviewDecision, CrawlerQueueError,
    CveIntelligenceClient, CyberCentreFeedClient, DurableCrawlerQueue, FeedRunOutcome,
    AssetInventoryStore, AssetLifecycleAction, AssetLifecycleStatus, InventoryImportOutcome,
};
use std::{error::Error, path::PathBuf, time::Duration};
use stovecoil_core::{build_assessment_plan, AssetMatchStatus, IntelligenceFeed, IntelligenceStore, InventoryAsset};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const DEFAULT_STORE: &str = "stovecoil-intelligence.json";
const DEFAULT_QUEUE: &str = "stovecoil-crawler-queue.json";
const DEFAULT_INVENTORY: &str = "stovecoil-inventory.json";
const DEFAULT_INTERVAL_SECONDS: u64 = 3_600;
const MIN_INTERVAL_SECONDS: u64 = 60;
const MAX_INVENTORY_TRIAGE_PAIRS: usize = 100_000;

#[derive(Debug)]
struct Config {
    command: String,
    store: PathBuf,
    queue: PathBuf,
    inventory: PathBuf,
    asset_id: Option<String>,
    cpe23: Option<String>,
    criticality: Option<u8>,
    bootstrap_start: Option<String>,
    interval: Duration,
    sequence: Option<u64>,
    decision: Option<AssetReviewDecision>,
    reviewer: Option<String>,
    rationale: Option<String>,
    lifecycle_action: Option<String>,
    target_id: Option<String>,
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
    if config.command == "crawler-list" {
        return list_crawler_queue(&config.queue);
    }
    if config.command == "crawler-review" {
        return review_crawler_observation(&config);
    }
    if config.command == "inventory-list" {
        return list_asset_inventory(&config.inventory);
    }
    if config.command == "inventory-import" {
        return import_asset_inventory(&config);
    }
    if config.command == "inventory-triage" {
        return triage_asset_inventory(&config);
    }
    if config.command == "inventory-lifecycle" {
        return record_inventory_lifecycle(&config);
    }
    if config.command == "inventory-history" {
        return list_inventory_history(&config.inventory);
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

fn list_crawler_queue(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let queue = DurableCrawlerQueue::open(path)?;
    let records = queue.records();
    println!("Crawler queue: {} retained observation(s)", records.len());
    for record in records {
        let review = match record.review {
            None => "pending".to_owned(),
            Some(AssetReview::Approved { reviewer, .. }) => format!("approved by {reviewer:?}"),
            Some(AssetReview::Rejected { reviewer, .. }) => format!("rejected by {reviewer:?}"),
            Some(AssetReview::Deferred { reviewer, .. }) => format!("deferred by {reviewer:?}"),
            Some(AssetReview::Pending) => "invalid pending marker".to_owned(),
        };
        println!(
            "#{:06} source={:?} kind={:?} target={:?} instance={:?} observation={:?} review={}",
            record.sequence,
            record.observation.source,
            record.observation.kind,
            record.observation.target,
            record.observation.source_instance,
            record.observation.observation_id,
            review,
        );
        println!("  summary={:?}", record.observation.summary);
    }
    let promoted = queue.promoted_assets();
    println!("Promoted inventory entries: {}", promoted.len());
    println!("Listing is read-only; no authorization or assessment is created.");
    Ok(())
}

fn review_crawler_observation(config: &Config) -> Result<(), Box<dyn Error>> {
    let sequence = config.sequence.ok_or_else(|| input_error("crawler-review requires --sequence"))?;
    let decision = config.decision.ok_or_else(|| input_error("crawler-review requires --decision approve|reject|defer"))?;
    let reviewer = config.reviewer.as_deref().ok_or_else(|| input_error("crawler-review requires --reviewer"))?;
    let rationale = config.rationale.as_deref().ok_or_else(|| input_error("crawler-review requires --rationale"))?;
    let reviewed_at = u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .map_err(|_| input_error("system clock is before the Unix epoch"))?;

    let mut queue = DurableCrawlerQueue::open(&config.queue)?;
    match queue.review(sequence, decision, reviewer, reviewed_at, rationale) {
        Ok(()) => {
            println!("Recorded {decision:?} for crawler observation #{sequence}.");
            println!("This decision changes inventory review state only; it does not grant assessment authorization.");
            Ok(())
        }
        Err(CrawlerQueueError::CommittedButDurabilityUnconfirmed) => Err(
            "review may already be visible, but directory durability is unconfirmed; reopen and inspect the queue before retrying".into()
        ),
        Err(error) => Err(Box::new(error)),
    }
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

fn list_asset_inventory(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let inventory = AssetInventoryStore::open(path)?;
    let records = inventory.records();
    let statuses = inventory.lifecycle_statuses();
    println!("Asset inventory: {} retained record(s)", records.len());
    for record in records {
        let status = statuses.get(&record.asset.asset_id).copied().unwrap_or(AssetLifecycleStatus::Active);
        println!(
            "asset={:?} lifecycle={:?} target={:?} cpe23={:?} criticality={} source={:?} instance={:?} observation={:?}",
            record.asset.asset_id, status, record.asset.target_id, record.asset.cpe23,
            record.asset.criticality, record.provenance.observation.source,
            record.provenance.observation.source_instance,
            record.provenance.observation.observation_id,
        );
        println!(
            "  approved_by={:?} reviewed_at_unix_ms={} queue_sequence={} rationale={:?}",
            record.provenance.reviewer, record.provenance.reviewed_at_unix_ms,
            record.provenance.queue_sequence, record.provenance.rationale,
        );
    }
    println!("Inventory records are descriptive intelligence; they do not grant assessment authorization.");
    Ok(())
}

fn import_asset_inventory(config: &Config) -> Result<(), Box<dyn Error>> {
    let sequence = config.sequence.ok_or_else(|| input_error("inventory-import requires --sequence"))?;
    let asset_id = config.asset_id.as_deref().ok_or_else(|| input_error("inventory-import requires --asset-id"))?;
    let cpe23 = config.cpe23.as_deref().ok_or_else(|| input_error("inventory-import requires --cpe23"))?;
    let criticality = config.criticality.ok_or_else(|| input_error("inventory-import requires --criticality 0..100"))?;
    let queue = DurableCrawlerQueue::open(&config.queue)?;
    let mut inventory = AssetInventoryStore::open(&config.inventory)?;
    match inventory.import_approved(&queue, sequence, asset_id, cpe23, criticality)? {
        InventoryImportOutcome::Imported => println!("Imported approved observation #{sequence} as inventory asset {asset_id:?}."),
        InventoryImportOutcome::AlreadyPresent => println!("Observation #{sequence} is already present with identical inventory metadata."),
    }
    println!("This import does not create or modify network authorization and does not launch an assessment.");
    Ok(())
}


fn record_inventory_lifecycle(config: &Config) -> Result<(), Box<dyn Error>> {
    let asset_id = config.asset_id.as_deref().ok_or_else(|| input_error("inventory-lifecycle requires --asset-id"))?;
    let actor = config.reviewer.as_deref().ok_or_else(|| input_error("inventory-lifecycle requires --reviewer"))?;
    let rationale = config.rationale.as_deref().ok_or_else(|| input_error("inventory-lifecycle requires --rationale"))?;
    let action_name = config.lifecycle_action.as_deref().ok_or_else(|| input_error("inventory-lifecycle requires --action"))?;
    let occurred_at = u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .map_err(|_| input_error("system clock is before the Unix epoch"))?;
    let mut inventory = AssetInventoryStore::open(&config.inventory)?;
    let action = match action_name {
        "reconfirm" => AssetLifecycleAction::Reconfirmed,
        "retire" => AssetLifecycleAction::Retired,
        "reactivate" => AssetLifecycleAction::Reactivated,
        "change" => {
            let current = inventory.records().into_iter()
                .find(|record| record.asset.asset_id == asset_id)
                .ok_or_else(|| input_error("asset ID is not present in inventory"))?;
            let cpe23 = config.cpe23.as_deref().ok_or_else(|| input_error("change requires --cpe23"))?;
            let criticality = config.criticality.ok_or_else(|| input_error("change requires --criticality 0..100"))?;
            let target_id = config.target_id.as_deref().unwrap_or(&current.asset.target_id);
            AssetLifecycleAction::Changed { asset: InventoryAsset {
                asset_id: current.asset.asset_id,
                target_id: target_id.to_owned(),
                cpe23: cpe23.to_owned(),
                criticality,
            }}
        }
        _ => return Err(input_error("--action must be reconfirm, change, retire, or reactivate").into()),
    };
    let sequence = inventory.record_lifecycle_event(asset_id, action, actor, occurred_at, rationale)?;
    println!("Recorded inventory lifecycle event #{sequence} for {asset_id:?}.");
    println!("The event is append-only. Retirement does not delete the asset or its provenance; no authorization or assessment is created.");
    Ok(())
}

fn list_inventory_history(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let inventory = AssetInventoryStore::open(path)?;
    println!("Inventory lifecycle history: {} event(s)", inventory.lifecycle_events().len());
    for event in inventory.lifecycle_events() {
        println!("#{:06} asset={:?} action={:?} actor={:?} at={} rationale={:?}",
            event.sequence, event.asset_id, event.action, event.actor,
            event.occurred_at_unix_ms, event.rationale);
    }
    println!("History is append-only; no authorization or assessment is created.");
    Ok(())
}

fn triage_asset_inventory(config: &Config) -> Result<(), Box<dyn Error>> {
    let inventory = AssetInventoryStore::open(&config.inventory)?;
    let statuses = inventory.lifecycle_statuses();
    let assets: Vec<_> = inventory.records().into_iter()
        .filter(|record| statuses.get(&record.asset.asset_id) == Some(&AssetLifecycleStatus::Active))
        .map(|record| record.asset).collect();
    let (_store, intelligence) = IntelligenceStore::open(&config.store)?;
    let records: Vec<_> = intelligence.cve_records.values().cloned().collect();
    let pair_count = assets.len().checked_mul(records.len())
        .ok_or_else(|| input_error("inventory triage pair count overflowed"))?;
    if pair_count > MAX_INVENTORY_TRIAGE_PAIRS {
        return Err(input_error(format!(
            "inventory triage would evaluate {pair_count} asset/CVE pairs; limit is {MAX_INVENTORY_TRIAGE_PAIRS}"
        )).into());
    }
    let plan = build_assessment_plan("operator-inventory-triage", &records, &assets, &[]);
    println!(
        "Inventory triage: {} asset(s), {} CVE record(s), {} correlation(s)",
        assets.len(), records.len(), plan.matches.len()
    );
    for matched in plan.matches {
        let status = match matched.status {
            AssetMatchStatus::Affected => "affected",
            AssetMatchStatus::Indeterminate => "indeterminate",
            AssetMatchStatus::NotAffected => "not_affected",
        };
        println!(
            "asset={:?} cve={} status={} priority={}",
            matched.asset_id, matched.cve_id, status, matched.priority
        );
    }
    println!("Priority is a review-ordering score, not exploitability probability. No probes or authorization are created.");
    Ok(())
}

fn parse_args() -> Result<Config, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "help".to_owned());
    if !matches!(command.as_str(), "help" | "--help" | "-h" | "demo" | "sync-once" | "sync" | "crawler-list" | "crawler-review" | "inventory-list" | "inventory-import" | "inventory-triage" | "inventory-lifecycle" | "inventory-history") {
        return Err(Box::new(input_error(format!("unknown command: {command}"))));
    }

    let mut store = PathBuf::from(DEFAULT_STORE);
    let mut queue = PathBuf::from(DEFAULT_QUEUE);
    let mut inventory = PathBuf::from(DEFAULT_INVENTORY);
    let mut asset_id = None;
    let mut cpe23 = None;
    let mut criticality = None;
    let mut bootstrap_start = None;
    let mut interval_seconds = DEFAULT_INTERVAL_SECONDS;
    let mut sequence = None;
    let mut decision = None;
    let mut reviewer = None;
    let mut rationale = None;
    let mut lifecycle_action = None;
    let mut target_id = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--store" => store = PathBuf::from(args.next().ok_or_else(|| input_error("--store requires a path"))?),
            "--queue" => queue = PathBuf::from(args.next().ok_or_else(|| input_error("--queue requires a path"))?),
            "--inventory" => inventory = PathBuf::from(args.next().ok_or_else(|| input_error("--inventory requires a path"))?),
            "--asset-id" => asset_id = Some(args.next().ok_or_else(|| input_error("--asset-id requires an identifier"))?),
            "--cpe23" => cpe23 = Some(args.next().ok_or_else(|| input_error("--cpe23 requires a CPE 2.3 string"))?),
            "--criticality" => criticality = Some(args.next().ok_or_else(|| input_error("--criticality requires 0..100"))?
                .parse().map_err(|_| input_error("--criticality must be an integer from 0 to 100"))?),
            "--bootstrap-start" => bootstrap_start = Some(args.next().ok_or_else(|| input_error("--bootstrap-start requires a UTC timestamp"))?),
            "--interval-seconds" => {
                interval_seconds = args.next()
                    .ok_or_else(|| input_error("--interval-seconds requires a positive integer"))?
                    .parse()
                    .map_err(|_| input_error("--interval-seconds must be an integer"))?;
            }
            "--sequence" => {
                sequence = Some(args.next().ok_or_else(|| input_error("--sequence requires a positive integer"))?
                    .parse().map_err(|_| input_error("--sequence must be a positive integer"))?);
            }
            "--decision" => {
                decision = Some(match args.next().as_deref() {
                    Some("approve") => AssetReviewDecision::Approve,
                    Some("reject") => AssetReviewDecision::Reject,
                    Some("defer") => AssetReviewDecision::Defer,
                    Some(_) => return Err(Box::new(input_error("--decision must be approve, reject, or defer"))),
                    None => return Err(Box::new(input_error("--decision requires approve, reject, or defer"))),
                });
            }
            "--reviewer" => reviewer = Some(args.next().ok_or_else(|| input_error("--reviewer requires an operator identifier"))?),
            "--rationale" => rationale = Some(args.next().ok_or_else(|| input_error("--rationale requires text"))?),
            "--action" => lifecycle_action = Some(args.next().ok_or_else(|| input_error("--action requires a lifecycle action"))?),
            "--target-id" => target_id = Some(args.next().ok_or_else(|| input_error("--target-id requires an asset target identifier"))?),
            _ => return Err(Box::new(input_error(format!("unknown argument: {argument}")))),
        }
    }

    if command == "sync" && interval_seconds < MIN_INTERVAL_SECONDS {
        return Err(Box::new(input_error(format!(
            "repeat interval must be at least {MIN_INTERVAL_SECONDS} seconds"
        ))));
    }
    if matches!(command.as_str(), "crawler-review" | "inventory-import") && sequence == Some(0) {
        return Err(Box::new(input_error("--sequence must be greater than zero")));
    }

    Ok(Config {
        command,
        store,
        queue,
        inventory,
        asset_id,
        cpe23,
        criticality,
        bootstrap_start,
        interval: Duration::from_secs(interval_seconds),
        sequence,
        decision,
        reviewer,
        rationale,
        lifecycle_action,
        target_id,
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
    println!("  crawler-list [--queue PATH]              List retained crawler observations and review state");
    println!("  crawler-review [options]                 Record one operator review decision");
    println!("  inventory-import [options]               Import one approved production HTTP observation");
    println!("  inventory-list [--inventory PATH]        List durable operator-curated inventory");
    println!("  inventory-triage [options]               Correlate active inventory with stored CVE intelligence");
    println!("  inventory-lifecycle [options]             Append an operator lifecycle decision");
    println!("  inventory-history [--inventory PATH]     Show retained lifecycle event history");
    println!();
    println!("Inventory options:");
    println!("  --inventory PATH                         Inventory snapshot (default: {DEFAULT_INVENTORY})");
    println!("  --queue PATH                             Source queue snapshot (default: {DEFAULT_QUEUE})");
    println!("  --sequence N                             Approved queue sequence to import");
    println!("  --asset-id ID                            Stable operator-assigned inventory ID");
    println!("  --cpe23 CPE                              Operator-verified CPE 2.3 product identity");
    println!("  --criticality 0..100                     Operator-assigned business criticality (also used by lifecycle change)");
    println!("  --action reconfirm|change|retire|reactivate  Lifecycle action for inventory-lifecycle");
    println!("  --target-id ID                           Optional replacement target for lifecycle change");
    println!("  --store PATH                             Intelligence snapshot (default: {DEFAULT_STORE}); used by inventory-triage");
    println!();
    println!("Crawler review options:");
    println!("  --queue PATH                             Queue snapshot (default: {DEFAULT_QUEUE})");
    println!("  --sequence N                             Queue sequence to review");
    println!("  --decision approve|reject|defer           One-way review decision");
    println!("  --reviewer ID                            Operator identity recorded in the review");
    println!("  --rationale TEXT                         Required review rationale");
    println!();
    println!("Intelligence sync options:");
    println!("  --store PATH                             Snapshot path (default: {DEFAULT_STORE})");
    println!("  --bootstrap-start RFC3339-UTC            Required for a new store; existing stores resume their saved cursor");
    println!("  --interval-seconds N                     Delay between cycles for 'sync' (default: {DEFAULT_INTERVAL_SECONDS}; minimum: {MIN_INTERVAL_SECONDS})");
    println!();
    println!("Crawler review is local and read/write locked. It never creates authorization or launches an assessment.");
    println!("Inventory import accepts only an already-approved production HTTP observation; CPE and criticality are operator-supplied.");
    println!("Only production HTTP asset/service/endpoint candidates can be approved for inventory promotion.");
    println!("NUMA and Chaos observations remain provenance-bearing evidence and cannot be promoted.");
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
