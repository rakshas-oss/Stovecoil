use probe_engine::{run_simulation, SyntheticTest};
use stovecoil_core::{AuthorizationScope, TargetId};

fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "help".into());
    match command.as_str() {
        "demo" => demo(),
        _ => {
            println!("Stovecoil 0.1.0 — authorized, simulation-first security research");
            println!("Usage: cargo run -p stovecoil-cli -- demo");
        }
    }
}

fn demo() {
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
