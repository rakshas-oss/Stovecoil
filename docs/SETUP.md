# Guided setup — Stovecoil

The same optional setup entry point is available in each Rakshas-OSS repository. It requires Python 3.8+ and the repository's existing build prerequisites, with no additional Python packages. On Windows use `py -3` or `python` instead of `python3`.

## Get started

From a checkout (use a published tag containing this setup script for reproducible source versions):

```sh
python3 scripts/setup.py
```

This makes a local release build using the recommended baseline, without a questionnaire. It never starts a server, crawler, assessment, intelligence sync, or other runtime job. Build tools can resolve/download ordinary build dependencies; setup does not install system packages, generate credentials, change system policy, write runtime configuration, or launch sibling repositories.

## Smart option polls

```sh
python3 scripts/setup.py --advanced
```

The wizard offers build profiles relevant to the detected host OS/architecture, labels missing required PATH tools, explains each profile's prerequisites and recommends the standard profile. It asks for an SDK root only on a profile that needs one, and does not ask to run native tests for cross-target artifacts. Release is the default; debug and local tests are explicit choices. Review the displayed commands before approving the build. Hardware capabilities, drivers, compiler compatibility, SDK versions and security qualification are not inferred from a tool name or platform.

Use these equivalent scriptable commands for CI and automation (no prompts):

```sh
python3 scripts/setup.py --list
python3 scripts/setup.py --profile standard --test --jobs 4
python3 scripts/setup.py --profile standard --dry-run
```

`--dry-run` prints commands without executing them. `--debug` requests a debug build; `--jobs N` limits build jobs (defaults to at most 8). `--advanced` requires a terminal. If a required command is missing or fails, the setup stops; it does not retry with a different backend or modify the selected profile.

## Profile options

| Profile | Build | Prerequisites / boundary |
|---|---|---|
| `standard` | Workspace build (recommended) | Local compilation only; no intelligence sync, assessment, or promotion. |
| `cli` | Operator CLI build | Builds the CLI without running it. Authorization continues to be separate. |
| `evidence-core` | Evidence and policy library build | Builds the evidence and policy library without operating the assessment engine. |

## Native tools and runtime configuration

The wizard is an optional build wrapper, not a replacement for Cargo or CMake. `cargo build --workspace --release`. The current workspace does not track a root lockfile, so setup follows the existing unlocked dependency-resolution behavior; it does not alter the repository's dependency policy. `cargo test --workspace --all-targets` remains available independently. The synthetic demo and other CLI operations are separate, explicit steps.

[Security model](SECURITY_MODEL.md) · [Crawler observation intake](CRAWLER_INTEGRATION.md) · [Asset inventory](ASSET_INVENTORY.md) · [Intelligence workflows](CVE_INTELLIGENCE.md) · [Live assessment authorization](LIVE_NETWORK_PROBING.md).

The guided setup path does not change runtime scheduling, crawler throughput, wire protocols, authentication, permission checks, or evidence/authorization boundaries. Existing advanced build and deployment guides still apply.

Offline planner checks: `python3 scripts/test_setup.py`. These validate option handling and command generation; they do not qualify native or accelerator builds.
