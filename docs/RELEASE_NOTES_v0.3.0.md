# Stovecoil v0.3.0 — Administrator alerts

Administrators can review affected nodes in the native browser from [YuKKi-OS v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0). [PR #85](https://github.com/rakshas-oss/Stovecoil/pull/85) adds a separate `stovecoil-alerts` binary. Existing `stovecoil-cli` commands remain the default.

## First run

1. Build with `cargo build --release -p stovecoil-cli --bin stovecoil-alerts`.
2. Follow the [private directory and export instructions](ASSET_INVENTORY.md#yukki-browser-topology). Refresh the snapshot after inventory changes and feed synchronization.
3. Open **Alerts** in YuKKi. Check the report time and select a target to see its assets and matched CVEs. For a text digest, omit `--yukki` and the output directory.

## Coverage and limits

Only active assets with affected matches enter the report. Each asset/CVE pair appears once. Up to 100 pairs are exported from at most 100,000 comparisons. Use `inventory-triage` for remaining or indeterminate matches. Priority orders review and does not establish exploitability.

A failed check and a clear result have different states. Monitor command failures separately because a failed write can leave an older snapshot. The export is local, unsigned and limited to 256 KiB. Restrict access to the administrator. No scheduler, mail service, probe or automatic repair is installed.

This GitHub source release covers the three workspace crates. The optional Unity package remains at 0.1.0. Live assessment still requires separate authorization and deployment qualification.
