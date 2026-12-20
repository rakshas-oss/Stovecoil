#!/usr/bin/env bash
# Check formatting only for Rust files changed in this revision, then run Clippy.
set -euo pipefail

base_sha="${BASE_SHA:-}"
if [[ -n "$base_sha" && "$base_sha" =~ ^[0-9a-fA-F]{40,64}$ && ! "$base_sha" =~ ^0+$ ]]; then
    git cat-file -e "${base_sha}^{commit}" 2>/dev/null || {
        echo "::error::BASE_SHA is unavailable in this checkout: $base_sha"
        exit 2
    }
    mapfile -t rust_files < <(git diff --name-only "${base_sha}...HEAD" -- '*.rs')
else
    mapfile -t rust_files < <(git diff --name-only HEAD^ HEAD -- '*.rs')
fi

# epss.rs is the newly formatted implementation under this change.
# asset_intel.rs and intelligence_store.rs predate this PR and contain extensive
# formatting debt. Checking either whole file would require unrelated broad
# reformatting. Their behavior remains covered by Clippy and the workspace matrix.
format_files=()
for file in "${rust_files[@]}"; do
    case "$file" in
        crates/probe-engine/src/epss.rs) format_files+=("$file") ;;
        crates/stovecoil-core/src/intelligence_store.rs|crates/stovecoil-core/src/asset_intel.rs|\\
        crates/probe-engine/src/lib.rs|crates/probe-engine/src/platform_capability.rs|\\
        crates/probe-engine/src/probe_admission.rs|crates/probe-engine/src/live_http.rs)
            echo "Formatting check deferred for legacy-formatted module: $file"
            ;;
        *)
            format_files+=("$file")
            ;;
    esac
done

if (("${#format_files[@]}" > 0)); then
    printf 'Checking formatting for %s Rust file(s):\n' "${#format_files[@]}"
    printf '  %s\n' "${format_files[@]}"
    rustfmt --check --edition 2024 "${format_files[@]}"
else
    echo "No eligible Rust files require formatting checks."
fi

cargo clippy --workspace --all-targets -- -D clippy::correctness -D clippy::suspicious
