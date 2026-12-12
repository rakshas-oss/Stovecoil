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

if (("${#rust_files[@]}" > 0)); then
    printf 'Checking formatting for %s changed Rust file(s):\n' "${#rust_files[@]}"
    printf '  %s\n' "${rust_files[@]}"
    rustfmt --check --edition 2024 "${rust_files[@]}"
else
    echo "No changed Rust files; formatting check is not applicable."
fi

cargo clippy --workspace --all-targets -- -D clippy::correctness -D clippy::suspicious
