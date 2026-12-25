# CVE intelligence, asset correlation and assessment proposals

> **Plain-language guide:** CVE means Common Vulnerabilities and Exposures, CPE names products, NVD is the National Vulnerability Database, and CVSS expresses severity. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Intelligence sources

Stovecoil ingests NVD CVE API 2.0 records, enriches them from a bounded CISA Known Exploited Vulnerabilities (KEV) catalog snapshot, and imports the Canadian Centre for Cyber Security (part of Communications Security Establishment Canada, or CSE) alerts-and-advisories feed. Normalized CVE records retain source provenance, CVSS data, publication/modification timestamps, CPE criteria, version-bound metadata, and explicitly matched Cyber Centre advisory serials and URLs.

NVD and CISA clients contact fixed official endpoints. The Cyber Centre client reads the official English Atom/RSS endpoint at `https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en`. All clients disable redirects and proxy inheritance, use finite timeouts, and reject oversized bodies. NVD requests are serialized with a six-second minimum interval per client, including every page of incremental modification-window retrieval. The Cyber Centre parser caps feed size, entry count and field lengths; accepts only HTTPS links on `cyber.gc.ca` or `www.cyber.gc.ca`; and extracts explicit CVE identifiers from titles and summaries. Advisory URLs and free-text fields are stored as untrusted data and are never fetched or interpreted as instructions.

## Canadian Cyber Centre advisory correlation

Each feed entry retains its stable feed ID, title, advisory serial (`AL` alert or `AV` advisory where present), category, publication/update timestamps, summary, canonical Cyber Centre URL, and CVE identifiers explicitly present in its title or summary. A record is attached to a normalized CVE only on an exact CVE identifier match; this adds Cyber Centre provenance, the advisory serial, and the official advisory URL. Entries with no CVE identifier are still returned for operator review, but they are not automatically correlated to assets.

The current implementation does not infer product identity or version ranges from free-text Cyber Centre summaries. It does not treat advisory language such as “critical” or “actively exploited” as a machine-confirmed asset finding. Product/version correlation for CVE-less advisories requires a separately validated structured extraction and operator review step. Control-system advisories are preserved as a distinct category.

## Asset inventory and matching

The inventory is operator-maintained. Each entry has a stable asset ID, a separately managed assessment target ID, an installed CPE 2.3 string and an operator-assigned criticality score. Inventory membership is not network authorization.

The matcher is deliberately conservative:
- It only considers NVD CPE entries explicitly marked `vulnerable: true`.
- It preserves each NVD `matchCriteriaId` and resolves it through the official NVD CPE Match Criteria API.
- NVD's response supplies the concrete CPE dictionary names currently associated with each match criterion, including criteria that express version ranges. Stovecoil does not invent a local semantic-version ordering for those ranges.
- The response is accepted only when the returned page is complete (at most 500 criteria for this initial implementation), the criterion ID and criteria string agree with the CVE record, and the NVD status is Active.
- Asset CPEs are parsed with bounded CPE 2.3 formatted-string handling and compared source-to-target against the returned dictionary names. Matching supports ANY/NA and the permitted leading/trailing `*` and `?` pattern semantics; escaped delimiters remain component data. `Affected` requires every component to match.
- A resolved dictionary match produces `Affected`. If no dictionary entry matches, the original criterion is checked: only a definite component-level disjoint result produces `NotAffected`; wildcard/range or dictionary-gap ambiguity stays `Indeterminate`.
- Missing IDs, inactive criteria, empty match sets, malformed CPEs, wildcard inventory identifiers and incomplete/paginated responses remain `Indeterminate`.

This delegates range expansion to NVD's maintained match-criteria data rather than applying a generic version comparator. The returned dictionary is a time-specific snapshot; callers should refresh it as NVD updates the criteria. The implementation currently fetches one page only and fails closed when more than 500 criteria are reported.

`NotAffected` means only that the asset's explicit CPE components are definitely disjoint from the supplied NVD criterion; it is not a universal guarantee that the asset is safe. An asset version missing from NVD's dictionary is not treated as unaffected. `Affected` is a correlation signal, not proof of exploitability.
## Triage and proposed probes

Candidates are ranked using KEV membership, CVSS score, explicit Cyber Centre advisory correlation and operator-supplied asset criticality. Cyber Centre advisory presence is a triage signal, not proof of exploitability. The score is a triage priority, not a probability or exploitability estimate.

A proposal may include catalogue tests only for exact `Affected` matches. `Indeterminate` matches remain visible for operator review and do not generate probes. The resulting plan is data only: it contains no authorization token, does not resolve DNS, open sockets, schedule jobs or execute tests. Before any live request, an operator must separately approve the proposal and provide a valid, unexpired NetworkAuthorization with exact authority/path/method scope and pinned approved addresses. The live transport must enforce its own aggregate admission, rate, concurrency and cancellation controls before production use.

## Trust boundaries and non-goals

CVE or KEV intelligence never grants target authorization, expands target scope or launches a probe. CVSS/KEV influence prioritization only. Artifact trust, runtime capability, broker discovery and scheduler placement are also independent of assessment authorization.

This layer does not run exploit payloads, brute-force credentials, modify target state, persist, evade detection or autonomously expand scope. It does not route data through YuKKi-OS crawlers or the Chaos Crawler. It does not modify Overhauled, YuKKi-OS, WSM1 or YKSW contracts.

## Implementation status

Implemented: bounded NVD single-CVE retrieval, NVD normalization, CISA KEV snapshot enrichment, bounded Canadian Cyber Centre Atom/RSS ingestion and exact CVE correlation, source provenance, bounded NVD CPE Match Criteria resolution, exact dictionary-CPE asset correlation, KEV/CVSS/criticality triage, approval-required proposal generation, and a separate bounded EPSS CSV sidecar with freshness-aware inventory review ranking. See [EPSS intelligence](EPSS_INTELLIGENCE.md).

Not implemented: product/version extraction and matching for CVE-less Cyber Centre advisory text, multi-writer coordination and retention/compaction for the local intelligence store, deployment-specific durability validation, exhaustive NISTIR 7696 conformance vectors and fuzzing for the local CPE matcher, automatic pagination and caching of NVD match criteria, EPSS ingestion, durable asset inventory, signed approval manifests, operator approval UI, aggregate live-probe admission/rate/concurrency scheduling, explicit coordinated cancellation/reaping, and production live-assessment scheduling.


## Feed snapshot reconciliation

The core now exposes a persistence-neutral `CyberCentreSyncIndex`. Callers can reconcile a successfully fetched full feed snapshot against a serializable index and checkpoint. Identity prefers the feed entry ID, then advisory serial, then canonical advisory URL. New, changed and unchanged entries are counted separately; identical duplicates are counted and conflicting duplicate identities reject the entire snapshot without advancing the checkpoint. Entries omitted from a later feed snapshot are retained rather than deleted, because public feeds may be rolling or truncated. The checkpoint carries bounded ETag, Last-Modified and caller-supplied successful-fetch timestamp fields.

This is a deterministic reconciliation primitive, not a background synchronizer or durable database. Conditional HTTP requests are implemented for the Cyber Centre feed and CISA KEV catalog using ETag and Last-Modified validators. A 304 response leaves the existing index and checkpoint untouched; a modified 200 response yields a parsed snapshot and checkpoint candidate. Callers must atomically persist the reconciled index and checkpoint. Durable storage, crash recovery, compaction/retention and NVD incremental update windows remain future work. The caller must persist the index and checkpoint atomically after a successful reconciliation.


## NVD incremental modification windows

The probe engine exposes `fetch_nvd_modified_window(start, end)` for bounded incremental retrieval from the official NVD CVE 2.0 API. Both bounds must be UTC timestamps ending in `Z`; the interval is limited to 120 days. Retrieval uses NVD pagination with a maximum page size of 2,000 and a hard ceiling of 5,000 records per window. Every page must report consistent totals, the expected offset and a complete page; duplicate CVE identifiers, malformed metadata, incomplete pages and oversized responses fail closed. Each page passes through the existing NVD normalizer, and every request shares the client's six-second pacing gate.

The returned `NvdModifiedWindow` contains normalized records and the queried end timestamp as a checkpoint candidate. The caller remains responsible for overlap/reconciliation policy and atomically persisting records plus the successful end checkpoint. A failed or partial window must not advance the checkpoint. This is a bounded retrieval primitive, not a background synchronizer or durable store. It does not launch probes or change authorization.


## Durable intelligence snapshots

The core exposes `IntelligenceStore` and a versioned `IntelligenceSnapshot` for bounded local persistence. The snapshot groups normalized CVE records, the reconciled Cyber Centre index, CISA KEV validators, the NVD modification-window cursor and per-feed freshness metadata into one transaction. A commit validates canonical CVE keys and metadata, serializes under a 64 MiB ceiling, writes a unique temporary sibling file, flushes the file, then renames it into place; on Unix the parent directory is also synced. Loading is size-bounded and rejects corrupt, unsupported-schema or internally inconsistent snapshots. A missing file opens as an empty snapshot.

The synchronization layer computes freshness and records explicit `Current`, `Stale` or `Unknown` states; storage does not guess freshness from untrusted feed timestamps. The caller must update records, checkpoints and freshness together in one snapshot and call `commit` only after a complete successful reconciliation. This is a local file-backed store, not a distributed database, multi-writer transaction manager or background scheduler. Concurrent writers to the same path must be serialized by the application. Platform-specific atomic replacement semantics should be verified for each deployment target before production use. No stored intelligence authorizes or launches a probe.


## Transactional feed reconciliation

The probe engine exposes `reconcile_and_commit` for already-fetched feed results. It applies one or more changed NVD, CISA KEV and Cyber Centre snapshots to a cloned candidate state, validates the complete result, then performs one durable store commit. A failed validation or failed commit leaves the previously committed snapshot and all feed checkpoints unchanged. Omitted feeds represent unchanged/304 results and retain their prior records and validators.

NVD refreshes replace NVD-owned fields while preserving CISA KEV flags/actions, Cyber Centre advisory serials and source provenance. A complete KEV catalog is retained, including KEV-only CVE IDs not yet present in NVD. Cyber Centre advisories are reconciled using the existing retain-missing policy and their explicit CVE references are added to normalized records. Freshness advances only for feeds included in the successful transaction. This API consumes completed fetch results; it does not schedule network requests, authorize targets or launch probes. The caller remains responsible for choosing bounded NVD windows and fetching feeds through the existing fixed-endpoint clients.


## One-shot synchronization runner

The probe engine exposes run_intelligence_sync_once as a bounded coordinator for the fixed official NVD, CISA KEV and Cyber Centre clients. The host application supplies a UTC run timestamp and bootstrap NVD start bound, then invokes the function on its own schedule. After the first committed NVD window, the stored NVD end cursor selects the next window start. The runner makes at most three attempts per feed and retries only transport errors and HTTP 429/5xx responses, using bounded exponential backoff (500 ms then 1 s; capped at 2 s). Existing NVD per-request pacing remains in force.

Each cycle loads one durable snapshot, polls the three feeds, and reconciles successful changes in one commit. HTTP 304 leaves records and validators unchanged while refreshing evaluation time. Failed feeds retain their last-success timestamp and become Stale; feeds with no successful history remain Unknown. Successful feeds advance their records/checkpoints only in the same durable transaction. The report returns Updated, NotModified or Failed for each source. A host scheduler must choose the cadence and invoke this one-shot operation; no daemon, timer, or automatic probe execution is started inside the library. Intelligence synchronization remains separate from target authorization and assessment execution.


## Operator CLI

The CLI exposes `sync-once` for one feed cycle and `sync` for repeated cycles. Both use the same bounded one-shot coordinator and the same versioned snapshot file. `--store` selects the snapshot path; `--bootstrap-start` supplies the initial NVD UTC window start (a new store requires an explicit value; an existing store resumes from its saved cursor). Once a successful NVD window is committed, subsequent cycles resume from its durable end cursor. Repeat mode accepts `--interval-seconds` (minimum 60 seconds; default one hour) and waits that delay after each completed cycle. Ctrl-C prevents another cycle from starting after the current cycle completes.

Example:

```sh
cargo run -p stovecoil-cli -- sync-once --store ./state/intelligence.json --bootstrap-start 2026-12-04T00:00:00Z
cargo run -p stovecoil-cli -- sync --store ./state/intelligence.json --interval-seconds 3600
```

The CLI reports each feed's Updated/NotModified/Failed outcome, explicit freshness state, last successful synchronization time, and committed record count. It contacts only the fixed official NVD, CISA KEV and Cyber Centre endpoints. It does not run in the background unless the operator explicitly starts repeat mode, and it never authorizes or launches an assessment. The local file store acquires an exclusive OS advisory lock when opened and holds it for the store lifetime. A second process targeting the same snapshot receives a `StoreLocked` error and must not start a cycle. The lock is released by the operating system when the owning process exits, including abnormal termination. Snapshot commits continue to use a bounded temporary file, file sync, atomic rename and (on Unix) parent-directory sync. An interrupted pre-rename write can leave an orphan temporary file, but it is never treated as the committed snapshot.


## Single-writer and crash behavior

Opening an intelligence store creates/opens a sibling `.lock` file and acquires an exclusive operating-system advisory lock before loading the snapshot. The lock remains held by the `IntelligenceStore` handle; another process or second open cannot concurrently write the same path and receives `StoreLocked`. The OS releases the lock on process exit, so a stale PID marker is not used and crash recovery does not depend on guessing whether a process is alive. The lock file itself is intentionally persistent; deleting it while a process may hold it could split lock ownership across file identities.

Commits serialize and validate the complete snapshot, write a uniquely named temporary file, sync its contents, atomically rename it over the destination, and sync the containing directory on Unix. A crash before rename leaves the previous snapshot authoritative; a crash after rename leaves the new snapshot authoritative subject to the filesystem's durability guarantees. Orphan temporary files are ignored, not loaded as snapshots. This is local-filesystem coordination, not a distributed lock: do not place the store on filesystems whose advisory-lock or rename semantics are unknown, and do not share it across hosts.

## Release baseline: v0.1.0

The release includes bounded NVD CVE 2.0 retrieval and reconciliation, CISA KEV and Canadian Cyber Centre feed handling, durable local intelligence snapshots, CPE match-criteria resolution, conservative asset correlation, and explicit indeterminate outcomes for incomplete or ambiguous criteria. CPE 2.3 wildcard-edge validation includes the conformance corrections shipped in PR #56.

The matcher is not yet exhaustively qualified against the complete NISTIR 7696 vector set and fuzz corpus. NVD match-criteria resolution remains bounded to a single page; automatic pagination, caching, and refresh/checkpointing remain roadmap work. Triage is prioritization support, not proof of exploitability or authorization.

## Release baseline: v0.1.0

The release includes bounded NVD CVE 2.0 retrieval and reconciliation, CISA KEV and Canadian Cyber Centre feed handling, durable local intelligence snapshots, CPE match-criteria resolution, conservative asset correlation, and explicit indeterminate outcomes for incomplete or ambiguous criteria. CPE 2.3 wildcard-edge validation includes the conformance corrections shipped in PR #56.

The matcher is not yet exhaustively qualified against the complete NISTIR 7696 vector set and fuzz corpus. NVD match-criteria resolution remains bounded to a single page; automatic pagination, caching, and refresh/checkpointing remain roadmap work. Triage is prioritization support, not proof of exploitability or authorization.
