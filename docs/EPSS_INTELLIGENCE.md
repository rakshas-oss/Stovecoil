# EPSS ingestion and inventory prioritization

> **Plain-language guide:** Exploit Prediction Scoring System (EPSS) estimates exploitation probability over 30 days. It is not a severity score or proof that an inventoried product is affected. See the [glossary of abbreviations and terms](GLOSSARY.md).

Stovecoil imports FIRST EPSS CSV snapshots as a separate, provenance-preserving intelligence sidecar. EPSS is the probability estimate that a CVE will be exploited in the wild in the next 30 days; the percentile is a separate relative ranking signal. Neither is a finding that an inventoried asset is affected.

## Import

Obtain the official FIRST EPSS CSV dataset through the operator's approved feed-acquisition process. The importer accepts the CSV file locally; it does not follow URLs from feed content or add an automatic network fetch path.

```sh
cargo run -p stovecoil-cli --bin epss -- import \
  ./epss_scores-current.csv \
  ./state/epss.json \
  2026-12-10 \
  2026-12-11T12:00:00Z

cargo run -p stovecoil-cli --bin epss -- list \
  ./state/epss.json 2026-12-11 14
```

The source date and UTC retrieval timestamp are mandatory operator inputs. The parser requires the canonical `cve,epss,percentile` header, canonical CVE identifiers, finite scores in [0,1], unique CVE IDs, a nonempty dataset, and a bounded input size/record count. Comment metadata lines are ignored. The entire CSV is validated before the previous snapshot is replaced.

## Inventory review ranking

```sh
cargo run -p stovecoil-cli --bin epss -- rank \
  ./state/epss.json \
  ./state/inventory.json \
  ./state/intelligence.json \
  2026-12-11 14
```

The read-only report joins existing conservative CPE correlation results to EPSS records. It retains the existing affected/indeterminate/not-affected status and base triage priority, then reports a separate explainable review-order score:

| Signal | Weight |
|---|---:|
| EPSS probability | 40% |
| CISA KEV membership | 30% |
| CVSS base score | 20% |
| Operator asset criticality | 10% |

The score is an ordering aid, not a probability, exploitability claim, or replacement for the component values. These initial weights are transparent policy defaults, not empirically calibrated coefficients; operators should validate them against their own review outcomes before relying on the ordering. Missing EPSS is printed as missing and contributes no EPSS points; it is never silently converted into evidence of safety. The report flags stale EPSS data using the source publication date and an operator-supplied maximum age (14 days by default).

## Persistence and limits

- EPSS records live in a separate local JSON sidecar; NVD/KEV records and their checkpoints are not rewritten by EPSS imports.
- A single-writer OS advisory lock prevents concurrent writers to the same EPSS path.
- Import is whole-snapshot replacement after complete validation; no partial import or silent record eviction.
- The snapshot is bounded to 32 MiB and 500,000 records.
- Writes stage and sync a sibling file before rename; Unix parent-directory sync is attempted after publication. Filesystem replacement and power-loss semantics require deployment-specific qualification, especially on Windows.
- The importer does not fetch remote URLs, resolve DNS, contact assets, create NetworkAuthorization, or dispatch probes.

## Trust and operational boundaries

EPSS is CVE-level intelligence, not proof that an asset is affected. Asset applicability continues to come from the existing conservative NVD CPE matcher. KEV, CVSS, EPSS, and operator criticality remain independently visible. A stale or missing feed is a data-quality warning, not a low-risk classification. The command is read-only with respect to inventory and assessment state.

## Release baseline: v0.1.0

EPSS support in this release consists of bounded FIRST CSV ingestion, strict validation, provenance-preserving local sidecar snapshots, explicit source and retrieval dates, freshness evaluation, and deterministic review ranking combined with independently visible KEV, CVSS, and operator criticality signals. Ranking weights are transparent provisional defaults, not empirically calibrated predictions.

EPSS does not establish asset applicability, exploitability, or authorization. Missing or stale EPSS remains explicitly unknown rather than being treated as low risk. Import is local and operator-invoked; remote fetching and assessment dispatch are not part of this feature.

## Release baseline: v0.1.0

EPSS support in this release consists of bounded FIRST CSV ingestion, strict validation, provenance-preserving local sidecar snapshots, explicit source and retrieval dates, freshness evaluation, and deterministic review ranking combined with independently visible KEV, CVSS, and operator criticality signals. Ranking weights are transparent provisional defaults, not empirically calibrated predictions.

EPSS does not establish asset applicability, exploitability, or authorization. Missing or stale EPSS remains explicitly unknown rather than being treated as low risk. Import is local and operator-invoked; remote fetching and assessment dispatch are not part of this feature.
