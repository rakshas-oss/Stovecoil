# Live network probing: authorization contract

Live probing is a primary Stovecoil capability. The first live tier is intentionally low-impact HTTP/HTTPS discovery and configuration inspection. Synthetic fixtures remain the deterministic test backend; they are not a substitute for the live product path.

## Authorization model

Every request is checked against an operator-issued authorization containing exact URL authorities (host and port), exact approved paths, permitted methods (HEAD and GET in the first tier), operator-approved IP addresses for DNS pinning, expiry and audit identity, and finite request-count, concurrency, rate, timeout, response-size and redirect ceilings. Wildcards are unsupported.

Initial hard ceilings in the policy model are 1,000 requests per assessment, 16 concurrent requests, 10 requests/second, 10 seconds per request, 1 MiB response data and at most three redirects. Operators should use lower limits by default. The current transport rejects every redirect. A future redirect-capable tier must treat each redirect as a new target and repeat full authorization and DNS checks before connecting; clients must not auto-follow redirects.

## DNS and connection safety

Resolve the approved hostname, reject empty or malformed results, and require every returned address to be in the operator-approved pinned address set. Connect directly to a validated address without performing a second unconstrained resolution. Revalidate on each new connection. This prevents a hostname allowlist from silently becoming permission to reach arbitrary private, loopback, link-local or metadata-service addresses.

## First-tier probe behavior

The first live backend is limited to body-less HEAD and bounded GET requests to explicitly listed paths. No request body, arbitrary headers, credentials, shell execution, exploit payloads, brute force, or state-changing methods are part of this tier. Response bodies are read only up to the authorization ceiling. Rate limits, concurrency and aggregate request budgets must be enforced by the transport scheduler, not merely recorded in a manifest.

## Aggregate admission and cancellation

`AssessmentProbeScheduler` is an opt-in per-assessment wrapper around the single-request transport. It consumes the authorization's total request, concurrency and requests-per-second limits across all callers sharing the scheduler. The scheduler enforces the existing hard ceilings (1,000 requests, 16 concurrent requests, 10 request starts/second); the authorization may choose lower limits. The finite request budget also bounds the number of admitted or waiting reservations, so callers cannot create an unbounded pending queue through this API.

A request reserves one budget slot before waiting for concurrency. A cancelled or abandoned reservation is not refunded: this is intentionally conservative and prevents retries from bypassing the aggregate request ceiling. Dropping an `execute` future drops the transport future and releases its concurrency permit. Calling `cancel()` broadcasts cancellation to tasks waiting for capacity, waiting for their rate slot, or executing a request. Cancellation stops new admission and aborts in-flight `execute` calls through future drop. It does not provide a guarantee about remote-server processing after a request has already reached the network.

The scheduler captures an immutable clone of the authorization at construction; each admitted request is validated against that same authorization, so callers cannot accidentally pass a different, more permissive authorization on a later call. All requests for one assessment must share the same scheduler instance. Creating separate schedulers for the same authorization creates separate budgets and is not a valid way to enforce one aggregate ceiling. The API is an execution primitive, not a background queue or autonomous scanner; the caller still supplies each explicitly authorized request and pinned addresses.

## Execution and audit

The current evidence records the authorization/audit ID, requested URL, method, response status, selected headers, bytes consumed, truncation state, and the operator-pinned candidate addresses. It does not claim the actual peer socket address, request/response timestamps, or a redirect chain. A future durable evidence validator must distinguish these observed fields from planned or inferred fields. Redact secrets and avoid storing full response bodies by default.

## Integration boundaries

Stovecoil owns authorization and probe selection. YuKKi-OS may later schedule bounded jobs and supervise worker lifecycle. Overhauled may provide native parsing/acceleration where existing APIs fit. Do not route crawler traffic or Chaos Crawler through this assessment path, and do not alter WSM1 or YKSW to carry Stovecoil authorization.

## Transport implementation status

The probe engine now exposes an asynchronous single-request HTTP transport primitive. It accepts only the authorized HEAD/GET request model, validates the supplied pinned IP set, disables environment/system proxies, overrides DNS resolution with the pinned socket addresses, retains the original hostname for HTTP authority and TLS certificate verification, disables automatic redirects, applies the per-request timeout, and drains GET response data only up to the configured byte ceiling. It records response status, selected metadata, byte count, audit ID and the pinned candidate addresses; it does not retain response bodies or claim knowledge of the peer socket address.

The per-assessment `AssessmentProbeScheduler` now binds one immutable authorization and enforces aggregate request reservations, concurrency, and request-start pacing. Its finite request budget also bounds the number of tasks waiting for admission; cancelled or abandoned reservations are not refunded. `cancel()` interrupts tasks waiting for capacity/rate slots and drops in-flight transport futures, releasing their permits. This cannot guarantee that a remote server stops processing a request already received. Local integration fixtures exercise bounded GET evidence, redirect rejection, rejection of an unapproved pinned address, in-flight cancellation, and aggregate request-start pacing. These tests must pass CI before the behavior is considered verified. Evidence validation, end-to-end job orchestration, resolver-to-pinned-address workflow, and independent security review remain incomplete; live assessment is not production-ready.
