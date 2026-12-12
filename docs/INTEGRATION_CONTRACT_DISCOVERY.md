# Integration contract discovery

**Status:** M1 design baseline; no runtime adapter is implemented by this document.

This document records the existing cross-repository contracts Stovecoil must consume or respect. It deliberately avoids inventing a new wire protocol before the required request, result, cancellation and identity semantics are proven.

## 1. Ownership

| System | Authoritative responsibility | Stovecoil interaction |
|---|---|---|
| Stovecoil | Assessment authorization, target scope, policy, test catalogue, evidence provenance, adaptive ranking | Owns the assessment lifecycle and decides which tests are permitted |
| YuKKi-OS | WASM guest hosting, worker process lifecycle, OS-specific containment, distributed placement and NUMA advice | Candidate execution supervisor and orchestration provider |
| Overhauled | Broker task/lifecycle handling, native execution primitives, hardware backend selection, authenticated artifact receiver | Optional broker-side execution/acceleration and artifact-receiver integration |

Stovecoil must not take over YuKKi-OS's guest runtime or Overhauled's broker/runtime responsibilities. The three crawler systems remain distinct. Stovecoil now defines separate, source-checked observation intake methods for the production HTTP asset crawler, NUMA-aware crawler, and Chaos Crawler; these adapters accept candidate observations only and do not take ownership of crawler execution.

## 2. Existing contracts and their actual limits

### WSM1 — YuKKi-OS to Overhauled broker

The existing WSM1 contract covers host-mediated broker task data and module-version lifecycle operations. YuKKi-OS remains responsible for compiling, validating, instantiating and executing WebAssembly guests with Wasmtime.

Overhauled's WSM1 `Prepare` registers a module-version lifecycle record; it does not compile or execute Wasm bytecode. A WSM1 task is host-prepared workload data handled by a configured broker compute function or reference path. WSM1 is therefore **not** a Stovecoil guest-execution API and must not be described as one.

Do not add Stovecoil authorization fields to WSM1 or change its framing to carry assessment policy. If Stovecoil later needs broker work, it must submit only a separately validated, bounded work item through an existing supported broker API.

### Authenticated WASM handoff v1

Overhauled and YuKKi-OS share `protocol/wasm-handoff-v1.schema.json`. It defines signed capability offers, prepare requests/decisions, artifact chunks, activation, cancellation and receipts. Sender identity and publisher provenance are independently verified; the receiver applies replay, rate, concurrency, transfer-size and digest checks.

This is an executable-artifact deployment contract, not an assessment authorization contract. A trusted artifact publisher is not automatically authorized to assess a target. Stovecoil must maintain its own operator-approved assessment scope and audit record.

The Overhauled receiver is opt-in. Its typed receiver API, transport adapter, configured Wasmtime validation/activation callbacks and deployment security posture must be verified for the target build before integration is claimed. Do not infer that the ordinary BRK1/BRK2 listener is authenticated.

### YuKKi-OS YKSW supervised worker

YuKKi-OS provides `WasmWorkerSupervisor` with bounded concurrency, finite module size/fuel/wall-time configuration and a fresh worker process per invocation. The ordinary constructor is not an OS sandbox. Production use must select the matching platform-specific sandbox constructor and provision its prerequisites.

The current source-level YKSW v1 contract is narrower than a general assessment executor:

- Request header is exactly 52 bytes: `YKSW` magic (4), version (1), three reserved zero bytes, big-endian fuel (8), big-endian module length (4), and SHA-256 module digest (32).
- The request body contains only the bounded core-Wasm module bytes. The worker reads to EOF and rejects trailing bytes.
- The worker verifies the module digest, executes the module, and returns exactly one big-endian `i32` (4 bytes). Extra stdout bytes are rejected.
- The public supervisor entry point is `execute(&self, wasm: &[u8]) -> Result<i32, WasmWorkerError>`. There is no structured assessment input, structured evidence result, per-request cancellation token, or cancellation frame in this interface.
- The supervisor enforces a wall-clock timeout around the process operation and configures kill-on-drop. This is not equivalent to a documented cooperative cancellation protocol or proof of child reaping under every cancellation race; those lifecycle guarantees require dedicated tests before Stovecoil relies on them.

The platform constructors are distinct and fail closed when their required controls cannot be installed:

- Linux requires non-root execution, delegated cgroup-v2 limits, Landlock and network-denying seccomp.
- Windows uses a capability-free AppContainer, explicit inherited-handle allowlist and Job Object limits.
- macOS currently uses deprecated `sandbox-exec`; it fails closed if unavailable, and its configured memory bound limits guest linear memory rather than full host/JIT RSS.

**Integration decision:** YKSW v1 can be treated as an optional bounded module-validation/execution primitive only for workloads whose semantics genuinely fit its module-in/one-integer-out contract. It is not a suitable Stovecoil assessment-job ABI. Do not serialize assessment payloads into the module bytes, overload the integer result, or claim evidence transport through YKSW. Keep Stovecoil's deterministic synthetic runner as the execution path until a separately reviewed, backward-compatible YuKKi-OS extension supplies explicit bounded input/output and cancellation semantics.

### Stovecoil execution boundary

The first integration should be an in-process Rust adapter trait with no network transport and no dependency on either repository's private implementation details.

Conceptual flow:

1. Stovecoil validates an operator-approved assessment manifest, target scope, expiry, test catalogue version and aggregate resource budget.
2. The planner selects a test that is already permitted by that immutable policy.
3. A backend capability check determines whether a supported isolated execution path exists. Missing or uncertain isolation is a hard rejection for untrusted probe modules.
4. YuKKi-OS may provide supervised worker execution only after a separately reviewed contract proves bounded structured input/output, cancellation, process reaping and platform sandbox enforcement. YKSW v1 does not meet that assessment-job contract.
5. Overhauled may provide native broker computation only for work whose semantics fit its existing broker contract. It does not become the Wasm guest runtime.
6. Stovecoil validates the returned execution receipt and evidence provenance, then records the result. A receipt is not itself proof that a finding is true.

The adapter must not expose arbitrary shell commands, unrestricted host calls, guest networking, host credentials or implicit filesystem access.

## 3. Assessment authorization is separate from artifact trust

Every assessment job must be bound to:
- an explicit operator/tenant identity and authorization record;
- exact target identifiers and permitted test families;
- issue and expiry times;
- finite per-test and aggregate concurrency, CPU/fuel, memory, wall-time, input and output limits;
- a test-catalogue version and digest;
- a cancellation identity and audit correlation ID.

The policy engine is authoritative. Runtime capability offers, broker discovery, artifact signatures, scheduler hints and successful module activation do not grant target authorization. Adaptive ranking may reorder permitted tests but cannot change this manifest or widen scope.

The initial live-network path is owned by Stovecoil and is authorized independently of artifact trust. It accepts exact authorities, exact paths, HEAD/GET methods and operator-approved pinned IP addresses. The probe engine now has a single-request asynchronous HTTP transport primitive: it pins DNS resolution to approved addresses, disables proxies and automatic redirects, preserves hostname-based TLS verification, applies a per-request timeout and bounds response reads. It rejects redirects rather than following them. Aggregate request/rate/concurrency admission and explicit job cancellation remain unimplemented; synthetic fixture execution remains available for deterministic testing.

## 4. Performance and compatibility constraints

- Keep the synthetic local execution path independent of YuKKi-OS and Overhauled.
- Do not route ordinary crawler fetching, page bodies or raw Chaos Crawler datasets through Stovecoil. Only bounded, metadata-oriented observations may cross the intake boundary; crawler hot paths remain independent.
- Do not add a mandatory broker round trip to crawler or scheduler hot paths.
- Preserve WSM1, YKSW and `wasm-handoff/1` wire identities.
- Keep NUMA placement advisory unless the selected backend provides verified placement evidence. A preferred node is not a guarantee.
- Use capability negotiation and explicit backend receipts; never infer GPU/NPU or sandbox enforcement from a requested backend.
- Keep worker admission bounded and reject saturation rather than creating an unbounded queue.

## 5. M1 acceptance gates

Before implementing a live adapter, all of the following must be demonstrated:

1. A documented Stovecoil request/result model with canonical serialization and schema versioning.
2. A versioned execution contract with structured bounded input/output; do not overload YKSW v1's module-only request and scalar response.
3. Cancellation reaches the child, the child is reaped, and the admission slot is released on success, timeout, trap and supervisor cancellation.
4. OS sandbox enforcement is tested on each supported OS; no unsandboxed fallback is possible in production configuration.
5. Artifact signature/provenance is checked independently from assessment authorization.
6. A deterministic synthetic end-to-end test proves scope enforcement, resource ceilings, evidence provenance and failure behavior.
7. The adapter adds no mandatory dependency or hot-path overhead to existing crawler, broker or Wasmtime workloads.

Until these gates pass, Stovecoil's live HTTP transport remains a low-level primitive rather than a production assessment scheduler or isolated execution adapter.

## v0.1.0 implementation boundary

The v0.1.0 release establishes Stovecoil's policy, provenance, crawler intake, intelligence, inventory, and bounded live HTTP assessment foundations. It does not ship a supervised external probe-module runtime, a YuKKi-OS worker adapter, or an Overhauled native adapter. Those integrations remain future work and must satisfy the cancellation, teardown, isolation, provenance, versioning, and no-hot-path-overhead gates described above.

The released crawler adapters consume observations only; they do not alter crawler runtimes or scheduling. The live HTTP primitive remains explicitly authorization-bound and non-production-ready pending independent security review and deployment qualification.
