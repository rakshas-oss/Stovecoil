# Platform capability evidence

> **Plain-language guide:** CPU, GPU and NPU are kinds of processors. A capability observation may be useful evidence, but it is not physical attestation or permission to execute. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Purpose

Stovecoil records normalized, versioned observations from platform-specific adapters so heterogeneous nodes can be compared without embedding OS discovery code in YuKKi-OS or Overhauled. This is an evidence contract, not the runtime registry, capability authority, scheduler, or admission controller.

The initial contract is implemented in `probe-engine` as `PlatformCapabilityObservation`. It is additive and does not change crawler envelope v1/v2 or the three crawler source semantics.

## Ownership

- **Stovecoil:** accepts and validates bounded platform capability observations; retains adapter identity, timestamps, evidence state, and provenance. It does not select workloads, decide eligibility, rank candidates, or admit work.
- **YuKKi-OS:** consumes reviewed/fresh evidence to build its local runtime capability registry and snapshots; independently verifies live availability and hard constraints before admission; owns case matching, pruning, Chaos tie-breaking, and scheduling.
- **Overhauled:** reports actual execution/backend outcomes, including realized CPU/GPU/NPU backend and placement evidence. It remains the execution layer.
- **OS adapters:** discover and normalize local facts for Linux, Windows, macOS, and WASI. An adapter reports what it can observe; it does not promise that a workload can execute.

## Wire contract

Schema: `schemas/platform-capability-observation-v1.schema.json`

Fixture: `tests/fixtures/platform/platform-capability-linux-v1.json`

The envelope contains:
- deployment-assigned node identity;
- adapter ID and adapter version;
- snapshot ID and observation timestamp;
- normalized OS, architecture, and ABI;
- up to 64 capability facts.

Each capability fact has a normalized ID, family, support state, stability class, evidence state, optional source reference, and optional short detail.

Capability families cover CPU, NUMA, accelerator, WASM runtime, sandbox, process isolation, and network. The identifier namespace is adapter-defined and should use stable lowercase dotted names such as `cpu.avx2`, `numa.topology`, `gpu.cuda`, `npu.ethos_u85`, `wasm.wasmtime`, and `sandbox.windows_appcontainer`.

## Evidence semantics

Keep four concepts separate:

1. **Declared capability:** a platform or runtime advertises support. This is not proof that the feature works.
2. **Observed capability:** a local adapter has directly detected the feature and records its evidence reference.
3. **Current availability:** a volatile observation that may change with device state, driver/runtime readiness, contention, or resource exhaustion.
4. **Verified execution:** Overhauled reports what actually ran and where it ran.

Stable facts include OS family, architecture, ABI, and configured CPU feature support. Volatile facts include accelerator readiness, runtime health, free capacity, and temporary device availability. Do not turn a stale volatile observation into a permanent registry property.

Unknown means unknown, not unsupported. Derived evidence must retain references to its inputs. A request, scheduler preference, or remote advertisement must not be labeled as an observed fact.

## Bounds and validation

- Schema version is exactly 1.
- Maximum 64 capability facts per snapshot.
- Maximum serialized envelope is 32 KiB.
- Node, adapter, snapshot, platform, and capability identifiers are limited to 128 bytes.
- Evidence references are limited to 256 bytes.
- Detail strings are limited to 1 KiB.
- Duplicate capability IDs are rejected.
- Unknown fields and unsupported schema versions fail closed.

The JSON Schema expresses structural bounds. Rust validation additionally enforces unique capability IDs and the complete serialized-byte limit.

## Trust and freshness

The node ID is assigned by the deployment and is not a hardware identity proof. The adapter ID identifies the reporting implementation, not its trustworthiness. A signature, if added by a deployment later, can establish message origin/integrity but cannot by itself prove that a reported device or driver is genuine.

Do not treat remote peer advertisements as admission evidence. A receiving YuKKi-OS node must establish trust in the reporting peer, apply freshness policy, and recheck live local hard constraints before admission. Stovecoil does not prescribe or implement that scheduler policy.

Do not include hardware serial numbers, credentials, raw environment dumps, or unbounded diagnostic output. Use deployment-scoped node IDs and concise evidence references.

## Hybrid platform mapping

The common vocabulary is platform-neutral; discovery is platform-specific:

| Platform | Adapter discovery examples | Normalized capability examples |
|---|---|---|
| Linux | CPU flags, sysfs NUMA topology, device/runtime probes, namespaces/cgroups | `cpu.*`, `numa.*`, `gpu.*`, `npu.*`, `sandbox.linux_*` |
| Windows | processor groups, NUMA APIs, device/runtime probes, AppContainer support | `cpu.*`, `numa.*`, `gpu.*`, `npu.*`, `sandbox.windows_appcontainer` |
| macOS | sysctl CPU identity, system topology, Metal/runtime availability, sandbox support | `cpu.*`, `numa.*` only when genuinely exposed, `gpu.metal`, `sandbox.macos` |
| WASI / browser WASM | target ABI, WASM feature set, runtime-provided imports and limits | `wasm.*`, `sandbox.wasi`, `network.*` only when exposed by the host |

Do not invent cross-platform equivalence. For example, do not map macOS memory topology to NUMA support when the platform does not expose the required semantics. Report unsupported or unknown distinctly.

## Native discovery and zero-copy translation

Native discovery should be implemented in platform-specific, read-only adapters. Each adapter queries the OS or runtime through its native API, retains the returned data in caller-owned buffers where the API requires them, and maps native feature words through a static adapter-local descriptor table.

The probe engine now provides `native_capability_mask` primitives:

- `NativeCapabilityMapping` maps an adapter-local bit position to a canonical capability ID and class. Native bit positions are never compared across operating systems.
- `translate_native_mask` performs bounded bit tests and yields borrowed `CapabilityView` values. It does not allocate, clone strings, serialize, or copy the native source buffer.
- `CapabilityMask` represents the normalized capability set as a compact `u128` bitset for fast matching and projection.
- `CapabilityView::into_owned` is the explicit materialization boundary when facts must enter the durable, versioned Stovecoil observation envelope.

This is zero-copy translation, not a claim that OS syscalls or all driver APIs are zero-copy. If a native API fills a caller buffer, that acquisition cost remains. The design avoids additional translation copies after acquisition and makes the single owned conversion explicit at persistence. Do not use unsafe pointer casts, assume native structure layouts across OS versions, or reinterpret an untrusted remote byte buffer as a native struct.

Unknown or unavailable information must remain unknown; a zero bit in a feature word means unsupported only when the native API contract says the queried bit is authoritative. Volatile runtime/device readiness must not be inferred from stable CPU or OS feature masks.

## Integration sequence

1. Implement local read-only adapters and emit this contract.
2. Add conformance fixtures for Linux, Windows, macOS, and WASI/browser hosts.
3. In YuKKi-OS, map reviewed observations into a versioned local capability snapshot, keeping stable identity separate from volatile availability.
4. Revalidate volatile facts and hard constraints at admission.
5. Have Overhauled emit verified execution outcomes; Stovecoil records those outcomes as evidence.
6. Benchmark adapter overhead and scheduling decision latency before enabling periodic collection.

No adapter is automatically polled by this change. No YuKKi-OS or Overhauled code is changed by this Stovecoil contract.
