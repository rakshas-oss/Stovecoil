# Architecture

## Component ownership

| Component | Owns | Must not own |
|---|---|---|
| Stovecoil Core | Authorization scope, assessment policy, evidence schema, provenance | OS scheduling, native protocol stacks |
| Probe Engine | Test planning and bounded execution | Arbitrary shell execution or unscoped network access |
| Adaptive Intelligence (planned) | Evidence ranking, confidence and next-test recommendations | Self-modifying executable payloads |
| Overhauled | Native protocol/runtime primitives, C++ adapters, hardware acceleration | Stovecoil policy decisions |
| YuKKi-OS | Worker placement, lifecycle, NUMA policy, distributed resource budgets | Vulnerability truth/falsehood decisions |

## Execution flow

1. Operator defines an assessment and explicit target scope.
2. Policy validates the scope, budget, mode and expiry.
3. Planner selects tests from a signed/versioned test catalogue.
4. Execution adapter runs tests in an isolated worker.
5. Evidence is normalized, timestamped and linked to test provenance.
6. Adaptive ranking recommends the next safe test; it cannot expand scope.
7. Findings are exported for remediation and regression verification.

## Adaptation invariant

Learning may change test ordering and prioritization. It may not silently expand targets, increase budgets, change authorization, enable live execution, or weaken isolation. Any such change requires a new operator-approved assessment policy.

## Initial execution mode

`SimulationOnly` is the only supported mode in this bootstrap. Live network transport and exploit validation are intentionally absent.
