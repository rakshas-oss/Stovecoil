# Stovecoil Unity SDK 0.1.0 (preview)

> **Plain-language guide:** SDK means software development kit, UPM is Unity Package Manager, and API/ABI are program interfaces. Physical accelerator and Unity Editor qualification remain separate. See the [glossary of abbreviations and terms](../../../docs/GLOSSARY.md).

Included in the Stovecoil v0.2.0 unreleased candidate. The v0.1.0 published release predates the Unity package; pin a reviewed candidate commit. The Unity package version is independent of the Rust workspace.

Unity 2022.3+ evidence-only adapter that captures the active Unity graphics environment's compute-shader support as a bounded platform-capability-observation-v1 document. It never performs network probes, collects hardware serials, promotes assets, or grants execution eligibility. Headless rendering is unknown, not unsupported. A Unity API report does not attest CUDA, NPU, NUMA, or sandbox eligibility.

## Install

In Unity Package Manager, Add package from git URL:
`https://github.com/rakshas-oss/Stovecoil.git?path=/integrations/unity/package`
(or import local package.json; pin a reviewed commit for repeatability).

From the Unity main thread, using deployment-supplied platform labels:

```csharp
string evidence = Rakshas.Stovecoil.CapabilityEmitter.Capture(
    "unity-worker-01", "linux", "x86_64", "gnu");
System.IO.File.WriteAllText(System.IO.Path.Combine(
    UnityEngine.Application.persistentDataPath, "unity-capabilities.json"), evidence,
    new System.Text.UTF8Encoding(false));
```

Transfer the artifact through your operator-approved evidence channel. Validate locally in Stovecoil with:
```sh
cargo run -p probe-engine --example validate_unity_observation < unity-capabilities.json
```
The command validates the existing schema/limits via PlatformCapabilityObservation::validate, not authenticity. Do not promote the report to trusted facts without provenance and review. No recurring emission or live networking by default.

## Tests

Enable `"testables": ["com.rakshas.stovecoil"]` with Unity Test Framework and run EditMode tests. Rust contract tests can be run with `cargo test -p probe-engine --example validate_unity_observation`.
