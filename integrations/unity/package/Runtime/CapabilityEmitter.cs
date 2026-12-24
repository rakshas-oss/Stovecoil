using System;
using System.Text;
using UnityEngine;
using UnityEngine.Rendering;

namespace Rakshas.Stovecoil
{
    public static class CapabilityEmitter
    {
        [Serializable] private sealed class Platform
        {
            public string os, architecture, abi;
        }

        [Serializable] private sealed class Fact
        {
            public string capability_id, @class, support, stability, evidence_state, evidence_ref, detail;
        }

        [Serializable] private sealed class Snapshot
        {
            public int schema_version = 1;
            public string node_id, adapter_id, adapter_version, snapshot_id;
            public long observed_at_unix_ms;
            public Platform platform;
            public Fact[] capabilities;
        }

        private static void CheckId(string value)
        {
            if (string.IsNullOrEmpty(value) || Encoding.UTF8.GetByteCount(value) > 128)
                throw new ArgumentException("Platform identity must contain 1..128 UTF-8 bytes.");
        }

        private static Fact ComputeFact(bool available, bool headless)
        {
            return new Fact
            {
                capability_id = "unity.compute_shaders",
                @class = "accelerator",
                support = headless ? "unknown" : available ? "supported" : "unsupported",
                stability = "volatile",
                evidence_state = headless ? "unknown" : "observed",
                evidence_ref = "UnityEngine.SystemInfo.supportsComputeShaders",
                detail = headless ? "No active graphics device" : "Unity API report only"
            };
        }

        // Call from Unity main thread. Platform labels are supplied by the deployment
        // rather than guessed from GPU/OS display names. No device identifiers collected.
        public static string Capture(string nodeId, string os, string architecture, string abi)
        {
            CheckId(nodeId); CheckId(os); CheckId(architecture); CheckId(abi);
            var observation = new Snapshot
            {
                node_id = nodeId,
                adapter_id = "stovecoil.platform.unity",
                adapter_version = "0.1.0",
                snapshot_id = Guid.NewGuid().ToString("N"),
                observed_at_unix_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                platform = new Platform { os = os, architecture = architecture, abi = abi },
                capabilities = new[] { ComputeFact(SystemInfo.supportsComputeShaders,
                    SystemInfo.graphicsDeviceType == GraphicsDeviceType.Null) }
            };
            string json = JsonUtility.ToJson(observation);
            if (Encoding.UTF8.GetByteCount(json) > 32768)
                throw new InvalidOperationException("Observation exceeds Stovecoil byte limit.");
            return json;
        }
    }
}
