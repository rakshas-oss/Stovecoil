using System;
using System.Text;
using NUnit.Framework;

namespace Rakshas.Stovecoil.Tests
{
    public class CaptureTests
    {
        [Test]
        public void CaptureUsesBoundedEvidenceEnvelope()
        {
            string json = CapabilityEmitter.Capture("unity-test", "linux", "x86_64", "gnu");
            StringAssert.Contains("\"schema_version\":1", json);
            StringAssert.Contains("\"node_id\":\"unity-test\"", json);
            StringAssert.Contains("\"class\":\"accelerator\"", json);
            StringAssert.Contains("\"capability_id\":\"unity.compute_shaders\"", json);
            StringAssert.Contains("\"stability\":\"volatile\"", json);
            StringAssert.DoesNotContain("deviceUniqueIdentifier", json);
            Assert.LessOrEqual(Encoding.UTF8.GetByteCount(json), 32768);
        }

        [Test]
        public void RejectsOversizedOrMissingLabels()
        {
            Assert.Throws<ArgumentException>(() => CapabilityEmitter.Capture("", "linux", "x86_64", "gnu"));
            Assert.Throws<ArgumentException>(() => CapabilityEmitter.Capture(new string('é', 65), "linux", "x86_64", "gnu"));
        }
    }
}
