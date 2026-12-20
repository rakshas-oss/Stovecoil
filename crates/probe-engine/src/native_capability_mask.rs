//! Allocation-free capability-mask translation primitives for native adapters.
//!
//! OS-specific adapters read their native APIs into caller-owned buffers, then map
//! native feature bits through static descriptors. Borrowed views remain zero-copy;
//! ownership is materialized only when creating a durable observation.
use crate::{
    CapabilityEvidenceState, CapabilityStability, CapabilitySupport, PlatformCapabilityClass,
    PlatformCapabilityFact,
};

/// Canonical capability bit positions shared by platform adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CanonicalCapability {
    CpuAvx2 = 0,
    CpuAvx512 = 1,
    CpuNeon = 2,
    NumaTopology = 3,
    GpuCuda = 4,
    GpuMetal = 5,
    GpuDirect3D = 6,
    NpuEthosU85 = 7,
    WasmWasmtime = 8,
    WasmWasmEdge = 9,
    SandboxLinuxNamespaces = 10,
    SandboxWindowsAppContainer = 11,
    SandboxMacos = 12,
    SandboxWasi = 13,
    NetworkRawSockets = 14,
}

impl CanonicalCapability {
    /// Stable normalized identifier for this capability.
    pub const fn id(self) -> &'static str {
        match self {
            Self::CpuAvx2 => "cpu.avx2",
            Self::CpuAvx512 => "cpu.avx512",
            Self::CpuNeon => "cpu.neon",
            Self::NumaTopology => "numa.topology",
            Self::GpuCuda => "gpu.cuda",
            Self::GpuMetal => "gpu.metal",
            Self::GpuDirect3D => "gpu.direct3d",
            Self::NpuEthosU85 => "npu.ethos_u85",
            Self::WasmWasmtime => "wasm.wasmtime",
            Self::WasmWasmEdge => "wasm.wasmedge",
            Self::SandboxLinuxNamespaces => "sandbox.linux_namespaces",
            Self::SandboxWindowsAppContainer => "sandbox.windows_appcontainer",
            Self::SandboxMacos => "sandbox.macos",
            Self::SandboxWasi => "sandbox.wasi",
            Self::NetworkRawSockets => "network.raw_sockets",
        }
    }

    /// Canonical bit mask; no allocation or buffer copy.
    pub const fn mask(self) -> CapabilityMask {
        CapabilityMask(1u128 << (self as u8))
    }
}

/// Compact, platform-neutral capability set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapabilityMask(u128);

impl CapabilityMask {
    /// Empty capability set.
    pub const EMPTY: Self = Self(0);

    /// Construct from a canonical bit field.
    pub const fn from_bits(bits: u128) -> Self {\n        Self(bits)\n    }

    /// Return the underlying canonical bit field.
    pub const fn bits(self) -> u128 {\n        self.0\n    }

    /// Check whether a canonical capability is present.
    pub const fn contains(self, capability: CanonicalCapability) -> bool {
        self.0 & capability.mask().0 != 0
    }

    /// Add one capability without allocation.
    pub const fn with(self, capability: CanonicalCapability) -> Self {
        Self(self.0 | capability.mask().0)
    }
}

/// One static mapping from a native OS/adapter bit to a canonical capability.
/// Native bit numbers are adapter-specific and must never be compared across OSes.
#[derive(Clone, Copy, Debug)]
pub struct NativeCapabilityMapping {
    /// Bit position in the adapter's native feature word.
    pub native_bit: u8,
    /// Canonical cross-platform capability.
    pub canonical: CanonicalCapability,
    /// Canonical capability family.
    pub class: PlatformCapabilityClass,
    /// Whether the native bit represents stable configuration or volatile availability.
    pub stability: CapabilityStability,
}

/// Borrowed, allocation-free view of a translated native capability.
#[derive(Clone, Copy, Debug)]
pub struct CapabilityView<'a> {
    /// Static canonical identifier.
    pub capability_id: &'static str,
    /// Capability family.
    pub class: PlatformCapabilityClass,
    /// Native support state.
    pub support: CapabilitySupport,
    /// Stable configuration or volatile availability.
    pub stability: CapabilityStability,
    /// Evidence state from the native adapter.
    pub evidence_state: CapabilityEvidenceState,
    /// Borrowed reference into the adapter's source buffer, if available.
    pub evidence_ref: Option<&'a str>,
    /// Borrowed detail from the adapter's source buffer, if available.
    pub detail: Option<&'a str>,
}

/// Translate a native feature word using a static mapping table.
///
/// The function performs bounded bit tests and yields borrowed views. It does not
/// allocate, serialize, clone strings, or copy native buffers.
pub fn translate_native_mask<'a>(
    native_bits: u128,
    mappings: &'a [NativeCapabilityMapping],
    evidence_ref: Option<&'a str>,
) -> impl Iterator<Item = CapabilityView<'a>> + 'a {
    mappings.iter().filter_map(move |mapping| {
        if mapping.native_bit >= 128 {
            return None;
        }
        let present = native_bits & (1u128 << mapping.native_bit) != 0;
        Some(CapabilityView {
            capability_id: mapping.canonical.id(),
            class: mapping.class,
            support: if present {\n                CapabilitySupport::Supported\n            } else {\n                CapabilitySupport::Unsupported\n            },
            stability: mapping.stability,
            evidence_state: CapabilityEvidenceState::Observed,
            evidence_ref,
            detail: None,
        })
    })
}

/// Materialize an owned wire fact at the persistence/serialization boundary.
/// This is the intentional ownership conversion; translation itself remains zero-copy.
impl<'a> CapabilityView<'a> {
    pub fn into_owned(self) -> PlatformCapabilityFact {
        PlatformCapabilityFact {
            capability_id: self.capability_id.to_owned(),
            class: self.class,
            support: self.support,
            stability: self.stability,
            evidence_state: self.evidence_state,
            evidence_ref: self.evidence_ref.map(str::to_owned),
            detail: self.detail.map(str::to_owned),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static LINUX_CPU_MAP: [NativeCapabilityMapping; 3] = [
        NativeCapabilityMapping {
            native_bit: 5,
            canonical: CanonicalCapability::CpuAvx2,
            class: PlatformCapabilityClass::Cpu,
            stability: CapabilityStability::Stable,
        },
        NativeCapabilityMapping {
            native_bit: 9,
            canonical: CanonicalCapability::CpuAvx512,
            class: PlatformCapabilityClass::Cpu,
            stability: CapabilityStability::Stable,
        },
        NativeCapabilityMapping {
            native_bit: 12,
            canonical: CanonicalCapability::NumaTopology,
            class: PlatformCapabilityClass::Numa,
            stability: CapabilityStability::Stable,
        },
    ];

    #[test]
    fn maps_native_bits_without_changing_native_bit_positions() {
        let translated: Vec<_> =\n            translate_native_mask((1 << 5) | (1 << 12), &LINUX_CPU_MAP, None).collect();
        assert_eq!(translated.len(), 3);
        assert_eq!(translated[0].capability_id, "cpu.avx2");
        assert_eq!(translated[0].support, CapabilitySupport::Supported);
        assert_eq!(translated[1].support, CapabilitySupport::Unsupported);
        assert_eq!(translated[2].capability_id, "numa.topology");
        assert_eq!(translated[2].support, CapabilitySupport::Supported);
    }

    #[test]
    fn borrowed_evidence_survives_translation_until_materialization() {
        let source = String::from("native.cpu.features");
        let translated = translate_native_mask(1 << 5, &LINUX_CPU_MAP, Some(source.as_str()))
            \n            .next()\n            .unwrap();
        assert_eq!(translated.evidence_ref, Some("native.cpu.features"));
        let owned = translated.into_owned();
        assert_eq!(owned.evidence_ref.as_deref(), Some("native.cpu.features"));
    }

    #[test]
    fn canonical_masks_are_compact_and_composable() {
        let mask = CapabilityMask::EMPTY
            .with(CanonicalCapability::CpuAvx2)
            .with(CanonicalCapability::GpuCuda);
        assert!(mask.contains(CanonicalCapability::CpuAvx2));
        assert!(mask.contains(CanonicalCapability::GpuCuda));
        assert!(!mask.contains(CanonicalCapability::GpuMetal));
        assert_eq!(mask.bits().count_ones(), 2);
    }

    #[test]
    fn native_bit_positions_are_adapter_local() {
        let windows_mapping = [NativeCapabilityMapping {
            native_bit: 2,
            canonical: CanonicalCapability::CpuAvx2,
            class: PlatformCapabilityClass::Cpu,
            stability: CapabilityStability::Stable,
        }];
        let translated = translate_native_mask(1 << 2, &windows_mapping, None)\n            .next()\n            .unwrap();
        assert_eq!(translated.capability_id, "cpu.avx2");
    }
}
