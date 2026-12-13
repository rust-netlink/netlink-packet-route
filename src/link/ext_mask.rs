// SPDX-License-Identifier: MIT

const RTEXT_FILTER_VF: u32 = 1 << 0;
const RTEXT_FILTER_BRVLAN: u32 = 1 << 1;
const RTEXT_FILTER_BRVLAN_COMPRESSED: u32 = 1 << 2;
const RTEXT_FILTER_SKIP_STATS: u32 = 1 << 3;
const RTEXT_FILTER_MRP: u32 = 1 << 4;
const RTEXT_FILTER_CFM_CONFIG: u32 = 1 << 5;
const RTEXT_FILTER_CFM_STATUS: u32 = 1 << 6;
const RTEXT_FILTER_MST: u32 = 1 << 7;

bitflags! {
    /// Extended information requested with `IFLA_EXT_MASK`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct LinkExtentMask: u32 {
        const Vf = RTEXT_FILTER_VF;
        const Brvlan = RTEXT_FILTER_BRVLAN;
        const BrvlanCompressed = RTEXT_FILTER_BRVLAN_COMPRESSED;
        const SkipStats = RTEXT_FILTER_SKIP_STATS;
        const Mrp = RTEXT_FILTER_MRP;
        const CfmConfig = RTEXT_FILTER_CFM_CONFIG;
        const CfmStatus = RTEXT_FILTER_CFM_STATUS;
        const Mst = RTEXT_FILTER_MST;
        const _ = !0;
    }
}
