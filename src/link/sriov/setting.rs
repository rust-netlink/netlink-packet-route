// SPDX-License-Identifier: MIT

/// Setting reported for VF spoof checking, RSS queries, or trust.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub enum VfSetting {
    #[default]
    Disabled,
    Enabled,
    /// The driver did not report this setting (`-1` in `rtnl_fill_vfinfo`).
    NotReported,
    Other(u32),
}

impl From<u32> for VfSetting {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Disabled,
            1 => Self::Enabled,
            u32::MAX => Self::NotReported,
            other => Self::Other(other),
        }
    }
}

impl From<VfSetting> for u32 {
    fn from(setting: VfSetting) -> Self {
        match setting {
            VfSetting::Disabled => 0,
            VfSetting::Enabled => 1,
            VfSetting::NotReported => u32::MAX,
            VfSetting::Other(value) => value,
        }
    }
}
