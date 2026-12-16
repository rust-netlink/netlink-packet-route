// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_u32, parse_string, parse_u32, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable, ParseableParametrized, NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{
    TcActionMirror, TcActionMirrorOption, TcActionNat, TcActionNatOption,
    TcActionTunnelKey, TcActionTunnelKeyOption,
};
use crate::tc::TcStats2;

/// A traffic control action inside an action-list attribute.
///
/// The enclosing action list assigns each action's NLA type from its position
/// in the list.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct TcAction {
    /// Attributes of the action.
    pub attributes: Vec<TcActionAttribute>,
}

struct TcActionNla<'a> {
    index: u16,
    action: &'a TcAction,
}

impl Nla for TcActionNla<'_> {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.action.attributes.emit_nested(out)
    }

    fn kind(&self) -> u16 {
        self.index
    }
}

pub(crate) struct TcActionList<'a>(&'a [TcAction]);

impl<'a> From<&'a [TcAction]> for TcActionList<'a> {
    fn from(actions: &'a [TcAction]) -> Self {
        Self(actions)
    }
}

impl Emitable for TcActionList<'_> {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for (index, action) in self.0.iter().enumerate() {
            let index = index
                .checked_add(1)
                .and_then(|index| u16::try_from(index).ok())
                .ok_or_else(|| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        "too many TC actions to assign NLA types",
                    )
                })?;
            TcActionNla { index, action }.emit_nested(out)?;
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for TcAction {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_entry(buf, false)
    }
}

impl TcAction {
    /// Parses an action-list entry. In an action flush (`flush`), type 6 is
    /// `TCA_FCNT` instead of `TCA_ACT_COOKIE`.
    pub(crate) fn parse_entry(
        buf: &NlaBuffer<'_>,
        flush: bool,
    ) -> Result<Self, DecodeError> {
        // We need to find the `Kind` attribute before we can parse the others,
        // as kind is used in calls to parse_with_param for the other
        // attributes.
        // Messages of this type which do not specify [`Kind`], or which specify
        // `Kind` more than once are malformed and should be rejected.
        // We cannot ensure that `Kind` will be the first attribute in the
        // `attributes` `Vec` (although it usually is).
        // As a result, we need to determine `Kind` first, then parse the rest
        // of the attributes.
        let kind = match buf
            .nlas()
            .context("failed to parse action nla")?
            .filter_map(|nla| match nla.kind_bare() {
                TCA_ACT_KIND => Some(
                    parse_string(nla.value())
                        .context("failed to parse TCA_ACT_KIND"),
                ),
                _ => None,
            })
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(kinds) => {
                if kinds.is_empty() {
                    return Err(DecodeError::from("Missing TCA_ACT_KIND"));
                }
                if kinds.len() > 1 {
                    return Err(DecodeError::from("Duplicate TCA_ACT_KIND"));
                }
                kinds[0].clone()
            }
            Err(e) => return Err(DecodeError::from(e.to_string())),
        };

        let attributes = buf
            .nlas()?
            .map(|nla| match nla.kind_bare() {
                TCA_FCNT if flush => Ok(TcActionAttribute::FlushCount(
                    parse_u32(nla.value())
                        .context("failed to parse TCA_FCNT")?,
                )),
                _ => TcActionAttribute::parse_with_param(&nla, kind.as_str()),
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self { attributes })
    }
}

const TCA_ACT_KIND: u16 = 1;
const TCA_ACT_OPTIONS: u16 = 2;
const TCA_ACT_INDEX: u16 = 3;
const TCA_ACT_STATS: u16 = 4;
// const TCA_ACT_PAD: u16 = 5;
const TCA_ACT_COOKIE: u16 = 6;
const TCA_ACT_FLAGS: u16 = 7;
const TCA_ACT_HW_STATS: u16 = 8;
const TCA_ACT_USED_HW_STATS: u16 = 9;
const TCA_ACT_IN_HW_COUNT: u16 = 10;
// From the qdisc `TCA_*` enum; action flushes reuse it for their entries.
const TCA_FCNT: u16 = 6;

const TCA_ACT_FLAGS_NO_PERCPU_STATS: u32 = 1 << 0;
const TCA_ACT_FLAGS_SKIP_HW: u32 = 1 << 1;
const TCA_ACT_FLAGS_SKIP_SW: u32 = 1 << 2;

bitflags! {
    /// Flags carried by `TCA_ACT_FLAGS`.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    #[non_exhaustive]
    pub struct TcActionFlags: u32 {
        const NoPercpuStats = TCA_ACT_FLAGS_NO_PERCPU_STATS;
        const SkipHw = TCA_ACT_FLAGS_SKIP_HW;
        const SkipSw = TCA_ACT_FLAGS_SKIP_SW;
        const _ = !0;
    }
}

/// A `TCA_ACT_FLAGS` bitfield32 value.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct TcActionFlagsWithSelector {
    pub flags: TcActionFlags,
    pub selector: TcActionFlags,
}

impl TcActionFlagsWithSelector {
    pub fn new(flags: TcActionFlags) -> Self {
        Self {
            flags,
            selector: flags,
        }
    }

    pub fn new_with_selector(
        flags: TcActionFlags,
        selector: TcActionFlags,
    ) -> Self {
        Self { flags, selector }
    }
}

const TCA_ACT_HW_STATS_IMMEDIATE: u32 = 1 << 0;
const TCA_ACT_HW_STATS_DELAYED: u32 = 1 << 1;

bitflags! {
    /// Hardware statistics flags carried by `TCA_ACT_HW_STATS` and
    /// `TCA_ACT_USED_HW_STATS`.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
    #[non_exhaustive]
    pub struct TcActionHwStatsFlags: u32 {
        const Immediate = TCA_ACT_HW_STATS_IMMEDIATE;
        const Delayed = TCA_ACT_HW_STATS_DELAYED;
        const _ = !0;
    }
}

/// A `TCA_ACT_HW_STATS` or `TCA_ACT_USED_HW_STATS` bitfield32 value.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct TcActionHwStatsWithSelector {
    pub flags: TcActionHwStatsFlags,
    pub selector: TcActionHwStatsFlags,
}

impl TcActionHwStatsWithSelector {
    pub fn new(flags: TcActionHwStatsFlags) -> Self {
        Self {
            flags,
            selector: flags,
        }
    }

    pub fn new_with_selector(
        flags: TcActionHwStatsFlags,
        selector: TcActionHwStatsFlags,
    ) -> Self {
        Self { flags, selector }
    }
}

fn parse_bitfield32(
    payload: &[u8],
    attribute: &str,
) -> Result<(u32, u32), DecodeError> {
    if payload.len() != 8 {
        return Err(DecodeError::from(format!(
            "invalid {attribute} length {}, expecting 8 bytes",
            payload.len()
        )));
    }
    Ok((
        parse_u32(&payload[..4])
            .with_context(|| format!("invalid {attribute} value"))?,
        parse_u32(&payload[4..])
            .with_context(|| format!("invalid {attribute} selector"))?,
    ))
}

/// Attributes of a traffic control action.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcActionAttribute {
    /// The [`Kind`] (general type or class) of the action (e.g. "mirred",
    /// "nat").
    ///
    /// [`Kind`]: #variant.Kind
    Kind(String),
    /// Parameters of the action.
    Options(Vec<TcActionOption>),
    /// Index of the action.
    ///
    /// This is used to identify the action in the kernel.
    /// Each action [`Kind`] has a unique table of actions.
    /// That is, each action [`Kind`] has its own set of [`Index`] values.
    ///
    /// If [`Index`] is zero on action creation,
    /// the kernel will assign a unique index to the new action.
    /// The combination of [`Kind`] and [`Index`] can then be used to identify
    /// and interact with the action in the future.
    ///
    /// For example, one action can be used by multiple different filters by
    /// referencing the action's [`Index`] when creating that filter.
    /// Such multiply referenced actions will aggregate their statistics.
    ///
    /// The kernel will reject attempts to delete an action if it is in use by
    /// a filter.
    /// Remove all referencing filters before deleting the action.
    ///
    /// [`Kind`]: #variant.Kind
    /// [`Index`]: #variant.Index
    Index(u32),
    /// Statistics about the action (e.g., number of bytes and or packets
    /// processed).
    Stats(Vec<TcStats2>),
    /// [`Cookie`] is an attribute which _is not interpreted by the kernel at
    /// all_ and may be used to store up to 16 bytes of arbitrary data on
    /// an action in the kernel.
    /// Userspace processes may then use this data to store additional
    /// information about the action or to correlate actions with other
    /// data.
    ///
    /// [`Cookie`]: #variant.Cookie
    Cookie(Vec<u8>),
    /// Flags associated with the action.
    Flags(TcActionFlagsWithSelector),
    /// Hardware statistics requested for the action.
    HwStats(TcActionHwStatsWithSelector),
    /// Hardware statistics currently used by the action.
    UsedHwStats(TcActionHwStatsWithSelector),
    /// Number of times the action has been installed in hardware.
    InHwCount(u32),
    /// Number of actions removed by an action flush (`TCA_FCNT`).
    ///
    /// The kernel puts it in the `RTM_DELACTION` message, flagged
    /// `NLM_F_ROOT`, that reports an action flush. As it shares NLA type 6
    /// with [`Cookie`], it is only decoded when the netlink header is known,
    /// i.e. by the `NetlinkDeserializable` implementation of
    /// [`RouteNetlinkMessage`]; parsing the payload alone yields [`Cookie`].
    ///
    /// [`Cookie`]: #variant.Cookie
    /// [`RouteNetlinkMessage`]: crate::RouteNetlinkMessage
    FlushCount(u32),
    /// Other attributes unknown at the time of writing or not yet supported by
    /// this library.
    Other(DefaultNla),
}

impl Nla for TcActionAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Cookie(bytes) => append_bytes(out, bytes.as_slice()),
            Self::Kind(string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::Options(opt) => (opt).emit_nested(out)?,
            Self::Index(value)
            | Self::InHwCount(value)
            | Self::FlushCount(value) => {
                append_u32(out, *value);
            }
            Self::Stats(s) => (s).emit_nested(out)?,
            Self::Flags(v) => {
                append_u32(out, v.flags.bits());
                append_u32(out, v.selector.bits());
            }
            Self::HwStats(v) | Self::UsedHwStats(v) => {
                append_u32(out, v.flags.bits());
                append_u32(out, v.selector.bits());
            }
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Kind(_) => TCA_ACT_KIND,
            Self::Options(_) => TCA_ACT_OPTIONS | NLA_F_NESTED,
            Self::Index(_) => TCA_ACT_INDEX,
            Self::Stats(_) => TCA_ACT_STATS,
            Self::Cookie(_) => TCA_ACT_COOKIE,
            Self::Flags(_) => TCA_ACT_FLAGS,
            Self::HwStats(_) => TCA_ACT_HW_STATS,
            Self::UsedHwStats(_) => TCA_ACT_USED_HW_STATS,
            Self::InHwCount(_) => TCA_ACT_IN_HW_COUNT,
            Self::FlushCount(_) => TCA_FCNT,
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a, P> ParseableParametrized<NlaBuffer<'a>, P> for TcActionAttribute
where
    P: AsRef<str>,
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        kind: P,
    ) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            TCA_ACT_KIND => {
                let buf_value = buf.value();
                TcActionAttribute::Kind(
                    parse_string(buf_value)
                        .context("failed to parse TCA_ACT_KIND")?,
                )
            }
            TCA_ACT_OPTIONS => TcActionAttribute::Options(
                buf.nlas()
                    .context("invalid TCA_ACT_OPTIONS")?
                    .map(|nla| {
                        TcActionOption::parse_with_param(&nla, kind.as_ref())
                            .context("failed to parse TCA_ACT_OPTIONS")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            TCA_ACT_INDEX => TcActionAttribute::Index(
                parse_u32(buf.value())
                    .context("failed to parse TCA_ACT_INDEX")?,
            ),
            TCA_ACT_STATS => TcActionAttribute::Stats(
                buf.nlas()
                    .context("invalid TCA_ACT_STATS")?
                    .map(|nla| {
                        TcStats2::parse_with_param(&nla, kind.as_ref())
                            .context("failed to parse TCA_ACT_STATS")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            TCA_ACT_COOKIE => TcActionAttribute::Cookie(buf.value().to_vec()),
            TCA_ACT_FLAGS => {
                let (flags, selector) =
                    parse_bitfield32(buf.value(), "TCA_ACT_FLAGS")?;
                TcActionAttribute::Flags(
                    TcActionFlagsWithSelector::new_with_selector(
                        TcActionFlags::from_bits_retain(flags),
                        TcActionFlags::from_bits_retain(selector),
                    ),
                )
            }
            TCA_ACT_HW_STATS => {
                let (flags, selector) =
                    parse_bitfield32(buf.value(), "TCA_ACT_HW_STATS")?;
                TcActionAttribute::HwStats(
                    TcActionHwStatsWithSelector::new_with_selector(
                        TcActionHwStatsFlags::from_bits_retain(flags),
                        TcActionHwStatsFlags::from_bits_retain(selector),
                    ),
                )
            }
            TCA_ACT_USED_HW_STATS => {
                let (flags, selector) =
                    parse_bitfield32(buf.value(), "TCA_ACT_USED_HW_STATS")?;
                TcActionAttribute::UsedHwStats(
                    TcActionHwStatsWithSelector::new_with_selector(
                        TcActionHwStatsFlags::from_bits_retain(flags),
                        TcActionHwStatsFlags::from_bits_retain(selector),
                    ),
                )
            }
            TCA_ACT_IN_HW_COUNT => TcActionAttribute::InHwCount(
                parse_u32(buf.value())
                    .context("failed to parse TCA_ACT_IN_HW_COUNT")?,
            ),
            _ => TcActionAttribute::Other(
                DefaultNla::parse(buf).context("failed to parse action nla")?,
            ),
        })
    }
}

/// [`TcActionOption`] is a netlink message attribute that describes an option
/// of a [tc-actions] action.
///
/// This enum is non-exhaustive as new action types may be added to the kernel
/// at any time.
/// Only a small subset of possible actions are currently supported.
///
/// [tc-actions]: https://man7.org/linux/man-pages/man8/tc-actions.8.html
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum TcActionOption {
    /// Mirror options.
    ///
    /// These options can be used to mirror (copy) or redirect frames / packets
    /// to another network interface.
    Mirror(TcActionMirrorOption),
    /// NAT options.
    ///
    /// These options type can be used to perform network address translation.
    Nat(TcActionNatOption),
    /// Tunnel key options.
    ///
    /// These options type can be used to assign encapsulation properties to
    /// the packet.
    TunnelKey(TcActionTunnelKeyOption),
    /// Other action types not yet supported by this library.
    Other(DefaultNla),
}

impl Nla for TcActionOption {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Mirror(nla) => nla.emit_value(out)?,
            Self::Nat(nla) => nla.emit_value(out)?,
            Self::TunnelKey(nla) => nla.emit_value(out)?,
            Self::Other(nla) => append_bytes(out, nla.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Mirror(nla) => nla.kind(),
            Self::Nat(nla) => nla.kind(),
            Self::TunnelKey(nla) => nla.kind(),
            Self::Other(nla) => nla.kind(),
        }
    }
}

impl<'a, S> ParseableParametrized<NlaBuffer<'a>, S> for TcActionOption
where
    S: AsRef<str>,
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        kind: S,
    ) -> Result<Self, DecodeError> {
        Ok(match kind.as_ref() {
            TcActionMirror::KIND => Self::Mirror(
                TcActionMirrorOption::parse(buf)
                    .context("failed to parse mirror action")?,
            ),
            TcActionNat::KIND => Self::Nat(
                TcActionNatOption::parse(buf)
                    .context("failed to parse nat action")?,
            ),
            TcActionTunnelKey::KIND => Self::TunnelKey(
                TcActionTunnelKeyOption::parse(buf)
                    .context("failed to parse tunnel_key action")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("failed to parse action options")?,
            ),
        })
    }
}

/// Generic traffic control action parameters.
///
/// This structure is used to describe attributes common to all traffic control
/// actions.
///
/// See [`#define tc_gen` in `linux/pkt_cls.h`][`tc_gen`].
///
/// [`tc_gen`]: https://elixir.bootlin.com/linux/v6.8.9/source/include/uapi/linux/pkt_cls.h#L179
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct TcActionGeneric {
    /// The [`index`] of the action is a unique identifier used to track
    /// actions installed in the kernel.
    ///
    /// Each action type (e.g. [`mirror`] or [`nat`]) has its own independent
    /// [`index`] space.
    /// If you assign the [`index`] field to `0` when creating an action, the
    /// kernel will assign a unique [`index`] to the new action.
    ///
    /// [`mirror`]: struct.TcActionMirror.html
    /// [`nat`]: struct.TcActionNat.html
    /// [`index`]: #structfield.index
    pub index: u32,
    /// NOTE: I cannot find any documentation on this field nor any place
    /// where it is used in iproute2 or the Linux kernel.
    /// The [`capab`] field is part of the [`#define tc_gen`] in the kernel,
    /// and that `#define` is used in many places,
    /// but I don't see any place using the [`capab`] field in any way.
    /// I may be looking in the wrong place or missing something.
    ///
    /// [`#define tc_gen`]: https://elixir.bootlin.com/linux/v6.8.9/source/include/uapi/linux/pkt_cls.h#L179
    /// [`capab`]: #structfield.capab
    pub capab: u32,
    /// Action type.
    pub action: TcActionType,
    /// Reference count of this action.
    ///
    /// This refers to the number of times this action is referenced within the
    /// kernel.
    /// Actions are cleaned up (deleted) when [`refcnt`] reaches 0.
    ///
    /// If you create an action on its own (i.e., not associated with a
    /// filter), the [`refcnt`] will be 1.
    /// If that action is then associated with a filter, the [`refcnt`] will be
    /// 2.
    /// If you then delete that filter, the [`refcnt`] will be 1 and the action
    /// will remain until you explicitly delete it (which is only possible
    /// when the [`refcnt`] is 1 and the [`bindcnt`] is 0).
    ///
    /// If you were to create an action indirectly (e.g., as part of creating a
    /// filter) then the [`refcnt`] will still be 1 (along with the
    /// [`bindcnt`]).
    /// If you then create another filter that references the same action, the
    /// [`refcnt`] will be 2 (along with the [`bindcnt`]).
    ///
    /// If you then deleted both of those actions,
    /// the [`refcnt`] would be 0 and the action would be removed from the
    /// kernel.
    ///
    /// [`refcnt`]: #structfield.refcnt
    /// [`bindcnt`]: #structfield.bindcnt
    pub refcnt: i32,
    /// Bind count of this action.
    ///
    /// The number of filters that reference (bind to) this action.
    pub bindcnt: i32,
}

impl TcActionGeneric {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = TcActionGenericBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TcActionGenericBuffer>(),
                )
            })?;
        Ok(Self {
            index: raw.index,
            capab: raw.capab,
            action: raw.action.into(),
            refcnt: raw.refcnt,
            bindcnt: raw.bindcnt,
        })
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct TcActionGenericBuffer {
    index: u32,
    capab: u32,
    action: i32,
    refcnt: i32,
    bindcnt: i32,
}

impl From<&TcActionGeneric> for TcActionGenericBuffer {
    fn from(action: &TcActionGeneric) -> Self {
        Self {
            index: action.index,
            capab: action.capab,
            action: action.action.into(),
            refcnt: action.refcnt,
            bindcnt: action.bindcnt,
        }
    }
}

impl Emitable for TcActionGeneric {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TcActionGenericBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

const TC_ACT_UNSPEC: i32 = -1;
const TC_ACT_OK: i32 = 0;
const TC_ACT_RECLASSIFY: i32 = 1;
const TC_ACT_SHOT: i32 = 2;
const TC_ACT_PIPE: i32 = 3;
const TC_ACT_STOLEN: i32 = 4;
const TC_ACT_QUEUED: i32 = 5;
const TC_ACT_REPEAT: i32 = 6;
const TC_ACT_REDIRECT: i32 = 7;
const TC_ACT_TRAP: i32 = 8;

/// Generic traffic control action types.
///
/// These are the possible "outcomes" for a packet after an action is applied to
/// it.
///
/// This enum is non-exhaustive as new action types may be added to the kernel
/// at any time.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum TcActionType {
    /// No specific outcome specified (i.e., take the default for that action).
    #[default]
    Unspec,
    /// Terminates packet processing and allows the packet to proceed.
    Ok,
    /// Terminates packet processing and restart packet classification.
    Reclassify,
    /// Drop the packet.
    Shot,
    /// Pipe the packet to the next action (if any).
    Pipe,
    /// The packet is removed from this processing pipeline and returned to
    /// another.
    /// This happens, for example, when using the "mirred" redirect action.
    Stolen,
    /// Queue the packet for later processing.
    Queued,
    /// Repeat the action.
    ///
    /// > TODO: confirm this. I have not used this action before and its
    /// > semantics are unclear.
    Repeat,
    /// Redirect the packet.
    ///
    /// > TODO: confirm semantics of this action. It is unclear how
    /// > [`Redirect`] differs from [`Stolen`].
    ///
    /// [`Stolen`]: #variant.Stolen
    /// [`Redirect`]: #variant.Redirect
    Redirect,
    /// Transition packet processing from the hardware to software.
    ///
    /// If this action is encountered by in software, it is equivalent to
    /// [`Shot`].
    ///
    /// [`Shot`]: #variant.Shot
    Trap,
    /// Other action types not known at the time of writing or not yet
    /// supported by this library.
    Other(i32),
}

impl From<i32> for TcActionType {
    fn from(d: i32) -> Self {
        match d {
            TC_ACT_UNSPEC => Self::Unspec,
            TC_ACT_OK => Self::Ok,
            TC_ACT_RECLASSIFY => Self::Reclassify,
            TC_ACT_SHOT => Self::Shot,
            TC_ACT_PIPE => Self::Pipe,
            TC_ACT_STOLEN => Self::Stolen,
            TC_ACT_QUEUED => Self::Queued,
            TC_ACT_REPEAT => Self::Repeat,
            TC_ACT_REDIRECT => Self::Redirect,
            TC_ACT_TRAP => Self::Trap,
            _ => Self::Other(d),
        }
    }
}

impl From<TcActionType> for i32 {
    fn from(v: TcActionType) -> i32 {
        match v {
            TcActionType::Unspec => TC_ACT_UNSPEC,
            TcActionType::Ok => TC_ACT_OK,
            TcActionType::Reclassify => TC_ACT_RECLASSIFY,
            TcActionType::Shot => TC_ACT_SHOT,
            TcActionType::Pipe => TC_ACT_PIPE,
            TcActionType::Stolen => TC_ACT_STOLEN,
            TcActionType::Queued => TC_ACT_QUEUED,
            TcActionType::Repeat => TC_ACT_REPEAT,
            TcActionType::Redirect => TC_ACT_REDIRECT,
            TcActionType::Trap => TC_ACT_TRAP,
            TcActionType::Other(d) => d,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct TcTimestamp {
    pub install: u64,
    pub lastuse: u64,
    pub expires: u64,
    pub firstuse: u64,
}

// kernel struct `tcf_t`
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct TcTimestampBuffer {
    install: u64,
    lastuse: u64,
    expires: u64,
    firstuse: u64,
}

impl TcTimestamp {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            TcTimestampBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TcTimestampBuffer>(),
                )
            })?;
        Ok(Self {
            install: raw.install,
            lastuse: raw.lastuse,
            expires: raw.expires,
            firstuse: raw.firstuse,
        })
    }
}

impl From<&TcTimestamp> for TcTimestampBuffer {
    fn from(timestamp: &TcTimestamp) -> Self {
        Self {
            install: timestamp.install,
            lastuse: timestamp.lastuse,
            expires: timestamp.expires,
            firstuse: timestamp.firstuse,
        }
    }
}

impl Emitable for TcTimestamp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TcTimestampBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
