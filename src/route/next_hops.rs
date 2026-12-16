// SPDX-License-Identifier: MIT
use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, parse_u16, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::{
    super::AddressFamily,
    attribute::{
        RTA_ENCAP, RTA_ENCAP_TYPE, RTA_FLOW, RTA_GATEWAY, RTA_NEWDST, RTA_VIA,
    },
    lwtunnel::tunnel_encap_is_nested,
    mpls::VecMplsLabel,
    MplsLabel, RouteAddress, RouteLwEncapType, RouteLwTunnelEncap, RouteRealm,
    RouteType, RouteVia,
};

pub(crate) const RTNH_F_DEAD: u8 = 1;
pub(crate) const RTNH_F_PERVASIVE: u8 = 2;
pub(crate) const RTNH_F_ONLINK: u8 = 4;
pub(crate) const RTNH_F_OFFLOAD: u8 = 8;
pub(crate) const RTNH_F_LINKDOWN: u8 = 16;
pub(crate) const RTNH_F_UNRESOLVED: u8 = 32;
pub(crate) const RTNH_F_TRAP: u8 = 64;

bitflags! {
    #[derive(Clone, Eq, PartialEq, Debug, Copy, Default)]
    #[non_exhaustive]
    pub struct RouteNextHopFlags: u8 {
        const Dead = RTNH_F_DEAD;
        const Pervasive = RTNH_F_PERVASIVE;
        const OnLink = RTNH_F_ONLINK;
        const Offload = RTNH_F_OFFLOAD;
        const LinkDown = RTNH_F_LINKDOWN;
        const Unresolved = RTNH_F_UNRESOLVED;
        const Trap = RTNH_F_TRAP;
        const _ = !0;
    }
}

impl std::fmt::Display for RouteNextHopFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        if self.contains(Self::Dead) {
            write!(f, "dead")?;
            first = false;
        }
        if self.contains(Self::OnLink) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "onlink")?;
            first = false;
        }
        if self.contains(Self::Pervasive) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "pervasive")?;
            first = false;
        }
        if self.contains(Self::Offload) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "offload")?;
            first = false;
        }
        if self.contains(Self::LinkDown) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "linkdown")?;
            first = false;
        }
        if self.contains(Self::Unresolved) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "unresolved")?;
            first = false;
        }
        if self.contains(Self::Trap) {
            if !first {
                write!(f, " ")?;
            }
            write!(f, "trap")?;
        }
        Ok(())
    }
}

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
pub(crate) struct RouteNextHopBuffer {
    length: u16,
    flags: u8,
    hops: u8,
    interface_index: u32,
}

impl RouteNextHopBuffer {
    pub fn new_checked(buffer: &[u8]) -> Result<&Self, DecodeError> {
        let len = buffer.len();
        let header_len = size_of::<Self>();
        if len < header_len {
            return Err(format!(
                "invalid RouteNextHopBuffer: length {len} < {header_len}"
            )
            .into());
        }
        let raw = Self::ref_from_prefix(buffer)
            .map_err(|_| DecodeError::buffer_too_small(len, header_len))?
            .0;
        let length = raw.length;
        if len < length as usize {
            return Err(format!(
                "invalid RouteNextHopBuffer: length {len} < {length}"
            )
            .into());
        }
        if (length as usize) < header_len {
            return Err(format!(
                "invalid RouteNextHopBuffer: length {length} < {header_len}"
            )
            .into());
        }
        Ok(raw)
    }
}

/// Attributes nested inside a single `RTA_MULTIPATH` next-hop entry.
///
/// The kernel only accepts gateway/via, flow, MPLS new-destination and
/// lightweight-tunnel encapsulation attributes inside a next-hop. The
/// interface index is stored in the `rtnexthop` header, not as an `RTA_OIF`
/// attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum RouteNextHopAttribute {
    Gateway(RouteAddress),
    Via(RouteVia),
    /// IPv4 realm (`RTA_FLOW`).
    Realm(RouteRealm),
    /// MPLS labels (`RTA_NEWDST`).
    NewDestination(Vec<MplsLabel>),
    EncapType(RouteLwEncapType),
    Encap(Vec<RouteLwTunnelEncap>),
    Other(DefaultNla),
}

impl Nla for RouteNextHopAttribute {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Gateway(v) => v.emit_nested(out)?,
            Self::Via(v) => v.emit_nested(out)?,
            Self::Realm(v) => v.emit_nested(out)?,
            Self::NewDestination(labels) => {
                for label in labels {
                    label.emit_nested(out)?;
                }
            }
            Self::EncapType(v) => v.emit_nested(out)?,
            Self::Encap(v) => v.emit_nested(out)?,
            Self::Other(v) => append_bytes(out, v.value()),
        }
        Ok(())
    }

    fn kind(&self) -> u16 {
        match self {
            Self::Gateway(_) => RTA_GATEWAY,
            Self::Via(_) => RTA_VIA,
            Self::Realm(_) => RTA_FLOW,
            Self::NewDestination(_) => RTA_NEWDST,
            Self::EncapType(_) => RTA_ENCAP_TYPE,
            Self::Encap(v) => {
                if tunnel_encap_is_nested(v) {
                    RTA_ENCAP | NLA_F_NESTED
                } else {
                    RTA_ENCAP
                }
            }
            Self::Other(v) => v.kind(),
        }
    }
}

impl<'a> ParseableParametrized<NlaBuffer<'a>, (AddressFamily, RouteLwEncapType)>
    for RouteNextHopAttribute
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        (address_family, encap_type): (AddressFamily, RouteLwEncapType),
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            RTA_GATEWAY => Self::Gateway(
                RouteAddress::parse(address_family, payload)
                    .context("invalid RTA_GATEWAY value in next-hop")?,
            ),
            RTA_VIA => Self::Via(
                RouteVia::parse(payload)
                    .context("invalid RTA_VIA value in next-hop")?,
            ),
            RTA_FLOW => Self::Realm(
                RouteRealm::parse(payload)
                    .context("invalid RTA_FLOW value in next-hop")?,
            ),
            RTA_NEWDST => Self::NewDestination(
                VecMplsLabel::parse(payload)
                    .context("invalid RTA_NEWDST value in next-hop")?
                    .0,
            ),
            RTA_ENCAP_TYPE => Self::EncapType(RouteLwEncapType::from(
                parse_u16(payload)
                    .context("invalid RTA_ENCAP_TYPE value in next-hop")?,
            )),
            RTA_ENCAP => Self::Encap(
                Vec::<RouteLwTunnelEncap>::parse_with_param(buf, encap_type)
                    .with_context(|| {
                        format!(
                            "invalid RTA_ENCAP value in next-hop for \
                             encapsulation type {encap_type}"
                        )
                    })?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid next-hop NLA (unknown kind)")?,
            ),
        })
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct RouteNextHop {
    /// Next-hop flags
    pub flags: RouteNextHopFlags,
    /// Next-hop priority
    pub hops: u8,
    /// Interface index.
    ///
    /// The Linux kernel declares `rtnh_ifindex` as `int`, but it never emits a
    /// negative value and a negative value never matches an interface, hence
    /// `u32` is used. When sending to the kernel, make sure the value does not
    /// exceed [`i32::MAX`].
    pub interface_index: u32,
    /// Attributes nested in this next-hop entry
    pub attributes: Vec<RouteNextHopAttribute>,
}

impl ParseableParametrized<[u8], (AddressFamily, RouteType, RouteLwEncapType)>
    for RouteNextHop
{
    fn parse_with_param(
        buf: &[u8],
        (address_family, _route_type, encap_type): (
            AddressFamily,
            RouteType,
            RouteLwEncapType,
        ),
    ) -> Result<RouteNextHop, DecodeError> {
        let err = "cannot parse route attributes in next-hop";
        let nh_buf = RouteNextHopBuffer::new_checked(buf).context(err)?;
        let length = nh_buf.length as usize;
        let attributes = parse_next_hop_attributes(
            &buf[size_of::<RouteNextHopBuffer>()..length],
            address_family,
            encap_type,
        )
        .context(err)?;
        Ok(RouteNextHop {
            flags: RouteNextHopFlags::from_bits_retain(nh_buf.flags),
            hops: nh_buf.hops,
            interface_index: nh_buf.interface_index,
            attributes,
        })
    }
}

impl Emitable for RouteNextHop {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let start = out.len();
        let header_end = start + size_of::<RouteNextHopBuffer>();
        out.append_zeroed(header_end - start)?;
        self.attributes.emit_nested(out)?;
        let length = out.len() - start;
        let length = u16::try_from(length).map_err(|_| {
            EncodeError::too_large(format!(
                "route next hop is too long: {length} > {} bytes",
                u16::MAX
            ))
        })?;
        let raw = RouteNextHopBuffer {
            length,
            flags: self.flags.bits(),
            hops: self.hops,
            interface_index: self.interface_index,
        };
        out.patch(start, raw.as_bytes())?;
        Ok(())
    }
}

fn parse_next_hop_attributes(
    buf: &[u8],
    address_family: AddressFamily,
    default_encap_type: RouteLwEncapType,
) -> Result<Vec<RouteNextHopAttribute>, DecodeError> {
    let nlas = NlasIterator::new(buf)?.collect::<Vec<_>>();
    let mut encap_type = default_encap_type;
    // `RTA_ENCAP_TYPE` is normally emitted after `RTA_ENCAP`, so find it
    // before decoding the encapsulation payload.
    for nla in &nlas {
        if nla.kind_bare() == RTA_ENCAP_TYPE {
            encap_type = RouteLwEncapType::from(
                parse_u16(nla.value())
                    .context("invalid RTA_ENCAP_TYPE value in next-hop")?,
            );
            break;
        }
    }

    let mut attributes = Vec::with_capacity(nlas.len());
    for nla in &nlas {
        attributes.push(RouteNextHopAttribute::parse_with_param(
            nla,
            (address_family, encap_type),
        )?);
    }
    Ok(attributes)
}

// Parse a `RTA_MULTIPATH` attribute value: a sequence of variable-length
// `rtnexthop` entries, each carrying its own total length.
pub(crate) fn parse_multipath_next_hops(
    buf: &[u8],
    (address_family, route_type, encap_type): (
        AddressFamily,
        RouteType,
        RouteLwEncapType,
    ),
) -> Result<Vec<RouteNextHop>, DecodeError> {
    let mut next_hops = vec![];
    let mut buf = buf;
    if buf.is_empty() {
        return Ok(next_hops);
    }
    loop {
        let length = RouteNextHopBuffer::new_checked(buf)?.length as usize;
        next_hops.push(RouteNextHop::parse_with_param(
            buf,
            (address_family, route_type, encap_type),
        )?);
        if buf.len() == length {
            break;
        }
        buf = &buf[length..];
    }
    Ok(next_hops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> (AddressFamily, RouteType, RouteLwEncapType) {
        (
            AddressFamily::Inet,
            RouteType::Unicast,
            RouteLwEncapType::None,
        )
    }

    #[test]
    fn multipath_rejects_truncated_header() {
        assert!(parse_multipath_next_hops(&[0u8; 7], params()).is_err());
    }

    #[test]
    fn multipath_rejects_zero_length_hop() {
        assert!(parse_multipath_next_hops(&[0u8; 8], params()).is_err());
    }

    #[test]
    fn multipath_rejects_length_beyond_buffer() {
        let mut buf = [0u8; 8];
        buf[0..2].copy_from_slice(&16u16.to_ne_bytes());
        assert!(parse_multipath_next_hops(&buf, params()).is_err());
    }

    #[test]
    fn multipath_rejects_truncated_second_hop() {
        let buf = [
            8, 0, 0, 0, 1, 0, 0, 0, // first next hop, length 8
            8, 0, 0, 0, // second next hop, truncated
        ];
        assert!(parse_multipath_next_hops(&buf, params()).is_err());
    }

    #[test]
    fn multipath_rejects_malformed_mpls_label_stack() {
        for payload_len in [0usize, 1, 2, 3, 5, 6, 7] {
            let mut buf = vec![
                16, 0, // next-hop length
                0, 0, // flags, hops
                1, 0, 0, 0, // interface index
            ];
            buf.extend_from_slice(&((4 + payload_len) as u16).to_ne_bytes());
            buf.extend_from_slice(&19u16.to_ne_bytes()); // RTA_NEWDST
            buf.resize(buf.len() + payload_len, 0);
            buf.resize(8 + ((4 + payload_len + 3) & !3), 0);
            let len = buf.len() as u16;
            buf[0..2].copy_from_slice(&len.to_ne_bytes());

            assert!(
                parse_multipath_next_hops(&buf, params()).is_err(),
                "accepted RTA_NEWDST payload of {payload_len} bytes"
            );
        }
    }
}
