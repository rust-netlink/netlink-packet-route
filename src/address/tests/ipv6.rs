// SPDX-License-Identifier: MIT
use std::{
    net::{IpAddr, Ipv6Addr},
    str::FromStr,
};

use netlink_packet_core::{
    Emitable, Nla, NlaBuffer, Parseable, ParseableParametrized,
};

use crate::{
    address::{
        AddressAttribute, AddressCacheInfo, AddressFlags, AddressHeader,
        AddressHeaderFlags, AddressMessage, AddressProtocol, AddressScope,
    },
    AddressFamily,
};

// nlmon capture (netlink header removed) of the kernel `RTM_GETANYCAST`
// dump reply on Linux 7.2.14 after:
//
//      ip link add nltest0 type dummy
//      ip link set nltest0 up
//      sysctl -w net.ipv6.conf.nltest0.forwarding=1
//      ip -6 addr add 2001:db8::1/64 dev nltest0 nodad
//
// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[test]
fn test_ipv6_get_anycast_address() {
    let raw = vec![
        0x0a, 0x80, 0x80, 0x00, 0x63, 0x05, 0x00, 0x00, 0x14, 0x00, 0x05, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x92, 0xdb, 0x9b, 0x02, 0x92, 0xdb, 0x9b, 0x02,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Inet6,
            prefix_len: 128,
            flags: AddressHeaderFlags::Permanent,
            scope: AddressScope::Universe,
            index: 1379,
        },
        attributes: vec![
            AddressAttribute::Anycast(
                Ipv6Addr::from_str("2001:db8::").unwrap(),
            ),
            AddressAttribute::CacheInfo(AddressCacheInfo {
                ifa_preferred: u32::MAX,
                ifa_valid: u32::MAX,
                cstamp: 43768722,
                tstamp: 43768722,
            }),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

// nlmon capture (netlink header removed) of the kernel `RTM_GETMULTICAST`
// dump reply on Linux 7.2.14 triggered by an `RTM_GETMULTICAST` request for
// the loopback interface.
//
// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[test]
fn test_ipv6_get_multicast_address() {
    let raw = vec![
        0x0a, 0x80, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x07, 0x00,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x5a, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x00, 0x00,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Inet6,
            prefix_len: 128,
            flags: AddressHeaderFlags::Permanent,
            scope: AddressScope::Universe,
            index: 1,
        },
        attributes: vec![
            AddressAttribute::Multicast(Ipv6Addr::from_str("ff02::1").unwrap()),
            AddressAttribute::CacheInfo(AddressCacheInfo {
                ifa_preferred: u32::MAX,
                ifa_valid: u32::MAX,
                cstamp: 90,
                tstamp: 90,
            }),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_addr_flag_stable_privacy() {
    let nla = AddressAttribute::Flags(
        AddressFlags::Permanent | AddressFlags::StablePrivacy,
    );

    let raw: [u8; 8] = [
        0x08, 0x00, // length 8
        0x08, 0x00, // IFA_FLAGS
        0x80, 0x08, 0x00, 0x00, // IFA_F_PERMANENT | IFA_F_STABLE_PRIVACY
    ];

    let nla_buffer = NlaBuffer::new(&raw).unwrap();
    let parsed =
        AddressAttribute::parse_with_param(&nla_buffer, AddressFamily::Inet6)
            .unwrap();
    assert_eq!(parsed, nla);

    let mut buffer = Vec::new();
    nla.emit(&mut buffer).unwrap();
    assert_eq!(buffer.len(), 8);
    assert_eq!(buffer, raw);
}

#[test]
fn test_get_loopback_ipv6_addr() {
    let raw = vec![
        0x0a, 0x80, 0x80, 0xfe, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x14, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0x8e, 0x00, 0x00, 0x00, 0x8e, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x08, 0x00, 0x80, 0x02, 0x00, 0x00,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Inet6,
            prefix_len: 128,
            flags: AddressHeaderFlags::Permanent,
            scope: AddressScope::Host,
            index: 1,
        },
        attributes: vec![
            AddressAttribute::Address(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            AddressAttribute::CacheInfo(AddressCacheInfo {
                ifa_preferred: u32::MAX,
                ifa_valid: u32::MAX,
                cstamp: 142,
                tstamp: 142,
            }),
            AddressAttribute::Flags(
                AddressFlags::Permanent | AddressFlags::NoPrefixRoute,
            ),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_get_ipv6_address_ra_protocol() {
    let raw = vec![
        0x0a, 0x40, 0x00, 0x00, 0x0f, 0x01, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00, 0xb4, 0x02, 0xdf, 0xff,
        0xfe, 0x56, 0xc3, 0xce, 0x14, 0x00, 0x06, 0x00, 0x03, 0x07, 0x00, 0x00,
        0x03, 0x07, 0x00, 0x00, 0x63, 0x4f, 0x34, 0x01, 0x4f, 0x5e, 0x34, 0x01,
        0x08, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
        0x02, 0x00, 0x00, 0x00,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Inet6,
            prefix_len: 64,
            flags: AddressHeaderFlags::empty(),
            scope: AddressScope::Universe,
            index: 271,
        },
        attributes: vec![
            AddressAttribute::Address(
                IpAddr::from_str("2001:db8:a:0:b402:dfff:fe56:c3ce").unwrap(),
            ),
            AddressAttribute::CacheInfo(AddressCacheInfo {
                ifa_preferred: 1795,
                ifa_valid: 1795,
                cstamp: 20205411,
                tstamp: 20209231,
            }),
            AddressAttribute::Flags(AddressFlags::ManageTempAddr),
            AddressAttribute::Protocol(AddressProtocol::RouterAnnouncement),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_address_mc_users_and_global_flag() {
    let raw = vec![
        0x08, 0x00, // length 8
        0x0c, 0x00, // type 12 = IFA_MC_USERS
        0x03, 0x00, 0x00, 0x00, // 3 users
    ];
    let parsed = AddressAttribute::parse_with_param(
        &NlaBuffer::new(&raw).unwrap(),
        AddressFamily::Inet6,
    )
    .unwrap();
    assert_eq!(parsed, AddressAttribute::McUsers(3));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);

    assert_eq!(AddressFlags::Global.bits(), 0x1000);
    assert_eq!(AddressFlags::from_bits_retain(0x1000), AddressFlags::Global);
}
