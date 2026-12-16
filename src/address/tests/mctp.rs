// SPDX-License-Identifier: MIT
use netlink_packet_core::{DefaultNla, Emitable, Parseable};

use crate::{
    address::{
        AddressAttribute, AddressHeader, AddressHeaderFlags, AddressMessage,
        AddressScope,
    },
    AddressFamily,
};

// nlmon capture of the kernel `RTM_NEWADDR` reply (netlink header removed)
// on Linux 7.3.8 for `ip addr show`, after adding MCTP EID 8 to lo with an
// `RTM_NEWADDR` request of `AF_MCTP` holding `IFA_LOCAL` 8.
#[test]
#[cfg(not(target_endian = "big"))]
fn test_mctp_address() {
    let raw = vec![
        0x2d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Mctp,
            prefix_len: 0,
            flags: AddressHeaderFlags::empty(),
            scope: AddressScope::Universe,
            index: 1,
        },
        attributes: vec![
            AddressAttribute::MctpLocal(8),
            AddressAttribute::MctpAddress(8),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// Synthetic data: the kernel only emits and accepts a `u8` EID, so a 4-byte
// `IFA_LOCAL` of `AF_MCTP` is kept as `Other` instead of an IPv4 address.
#[test]
fn test_mctp_address_invalid_length() {
    let raw = vec![
        0x2d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x0a, 0x00, 0x00, 0x01,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Mctp,
            prefix_len: 0,
            flags: AddressHeaderFlags::empty(),
            scope: AddressScope::Universe,
            index: 1,
        },
        attributes: vec![AddressAttribute::Other(DefaultNla::new(
            2,
            vec![0x0a, 0x00, 0x00, 0x01],
        ))],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
