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
            // IFA_LOCAL
            AddressAttribute::Other(DefaultNla::new(2, vec![8])),
            // IFA_ADDRESS
            AddressAttribute::Other(DefaultNla::new(1, vec![8])),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
