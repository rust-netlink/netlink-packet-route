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
// on Linux 7.3.8 for `ip addr show`, after:
//      modprobe phonet
//      ip link add pndummy0 type dummy
// and adding Phonet address 0x20 to pndummy0 (ifindex 37) with an
// `RTM_NEWADDR` request of `AF_PHONET` holding `IFA_LOCAL` 0x20.
#[test]
#[cfg(not(target_endian = "big"))]
fn test_phonet_address() {
    let raw = vec![
        0x23, 0x00, 0x80, 0xfd, 0x25, 0x00, 0x00, 0x00, 0x05, 0x00, 0x02, 0x00,
        0x20, 0x00, 0x00, 0x00,
    ];

    let expected = AddressMessage {
        header: AddressHeader {
            family: AddressFamily::Phonet,
            prefix_len: 0,
            flags: AddressHeaderFlags::Permanent,
            scope: AddressScope::Link,
            index: 37,
        },
        attributes: vec![
            // IFA_LOCAL
            AddressAttribute::Other(DefaultNla::new(2, vec![0x20])),
        ],
    };

    assert_eq!(expected, AddressMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
