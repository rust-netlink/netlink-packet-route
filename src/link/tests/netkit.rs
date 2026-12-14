// SPDX-License-Identifier: MIT
use netlink_packet_core::{Emitable, Nla, NlaBuffer, Parseable};

use crate::{
    link::{
        InfoData, InfoKind, InfoNetkit, LinkAttribute, LinkHeader, LinkInfo,
        LinkLayerType, LinkMessage, NetkitMode, NetkitPairing, NetkitPolicy,
        NetkitScrub,
    },
    AddressFamily,
};

#[test]
fn test_create_netkit() {
    // Captured from kernel 6.14.0 with iproute2-6.14.0
    // ```sh
    // sudo ip link add nlmon0 type nlmon
    // sudo ip link set nlmon0 up
    // sudo tcpdump -i nlmon0 -w netkit.pcap &
    // sudo ip link add nktest0 type netkit peer name nktest1
    // sudo pkill tcpdump
    // ```
    //
    // Tests basic netkit attributes (PRIMARY, POLICY, MODE) without
    // kernel-version-specific attributes that may vary
    let raw: Vec<u8> = vec![
        0x00, // interface family AF_UNSPEC
        0x00, // reserved
        0x00, 0x00, // link layer type 0 (Netrom)
        0x00, 0x00, 0x00, 0x00, // iface index 0
        0x00, 0x00, 0x00, 0x00, // device flags 0
        0x00, 0x00, 0x00, 0x00, // change flags 0
        0x0c, 0x00, // length 12
        0x03, 0x00, // IFLA_IFNAME
        0x6e, 0x6b, 0x74, 0x65, 0x73, 0x74, 0x30, 0x00, // "nktest0\0"
        0x2c, 0x00, // length 44
        0x12, 0x00, // IFLA_LINKINFO 18
        0x0b, 0x00, // length 11
        0x01, 0x00, // IFLA_INFO_KIND 1
        0x6e, 0x65, 0x74, 0x6b, 0x69, 0x74, 0x00, // 'netkit\0'
        0x00, // padding
        0x1c, 0x00, // length 28
        0x02, 0x00, // IFLA_INFO_DATA 2
        0x05, 0x00, // length 5
        0x02, 0x00, // NETKIT_INFO_PRIMARY
        0x01, // value: true
        0x00, 0x00, 0x00, // padding
        0x08, 0x00, // length 8
        0x03, 0x00, // NETKIT_INFO_POLICY
        0x00, 0x00, 0x00, 0x00, // value: 0 (PASS)
        0x08, 0x00, // length 8
        0x05, 0x00, // NETKIT_INFO_MODE
        0x01, 0x00, 0x00, 0x00, // value: 1 (L3)
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 0,
            link_layer_type: LinkLayerType::Netrom,
            ..Default::default()
        },
        attributes: vec![
            LinkAttribute::IfName("nktest0".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Netkit),
                LinkInfo::Data(InfoData::Netkit(vec![
                    InfoNetkit::Primary(true),
                    InfoNetkit::Policy(NetkitPolicy::Pass),
                    InfoNetkit::Mode(NetkitMode::L3),
                ])),
            ]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_create_single_netkit_with_pairing() {
    // nlmon capture of an RTM_NEWLINK request creating a single netkit link
    // with IFLA_NETKIT_PAIRING. iproute2 7.3 does not expose the `pairing`
    // keyword yet, so the request was sent by a raw NETLINK_ROUTE helper.
    let raw: Vec<u8> = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x6e, 0x6b, 0x74, 0x65,
        0x73, 0x74, 0x30, 0x00, 0x2c, 0x00, 0x12, 0x00, 0x0b, 0x00, 0x01, 0x00,
        0x6e, 0x65, 0x74, 0x6b, 0x69, 0x74, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 0,
            link_layer_type: LinkLayerType::Netrom,
            ..Default::default()
        },
        attributes: vec![
            LinkAttribute::IfName("nktest0".to_string()),
            LinkAttribute::LinkInfo(vec![
                LinkInfo::Kind(InfoKind::Netkit),
                LinkInfo::Data(InfoData::Netkit(vec![
                    InfoNetkit::Policy(NetkitPolicy::Pass),
                    InfoNetkit::Mode(NetkitMode::L3),
                    InfoNetkit::Pairing(NetkitPairing::Single),
                ])),
            ]),
        ],
    };

    assert_eq!(expected, LinkMessage::parse(&raw).unwrap());

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_netkit_mode_display() {
    assert_eq!("l2", NetkitMode::L2.to_string());
    assert_eq!("l3", NetkitMode::L3.to_string());
    assert_eq!("255", NetkitMode::Other(255).to_string());
}

#[test]
fn test_netkit_mode_from_str() {
    use std::str::FromStr;
    assert_eq!(NetkitMode::L2, "l2".parse().unwrap());
    assert_eq!(NetkitMode::L3, "l3".parse().unwrap());
    assert!(NetkitMode::from_str("42").is_err());
    assert!(NetkitMode::from_str("bogus").is_err());
}

#[test]
fn test_netkit_policy_display() {
    assert_eq!("forward", NetkitPolicy::Pass.to_string());
    assert_eq!("blackhole", NetkitPolicy::Drop.to_string());
    assert_eq!("redirect", NetkitPolicy::Redirect.to_string());
    assert_eq!("255", NetkitPolicy::Other(255).to_string());
}

#[test]
fn test_netkit_pairing_values() {
    assert_eq!(u32::from(NetkitPairing::Pair), 0);
    assert_eq!(u32::from(NetkitPairing::Single), 1);
    assert_eq!(NetkitPairing::from(0), NetkitPairing::Pair);
    assert_eq!(NetkitPairing::from(1), NetkitPairing::Single);
    assert_eq!(NetkitPairing::from(42), NetkitPairing::Other(42));
    assert_eq!(NetkitPairing::Pair.to_string(), "pair");
    assert_eq!(NetkitPairing::Single.to_string(), "single");
}

#[test]
fn test_netkit_policy_wire_values() {
    assert_eq!(u32::from(NetkitPolicy::Pass), 0);
    assert_eq!(u32::from(NetkitPolicy::Drop), 2);
    assert_eq!(u32::from(NetkitPolicy::Redirect), 7);
    assert_eq!(NetkitPolicy::from(0), NetkitPolicy::Pass);
    assert_eq!(NetkitPolicy::from(2), NetkitPolicy::Drop);
    assert_eq!(NetkitPolicy::from(7), NetkitPolicy::Redirect);
    assert_eq!(NetkitPolicy::from(42), NetkitPolicy::Other(42));
}

#[test]
fn test_netkit_policy_from_str() {
    use std::str::FromStr;
    assert_eq!(NetkitPolicy::Pass, "forward".parse().unwrap());
    assert_eq!(NetkitPolicy::Drop, "blackhole".parse().unwrap());
    assert_eq!(NetkitPolicy::Redirect, "redirect".parse().unwrap());
    assert!(NetkitPolicy::from_str("42").is_err());
    assert!(NetkitPolicy::from_str("bogus").is_err());
}

#[test]
fn test_netkit_scrub_display() {
    assert_eq!("none", NetkitScrub::None.to_string());
    assert_eq!("default", NetkitScrub::Default.to_string());
}

#[test]
fn test_netkit_scrub_from_str() {
    use std::str::FromStr;
    assert_eq!(NetkitScrub::None, "none".parse().unwrap());
    assert_eq!(NetkitScrub::Default, "default".parse().unwrap());
    assert!(NetkitScrub::from_str("bogus").is_err());
}

#[test]
fn test_netkit_scrub_unknown_value_round_trip() {
    // Synthetic IFLA_NETKIT_SCRUB value. The kernel currently defines only
    // none/default, but future values must round-trip unchanged.
    let raw = vec![0x08, 0x00, 0x06, 0x00, 0x2a, 0x00, 0x00, 0x00];

    let parsed = InfoNetkit::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, InfoNetkit::Scrub(NetkitScrub::Other(42)));

    let mut buf = Vec::new();
    parsed.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}
