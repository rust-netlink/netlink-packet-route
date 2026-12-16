// SPDX-License-Identifier: MIT
use netlink_packet_core::{
    DefaultNla, Emitable, EncodeErrorKind, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};

use crate::{
    link::{
        LinkAttribute, LinkFlags, LinkHeader, LinkLayerType, LinkMessage,
        LinkVfInfo, LinkVfPort, VfInfo, VfInfoBroadcast, VfInfoGuid,
        VfInfoLinkState, VfInfoMac, VfInfoRate, VfInfoRssQueryEn,
        VfInfoSpoofCheck, VfInfoTrust, VfInfoTxRate, VfInfoVlan, VfLinkState,
        VfPort, VfSetting, VfStats, VfVlan, VfVlanInfo, VlanProtocol,
    },
    AddressFamily,
};

// Wireshark capture of nlmon on a PF NIC with 2 SR-IOV VF enabled.
// Only the IFLA_VFINFO_LIST included.
#[test]
fn test_parsing_link_sriov() {
    let raw = vec![
        0x54, 0x02, 0x16, 0x00, 0x28, 0x01, 0x01, 0x00, 0x28, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4e, 0x60, 0x71, 0x72, 0xbd, 0x1d, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x24, 0x00, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x09, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x0c, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x81, 0x00, 0x00, 0x00, 0x64, 0x00, 0x08, 0x00,
        0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x28, 0x01, 0x01, 0x00, 0x28, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0xde, 0x48, 0xe1, 0xe0, 0xbb, 0xec, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x0d, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x09, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x0c, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x81, 0x00, 0x00, 0x00, 0x64, 0x00, 0x08, 0x00, 0x0c, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = LinkAttribute::VfInfoList(vec![
        LinkVfInfo(vec![
            VfInfo::Mac(
                VfInfoMac::new(0, &[78, 96, 113, 114, 189, 29]).unwrap(),
            ),
            VfInfo::Broadcast(
                VfInfoBroadcast::new(&[255, 255, 255, 255, 255, 255]).unwrap(),
            ),
            VfInfo::Vlan(VfInfoVlan {
                vf_id: 0,
                vlan_id: 0,
                qos: 0,
            }),
            VfInfo::Rate(VfInfoRate {
                vf_id: 0,
                min_tx_rate: 0,
                max_tx_rate: 0,
            }),
            VfInfo::TxRate(VfInfoTxRate { vf_id: 0, rate: 0 }),
            VfInfo::SpoofCheck(VfInfoSpoofCheck::new(0, VfSetting::Enabled)),
            VfInfo::LinkState(VfInfoLinkState {
                vf_id: 0,
                state: VfLinkState::Auto,
            }),
            VfInfo::RssQueryEn(VfInfoRssQueryEn::new(0, VfSetting::Disabled)),
            VfInfo::Trust(VfInfoTrust::new(0, VfSetting::Disabled)),
            VfInfo::VlanList(vec![VfVlan::Info(VfVlanInfo {
                vf_id: 0,
                vlan_id: 0,
                qos: 0,
                protocol: VlanProtocol::Ieee8021Q,
            })]),
            VfInfo::Stats(vec![
                VfStats::RxPackets(0),
                VfStats::TxPackets(0),
                VfStats::RxBytes(0),
                VfStats::TxBytes(0),
                VfStats::Broadcast(0),
                VfStats::Multicast(0),
                VfStats::RxDropped(0),
                VfStats::TxDropped(0),
            ]),
        ]),
        LinkVfInfo(vec![
            VfInfo::Mac(
                VfInfoMac::new(1, &[222, 72, 225, 224, 187, 236]).unwrap(),
            ),
            VfInfo::Broadcast(
                VfInfoBroadcast::new(&[255, 255, 255, 255, 255, 255]).unwrap(),
            ),
            VfInfo::Vlan(VfInfoVlan {
                vf_id: 1,
                vlan_id: 0,
                qos: 0,
            }),
            VfInfo::Rate(VfInfoRate {
                vf_id: 1,
                min_tx_rate: 0,
                max_tx_rate: 0,
            }),
            VfInfo::TxRate(VfInfoTxRate { vf_id: 1, rate: 0 }),
            VfInfo::SpoofCheck(VfInfoSpoofCheck::new(1, VfSetting::Enabled)),
            VfInfo::LinkState(VfInfoLinkState {
                vf_id: 1,
                state: VfLinkState::Auto,
            }),
            VfInfo::RssQueryEn(VfInfoRssQueryEn::new(1, VfSetting::Disabled)),
            VfInfo::Trust(VfInfoTrust::new(1, VfSetting::Disabled)),
            VfInfo::VlanList(vec![VfVlan::Info(VfVlanInfo {
                vf_id: 1,
                vlan_id: 0,
                qos: 0,
                protocol: VlanProtocol::Ieee8021Q,
            })]),
            VfInfo::Stats(vec![
                VfStats::RxPackets(0),
                VfStats::TxPackets(0),
                VfStats::RxBytes(0),
                VfStats::TxBytes(0),
                VfStats::Broadcast(0),
                VfStats::Multicast(0),
                VfStats::RxDropped(0),
                VfStats::TxDropped(0),
            ]),
        ]),
    ]);

    assert_eq!(
        expected,
        LinkAttribute::parse_with_param(
            &NlaBuffer::new(&raw).unwrap(),
            AddressFamily::Unspec
        )
        .unwrap(),
    );

    let mut buf = Vec::new();

    expected.emit(&mut buf).unwrap();

    assert_eq!(buf, raw);
}

#[test]
fn test_vf_unreported_and_unknown_settings() {
    // VF 1 attributes from the capture above, varying only the setting.
    for (value, setting) in
        [(u32::MAX, VfSetting::NotReported), (2, VfSetting::Other(2))]
    {
        for (kind, expected) in [
            (4, VfInfo::SpoofCheck(VfInfoSpoofCheck::new(1, setting))),
            (7, VfInfo::RssQueryEn(VfInfoRssQueryEn::new(1, setting))),
            (9, VfInfo::Trust(VfInfoTrust::new(1, setting))),
        ] {
            let mut raw = vec![12, 0, kind, 0, 1, 0, 0, 0];
            raw.extend_from_slice(&value.to_ne_bytes());
            let parsed = VfInfo::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
            assert_eq!(parsed, expected);
            let mut buf = Vec::new();
            parsed.emit(&mut buf).unwrap();
            assert_eq!(buf, raw);
        }
    }
}

// tcpdump capture of nlmon on a netdevsim device without VF info configure.
// Only IFLA_VFINFO_LIST was included.
#[test]
fn test_parsing_empty_link_sriov_vf_info() {
    let raw = vec![0x04, 0x00, 0x16, 0x00];
    let expected = LinkAttribute::VfInfoList(vec![]);

    assert_eq!(
        expected,
        LinkAttribute::parse_with_param(
            &NlaBuffer::new(&raw).unwrap(),
            AddressFamily::Unspec
        )
        .unwrap(),
    );
}

// IFLA_VFINFO_LIST and IFLA_VF_PORTS from raw RTM_SETLINK requests captured
// with nlmon on Linux 7.3.8. Unknown type 42 follows IFLA_VF_INFO and
// precedes IFLA_VF_PORT.
#[cfg(not(target_endian = "big"))]
#[test]
fn test_sriov_preserves_unknown_list_children() {
    let info = vec![
        0x1c, 0x00, 0x16, 0x80, 0x10, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x09, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x2a, 0x00,
        0xab, 0xcd, 0x00, 0x00,
    ];
    let ports = vec![
        0x20, 0x00, 0x18, 0x80, 0x06, 0x00, 0x2a, 0x00, 0xab, 0xcd, 0x00, 0x00,
        0x14, 0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    for (mut raw, unknown_type_offset) in [(info, 22), (ports, 6)] {
        let nla = NlaBuffer::new(&raw).unwrap();
        let parsed =
            LinkAttribute::parse_with_param(&nla, AddressFamily::Unspec)
                .unwrap();
        assert!(matches!(parsed, LinkAttribute::Other(_)));

        let mut buf = Vec::new();
        parsed.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);

        // The same two-byte value is malformed under a known wrapper.
        raw[unknown_type_offset] = 1;
        let nla = NlaBuffer::new(&raw).unwrap();
        assert!(LinkAttribute::parse_with_param(&nla, AddressFamily::Unspec)
            .is_err());
    }
}

// Synthetic data: only the enic driver implements `ndo_get_vf_port()`.
// `enic_get_vf_port()` puts the IFLA_PORT_* attributes directly into
// IFLA_PORT_SELF (`rtnl_port_self_fill()`), here IFLA_PORT_REQUEST of
// PORT_REQUEST_ASSOCIATE and IFLA_PORT_RESPONSE of
// PORT_PROFILE_RESPONSE_SUCCESS, both as u16.
#[test]
fn test_link_port_self() {
    let raw = vec![
        0x14, 0x00, 0x19, 0x00, // IFLA_PORT_SELF
        0x06, 0x00, 0x06, 0x00, // IFLA_PORT_REQUEST
        0x02, 0x00, 0x00, 0x00, // PORT_REQUEST_ASSOCIATE
        0x06, 0x00, 0x07, 0x00, // IFLA_PORT_RESPONSE
        0x00, 0x01, 0x00, 0x00, // PORT_PROFILE_RESPONSE_SUCCESS
    ];

    let expected = LinkAttribute::PortSelf(LinkVfPort(vec![
        VfPort::Other(DefaultNla::new(6, vec![0x02, 0x00])),
        VfPort::Other(DefaultNla::new(7, vec![0x00, 0x01])),
    ]));

    assert_eq!(
        expected,
        LinkAttribute::parse_with_param(
            &NlaBuffer::new(&raw).unwrap(),
            AddressFamily::Unspec
        )
        .unwrap(),
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

#[test]
fn test_vf_address_constructors_reject_oversized_input() {
    assert_eq!(
        VfInfoMac::new(0, &[0; 33]).unwrap_err().kind(),
        EncodeErrorKind::TooLarge
    );
    assert_eq!(
        VfInfoBroadcast::new(&[0; 33]).unwrap_err().kind(),
        EncodeErrorKind::TooLarge
    );

    let mac = VfInfoMac::new(1, &[0xaa; 32]).unwrap();
    assert_eq!(mac.mac, [0xaa; 32]);

    let broadcast = VfInfoBroadcast::new(&[0xaa; 32]).unwrap();
    assert_eq!(broadcast.addr, [0xaa; 32]);
}

// nlmon capture (netlink header removed) of the request sent by iproute2
// on Linux 7.2.11 for a netdevsim VF:
//
//      ip link set dev eni1np1 vf 0 node_guid 00:11:22:33:44:55:66:77
//
// `struct ifla_vf_guid` is `{ __u32 vf; __u64 guid; }`; except on i386 the
// compiler inserts 4 bytes of padding, so the attribute payload is 16 bytes
// and `guid` is at offset 8. The padding bytes in this capture are
// uninitialized (`ff 7f 00 00`), so only the parsed value and a re-emitted
// message are compared.
#[test]
fn test_create_vf_node_guid() {
    let raw = vec![
        0x00, 0x00, 0x00, 0x00, 0x42, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x16, 0x00, 0x18, 0x00, 0x01, 0x00,
        0x14, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x7f, 0x00, 0x00,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
    ];

    let expected = LinkMessage {
        header: LinkHeader {
            interface_family: AddressFamily::Unspec,
            index: 322,
            link_layer_type: LinkLayerType::Netrom,
            flags: LinkFlags::empty(),
            change_mask: LinkFlags::empty(),
        },
        attributes: vec![LinkAttribute::VfInfoList(vec![LinkVfInfo(vec![
            VfInfo::IbNodeGuid(VfInfoGuid::new(0, 0x0011_2233_4455_6677)),
        ])])],
    };

    assert_eq!(LinkMessage::parse(&raw).unwrap(), expected);

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(LinkMessage::parse(&buf).unwrap(), expected);
    // All 64-bit ABIs share the layout of this capture.
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(buf.len(), raw.len());
        assert_eq!(&buf[28..32], &raw[28..32]);
        assert_eq!(&buf[32..36], &[0, 0, 0, 0]);
        assert_eq!(&buf[36..44], &raw[36..44]);
    }
}

// Synthetic IFLA_VF_IB_NODE_GUID of an i386 kernel, which has no padding in
// `struct ifla_vf_guid` as its C ABI aligns `__u64` to 4 bytes.
#[cfg(target_endian = "little")]
#[test]
fn test_vf_node_guid_without_padding() {
    let raw = vec![
        0x10, 0x00, 0x0a, 0x00, // IFLA_VF_IB_NODE_GUID
        0x01, 0x00, 0x00, 0x00, // vf 1
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // guid
    ];
    let expected =
        VfInfo::IbNodeGuid(VfInfoGuid::new(1, 0x0011_2233_4455_6677));

    assert_eq!(
        VfInfo::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
        expected
    );

    #[cfg(target_arch = "x86")]
    {
        let mut buf = Vec::new();
        expected.emit(&mut buf).unwrap();
        assert_eq!(buf, raw);
    }
}
