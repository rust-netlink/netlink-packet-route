// SPDX-License-Identifier: MIT

use crate::tc::{
    TcActionMirror, TcActionNat, TcActionTunnelKey, TcFilterBpf,
    TcFilterFlower, TcFilterMatchAll, TcFilterU32, TcQdiscFqCodel,
    TcQdiscIngress,
};

#[test]
fn marker_kinds_are_public_and_consistent() {
    assert_eq!(TcActionMirror::KIND, "mirred");
    assert_eq!(TcActionNat::KIND, "nat");
    assert_eq!(TcActionTunnelKey::KIND, "tunnel_key");
    assert_eq!(TcFilterBpf::KIND, "bpf");
    assert_eq!(TcFilterU32::KIND, "u32");
    assert_eq!(TcFilterFlower::KIND, "flower");
    assert_eq!(TcFilterMatchAll::KIND, "matchall");
    assert_eq!(TcQdiscFqCodel::KIND, "fq_codel");
    assert_eq!(TcQdiscIngress::KIND, "ingress");
}
