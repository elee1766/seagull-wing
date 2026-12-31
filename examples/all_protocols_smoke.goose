// SPDX-License-Identifier: Apache-2.0
// Workspace smoke test proving all five `seagull_wing_*` packages
// (HTTP/1.1+HTTP/2, DNS, TLS 1.3, QUIC, HTTP/3) import cleanly together
// in a single Goose program with zero `same root` package conflicts.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.tcp;
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
import wing_base.spar;
import wing_base.dns;
import wing_base.tls;
import wing_base.quic;
import wing_base.http3;
import seagull_wing from "..";
import seagull_wing.http;
import seagull_wing.dns;
import seagull_wing.tls;
import seagull_wing.quic;
import seagull_wing.http3;

fn main() {
    // 1. seagull_wing_http
    let h1 = seagull_wing_http::H1Message { .. };
    assert(h1.status == 0 && seagull_wing_http::STEP_DONE == 2);

    // 2. seagull_wing_dns
    var dns_pkt: u8[..512] = [];
    assert(wing_dns::build_query_edns("example.test", wing_rfc::DNS_QTYPE_A, 0x1234, wing_dns::Edns0Options { .. }, dns_pkt));
    var qname: u8[..255] = [];
    var qtype: u16 = 0;
    var tx_id: u16 = 0;
    assert(seagull_wing_dns::dns_extract_question(dns_pkt[..], qname, qtype, tx_id));
    assert(tx_id == 0x1234 && qtype == wing_rfc::DNS_QTYPE_A && qname[..] == "example.test");

    // 3. seagull_wing_tls
    var alpn_wire: u8[..64] = [];
    assert(seagull_wing_tls::tls_encode_alpn_wire("h2", alpn_wire));
    assert(alpn_wire[..] == "\x02h2");

    // 4. seagull_wing_quic
    let a = seagull::addr_loopback_v4(4433);
    var ip16: u8[16] = [0; 16];
    let port = seagull_wing_quic::addr_to_ip16(a, ip16);
    assert(port == 4433);
    let back = seagull_wing_quic::ip16_to_addr(ip16, port);
    assert(seagull::addr_port(back) == 4433);

    // 5. seagull_wing_http3
    assert(seagull_wing_http3::H3_ALPN_WIRE == "\x02h3");
    assert(seagull_wing_http3::SRV_UNI_CTRL_STREAM == 3);

    print("ALL SEAGULL-WING PACKAGES SMOKE OK");
}
