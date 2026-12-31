// SPDX-License-Identifier: Apache-2.0
// Thin composable root anchor for `seagull_wing`.
// Anchor once (`import seagull_wing from "elee1766/seagull-wing@main";`) and pull
// only the protocol bridges you need via dotted imports:
//   import seagull_wing.http;   // namespace seagull_wing_http (HTTP/1.1 + HTTP/2 over seagull.tcp)
//   import seagull_wing.dns;    // namespace seagull_wing_dns  (DNS-over-UDP over seagull.udp)
//   import seagull_wing.tls;    // namespace seagull_wing_tls  (TLS 1.3 over seagull.tcp)
//   import seagull_wing.quic;   // namespace seagull_wing_quic (QUIC v1 over seagull.udp)
//   import seagull_wing.http3;  // namespace seagull_wing_http3 (HTTP/3 + QPACK over seagull_wing.quic)
namespace seagull_wing;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import seagull from "elee1766/seagull@main";
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
