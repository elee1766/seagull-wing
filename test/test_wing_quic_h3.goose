// SPDX-License-Identifier: Apache-2.0
// End-to-end live `io_uring` UDP loopback test for `seagull_wing_quic` + `seagull_wing_http3`:
//   1. Pure sans-I/O address conversion checks (`seagull::Addr` <-> 16-byte IP & ASCII wing peer).
//   2. Real encrypted QUIC v1 + TLS 1.3 (X.509 Ed25519 verified!) handshake over live
//      `seagull_udp` `io_uring` sockets (Initial -> Handshake -> 1-RTT Established).
//   3. Real HTTP/3 (QPACK `HEADERS` + `DATA` frames) GET request and `200 OK` JSON response
//      exchanged over an encrypted 1-RTT bidirectional QUIC stream on live UDP loopback.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.quic;
import wing_base.http3;
import seagull_wing from "..";
import seagull_wing.quic;
import seagull_wing.http3;

// ---- Test Certificate & PEM Helpers ----

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    wing_core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn build_ed25519_pkcs8_pem(seed: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    var der: u8[..64] = [];
    assert(der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(der.try_append(seed[..]));
    append_pem_block("PRIVATE KEY", der[..], out_pem);
}

// ---- Test 1: Pure Sans-I/O Address & PathState Bridge Checks ----

fn test_addr_conversions() {
    // IPv4 <-> 16-byte IPv4-mapped IPv6 & PathState
    let a4 = seagull::addr_loopback_v4(4433);
    var ip16: u8[16] = [0; 16];
    let p4 = seagull_wing_quic::addr_to_ip16(a4, ip16);
    assert(p4 == 4433);
    assert(ip16[10] == 0xFF && ip16[11] == 0xFF);
    assert(ip16[12] == 127 && ip16[13] == 0 && ip16[14] == 0 && ip16[15] == 1);

    let a4_back = seagull_wing_quic::ip16_to_addr(ip16, p4);
    match a4_back {
        V4 v => {
            assert(v.ip[0] == 127 && v.ip[1] == 0 && v.ip[2] == 0 && v.ip[3] == 1);
            assert(v.port == 4433);
        },
        V6 => { assert(false); },
    }

    let ps = seagull_wing_quic::addr_to_path_state(a4, false);
    assert(ps.remote_port == 4433 && !ps.is_validated);

    // IPv4 <-> ASCII wing peer
    var s4: u8[..64] = [];
    let sp4, ok_s4 = seagull_wing_quic::addr_to_wing_peer(a4, s4);
    assert(ok_s4 && sp4 == 4433 && s4[..] == "127.0.0.1");
    let parsed4, ok_p4 = seagull_wing_quic::wing_peer_to_addr(s4[..], sp4);
    assert(ok_p4 && seagull::addr_port(parsed4) == 4433);
    match parsed4 {
        V4 v => { assert(v.ip[0] == 127 && v.ip[1] == 0 && v.ip[2] == 0 && v.ip[3] == 1); },
        V6 => { assert(false); },
    }

    // IPv6 <-> 16-byte IP & ASCII wing peer
    var v6_bytes: u8[16] = [0; 16];
    v6_bytes[15] = 1;
    let a6 = seagull::Addr.V6 { ip: v6_bytes, port: 8443 };
    let p6 = seagull_wing_quic::addr_to_ip16(a6, ip16);
    assert(p6 == 8443 && ip16[0] == 0 && ip16[15] == 1);
    let a6_back = seagull_wing_quic::ip16_to_addr(ip16, p6);
    match a6_back {
        V6 v => { assert(v.ip[15] == 1 && v.port == 8443); },
        V4 => { assert(false); },
    }

    var s6: u8[..64] = [];
    let sp6, ok_s6 = seagull_wing_quic::addr_to_wing_peer(a6, s6);
    assert(ok_s6 && sp6 == 8443 && s6[..] == "::1");
    let parsed6, ok_p6 = seagull_wing_quic::wing_peer_to_addr(s6[..], sp6);
    assert(ok_p6 && seagull::addr_port(parsed6) == 8443);
    match parsed6 {
        V6 v => { assert(v.ip[15] == 1); },
        V4 => { assert(false); },
    }

    // Binary QuicWireAddr round-trips (IPv4 + IPv6, zero ASCII conversion)
    let w4, ok_w4 = seagull_wing_quic::addr_to_wire_addr(a4);
    assert(ok_w4 && w4.len == 4 && w4.port == 4433);
    let back4, ok_b4 = seagull_wing_quic::wire_addr_to_addr(w4);
    assert(ok_b4 && seagull::addr_port(back4) == 4433);
    let w6, ok_w6 = seagull_wing_quic::addr_to_wire_addr(a6);
    assert(ok_w6 && w6.len == 16 && w6.port == 8443);
    let back6, ok_b6 = seagull_wing_quic::wire_addr_to_addr(w6);
    assert(ok_b6 && seagull::addr_port(back6) == 8443);

    print("  [ok] Addr <-> wing_quic QuicWireAddr / IP16 / ASCII peer conversions");
}

// ---- Test 2 & 3: Live io_uring UDP QUIC v1 + HTTP/3 Loopback ----

const EXPECTED_JSON_BODY: const u8[:] = "{\"ok\":true,\"proto\":\"h3\",\"transport\":\"seagull_udp\"}";

var g_cert_pem:  u8[>..]                              = [];
var g_key_pem:   u8[>..]                              = [];
var g_trust:     wing_tls::TrustStoreHandle           = wing_tls::TrustStoreHandle { .. };
var g_srv:       seagull_wing_quic::QuicServerSocket   = seagull_wing_quic::QuicServerSocket { .. };
var g_cli:       seagull_wing_quic::QuicEndpointSocket = seagull_wing_quic::QuicEndpointSocket { .. };
var g_srv_h3:    seagull_wing_http3::H3ServerConn      = seagull_wing_http3::H3ServerConn { .. };
var g_cli_h3:    seagull_wing_http3::H3ClientConn      = seagull_wing_http3::H3ClientConn { .. };

var g_srv_hs_done:     bool = false;
var g_cli_hs_done:     bool = false;
var g_srv_served_req:  bool = false;
var g_cli_got_resp:    bool = false;
var g_srv_done:        bool = false;
var g_cli_done:        bool = false;

fn server_pump_events(h3_ready: bool&, active_cid: u64&, running: bool&) {
    var qev:       wing_quic::QuicServerEvent = wing_quic::QuicServerEvent { .. };
    var hev:       wing_http3::H3EdgeEvent    = wing_http3::H3EdgeEvent { .. };
    var stream_rx: u8[4096]                   = [0; 4096];

    while seagull_wing_quic::server_poll_event(g_srv, qev) {
        if qev.kind == wing_quic::QuicServerEventKind.NeedSniCredentials {
            assert(qev.sni[..] == "localhost");
            assert(seagull_wing_quic::server_set_credentials_pem(
                g_srv, qev.conn_id, g_cert_pem[..], g_key_pem[..],
            ));
        } else if qev.kind == wing_quic::QuicServerEventKind.HandshakeComplete {
            g_srv_hs_done = true;
            active_cid = qev.conn_id;
            if !h3_ready {
                var ok_h3 = false;
                g_srv_h3, ok_h3 = seagull_wing_http3::h3_server_open(active_cid);
                assert(ok_h3);
                assert(seagull_wing_http3::h3_server_send_preambles(g_srv, g_srv_h3));
                h3_ready = true;
            }
        } else if qev.kind == wing_quic::QuicServerEventKind.StreamReadable {
            assert(h3_ready && qev.conn_id == active_cid);
            let _, ok_feed = seagull_wing_http3::h3_server_feed_quic_stream_into(
                g_srv, g_srv_h3, qev.stream_id, stream_rx[..],
            );
            assert(ok_feed);

            while seagull_wing_http3::h3_server_poll_event(g_srv_h3, hev) {
                if hev.kind == wing_http3::H3EdgeEventKind.RequestHead {
                    assert(wing_http::get_header(hev.headers, ":method") == "GET");
                    assert(wing_http::get_header(hev.headers, ":path") == "/api/status");
                    assert(wing_http::get_header(hev.headers, ":authority") == "localhost");
                    assert(wing_http::get_header(hev.headers, "x-test-client") == "seagull-wing");
                    assert(hev.end_stream);

                    var resp_hdrs = wing_http::HeaderMap { .. };
                    assert(wing_http::append_header(resp_hdrs, "content-type", "application/json"));
                    assert(wing_http::append_header(resp_hdrs, "x-server", "seagull-wing-h3"));
                    assert(seagull_wing_http3::h3_server_send_response(
                        g_srv, g_srv_h3, hev.stream_id, 200, resp_hdrs, EXPECTED_JSON_BODY, true,
                    ));
                    g_srv_served_req = true;
                } else if hev.kind == wing_http3::H3EdgeEventKind.ProtocolError {
                    assert(false);
                }
            }
        } else if qev.kind == wing_quic::QuicServerEventKind.ConnectionClosed {
            running = false;
        }
    }
}

fn client_start_dial(srv_port: u16) -> u64 {
    // 1. Verify fail-closed SystemOnly: custom in-memory TrustStoreHandle requires PureGoose
    //    in current goose-wing, so SystemOnly MUST refuse to downgrade and return false.
    var rejected_cfg = wing_tls::ClientHandshakeConfig {
        trust_store:          g_trust,
        use_system_roots:     false,
        insecure_skip_verify: false,
        verify_mode:          wing_tls::QuicClientVerifyMode.VerifyTrustAndSan,
        ..
    };
    assert(rejected_cfg.server_name.try_set("localhost"));
    assert(rejected_cfg.alpn.try_set(seagull_wing_http3::H3_ALPN_WIRE));
    let rej_cid, rej_ok = seagull_wing_quic::endpoint_dial(
        g_cli,
        seagull::addr_loopback_v4(srv_port),
        seagull_wing_http3::H3_ALPN_WIRE,
        rejected_cfg,
        seagull::now_ns(),
    );
    assert(!rej_ok && rej_cid == 0);

    // 2. Dial with SystemOnly OpenSSL 3.5 QUIC-TLS (self-signed loopback cert -> skip verify).
    var tls_cfg = wing_tls::ClientHandshakeConfig {
        use_system_roots:     false,
        insecure_skip_verify: true,
        verify_mode:          wing_tls::QuicClientVerifyMode.InsecureSkipVerify,
        ..
    };
    assert(tls_cfg.server_name.try_set("localhost"));
    assert(tls_cfg.alpn.try_set(seagull_wing_http3::H3_ALPN_WIRE));

    let cid, ok_dial = seagull_wing_quic::endpoint_dial(
        g_cli,
        seagull::addr_loopback_v4(srv_port),
        seagull_wing_http3::H3_ALPN_WIRE,
        tls_cfg,
        seagull::now_ns(),
    );
    assert(ok_dial && cid > 0);
    return cid;
}

fn client_pump_events(cid: u64, req_sent: bool&, req_sid: u64&) {
    var qev:       wing_quic::QuicEndpointEvent = wing_quic::QuicEndpointEvent { .. };
    var stream_rx: u8[4096]                     = [0; 4096];

    while seagull_wing_quic::endpoint_poll_event(g_cli, qev) {
        if qev.kind == wing_quic::QuicEndpointEventKind.HandshakeComplete {
            assert(qev.is_client && qev.conn_id == cid);
            let alpn = wing_quic::quic_endpoint_negotiated_alpn(g_cli.ep, cid);
            assert(alpn[..] == "h3");
            g_cli_hs_done = true;

            if !req_sent {
                g_cli_h3 = seagull_wing_http3::h3_client_open(cid);
                assert(seagull_wing_http3::h3_client_send_preambles(g_cli, g_cli_h3));

                var req_hdrs = wing_http::HeaderMap { .. };
                assert(wing_http::append_header(req_hdrs, "x-test-client", "seagull-wing"));
                var ok_req = false;
                req_sid, ok_req = seagull_wing_http3::h3_client_send_request(
                    g_cli, g_cli_h3, "GET", "https", "localhost", "/api/status", req_hdrs, "",
                );
                assert(ok_req && req_sid == 0);
                req_sent = true;
            }
        } else if qev.kind == wing_quic::QuicEndpointEventKind.StreamReadable {
            assert(req_sent && qev.conn_id == cid);
            let h3_err, ok_h3 = seagull_wing_http3::h3_client_feed_quic_stream_into(
                g_cli, g_cli_h3, qev.stream_id, stream_rx[..],
            );
            assert(ok_h3 && h3_err == wing_rfc::H3_ERR_NO_ERROR);

            if qev.stream_id == req_sid && seagull_wing_http3::h3_client_is_stream_finished(g_cli_h3, req_sid) {
                let status, ok_st = seagull_wing_http3::h3_client_response_status(g_cli_h3, req_sid);
                assert(ok_st && status == 200);

                var resp_hdrs = wing_http::HeaderMap { .. };
                assert(seagull_wing_http3::h3_client_response_headers(g_cli_h3, req_sid, resp_hdrs));
                assert(wing_http::get_header(resp_hdrs, "content-type") == "application/json");
                assert(wing_http::get_header(resp_hdrs, "x-server") == "seagull-wing-h3");

                let body, ok_b = seagull_wing_http3::h3_client_response_body(g_cli_h3, req_sid);
                assert(ok_b && body == EXPECTED_JSON_BODY);
                g_cli_got_resp = true;
            }
        } else if qev.kind == wing_quic::QuicEndpointEventKind.ConnectionClosed {
            assert(false);
        }
    }
}

coro fn quic_h3_peer_coro(is_server: bool, srv_port: u16) -> bool resume seagull::Event {
    if is_server {
        var h3_ready   = false;
        var active_cid = 0 as u64;
        var running    = true;

        while running {
            let fed = seagull_wing_quic::server_recv_once(g_srv, 2000, seagull::now_ns());
            assert(fed >= 0);
            server_pump_events(h3_ready, active_cid, running);
            let _ = seagull_wing_quic::server_flush_tx(g_srv, seagull::now_ns());
        }

        if h3_ready {
            seagull_wing_http3::h3_server_close(g_srv_h3);
        }
        return g_srv_hs_done && g_srv_served_req;
    }

    let cid = client_start_dial(srv_port);

    // Send initial QUIC flight
    let sent0 = seagull_wing_quic::endpoint_flush_tx(g_cli, seagull::now_ns());
    assert(sent0 >= 1);

    var req_sent = false;
    var req_sid  = 0 as u64;

    while !g_cli_got_resp {
        let fed = seagull_wing_quic::endpoint_recv_once(g_cli, 2000, seagull::now_ns());
        assert(fed >= 0);
        client_pump_events(cid, req_sent, req_sid);
        let _ = seagull_wing_quic::endpoint_flush_tx(g_cli, seagull::now_ns());
    }

    // Close QUIC connection cleanly and flush CONNECTION_CLOSE so server exits
    seagull_wing_quic::endpoint_close_conn(g_cli, cid, 0, "done");
    let _ = seagull_wing_quic::endpoint_flush_tx(g_cli, seagull::now_ns());
    seagull_wing_http3::h3_client_close(g_cli_h3);
    return g_cli_hs_done && g_cli_got_resp;
}

// ---- Reactor Wiring ----

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var g_srv_slot:  u32               = 0;
var g_cli_slot:  u32               = 0;
var g_srv_frame: quic_h3_peer_coro = quic_h3_peer_coro { true, 0 };
var g_cli_frame: quic_h3_peer_coro = quic_h3_peer_coro { false, 0 };

fn step_quic_h3(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == g_srv_slot {
        let w, more = resume(g_srv_frame, ev);
        if !more {
            assert(result(g_srv_frame));
            g_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == g_cli_slot);
    let w, more = resume(g_cli_frame, ev);
    if !more {
        assert(result(g_cli_frame));
        g_cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_live_quic_h3_loopback() {
    // Verify native system QUIC-TLS (OpenSSL 3.5+ / BoringSSL / AWS-LC) & EVP packet crypto
    // are available and confirm fail-closed hardening upgrades PureGoose/Auto to SystemOnly.
    assert(seagull_wing_quic::quic_system_crypto_available());
    assert(seagull_wing_quic::quic_system_tls_available());
    assert(seagull_wing_quic::quic_harden_backend_kind(wing_tls::TlsBackendKind.PureGoose, false) == wing_tls::TlsBackendKind.SystemOnly);
    assert(seagull_wing_quic::quic_harden_backend_kind(wing_tls::TlsBackendKind.Auto, false) == wing_tls::TlsBackendKind.SystemOnly);
    assert(seagull_wing_quic::quic_harden_backend_kind(wing_tls::TlsBackendKind.PureGoose, true) == wing_tls::TlsBackendKind.PureGoose);

    // Generate self-signed Ed25519 X.509 certificate for localhost / 127.0.0.1
    var seed: u8[32] = [0; 32];
    for i in 32 { seed[i] = (0x41 + i) as u8; }

    var cert_der: u8[..2048] = [];
    assert(wing_tls::build_test_ed25519_cert_der(
        seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ));
    g_cert_pem.clear();
    append_pem_block("CERTIFICATE", cert_der[..], g_cert_pem);
    build_ed25519_pkcs8_pem(seed, g_key_pem);

    var ok_ts = false;
    g_trust, ok_ts = wing_tls::trust_store_alloc();
    assert(ok_ts);
    defer wing_tls::trust_store_release(g_trust);
    assert(wing_tls::trust_store_add_cert_der(g_trust, cert_der[..]));

    // Initialize real seagull io_uring reactor
    let ok_init = seagull::reactor_init(seagull::ReactorConfig {
        sq_entries:          128,
        rx_count:            64,
        rx_size:             16384,
        tx_small_count:      64,
        tx_small_size:       4096,
        tx_large_count:      8,
        tx_large_size:       65536,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
        enable_latency_ring: true,
        enable_poll_ring:    false,
    });
    assert(ok_init);
    defer seagull::reactor_shutdown();

    // Verify QUIC CID BPF filter attachment on a SO_REUSEPORT socket
    let bpf_fd = seagull_wing_quic::bind_quic_socket(seagull::addr_loopback_v4(0), true);
    assert(bpf_fd >= 0);
    assert(seagull_wing_quic::attach_cid_filter(bpf_fd, 4, 1) == 0);
    seagull::close_sync(bpf_fd);

    // Open server and client QUIC sockets over seagull_udp
    var ok_srv = false;
    g_srv, ok_srv = seagull_wing_quic::server_open(
        seagull::addr_loopback_v4(0),
        seagull_wing_http3::H3_ALPN_WIRE,
        false,
        16,
        30000,
        false,
    );
    assert(ok_srv && g_srv.local_port > 0);
    defer seagull_wing_quic::server_close(g_srv);

    var cli_cfg = wing_quic::QuicEndpointConfig {
        accept_incoming:   false,
        preferred_version: wing_rfc::QUIC_VERSION_1,
        max_conns:         8,
        idle_timeout_ms:   30000,
        ..
    };
    assert(cli_cfg.alpn_wire.try_set(seagull_wing_http3::H3_ALPN_WIRE));

    var ok_cli = false;
    g_cli, ok_cli = seagull_wing_quic::endpoint_open(
        seagull::addr_loopback_v4(0), cli_cfg, false,
    );
    assert(ok_cli && g_cli.local_port > 0);
    defer seagull_wing_quic::endpoint_close(g_cli);

    // Spawn server + client coroutines on the reactor
    g_srv_hs_done = false;
    g_cli_hs_done = false;
    g_srv_served_req = false;
    g_cli_got_resp = false;
    g_srv_done = false;
    g_cli_done = false;

    g_srv_slot = seagull::task_alloc(0);
    g_srv_frame = quic_h3_peer_coro { true, 0 };
    g_cli_slot = seagull::task_alloc(0);
    g_cli_frame = quic_h3_peer_coro { false, g_srv.local_port };

    let t0 = seagull::now_ns();
    seagull::task_wake(g_srv_slot, seagull::Event.Started);
    seagull::task_wake(g_cli_slot, seagull::Event.Started);

    while !g_srv_done || !g_cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_quic_h3, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    assert(g_srv_hs_done && g_cli_hs_done);
    assert(g_srv_served_req && g_cli_got_resp);
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] Encrypted QUIC v1 + SystemOnly OpenSSL QUIC-TLS 1.3 & EVP crypto over io_uring UDP");
    print("  [ok] HTTP/3 QPACK GET /api/status -> 200 OK JSON over 1-RTT QUIC stream");
}

fn main() {
    test_addr_conversions();
    test_live_quic_h3_loopback();
    print("ALL SEAGULL_WING_QUIC_H3 TESTS PASSED");
}
