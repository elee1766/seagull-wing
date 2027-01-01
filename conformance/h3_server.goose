// SPDX-License-Identifier: Apache-2.0
// Standalone live QUIC v1 + HTTP/3 conformance server binary for
// `seagull_wing.quic` + `seagull_wing.http3` running on `seagull`'s `io_uring` reactor.
//
// Usage:
//   h3_server [--port <N>] [--cert-out <path>]
//
// Defaults:
//   --port 18444  (binds 127.0.0.1:<port>, reuseport=false)
//   Prints `READY h3 <port>` to stdout once listening.

import std;
import os;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "../../seagull-perf";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.quic;
import wing_base.http3;
import seagull_wing from "..";
import seagull_wing.quic;
import seagull_wing.http3;

const DEFAULT_PORT:        u16 = 18444;
const MAX_H3_CONNS:        i64 = 64;
const MAX_PENDING_REQS:    i64 = 64;
const MAX_REQ_BODY_BYTES:  i64 = 65536;
const LARGE_BODY_BYTES:    i64 = 32768;
const BLOB_BODY_BYTES:     i64 = 204800; // fits inside wing_quic QUIC_SRV_MAX_STREAM_TX_BUF (256 KiB)
const IDLE_WAIT_MS:        u32 = 50;
const MIN_TIMER_WAIT_MS:   u32 = 1;
const MAX_TIMER_WAIT_MS:   u32 = 100;
const MAX_TX_FLUSH_ROUNDS: u32 = 4;

const ROOT_BODY:      const u8[:] = "hello from seagull-wing h3\n";
const STATUS_BODY:    const u8[:] = "{\"ok\":true,\"proto\":\"h3\"}";
const NOT_FOUND_BODY: const u8[:] = "not found\n";

// ---- PEM Certificate & Private Key Helpers ----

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

fn build_ed25519_pkcs8_pem(seed: const u8[32]&, out_pem: u8[>..]&) -> bool {
    out_pem.clear();
    var der: u8[..64] = [];
    guard der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20") else {
        return false;
    }
    guard der.try_append(seed[..]) else {
        return false;
    }
    append_pem_block("PRIVATE KEY", der[..], out_pem);
    return true;
}

// ---- CLI Argument Parsing ----

fn parse_port_u16(s: const u8[:]) -> u16, bool {
    guard s.len > 0 && s.len <= 5 else { return 0, false; }
    var val: u32 = 0;
    for i in s.len {
        let c = s[i];
        guard c >= '0' && c <= '9' else { return 0, false; }
        val = val * 10 + (c - '0');
        guard val <= 65535 else { return 0, false; }
    }
    return val as u16, true;
}

fn print_usage(to_stderr: bool) {
    let msg: const u8[:] = "usage: h3_server [--port <N>] [--cert-out <path>]\n";
    if to_stderr {
        write_stderr(msg);
    } else {
        write_stdout(msg);
        flush_stdout();
    }
}

// ---- Multi-Client Connection & In-Flight Request State ----

struct H3ConnSlot {
    active:  bool                             = false,
    conn_id: u64                              = 0,
    h3:      seagull_wing_http3::H3ServerConn = seagull_wing_http3::H3ServerConn { .. },
}

struct PendingReq {
    active:    bool       = false,
    conn_id:   u64        = 0,
    stream_id: u64        = 0,
    method:    u8[..16]   = [],
    path:      u8[..1024] = [],
    body:      u8[..65536] = [],
}

var g_cert_pem:   u8[>..]                              = [];
var g_key_pem:    u8[>..]                              = [];
var g_large_body: u8[>..]                              = [];
var g_blob_body:  u8[>..]                              = [];
var g_srv:        seagull_wing_quic::QuicServerSocket   = seagull_wing_quic::QuicServerSocket { .. };
var g_conns:      H3ConnSlot[>..]                      = [];
var g_reqs:       PendingReq[>..]                      = [];
var g_srv_slot:   u32                                  = 0;
var g_srv_done:   bool                                 = false;

fn init_tables() {
    g_conns.clear();
    for _ in MAX_H3_CONNS {
        g_conns.push(H3ConnSlot { .. });
    }
    g_reqs.clear();
    g_large_body.clear();
    for i in LARGE_BODY_BYTES {
        g_large_body.push('A' + ((i % 26) as u8));
    }
    g_blob_body.clear();
    for i in BLOB_BODY_BYTES {
        g_blob_body.push('a' + ((i % 26) as u8));
    }
}

fn find_conn_slot(conn_id: u64) -> i64 {
    for i in g_conns.len {
        if g_conns[i].active && g_conns[i].conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

fn alloc_conn_slot(conn_id: u64) -> i64 {
    let existing = find_conn_slot(conn_id);
    if existing >= 0 {
        return existing;
    }
    for i in g_conns.len {
        if !g_conns[i].active {
            g_conns[i].active = true;
            g_conns[i].conn_id = conn_id;
            return i;
        }
    }
    return -1;
}

fn free_pending_reqs_for_conn(conn_id: u64) {
    for i in g_reqs.len {
        if g_reqs[i].active && g_reqs[i].conn_id == conn_id {
            g_reqs[i].active = false;
            g_reqs[i].conn_id = 0;
            g_reqs[i].stream_id = 0;
            g_reqs[i].method.clear();
            g_reqs[i].path.clear();
            g_reqs[i].body.clear();
        }
    }
}

fn free_conn_slot(conn_id: u64) {
    free_pending_reqs_for_conn(conn_id);
    let idx = find_conn_slot(conn_id);
    guard idx >= 0 && idx < g_conns.len else { return; }
    seagull_wing_http3::h3_server_close(g_conns[idx].h3);
    g_conns[idx].active = false;
    g_conns[idx].conn_id = 0;
}

fn find_pending_req(conn_id: u64, stream_id: u64) -> i64 {
    for i in g_reqs.len {
        if g_reqs[i].active && g_reqs[i].conn_id == conn_id && g_reqs[i].stream_id == stream_id {
            return i;
        }
    }
    return -1;
}

fn free_pending_req_idx(idx: i64) {
    guard idx >= 0 && idx < g_reqs.len else { return; }
    g_reqs[idx].active = false;
    g_reqs[idx].conn_id = 0;
    g_reqs[idx].stream_id = 0;
    g_reqs[idx].method.clear();
    g_reqs[idx].path.clear();
    g_reqs[idx].body.clear();
}

fn free_pending_req(conn_id: u64, stream_id: u64) {
    let idx = find_pending_req(conn_id, stream_id);
    if idx >= 0 {
        free_pending_req_idx(idx);
    }
}

fn alloc_pending_req(conn_id: u64, stream_id: u64, method: const u8[:], path: const u8[:]) -> i64 {
    let existing = find_pending_req(conn_id, stream_id);
    var idx = existing;
    if idx < 0 {
        for i in g_reqs.len {
            if !g_reqs[i].active {
                idx = i;
                break;
            }
        }
    }
    if idx < 0 && g_reqs.len < MAX_PENDING_REQS {
        g_reqs.push(PendingReq { .. });
        idx = g_reqs.len - 1;
    }
    guard idx >= 0 && idx < g_reqs.len else { return -1; }
    let req .= g_reqs[idx];
    req.active = true;
    req.conn_id = conn_id;
    req.stream_id = stream_id;
    req.method.clear();
    let _ = req.method.try_set(method);
    req.path.clear();
    let _ = req.path.try_set(path);
    req.body.clear();
    return idx;
}

// ---- HTTP/3 Route Dispatch ----

fn append_content_length(hdrs: wing_http::HeaderMap&, n_bytes: i64) {
    var cl: u8[..32] = [];
    n_bytes.format_i64_dec(cl);
    let _ = wing_http::append_header(hdrs, "content-length", cl[..]);
}

fn send_h3_route_response(
    slot_idx:  i64,
    stream_id: u64,
    method:    const u8[:],
    path:      const u8[:],
    req_body:  const u8[:],
) {
    guard slot_idx >= 0 && slot_idx < g_conns.len && g_conns[slot_idx].active else { return; }
    let h3 .= g_conns[slot_idx].h3;

    var resp_hdrs = wing_http::HeaderMap { .. };

    if method == "HEAD" && path == "/" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "text/plain");
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, "", true,
        );
        return;
    }

    if method == "GET" && path == "/" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "text/plain");
        append_content_length(resp_hdrs, ROOT_BODY.len);
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, ROOT_BODY, true,
        );
        return;
    }

    if method == "GET" && path == "/api/status" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "application/json");
        append_content_length(resp_hdrs, STATUS_BODY.len);
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, STATUS_BODY, true,
        );
        return;
    }

    if method == "GET" && path == "/large" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "application/octet-stream");
        append_content_length(resp_hdrs, g_large_body.len);
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, g_large_body[..], true,
        );
        return;
    }

    if method == "GET" && path == "/blob" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "application/octet-stream");
        append_content_length(resp_hdrs, g_blob_body.len);
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, g_blob_body[..], true,
        );
        return;
    }

    if method == "POST" && path == "/echo" {
        let _ = wing_http::append_header(resp_hdrs, "content-type", "application/octet-stream");
        append_content_length(resp_hdrs, req_body.len);
        let _ = seagull_wing_http3::h3_server_send_response(
            g_srv, h3, stream_id, 200, resp_hdrs, req_body, true,
        );
        return;
    }

    let _ = wing_http::append_header(resp_hdrs, "content-type", "text/plain");
    append_content_length(resp_hdrs, NOT_FOUND_BODY.len);
    let body_out: const u8[:] = if method == "HEAD" { "" } else { NOT_FOUND_BODY };
    let _ = seagull_wing_http3::h3_server_send_response(
        g_srv, h3, stream_id, 404, resp_hdrs, body_out, true,
    );
}

fn flush_qpack_decoder_stream(slot_idx: i64, qdec_out: u8[>..]&) {
    guard slot_idx >= 0 && slot_idx < g_conns.len && g_conns[slot_idx].active else { return; }
    qdec_out.clear();
    let n = wing_http3::h3_edge_drain_qpack_decoder(g_conns[slot_idx].h3.sess, qdec_out);
    if n > 0 && qdec_out.len > 0 {
        let _, _ = seagull_wing_quic::server_stream_write(
            g_srv, g_conns[slot_idx].conn_id, seagull_wing_http3::SRV_UNI_QDEC_STREAM, qdec_out[..], false,
        );
    }
}

fn drain_h3_events(slot_idx: i64, hev: wing_http3::H3EdgeEvent&, qdec_out: u8[>..]&) {
    guard slot_idx >= 0 && slot_idx < g_conns.len && g_conns[slot_idx].active else { return; }
    let conn_id = g_conns[slot_idx].conn_id;

    while seagull_wing_http3::h3_server_poll_event(g_conns[slot_idx].h3, hev) {
        if hev.kind == wing_http3::H3EdgeEventKind.RequestHead {
            let method = wing_http::get_header(hev.headers, ":method");
            let path = wing_http::get_header(hev.headers, ":path");
            if hev.end_stream {
                free_pending_req(conn_id, hev.stream_id);
                send_h3_route_response(slot_idx, hev.stream_id, method, path, "");
            } else {
                let r_idx = alloc_pending_req(conn_id, hev.stream_id, method, path);
                if r_idx < 0 {
                    var busy_hdrs = wing_http::HeaderMap { .. };
                    let _ = wing_http::append_header(busy_hdrs, "content-type", "text/plain");
                    let _ = seagull_wing_http3::h3_server_send_response(
                        g_srv, g_conns[slot_idx].h3, hev.stream_id, 503, busy_hdrs, "too many streams\n", true,
                    );
                }
            }
        } else if hev.kind == wing_http3::H3EdgeEventKind.RequestData {
            let r_idx = find_pending_req(conn_id, hev.stream_id);
            if r_idx >= 0 {
                let req .= g_reqs[r_idx];
                if req.method[..] == "POST" && hev.data.len > 0 && req.body.len < MAX_REQ_BODY_BYTES {
                    let rem = MAX_REQ_BODY_BYTES - req.body.len;
                    let take = min(rem, hev.data.len);
                    let _ = req.body.try_append(hev.data[..take]);
                }
                if hev.end_stream {
                    send_h3_route_response(slot_idx, hev.stream_id, req.method[..], req.path[..], req.body[..]);
                    free_pending_req_idx(r_idx);
                }
            }
        } else if hev.kind == wing_http3::H3EdgeEventKind.RequestEnd {
            let r_idx = find_pending_req(conn_id, hev.stream_id);
            if r_idx >= 0 {
                let req .= g_reqs[r_idx];
                send_h3_route_response(slot_idx, hev.stream_id, req.method[..], req.path[..], req.body[..]);
                free_pending_req_idx(r_idx);
            }
        } else if hev.kind == wing_http3::H3EdgeEventKind.StreamReset {
            free_pending_req(conn_id, hev.stream_id);
        } else if hev.kind == wing_http3::H3EdgeEventKind.ProtocolError {
            seagull_wing_quic::server_close_conn(g_srv, conn_id, hev.error_code, "h3 protocol error");
            free_pending_reqs_for_conn(conn_id);
            return;
        }
    }

    flush_qpack_decoder_stream(slot_idx, qdec_out);
}

// ---- QUIC Event Pumping & Timer Calculation ----

fn server_pump_events() {
    var qev:       wing_quic::QuicServerEvent = wing_quic::QuicServerEvent { .. };
    var hev:       wing_http3::H3EdgeEvent    = wing_http3::H3EdgeEvent { .. };
    var stream_rx: u8[>..]                    = [];
    var qdec_out:  u8[>..]                    = [];

    while seagull_wing_quic::server_poll_event(g_srv, qev) {
        if qev.kind == wing_quic::QuicServerEventKind.NeedSniCredentials {
            // Accept any SNI (including IP literal or empty SNI) for conformance interop.
            if !seagull_wing_quic::server_set_credentials_pem(
                g_srv, qev.conn_id, g_cert_pem[..], g_key_pem[..],
            ) {
                seagull_wing_quic::server_close_conn(
                    g_srv, qev.conn_id, wing_rfc::H3_ERR_INTERNAL, "tls credentials failed",
                );
            }
        } else if qev.kind == wing_quic::QuicServerEventKind.HandshakeComplete {
            let existing = find_conn_slot(qev.conn_id);
            if existing >= 0 {
                continue;
            }
            let idx = alloc_conn_slot(qev.conn_id);
            if idx < 0 {
                seagull_wing_quic::server_close_conn(
                    g_srv, qev.conn_id, wing_rfc::H3_ERR_EXCESSIVE_LOAD, "connection table full",
                );
                continue;
            }
            let h3, ok_h3 = seagull_wing_http3::h3_server_open(qev.conn_id);
            if !ok_h3 {
                g_conns[idx].active = false;
                g_conns[idx].conn_id = 0;
                seagull_wing_quic::server_close_conn(
                    g_srv, qev.conn_id, wing_rfc::H3_ERR_INTERNAL, "h3 session open failed",
                );
                continue;
            }
            g_conns[idx].h3 = h3;
            if !seagull_wing_http3::h3_server_send_preambles(g_srv, g_conns[idx].h3) {
                free_conn_slot(qev.conn_id);
                seagull_wing_quic::server_close_conn(
                    g_srv, qev.conn_id, wing_rfc::H3_ERR_INTERNAL, "h3 preamble failed",
                );
            }
        } else if qev.kind == wing_quic::QuicServerEventKind.StreamReadable {
            let idx = find_conn_slot(qev.conn_id);
            if idx < 0 {
                continue;
            }
            let _, _ = seagull_wing_http3::h3_server_feed_quic_stream(
                g_srv, g_conns[idx].h3, qev.stream_id, stream_rx,
            );
            // Always drain H3 events even if feed returned false, so ProtocolError is handled.
            drain_h3_events(idx, hev, qdec_out);
        } else if qev.kind == wing_quic::QuicServerEventKind.StreamReset {
            free_pending_req(qev.conn_id, qev.stream_id);
            let idx = find_conn_slot(qev.conn_id);
            if idx >= 0 {
                wing_http3::h3_edge_reset_stream(g_conns[idx].h3.sess, qev.stream_id);
                drain_h3_events(idx, hev, qdec_out);
            }
        } else if qev.kind == wing_quic::QuicServerEventKind.ConnectionClosed {
            free_conn_slot(qev.conn_id);
        }
    }
}

fn calc_recv_timeout_ms(next_ns: u64, now_ns: u64) -> u32 {
    if next_ns == 0 {
        return IDLE_WAIT_MS;
    }
    if next_ns <= now_ns {
        return MIN_TIMER_WAIT_MS;
    }
    let diff_ms = (next_ns - now_ns) / 1_000_000;
    if diff_ms < MIN_TIMER_WAIT_MS {
        return MIN_TIMER_WAIT_MS;
    }
    if diff_ms > MAX_TIMER_WAIT_MS {
        return MAX_TIMER_WAIT_MS;
    }
    return diff_ms as u32;
}

coro fn h3_server_coro() -> bool resume seagull::Event {
    loop {
        let now_before = seagull::now_ns();
        let next_ns = seagull_wing_quic::server_next_timeout_ns(g_srv);
        let wait_ms = calc_recv_timeout_ms(next_ns, now_before);

        // Pass 0 so server_feed_rx stamps arriving datagrams with post-wait seagull::now_ns().
        let fed = seagull_wing_quic::server_recv_once(g_srv, wait_ms, 0);
        let _ = fed;

        let now_after = seagull::now_ns();
        seagull_wing_quic::server_on_timeout(g_srv, now_after);
        server_pump_events();

        for _ in MAX_TX_FLUSH_ROUNDS {
            let sent = seagull_wing_quic::server_flush_tx(g_srv, seagull::now_ns());
            if sent < 64 {
                break;
            }
        }
    }
    return true;
}

// ---- Reactor Wiring ----

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var g_srv_frame: h3_server_coro = h3_server_coro {};

fn step_h3_server(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == g_srv_slot {
        let w, more = resume(g_srv_frame, ev);
        if !more {
            g_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    return seagull::Wait.Yield, false;
}

fn main() {
    var port: u16 = DEFAULT_PORT;
    var cert_out_path: u8[>..] = [];

    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let a = argv[i];
        if a == "--port" {
            if i + 1 >= argv.len {
                write_stderr("h3_server: --port requires an argument\n");
                print_usage(true);
                exit(2);
            }
            let p, ok_p = parse_port_u16(argv[i + 1]);
            if !ok_p {
                write_stderr("h3_server: invalid --port value\n");
                exit(2);
            }
            port = p;
            i += 2;
        } else if a == "--cert-out" {
            if i + 1 >= argv.len {
                write_stderr("h3_server: --cert-out requires a path argument\n");
                print_usage(true);
                exit(2);
            }
            cert_out_path.clear();
            cert_out_path.append(argv[i + 1]);
            i += 2;
        } else if a == "--help" || a == "-h" {
            print_usage(false);
            exit(0);
        } else {
            write_stderr("h3_server: unknown argument\n");
            print_usage(true);
            exit(2);
        }
    }

    // Generate self-signed Ed25519 X.509 certificate for localhost / 127.0.0.1
    var seed: u8[32] = [0; 32];
    for k in 32 {
        seed[k] = (0x41 + k) as u8;
    }

    var cert_der: u8[..2048] = [];
    if !wing_tls::build_test_ed25519_cert_der(
        seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ) {
        write_stderr("h3_server: failed to build Ed25519 certificate\n");
        exit(1);
    }

    g_cert_pem.clear();
    append_pem_block("CERTIFICATE", cert_der[..], g_cert_pem);
    if !build_ed25519_pkcs8_pem(seed, g_key_pem) {
        write_stderr("h3_server: failed to build Ed25519 PKCS#8 key\n");
        exit(1);
    }

    if cert_out_path.len > 0 {
        if !write_file(cert_out_path[..], g_cert_pem[..]) {
            write_stderr("h3_server: failed to write --cert-out file\n");
            exit(1);
        }
    }

    init_tables();

    let _ = seagull::block_shutdown_signals();
    let sfd = seagull::signalfd_create();

    let ok_init = seagull::reactor_init(seagull::ReactorConfig {
        sq_entries:          256,
        rx_count:            128,
        rx_size:             16384,
        tx_small_count:      128,
        tx_small_size:       4096,
        tx_large_count:      8,
        tx_large_size:       65536,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
        enable_latency_ring: true,
        enable_poll_ring:    false,
        signal_fd:           sfd,
    });
    if !ok_init {
        if sfd >= 0 { seagull::close_sync(sfd); }
        write_stderr("h3_server: failed to initialize seagull io_uring reactor\n");
        exit(1);
    }
    defer {
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
    };

    var ok_srv = false;
    g_srv, ok_srv = seagull_wing_quic::server_open(
        seagull::addr_loopback_v4(port),
        seagull_wing_http3::H3_ALPN_WIRE,
        false,
        MAX_H3_CONNS as i32,
        30000,
        false,
    );
    if !ok_srv || g_srv.local_port == 0 {
        write_stderr("h3_server: failed to bind QUIC UDP socket\n");
        exit(1);
    }
    defer seagull_wing_quic::server_close(g_srv);

    g_srv_done = false;
    g_srv_slot = seagull::task_alloc(0);
    g_srv_frame = h3_server_coro {};
    seagull::task_wake(g_srv_slot, seagull::Event.Started);

    var ready_line: u8[..64] = [];
    ready_line.append("READY h3 ");
    g_srv.local_port.format_u32_dec(ready_line);
    ready_line.push('\n');
    write_stdout(ready_line[..]);
    flush_stdout();

    while !g_srv_done && !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_h3_server, noop_smp);
    }
}
