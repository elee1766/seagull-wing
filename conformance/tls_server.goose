// Standalone live TLS 1.3 conformance server for `seagull_wing.tls` over
// Seagull's `io_uring` reactor. Uses fail-closed `SystemOnly` (shared native
// OpenSSL / BoringSSL / AWS-LC `TlsServerCtx`) by default; pass
// `--allow-insecure-pure-goose` only for explicit `PureGoose` comparison runs.
//
// Usage:
//   ./tls_server [--port <N>] [--cert-out <path>] [--alpn <proto>] [--allow-insecure-pure-goose]
//
// Defaults:
//   --port 18443   (binds 127.0.0.1:<port>, SO_REUSEPORT disabled)
//   --alpn http/1.1
import std;
import os;
import slot_pool;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.tcp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.tls;
import seagull_wing from "..";
import seagull_wing.tls;

const DEFAULT_PORT:     u16 = 18443;
const HS_TIMEOUT_MS:    u32 = 10000;
const IO_TIMEOUT_MS:    u32 = 10000;
const CLOSE_TIMEOUT_MS: u32 = 3000;

const HTTP_OK_RESPONSE: const u8[:] =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nhello from seagull-wing tls";

const B64_ALPHA: const u8[:] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ---- Shared server configuration & listener ----
var g_listen_fd:       i32                        = -1;
var g_use_pure_goose:  bool                       = false;
var g_srv_ctx:         wing_tls::TlsServerCtx     = wing_tls::TlsServerCtx { .. };
var g_srv_cfg:         wing_tls::TlsBackendConfig = wing_tls::TlsBackendConfig { .. };

// ---- Per-connection TLS state & scratch buffer (pooled, off coroutine frame) ----
struct ConnState {
    tls:    seagull_wing_tls::TlsConn = seagull_wing_tls::TlsConn { .. },
    rx_buf: u8[4096]                  = [0; 4096],
}

var conn_states: slot_pool<ConnState> = slot_pool<ConnState> { .. };

fn has_prefix(buf: const u8[:], prefix: const u8[:]) -> bool {
    if buf.len < prefix.len {
        return false;
    }
    return buf[..prefix.len] == prefix;
}

fn is_http_request(buf: const u8[:]) -> bool {
    return has_prefix(buf, "GET ") || has_prefix(buf, "HEAD ") || has_prefix(buf, "POST ");
}

// ---- Per-connection TLS 1.3 server coroutine ----
// Never asserts on untrusted peer input or handshake/record failures; always
// closes `st.tls` cleanly so `wing_tls` endpoint slots are recycled.
coro fn tls_conn_task(
    c:  seagull::Conn&,
    st: ConnState&<u32 in conn_states.items>,
) -> bool resume seagull::Event {
    var hs_st = wing_tls::TlsBackendStatus.Error;
    if g_use_pure_goose {
        hs_st = seagull_wing_tls::tls_server_handshake(c, g_srv_cfg, st.tls, HS_TIMEOUT_MS, true);
    } else {
        hs_st = seagull_wing_tls::tls_server_handshake_ctx(c, g_srv_ctx, st.tls, HS_TIMEOUT_MS);
    }
    if hs_st != wing_tls::TlsBackendStatus.Ok || !seagull_wing_tls::tls_is_established(st.tls) {
        seagull_wing_tls::tls_close(st.tls);
        return false;
    }

    var rf = seagull_wing_tls::tls_recv { c, st.tls, st.rx_buf[..], IO_TIMEOUT_MS };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let n, ok = result(rf);
    if !ok {
        if !st.tls.ep.closed && wing_tls::tls_endpoint_pending_wire(st.tls.ep) > 0 {
            let _ = seagull_wing_tls::tls_flush_wire(c, st.tls, CLOSE_TIMEOUT_MS);
        }
        seagull_wing_tls::tls_close(st.tls);
        return false;
    }
    if n == 0 {
        let _ = seagull_wing_tls::tls_close_notify(c, st.tls, CLOSE_TIMEOUT_MS);
        seagull_wing_tls::tls_close(st.tls);
        return true;
    }

    if is_http_request(st.rx_buf[..n]) {
        let _ = seagull_wing_tls::tls_send(c, st.tls, HTTP_OK_RESPONSE, IO_TIMEOUT_MS);
        let _ = seagull_wing_tls::tls_close_notify(c, st.tls, CLOSE_TIMEOUT_MS);
        seagull_wing_tls::tls_close(st.tls);
        return true;
    }

    // Echo mode for interactive `openssl s_client` and raw `tlsfuzzer` application data.
    if !seagull_wing_tls::tls_send(c, st.tls, st.rx_buf[..n], IO_TIMEOUT_MS) {
        seagull_wing_tls::tls_close(st.tls);
        return false;
    }

    loop {
        var erf = seagull_wing_tls::tls_recv { c, st.tls, st.rx_buf[..], IO_TIMEOUT_MS };
        var erev = seagull::Event.Started;
        loop {
            let w, more = resume(erf, erev);
            if !more { break; }
            erev = yield w;
        }
        let en, eok = result(erf);
        if !eok {
            if !st.tls.ep.closed && wing_tls::tls_endpoint_pending_wire(st.tls.ep) > 0 {
                let _ = seagull_wing_tls::tls_flush_wire(c, st.tls, CLOSE_TIMEOUT_MS);
            }
            seagull_wing_tls::tls_close(st.tls);
            return false;
        }
        if en == 0 {
            let _ = seagull_wing_tls::tls_close_notify(c, st.tls, CLOSE_TIMEOUT_MS);
            seagull_wing_tls::tls_close(st.tls);
            return true;
        }
        if !seagull_wing_tls::tls_send(c, st.tls, st.rx_buf[..en], IO_TIMEOUT_MS) {
            seagull_wing_tls::tls_close(st.tls);
            return false;
        }
    }
}

// ---- Per-slot coroutine frame & connection-state registry ----
var srv_frames: slot_pool<tls_conn_task> = slot_pool<tls_conn_task> { .. };

struct SlotEntry {
    active: bool,
    frame:  linear tls_conn_task&<u32 in srv_frames.items>?,
    state:  linear ConnState&<u32 in conn_states.items>?,
}

var slot_table: SlotEntry[>..] = [];

fn ensure_slot_entry(slot: u32) {
    while slot_table.len <= slot {
        slot_table.push(SlotEntry { active: false, frame: null, state: null });
    }
}

fn release_slot_frame(slot: u32) {
    if slot >= slot_table.len { return; }
    let e .= slot_table[slot];
    let sf = take(e.frame);
    if sf { srv_frames.release(sf); }
    let st = take(e.state);
    if st {
        seagull_wing_tls::tls_close(st.tls);
        conn_states.release(st);
    }
    e.active = false;
}

fn on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let slot = seagull::task_alloc(0);
        ensure_slot_entry(slot);
        let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
        if cid == seagull::CONN_NONE {
            seagull::close_sync(fd);
        } else {
            let st_lin = conn_states.take(ConnState { .. });
            let f = srv_frames.take(tls_conn_task { seagull::conns[cid], st_lin });
            seagull::task_attach_conn(slot, cid);
            let prev_f = replace(slot_table[slot].frame, f);
            if prev_f { srv_frames.release(prev_f); }
            let prev_s = replace(slot_table[slot].state, st_lin);
            if prev_s {
                seagull_wing_tls::tls_close(prev_s.tls);
                conn_states.release(prev_s);
            }
            slot_table[slot].active = true;
            seagull::task_wake(slot, seagull::Event.Started);
        }
    }
    if !more && !seagull::reactor_should_stop() && g_listen_fd >= 0 {
        let _ = seagull_tcp::tcp_arm_accept(g_listen_fd, false, true);
    }
}

fn on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= slot_table.len || !slot_table[slot].active {
        return seagull::Wait.Yield, false;
    }
    let f .= slot_table[slot].frame;
    guard f else {
        release_slot_frame(slot);
        return seagull::Wait.Yield, false;
    }
    let w, more = resume(f, ev);
    if !more {
        release_slot_frame(slot);
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn on_smp() {}

// ---- CLI & PEM helpers ----
fn parse_port(s: const u8[:]) -> u16, bool {
    if s.len == 0 { return 0, false; }
    var v: u32 = 0;
    for ch in s {
        if ch < '0' || ch > '9' { return 0, false; }
        v = v * 10 + (ch - '0');
        if v > 65535 { return 0, false; }
    }
    return v as u16, true;
}

fn encode_cert_pem(der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN CERTIFICATE-----\n");
    var col: i64 = 0;
    var i: i64 = 0;
    while i < der.len {
        let b0 = der[i] as u32;
        let has1 = i + 1 < der.len;
        let has2 = i + 2 < der.len;
        let b1: u32 = if has1 { der[i + 1] } else { 0 };
        let b2: u32 = if has2 { der[i + 2] } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        let c0 = B64_ALPHA[((triple >> 18) & 0x3F) as i64];
        let c1 = B64_ALPHA[((triple >> 12) & 0x3F) as i64];
        let c2 = if has1 { B64_ALPHA[((triple >> 6) & 0x3F) as i64] } else { '=' };
        let c3 = if has2 { B64_ALPHA[(triple & 0x3F) as i64] } else { '=' };

        let quad: u8[4] = [c0, c1, c2, c3];
        for q in 4 {
            out.push(quad[q]);
            col += 1;
            if col == 64 {
                out.push('\n');
                col = 0;
            }
        }
        i += 3;
    }
    if col > 0 {
        out.push('\n');
    }
    out.append("-----END CERTIFICATE-----\n");
}

fn encode_alpn_csv(csv: const u8[:], out: u8[..64]&) -> bool {
    var start: i64 = 0;
    var added = false;
    var i: i64 = 0;
    while i <= csv.len {
        if i == csv.len || csv[i] == ',' {
            if i > start {
                if !seagull_wing_tls::tls_encode_alpn_wire(csv[start..i], out) {
                    return false;
                }
                added = true;
            }
            start = i + 1;
        }
        i += 1;
    }
    return added;
}

fn encode_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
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
    encode_pem_block("PRIVATE KEY", der[..], out_pem);
    return true;
}

fn main() {
    var port: u16 = DEFAULT_PORT;
    var cert_out: u8[>..] = [];
    var alpn_wire: u8[..64] = [];
    var alpn_set = false;
    g_use_pure_goose = false;

    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let a = argv[i];
        if a == "--port" && i + 1 < argv.len {
            let parsed, ok = parse_port(argv[i + 1]);
            if !ok {
                write_stderr("invalid --port value\n");
                return;
            }
            port = parsed;
            i += 2;
            continue;
        }
        if a == "--cert-out" && i + 1 < argv.len {
            cert_out.clear();
            cert_out.append(argv[i + 1]);
            i += 2;
            continue;
        }
        if a == "--alpn" && i + 1 < argv.len {
            if !encode_alpn_csv(argv[i + 1], alpn_wire) {
                write_stderr("invalid --alpn value\n");
                return;
            }
            alpn_set = true;
            i += 2;
            continue;
        }
        if a == "--allow-insecure-pure-goose" {
            g_use_pure_goose = true;
            i += 1;
            continue;
        }
        if a == "--help" || a == "-h" {
            print("Usage: tls_server [--port <N>] [--cert-out <path>] [--alpn <proto>] [--allow-insecure-pure-goose]");
            return;
        }
        i += 1;
    }

    if !alpn_set {
        let _ = seagull_wing_tls::tls_encode_alpn_wire("http/1.1", alpn_wire);
    }

    // Build self-signed Ed25519 X.509 v3 certificate for localhost / 127.0.0.1.
    let srv_seed: u8[32] = [0x42; 32];
    var cert_der: u8[..2048] = [];
    if !wing_tls::build_test_ed25519_cert_der(
        srv_seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ) {
        write_stderr("failed to build Ed25519 certificate\n");
        return;
    }

    var cert_pem: u8[>..] = [];
    encode_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    var key_pem: u8[>..] = [];
    if !build_ed25519_pkcs8_pem(srv_seed, key_pem) {
        write_stderr("failed to build Ed25519 private key PEM\n");
        return;
    }

    if cert_out.len > 0 {
        if !write_file(cert_out[..], cert_pem[..]) {
            write_stderr("failed to write PEM certificate\n");
            return;
        }
    }

    if g_use_pure_goose {
        g_srv_cfg = wing_tls::TlsBackendConfig {
            kind:                   wing_tls::TlsBackendKind.PureGoose,
            is_server:              true,
            priv_seed:              srv_seed,
            enable_session_tickets: true,
            ..
        };
        if !g_srv_cfg.cert_der.try_set(cert_der[..]) || !g_srv_cfg.alpn_wire.try_set(alpn_wire[..]) {
            write_stderr("failed to configure PureGoose server\n");
            return;
        }
    } else {
        var ctx_cfg = wing_tls::TlsServerCtxConfig {
            min_version:            wing_tls::TlsMinVersion.Tls13,
            enable_session_tickets: true,
            ..
        };
        if !ctx_cfg.alpn_wire.try_set(alpn_wire[..]) {
            write_stderr("failed to configure server ALPN\n");
            return;
        }
        var ctx_st = wing_tls::TlsBackendStatus.Error;
        g_srv_ctx, ctx_st = wing_tls::tls_server_ctx_create(ctx_cfg);
        if ctx_st != wing_tls::TlsBackendStatus.Ok {
            write_stderr("failed to create SystemOnly OpenSSL/BoringSSL server context\n");
            return;
        }
        if wing_tls::tls_server_ctx_set_default_cert_pem(g_srv_ctx, cert_pem[..], key_pem[..]) != wing_tls::TlsBackendStatus.Ok {
            write_stderr("failed to install server cert/key PEM on native TLS context\n");
            wing_tls::tls_server_ctx_close(g_srv_ctx);
            return;
        }
    }

    let _ = seagull::block_shutdown_signals();
    let sfd = seagull::signalfd_create();

    var rcfg = seagull::ReactorConfig { .. };
    rcfg.sq_entries = 512;
    rcfg.rx_count = 256;
    rcfg.rx_size = 4096;
    rcfg.tx_small_count = 256;
    rcfg.tx_small_size = 4096;
    rcfg.tx_large_count = 32;
    rcfg.tx_large_size = 16384;
    rcfg.dma_count = 4;
    rcfg.dma_size = 4096;
    rcfg.fixed_files_cap = 512;
    rcfg.enable_latency_ring = false;
    rcfg.enable_poll_ring = false;
    rcfg.signal_fd = sfd;

    if !seagull::reactor_init(rcfg) {
        write_stderr("failed to initialize seagull io_uring reactor\n");
        if sfd >= 0 { seagull::close_sync(sfd); }
        return;
    }

    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(port), 256, false, false);
    if g_listen_fd < 0 {
        write_stderr("failed to listen on 127.0.0.1\n");
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
        return;
    }

    let actual_port = seagull::sock_local_port(g_listen_fd);
    if actual_port <= 0 || seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) != 0 {
        write_stderr("failed to arm accept\n");
        seagull::close_sync(g_listen_fd);
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
        return;
    }

    print("READY tls ", actual_port);
    flush_stdout();

    while !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    for k in slot_table.len {
        release_slot_frame(k as u32);
        seagull::task_release(k as u32);
    }
    seagull::close_sync(g_listen_fd);
    if !g_use_pure_goose {
        wing_tls::tls_server_ctx_close(g_srv_ctx);
    }
    if sfd >= 0 { seagull::close_sync(sfd); }
    seagull::reactor_shutdown();
}
