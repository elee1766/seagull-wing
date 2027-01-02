// End-to-end live io_uring TCP loopback TLS 1.3 test for `seagull_wing.tls`.
// Verifies fail-closed `SystemOnly` default (OpenSSL / BoringSSL / AWS-LC —
// never silently falling back to `PureGoose`), X.509 Ed25519 + SAN verification,
// ALPN negotiation, encrypted application-data round-trips (with live wire
// ciphertext inspection), multi-record streaming, and RFC 8446 `close_notify`.
import std;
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

const TEST_TIMEOUT_MS: u32 = 5000;
const BULK_PAYLOAD_LEN: i64 = 5120;

const MSG_C2S: const u8[:] = "hello over seagull + wing_tls TLS 1.3!";
const MSG_S2C: const u8[:] = "hello over seagull + wing_tls TLS 1.3! (server reply)";
const MSG_SNIPPET: const u8[:] = "hello over seagull";

// ---- Shared per-shard test state & stable scratch buffers ----
var g_listen_fd: i32 = -1;
var g_port:      u16 = 0;

var g_srv_cfg: wing_tls::TlsBackendConfig = wing_tls::TlsBackendConfig { .. };
var g_cli_cfg: wing_tls::TlsBackendConfig = wing_tls::TlsBackendConfig { .. };

var g_srv_tls: seagull_wing_tls::TlsConn = seagull_wing_tls::TlsConn { .. };
var g_cli_tls: seagull_wing_tls::TlsConn = seagull_wing_tls::TlsConn { .. };

var g_srv_done: bool = false;
var g_cli_done: bool = false;
var g_srv_ok:   bool = false;
var g_cli_ok:   bool = false;

var g_srv_rx:    u8[8192]  = [0; 8192];
var g_cli_rx:    u8[8192]  = [0; 8192];
var g_wire_rec:  u8[16645] = [0; 16645];
var g_bulk_tx:   u8[8192]  = [0; 8192];
var g_bulk_rx:   u8[8192]  = [0; 8192];

var g_wire_records_inspected: i32 = 0;

// ---- Server coroutine ----
coro fn tls_server_task(
    c: seagull::Conn&,
) -> bool resume seagull::Event {
    let hs_st = seagull_wing_tls::tls_server_handshake(c, g_srv_cfg, g_srv_tls, TEST_TIMEOUT_MS);
    assert(hs_st == wing_tls::TlsBackendStatus.Ok);
    assert(seagull_wing_tls::tls_is_established(g_srv_tls));

    let alpn = seagull_wing_tls::tls_alpn(g_srv_tls);
    assert(alpn[..] == "h2");
    let sni = seagull_wing_tls::tls_client_sni(g_srv_tls);
    assert(sni[..] == "localhost");

    // 1. Receive encrypted client greeting.
    let r1_ok = seagull_wing_tls::tls_recv_exact(c, g_srv_tls, g_srv_rx[..MSG_C2S.len], TEST_TIMEOUT_MS);
    assert(r1_ok);
    assert(g_srv_rx[..MSG_C2S.len] == MSG_C2S);

    // 2. Send encrypted server reply (client will inspect raw TCP ciphertext on the wire).
    let s1_ok = seagull_wing_tls::tls_send(c, g_srv_tls, MSG_S2C, TEST_TIMEOUT_MS);
    assert(s1_ok);

    // 3. Echo 5 KiB encrypted bulk payload back to client.
    let r2_ok = seagull_wing_tls::tls_recv_exact(c, g_srv_tls, g_srv_rx[..BULK_PAYLOAD_LEN], TEST_TIMEOUT_MS);
    assert(r2_ok);
    let s2_ok = seagull_wing_tls::tls_send(c, g_srv_tls, g_srv_rx[..BULK_PAYLOAD_LEN], TEST_TIMEOUT_MS);
    assert(s2_ok);

    // 4. Send TLS close_notify and observe authenticated TLS close_notify from client.
    let cn_ok = seagull_wing_tls::tls_close_notify(c, g_srv_tls, TEST_TIMEOUT_MS);
    assert(cn_ok);

    var rf = seagull_wing_tls::tls_recv_record { c, g_srv_tls, g_srv_rx[..64], TEST_TIMEOUT_MS };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let n_eof, st_eof = result(rf);
    assert(n_eof == 0 && st_eof == wing_tls::TlsBackendStatus.Closed);

    assert(g_srv_tls.wire_tx_bytes > BULK_PAYLOAD_LEN as u64);
    assert(g_srv_tls.wire_rx_bytes > BULK_PAYLOAD_LEN as u64);

    seagull_wing_tls::tls_close(g_srv_tls);
    g_srv_ok = true;
    g_srv_done = true;
    return true;
}

// ---- Client coroutine ----
coro fn tls_client_task(
    slot: u32,
    port: u16,
) -> bool resume seagull::Event {
    var cf = seagull_tcp::tcp_connect { seagull::addr_loopback_v4(port), TEST_TIMEOUT_MS };
    var cev = seagull::Event.Started;
    loop {
        let w, more = resume(cf, cev);
        if !more { break; }
        cev = yield w;
    }
    let fd, cok = result(cf);
    assert(cok && fd >= 0);

    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    assert(cid != seagull::CONN_NONE);
    let c .= seagull::conns[cid];
    seagull::task_attach_conn(slot, cid);

    // Complete real TLS 1.3 handshake verifying X.509 Ed25519 cert + SAN + ALPN.
    let hs_st = seagull_wing_tls::tls_client_handshake(c, g_cli_cfg, g_cli_tls, TEST_TIMEOUT_MS);
    assert(hs_st == wing_tls::TlsBackendStatus.Ok);
    assert(seagull_wing_tls::tls_is_established(g_cli_tls));
    assert(seagull_wing_tls::tls_active_backend(g_cli_tls) != wing_tls::TlsBackendKind.PureGoose);
    let alpn = seagull_wing_tls::tls_alpn(g_cli_tls);
    assert(alpn[..] == "h2");

    // 1. Send encrypted application data to server.
    let s1_ok = seagull_wing_tls::tls_send(c, g_cli_tls, MSG_C2S, TEST_TIMEOUT_MS);
    assert(s1_ok);

    // 2. Capture raw TLS 1.3 ciphertext record(s) directly off the live io_uring
    //    TCP socket before feeding to `wing_tls`, verifying ciphertext differs
    //    from plaintext and decrypts 100% back to `MSG_S2C`.
    var dec_off: i64 = 0;
    while dec_off < MSG_S2C.len {
        var wf = seagull_wing_tls::tls_recv_wire_record { c, g_wire_rec[..], TEST_TIMEOUT_MS };
        var wev = seagull::Event.Started;
        loop {
            let w, more = resume(wf, wev);
            if !more { break; }
            wev = yield w;
        }
        let rec_len, wok = result(wf);
        assert(wok && rec_len >= 5 + 17);

        // RFC 8446 Section 5.2 TLSCiphertext outer header: 0x17, 0x03, 0x03.
        assert(g_wire_rec[0] == 0x17 && g_wire_rec[1] == 0x03 && g_wire_rec[2] == 0x03);
        // Plaintext MUST NOT appear in raw wire bytes!
        assert(seagull_tcp::find_bytes(g_wire_rec[..rec_len], MSG_S2C) == -1);
        assert(seagull_tcp::find_bytes(g_wire_rec[..rec_len], MSG_SNIPPET) == -1);
        g_wire_records_inspected += 1;

        let fed, fst = seagull_wing_tls::tls_feed_wire(g_cli_tls, g_wire_rec[..rec_len]);
        assert(fst == wing_tls::TlsBackendStatus.Ok && fed == rec_len);

        // Drain any decrypted plaintext (skipping post-handshake NST control records).
        loop {
            let nr, rst = wing_tls::tls_endpoint_read_app(g_cli_tls.ep, g_cli_rx[dec_off..MSG_S2C.len]);
            if nr > 0 {
                dec_off += nr;
                if dec_off >= MSG_S2C.len {
                    break;
                }
                continue;
            }
            assert(rst == wing_tls::TlsBackendStatus.WantRead);
            break;
        }
    }
    assert(g_wire_records_inspected >= 1);
    assert(g_cli_rx[..MSG_S2C.len] == MSG_S2C);

    // 3. Multi-chunk 5 KiB encrypted round-trip via `tls_send` + `tls_recv_exact`.
    for i in BULK_PAYLOAD_LEN {
        g_bulk_tx[i] = ((i * 37 + 13) & 0xFF) as u8;
    }
    let s2_ok = seagull_wing_tls::tls_send(c, g_cli_tls, g_bulk_tx[..BULK_PAYLOAD_LEN], TEST_TIMEOUT_MS);
    assert(s2_ok);
    let r2_ok = seagull_wing_tls::tls_recv_exact(c, g_cli_tls, g_bulk_rx[..BULK_PAYLOAD_LEN], TEST_TIMEOUT_MS);
    assert(r2_ok);
    for i in BULK_PAYLOAD_LEN {
        assert(g_bulk_rx[i] == g_bulk_tx[i]);
    }

    // 4. Send TLS close_notify and wait for server's close_notify.
    let cn_ok = seagull_wing_tls::tls_close_notify(c, g_cli_tls, TEST_TIMEOUT_MS);
    assert(cn_ok);

    var rf = seagull_wing_tls::tls_recv_record { c, g_cli_tls, g_cli_rx[..64], TEST_TIMEOUT_MS };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let n_eof, st_eof = result(rf);
    assert(n_eof == 0 && st_eof == wing_tls::TlsBackendStatus.Closed);

    assert(g_cli_tls.wire_tx_bytes > BULK_PAYLOAD_LEN as u64);
    assert(g_cli_tls.wire_rx_bytes > BULK_PAYLOAD_LEN as u64);

    seagull_wing_tls::tls_close(g_cli_tls);
    g_cli_ok = true;
    g_cli_done = true;
    return true;
}

// ---- Per-slot coroutine frame registry ----
const KIND_NONE:   u8 = 0;
const KIND_SERVER: u8 = 1;
const KIND_CLIENT: u8 = 2;

var srv_frames: slot_pool<tls_server_task> = slot_pool<tls_server_task> { .. };
var cli_frames: slot_pool<tls_client_task> = slot_pool<tls_client_task> { .. };

struct SlotEntry {
    kind: u8,
    srv:  linear tls_server_task&<u32 in srv_frames.items>?,
    cli:  linear tls_client_task&<u32 in cli_frames.items>?,
}

var slot_table: SlotEntry[>..] = [];

fn ensure_slot_entry(slot: u32) {
    while slot_table.len <= slot {
        slot_table.push(SlotEntry { kind: KIND_NONE, srv: null, cli: null });
    }
}

fn release_slot_frame(slot: u32) {
    if slot >= slot_table.len { return; }
    let e .= slot_table[slot];
    let sf = take(e.srv);
    if sf { srv_frames.release(sf); }
    let cf = take(e.cli);
    if cf { cli_frames.release(cf); }
    e.kind = KIND_NONE;
}

fn on_accept(fd: i32, more: bool) {
    let _ = more;
    if fd < 0 { return; }
    let _ = seagull::tcp_configure_accepted(fd);
    let slot = seagull::task_alloc(0);
    ensure_slot_entry(slot);
    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
    assert(cid != seagull::CONN_NONE);
    let f = srv_frames.take(tls_server_task { seagull::conns[cid] });
    seagull::task_attach_conn(slot, cid);
    let prev = replace(slot_table[slot].srv, f);
    if prev { srv_frames.release(prev); }
    slot_table[slot].kind = KIND_SERVER;
    seagull::task_wake(slot, seagull::Event.Started);
}

fn on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= slot_table.len {
        return seagull::Wait.Yield, false;
    }
    let kind = slot_table[slot].kind;
    if kind == KIND_SERVER {
        let f .= slot_table[slot].srv;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            release_slot_frame(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == KIND_CLIENT {
        let f .= slot_table[slot].cli;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            release_slot_frame(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    return seagull::Wait.Yield, false;
}

fn on_smp() {}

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

fn main() {
    print("Running seagull_wing_tls end-to-end io_uring TLS 1.3 loopback tests...");

    // Verify system TLS backend (OpenSSL / BoringSSL / AWS-LC) is available and
    // confirm `tls_harden_backend_kind` upgrades both PureGoose and Auto to SystemOnly.
    assert(wing_tls::tls_backend_available(wing_tls::TlsBackendKind.SystemOnly));
    assert(seagull_wing_tls::tls_harden_backend_kind(wing_tls::TlsBackendKind.PureGoose, false) == wing_tls::TlsBackendKind.SystemOnly);
    assert(seagull_wing_tls::tls_harden_backend_kind(wing_tls::TlsBackendKind.Auto, false) == wing_tls::TlsBackendKind.SystemOnly);
    assert(seagull_wing_tls::tls_harden_backend_kind(wing_tls::TlsBackendKind.PureGoose, true) == wing_tls::TlsBackendKind.PureGoose);

    // Build self-signed Ed25519 X.509 certificate + PKCS#8 key PEM for localhost / 127.0.0.1.
    let srv_seed: u8[32] = [0x42; 32];
    var cert_der: u8[..2048] = [];
    assert(wing_tls::build_test_ed25519_cert_der(
        srv_seed, "localhost", "localhost", "127.0.0.1", cert_der,
    ));
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    var key_pem: u8[>..] = [];
    build_ed25519_pkcs8_pem(srv_seed, key_pem);

    let cert_path: const u8[:] = "/tmp/seagull_wing_tls_test_cert.pem";
    let key_path:  const u8[:] = "/tmp/seagull_wing_tls_test_key.pem";
    assert(write_file(cert_path, cert_pem[..]));
    assert(write_file(key_path, key_pem[..]));
    defer {
        let _ = delete_file(cert_path);
        let _ = delete_file(key_path);
    };

    // Intentionally leave `kind` at wing_tls's raw default (`PureGoose`) on server
    // to prove `tls_server_handshake` enforces `SystemOnly` and NEVER runs `PureGoose`.
    g_srv_cfg = wing_tls::TlsBackendConfig {
        is_server:              true,
        enable_session_tickets: true,
        ..
    };
    assert(g_srv_cfg.cert_pem_file.try_set(cert_path));
    assert(g_srv_cfg.key_pem_file.try_set(key_path));
    assert(seagull_wing_tls::tls_encode_alpn_wire("h2", g_srv_cfg.alpn_wire));
    assert(seagull_wing_tls::tls_encode_alpn_wire("http/1.1", g_srv_cfg.alpn_wire));

    g_cli_cfg = seagull_wing_tls::tls_client_config();
    g_cli_cfg.use_system_roots = false;
    g_cli_cfg.enable_session_tickets = true;
    assert(g_cli_cfg.server_name.try_set("localhost"));
    assert(g_cli_cfg.ca_file.try_set(cert_path));
    assert(seagull_wing_tls::tls_encode_alpn_wire("h2", g_cli_cfg.alpn_wire));

    var rcfg = seagull::ReactorConfig { .. };
    rcfg.sq_entries = 256;
    rcfg.rx_count = 64;
    rcfg.rx_size = 4096;
    rcfg.tx_small_count = 64;
    rcfg.tx_small_size = 2048;
    rcfg.tx_large_count = 16;
    rcfg.tx_large_size = 4096;
    rcfg.dma_count = 4;
    rcfg.dma_size = 4096;
    rcfg.fixed_files_cap = 64;
    rcfg.enable_latency_ring = false;
    rcfg.enable_poll_ring = false;

    assert(seagull::reactor_init(rcfg));

    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 128, false, false);
    assert(g_listen_fd >= 0);
    let lp = seagull::sock_local_port(g_listen_fd);
    assert(lp > 0);
    g_port = lp as u16;

    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) == 0);

    let cslot = seagull::task_alloc(0);
    ensure_slot_entry(cslot);
    let cf = cli_frames.take(tls_client_task { cslot, g_port });
    let prev = replace(slot_table[cslot].cli, cf);
    if prev { cli_frames.release(prev); }
    slot_table[cslot].kind = KIND_CLIENT;
    seagull::task_wake(cslot, seagull::Event.Started);

    let deadline = seagull::now_ns() + 10_000_000_000;
    while !(g_srv_done && g_cli_done) {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
        assert(seagull::now_ns() < deadline);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    assert(g_srv_ok && g_cli_ok);
    assert(g_wire_records_inspected >= 1);
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);

    for i in slot_table.len {
        release_slot_frame(i as u32);
    }
    seagull::close_sync(g_listen_fd);
    seagull::reactor_shutdown();

    assert(seagull_wing_tls::tls_active_backend(g_srv_tls) != wing_tls::TlsBackendKind.PureGoose);
    assert(seagull_wing_tls::tls_active_backend(g_cli_tls) != wing_tls::TlsBackendKind.PureGoose);
    print("  [ok] TLS 1.3 SystemOnly (OpenSSL/BoringSSL) loopback + X.509 Ed25519 + ALPN (h2) + wire ciphertext + close_notify");
    print("ALL SEAGULL_WING_TLS TESTS PASSED");
}
