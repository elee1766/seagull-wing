// Sans-I/O TLS 1.3 coroutine transport bridging `wing_tls` (`TlsEndpoint`)
// onto `seagull_tcp` (`io_uring` PBUF_RING / TX slabs). Never uses blocking
// `wing_net` sockets.
namespace seagull_wing_tls;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.tcp;
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
import wing_base.tls;

const TLS_WIRE_CHUNK_LEN:      i64 = 4096;
const TLS_MAX_HANDSHAKE_TURNS: i32 = 64;
const TLS_MAX_FLUSH_CHUNKS:    i32 = 128;
const TLS_MAX_RECV_TURNS:      i32 = 256;
const TLS_MAX_SEND_STALLS:     i32 = 8;

// Compact per-connection TLS 1.3 session state paired with a `seagull::Conn`.
// Zero inline multi-KB buffers; all record/crypto state is held in `wing_tls`'s
// pooled endpoint slot, and unconsumed inbound wire tails stay in `c.residual`.
struct TlsConn {
    ep:                wing_tls::TlsEndpoint = wing_tls::TlsEndpoint { .. },
    wire_tx_bytes:     u64                   = 0,
    wire_rx_bytes:     u64                   = 0,
    close_notify_sent: bool                  = false,
    rx_eof:            bool                  = false,
}

// ---- Synchronous helpers ----

// Appends one RFC 7301 length-prefixed ALPN protocol token to `out` (suitable
// for `wing_tls::TlsBackendConfig.alpn_wire`).
fn tls_encode_alpn_wire(proto: const u8[:], out: u8[..64]&) -> bool {
    guard proto.len > 0 && proto.len <= 255 else { return false; }
    guard out.len + 1 + proto.len <= out.cap else { return false; }
    guard out.try_push(proto.len as u8) else { return false; }
    return out.try_append(proto);
}

// Returns true when the TLS 1.3 handshake has completed and peer has not closed.
fn tls_is_established(s: const TlsConn&) -> bool {
    return wing_tls::tls_endpoint_is_established(s.ep);
}

// Returns the negotiated ALPN protocol name (empty if none was negotiated).
fn tls_alpn(s: const TlsConn&) -> u8[..255] {
    return wing_tls::tls_endpoint_selected_alpn(s.ep);
}

// Returns the client-offered SNI hostname parsed by a server endpoint.
fn tls_client_sni(s: const TlsConn&) -> u8[..255] {
    return wing_tls::tls_endpoint_client_sni(s.ep);
}

// Returns the negotiated TLS key-exchange NamedGroup IANA ID (or 0 if none).
fn tls_selected_group(s: const TlsConn&) -> u16 {
    return wing_tls::tls_endpoint_selected_group(s.ep);
}

// Returns the active TLS backend kind backing `s.ep` (e.g. `SystemOpenSsl`).
fn tls_active_backend(s: const TlsConn&) -> wing_tls::TlsBackendKind {
    return s.ep.active_kind;
}

// Returns a fail-closed client `TlsBackendConfig` defaulting to `SystemOnly`
// (OpenSSL / BoringSSL / AWS-LC via `WING_OPENSSL_LIB` & `WING_CRYPTO_LIB`,
// or OS Schannel/SecureTransport — never silently falling back to `PureGoose`).
fn tls_client_config() -> wing_tls::TlsBackendConfig {
    return wing_tls::TlsBackendConfig {
        kind:        wing_tls::TlsBackendKind.SystemOnly,
        min_version: wing_tls::TlsMinVersion.Tls13,
        is_server:   false,
        ..
    };
}

// Returns a fail-closed server `TlsBackendConfig` defaulting to `SystemOnly`.
fn tls_server_config() -> wing_tls::TlsBackendConfig {
    return wing_tls::TlsBackendConfig {
        kind:        wing_tls::TlsBackendKind.SystemOnly,
        min_version: wing_tls::TlsMinVersion.Tls13,
        is_server:   true,
        ..
    };
}

// Enforces `SystemOnly` unless the caller explicitly opts into `PureGoose`.
// Because `wing_tls::TlsBackendConfig.kind` defaults to `PureGoose` and `Auto`
// can silently fall back to `PureGoose`, both are upgraded to `SystemOnly`
// when `allow_insecure_pure_goose` is false.
fn tls_harden_backend_kind(
    kind:                      wing_tls::TlsBackendKind,
    allow_insecure_pure_goose: bool,
) -> wing_tls::TlsBackendKind {
    if !allow_insecure_pure_goose {
        if kind == wing_tls::TlsBackendKind.PureGoose || kind == wing_tls::TlsBackendKind.Auto {
            return wing_tls::TlsBackendKind.SystemOnly;
        }
    }
    return kind;
}

// Feeds raw wire ciphertext directly into `s.ep` (for callers that inspect or
// frame wire records themselves via `tls_recv_wire_record`).
fn tls_feed_wire(s: TlsConn&, wire: const u8[:]) -> i64, wing_tls::TlsBackendStatus {
    let fed, st = wing_tls::tls_endpoint_feed_wire(s.ep, wire);
    if fed > 0 {
        s.wire_rx_bytes += fed as u64;
    }
    return fed, st;
}

// Idempotently closes `s.ep` and wipes cryptographic state. Does not close the
// underlying `seagull::Conn` (owned by the Seagull reactor task).
fn tls_close(s: TlsConn&) {
    wing_tls::tls_endpoint_close(s.ep);
    s.close_notify_sent = false;
    s.rx_eof = false;
}

// Opens a client-role `TlsConn` from `cfg` without performing any I/O yet.
// Defaults to fail-closed `SystemOnly` (OpenSSL / BoringSSL / AWS-LC / OS TLS)
// unless `allow_insecure_pure_goose` is explicitly true.
// Kept non-coro so the ~12 KiB `TlsBackendConfig` copy stays off coroutine frames.
fn tls_open_client(
    cfg:                       const wing_tls::TlsBackendConfig&,
    out:                       TlsConn&,
    allow_insecure_pure_goose: bool = false,
) -> wing_tls::TlsBackendStatus {
    out = TlsConn { .. };
    var ccfg = cfg;
    ccfg.is_server = false;
    ccfg.kind = tls_harden_backend_kind(cfg.kind, allow_insecure_pure_goose);
    var ep, st = wing_tls::tls_endpoint_open(ccfg);
    if st != wing_tls::TlsBackendStatus.Ok {
        return st;
    }
    if !allow_insecure_pure_goose && ep.active_kind == wing_tls::TlsBackendKind.PureGoose {
        wing_tls::tls_endpoint_close(ep);
        return wing_tls::TlsBackendStatus.Unavailable;
    }
    out = TlsConn { ep: ep, .. };
    return wing_tls::TlsBackendStatus.Ok;
}

// Opens a server-role `TlsConn` from `cfg` without performing any I/O yet.
// Defaults to fail-closed `SystemOnly` unless `allow_insecure_pure_goose` is true.
fn tls_open_server(
    cfg:                       const wing_tls::TlsBackendConfig&,
    out:                       TlsConn&,
    allow_insecure_pure_goose: bool = false,
) -> wing_tls::TlsBackendStatus {
    out = TlsConn { .. };
    var scfg = cfg;
    scfg.is_server = true;
    scfg.kind = tls_harden_backend_kind(cfg.kind, allow_insecure_pure_goose);
    var ep, st = wing_tls::tls_endpoint_open(scfg);
    if st != wing_tls::TlsBackendStatus.Ok {
        return st;
    }
    if !allow_insecure_pure_goose && ep.active_kind == wing_tls::TlsBackendKind.PureGoose {
        wing_tls::tls_endpoint_close(ep);
        return wing_tls::TlsBackendStatus.Unavailable;
    }
    out = TlsConn { ep: ep, .. };
    return wing_tls::TlsBackendStatus.Ok;
}

// Opens a server-role `TlsConn` from a shared native OpenSSL/BoringSSL/AWS-LC `TlsServerCtx`.
fn tls_open_from_server_ctx(
    ctx: const wing_tls::TlsServerCtx&,
    out: TlsConn&,
) -> wing_tls::TlsBackendStatus {
    out = TlsConn { .. };
    let ep, st = wing_tls::tls_server_ctx_open_endpoint(ctx);
    if st != wing_tls::TlsBackendStatus.Ok {
        return st;
    }
    out = TlsConn { ep: ep, .. };
    return wing_tls::TlsBackendStatus.Ok;
}

// Opens a client-role `TlsConn` from a shared native OpenSSL/BoringSSL/AWS-LC `TlsClientCtx`.
fn tls_open_from_client_ctx(
    ctx:         const wing_tls::TlsClientCtx&,
    server_name: const u8[:],
    alpn_wire:   const u8[:],
    out:         TlsConn&,
) -> wing_tls::TlsBackendStatus {
    out = TlsConn { .. };
    let ep, st = wing_tls::tls_client_ctx_open_endpoint(ctx, server_name, alpn_wire);
    if st != wing_tls::TlsBackendStatus.Ok {
        return st;
    }
    out = TlsConn { ep: ep, .. };
    return wing_tls::TlsBackendStatus.Ok;
}

// Internal non-coro helper: feeds any stashed bytes in `c.residual` into `s.ep`,
// preserving any unconsumed tail in `c.residual` (and clearing it when empty).
fn tls_feed_residual(c: seagull::Conn&, s: TlsConn&) -> i64, wing_tls::TlsBackendStatus {
    let rlen = c.residual.len;
    if rlen <= 0 {
        return 0, wing_tls::TlsBackendStatus.Ok;
    }
    let fed, st = wing_tls::tls_endpoint_feed_wire(s.ep, c.residual[..rlen]);
    if fed > 0 {
        if fed >= rlen {
            seagull::conn_clear_residual(c);
        } else {
            var tail: u8[>..] = [];
            tail.append(c.residual[fed..rlen]);
            seagull::conn_set_residual(c, tail[..]);
        }
    }
    return fed, st;
}

// Internal non-coro helper: drains one `PBUF_RING` chunk (`rx_id`, `rx_len`),
// recycles `rx_id` immediately, feeds bytes into `s.ep`, and stashes any
// unconsumed tail in `c.residual`. Keeps scratch buffers off coroutine frames.
fn tls_ingest_rx_buf(
    c:      seagull::Conn&,
    s:      TlsConn&,
    rx_id:  u16,
    rx_len: u32,
) -> i64, wing_tls::TlsBackendStatus {
    let total = rx_len as i64;
    if total <= 0 {
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return 0, wing_tls::TlsBackendStatus.Ok;
    }

    var tmp: u8[4096] = [0; 4096];
    var off: i64 = 0;
    var total_fed: i64 = 0;
    var last_st = wing_tls::TlsBackendStatus.Ok;
    var leftover: u8[>..] = [];

    while off < total {
        let rem = total - off;
        let chunk = if rem > TLS_WIRE_CHUNK_LEN { TLS_WIRE_CHUNK_LEN } else { rem };
        let got = seagull::rx_read(c.ring, rx_id, off as u32, tmp[..chunk]);
        if got <= 0 {
            break;
        }
        s.wire_rx_bytes += got as u64;
        if leftover.len > 0 {
            leftover.append(tmp[..got]);
        } else {
            let fed, st = wing_tls::tls_endpoint_feed_wire(s.ep, tmp[..got]);
            last_st = st;
            if fed > 0 {
                total_fed += fed;
            }
            if fed < got {
                let start = if fed > 0 { fed } else { 0 };
                leftover.append(tmp[start..got]);
            }
            if st != wing_tls::TlsBackendStatus.Ok && st != wing_tls::TlsBackendStatus.WantWrite {
                off += got;
                break;
            }
        }
        off += got;
    }

    seagull::rx_recycle(c.ring, rx_id);
    seagull::shard_metrics.rx_recycled += 1;

    if leftover.len > 0 {
        if c.residual.len > 0 {
            var combined: u8[>..] = [];
            combined.append(c.residual[..]);
            combined.append(leftover[..]);
            seagull::conn_set_residual(c, combined[..]);
        } else {
            seagull::conn_set_residual(c, leftover[..]);
        }
    }

    if total_fed > 0 && last_st == wing_tls::TlsBackendStatus.WantWrite {
        return total_fed, wing_tls::TlsBackendStatus.Ok;
    }
    return total_fed, last_st;
}

// Internal non-coro helper: drains up to `cap` bytes of outbound TLS ciphertext
// from `s.ep` directly into TX slab `tx_id`. Keeps stack scratch off coroutine frames.
fn tls_drain_to_tx(
    ring:  u64,
    tx_id: u16,
    cap:   i64,
    s:     TlsConn&,
) -> i64, bool {
    var tmp: u8[4096] = [0; 4096];
    var filled: i64 = 0;
    while filled < cap {
        let space = cap - filled;
        let want = if space > TLS_WIRE_CHUNK_LEN { TLS_WIRE_CHUNK_LEN } else { space };
        let n, st = wing_tls::tls_endpoint_drain_wire(s.ep, tmp[..want]);
        if st != wing_tls::TlsBackendStatus.Ok {
            return 0, false;
        }
        if n <= 0 {
            break;
        }
        let written = seagull::tx_write(ring, tx_id, filled as u32, tmp[..n]);
        if written < n {
            return 0, false;
        }
        filled += n;
    }
    return filled, true;
}

// ---- Coroutine wire & handshake transport over `seagull_tcp` ----

// Drains all pending outbound ciphertext from `s.ep` directly into a parked
// Seagull TX slab and sends it over `c` via `seagull_tcp::send_all`
// (coalescing non-final slabs with `SEND_F_MORE`).
coro fn tls_flush_wire(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let initial_pending = wing_tls::tls_endpoint_pending_wire(s.ep);
    if initial_pending <= 0 {
        return true;
    }

    var tx_id: u16 = 0;
    var cap: i64 = 0;
    {
        let h = seagull_tcp::tx_buf_take_best(c.ring, initial_pending > 4096);
        if !h {
            seagull::shard_metrics.tx_alloc_fails += 1;
            return false;
        }
        tx_id = h.id;
        cap = seagull::tx_capacity(c.ring, tx_id);
        if cap <= 0 {
            seagull::tx_buf_release(c.ring, h);
            return false;
        }
        seagull::conn_park_tx(c, h);
    }

    for _ in TLS_MAX_FLUSH_CHUNKS {
        let filled, dok = tls_drain_to_tx(c.ring, tx_id, cap, s);
        if !dok {
            seagull::conn_clear_tx(c);
            return false;
        }
        if filled <= 0 {
            seagull::conn_clear_tx(c);
            return true;
        }
        let more_pending = wing_tls::tls_endpoint_pending_wire(s.ep) > 0;
        let flags: u8 = if more_pending { seagull::SEND_F_MORE } else { 0 };
        let ok = seagull_tcp::send_all(c, tx_id, filled as u32, flags, timeout_ms);
        if !ok {
            seagull::conn_clear_tx(c);
            return false;
        }
        s.wire_tx_bytes += filled as u64;
    }

    seagull::conn_clear_tx(c);
    return wing_tls::tls_endpoint_pending_wire(s.ep) == 0;
}

// Pulls inbound ciphertext from `c.residual` or one `seagull_tcp::recv_chunk`
// completion and feeds it into `s.ep`.
// Surfaces raw TCP EOF before `close_notify` as `TlsBackendStatus.UnexpectedEof`.
coro fn tls_pump_rx(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    timeout_ms: u32,
) -> i64, wing_tls::TlsBackendStatus resume seagull::Event {
    let fed0, st0 = tls_feed_residual(c, s);
    if fed0 > 0 {
        return fed0, wing_tls::TlsBackendStatus.Ok;
    }
    if st0 != wing_tls::TlsBackendStatus.Ok && st0 != wing_tls::TlsBackendStatus.WantWrite {
        return 0, st0;
    }
    if s.rx_eof {
        return 0, wing_tls::TlsBackendStatus.UnexpectedEof;
    }

    var rf = seagull_tcp::recv_chunk { c, timeout_ms };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let rx_id, rx_len, ok = result(rf);
    if !ok {
        s.rx_eof = true;
        return 0, wing_tls::TlsBackendStatus.UnexpectedEof;
    }

    let fed, st = tls_ingest_rx_buf(c, s, rx_id, rx_len);
    return fed, st;
}

// Reads exactly one framed TLS wire record (5-byte TLS record header + body)
// from `c` into `out_record` via `seagull_tcp::recv_exact`.
// Returns `(record_len, true)` on success or `(0, false)` on EOF/error.
coro fn tls_recv_wire_record(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    out_record: u8[:],
    timeout_ms: u32,
) -> i64, bool resume seagull::Event {
    if out_record.len < 5 {
        return 0, false;
    }
    let ok_hdr = seagull_tcp::recv_exact(c, out_record[..5], timeout_ms);
    if !ok_hdr {
        return 0, false;
    }
    let _, _, plen_u16, _, ok_parse = wing_tls::parse_record_header(out_record[..5]);
    if !ok_parse {
        return 0, false;
    }
    let plen = plen_u16 as i64;
    let total = 5 + plen;
    if total > out_record.len {
        return 0, false;
    }
    if plen > 0 {
        let ok_body = seagull_tcp::recv_exact(c, out_record[5..total], timeout_ms);
        if !ok_body {
            return 0, false;
        }
    }
    return total, true;
}

// Drives an already-opened `TlsConn` (`s.ep`) through the TLS 1.3 handshake
// state machine over `c`.
coro fn tls_handshake(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    timeout_ms: u32,
) -> wing_tls::TlsBackendStatus resume seagull::Event {
    for _ in TLS_MAX_HANDSHAKE_TURNS {
        let st = wing_tls::tls_endpoint_step_handshake(s.ep);
        let flushed = tls_flush_wire(c, s, timeout_ms);
        if st == wing_tls::TlsBackendStatus.Ok || wing_tls::tls_endpoint_is_established(s.ep) {
            return if flushed {
                wing_tls::TlsBackendStatus.Ok
            } else {
                wing_tls::TlsBackendStatus.Error
            };
        }
        if !flushed {
            return wing_tls::TlsBackendStatus.Error;
        }
        if st == wing_tls::TlsBackendStatus.WantWrite {
            continue;
        }
        if st != wing_tls::TlsBackendStatus.WantRead {
            return st;
        }
        var pf = tls_pump_rx { c, s, timeout_ms };
        var pev = seagull::Event.Started;
        loop {
            let w, more = resume(pf, pev);
            if !more { break; }
            pev = yield w;
        }
        let fed, _ = result(pf);
        if fed <= 0 {
            return wing_tls::TlsBackendStatus.HandshakeError;
        }
    }
    return wing_tls::TlsBackendStatus.HandshakeError;
}

// Opens a TLS 1.3 client endpoint from `cfg` (defaulting to fail-closed
// `SystemOnly`) and completes the handshake over `c`. Closes `out` on failure.
coro fn tls_client_handshake(
    c:                         seagull::Conn&<u32 in seagull::conns.items>,
    cfg:                       const wing_tls::TlsBackendConfig&,
    out:                       TlsConn&,
    timeout_ms:                u32,
    allow_insecure_pure_goose: bool = false,
) -> wing_tls::TlsBackendStatus resume seagull::Event {
    let open_st = tls_open_client(cfg, out, allow_insecure_pure_goose);
    if open_st != wing_tls::TlsBackendStatus.Ok {
        return open_st;
    }
    let st = tls_handshake(c, out, timeout_ms);
    if st != wing_tls::TlsBackendStatus.Ok {
        tls_close(out);
    }
    return st;
}

// Opens a TLS 1.3 server endpoint from `cfg` (defaulting to fail-closed
// `SystemOnly`) and completes the handshake over `c`.
// Preserves `out` when paused at `NeedSniCredentials`; closes on failure.
coro fn tls_server_handshake(
    c:                         seagull::Conn&<u32 in seagull::conns.items>,
    cfg:                       const wing_tls::TlsBackendConfig&,
    out:                       TlsConn&,
    timeout_ms:                u32,
    allow_insecure_pure_goose: bool = false,
) -> wing_tls::TlsBackendStatus resume seagull::Event {
    let open_st = tls_open_server(cfg, out, allow_insecure_pure_goose);
    if open_st != wing_tls::TlsBackendStatus.Ok {
        return open_st;
    }
    let st = tls_handshake(c, out, timeout_ms);
    if st != wing_tls::TlsBackendStatus.Ok && st != wing_tls::TlsBackendStatus.NeedSniCredentials {
        tls_close(out);
    }
    return st;
}

// Opens a client `TlsConn` from a shared native OpenSSL/BoringSSL/AWS-LC `TlsClientCtx`
// and completes the TLS 1.3 handshake over `c`.
coro fn tls_client_handshake_ctx(
    c:           seagull::Conn&<u32 in seagull::conns.items>,
    ctx:         const wing_tls::TlsClientCtx&,
    server_name: const u8[:],
    alpn_wire:   const u8[:],
    out:         TlsConn&,
    timeout_ms:  u32,
) -> wing_tls::TlsBackendStatus resume seagull::Event {
    let open_st = tls_open_from_client_ctx(ctx, server_name, alpn_wire, out);
    if open_st != wing_tls::TlsBackendStatus.Ok {
        return open_st;
    }
    let st = tls_handshake(c, out, timeout_ms);
    if st != wing_tls::TlsBackendStatus.Ok {
        tls_close(out);
    }
    return st;
}

// Opens a server `TlsConn` from a shared native OpenSSL/BoringSSL/AWS-LC `TlsServerCtx`
// and completes the TLS 1.3 handshake over `c`.
coro fn tls_server_handshake_ctx(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    ctx:        const wing_tls::TlsServerCtx&,
    out:        TlsConn&,
    timeout_ms: u32,
) -> wing_tls::TlsBackendStatus resume seagull::Event {
    let open_st = tls_open_from_server_ctx(ctx, out);
    if open_st != wing_tls::TlsBackendStatus.Ok {
        return open_st;
    }
    let st = tls_handshake(c, out, timeout_ms);
    if st != wing_tls::TlsBackendStatus.Ok {
        tls_close(out);
    }
    return st;
}

// ---- Encrypted application-data record send/recv & graceful close ----

// Seals one chunk of `plaintext` into TLS 1.3 ciphertext via `s.ep` and flushes
// it over `c`. Returns `(plaintext_bytes_sent, status)`.
coro fn tls_send_record(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    plaintext:  const u8[:],
    timeout_ms: u32,
) -> i64, wing_tls::TlsBackendStatus resume seagull::Event {
    if plaintext.len == 0 {
        return 0, wing_tls::TlsBackendStatus.Ok;
    }
    if s.ep.closed || !wing_tls::tls_endpoint_is_established(s.ep) {
        return 0, wing_tls::TlsBackendStatus.HandshakeError;
    }
    let nw, st = wing_tls::tls_endpoint_write_app(s.ep, plaintext);
    let flushed = tls_flush_wire(c, s, timeout_ms);
    if !flushed {
        return 0, wing_tls::TlsBackendStatus.Error;
    }
    if nw > 0 {
        return nw, wing_tls::TlsBackendStatus.Ok;
    }
    return 0, st;
}

// Encrypts and sends the entire `plaintext` slice over `c` via `tls_send_record`.
coro fn tls_send(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    plaintext:  const u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let total = plaintext.len;
    if total == 0 {
        return true;
    }
    var off: i64 = 0;
    var stalls: i32 = 0;
    while off < total {
        var sf = tls_send_record { c, s, plaintext[off..total], timeout_ms };
        var sev = seagull::Event.Started;
        loop {
            let w, more = resume(sf, sev);
            if !more { break; }
            sev = yield w;
        }
        let nw, st = result(sf);
        if nw > 0 {
            off += nw;
            stalls = 0;
            continue;
        }
        if st == wing_tls::TlsBackendStatus.WantWrite && stalls < TLS_MAX_SEND_STALLS {
            stalls += 1;
            continue;
        }
        return false;
    }
    return true;
}

// Decrypts application plaintext from `s.ep` into `dst`, pulling ciphertext
// chunks from `c` whenever `s.ep` reports `WantRead`.
// Returns `(bytes_read, TlsBackendStatus.Ok)` on data, `(0, Closed)` on
// authenticated `close_notify`, or `(0, UnexpectedEof/Error)` on truncation/failure.
coro fn tls_recv_record(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    dst:        u8[:],
    timeout_ms: u32,
) -> i64, wing_tls::TlsBackendStatus resume seagull::Event {
    if dst.len == 0 {
        return 0, wing_tls::TlsBackendStatus.Ok;
    }
    if s.ep.closed || !s.ep.established {
        return 0, wing_tls::TlsBackendStatus.HandshakeError;
    }

    for _ in TLS_MAX_RECV_TURNS {
        let nr, st = wing_tls::tls_endpoint_read_app(s.ep, dst);
        if wing_tls::tls_endpoint_pending_wire(s.ep) > 0 {
            let flushed = tls_flush_wire(c, s, timeout_ms);
            if !flushed {
                return 0, wing_tls::TlsBackendStatus.Error;
            }
        }
        if nr > 0 {
            return nr, wing_tls::TlsBackendStatus.Ok;
        }
        if st == wing_tls::TlsBackendStatus.WantWrite {
            continue;
        }
        if st == wing_tls::TlsBackendStatus.Closed {
            return 0, wing_tls::TlsBackendStatus.Closed;
        }
        if st != wing_tls::TlsBackendStatus.WantRead {
            return 0, st;
        }

        var pf = tls_pump_rx { c, s, timeout_ms };
        var pev = seagull::Event.Started;
        loop {
            let w, more = resume(pf, pev);
            if !more { break; }
            pev = yield w;
        }
        let fed, pst = result(pf);
        if fed > 0 {
            continue;
        }
        return 0, pst;
    }
    return 0, wing_tls::TlsBackendStatus.Error;
}

// Ergonomic application-data read wrapper over `tls_recv_record`.
// Returns `(n, true)` on data (`n > 0`), `(0, true)` on clean `close_notify`,
// and `(0, false)` on truncation (`UnexpectedEof`) or TLS error.
coro fn tls_recv(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    dst:        u8[:],
    timeout_ms: u32,
) -> i64, bool resume seagull::Event {
    var rf = tls_recv_record { c, s, dst, timeout_ms };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let n, st = result(rf);
    if n > 0 && st == wing_tls::TlsBackendStatus.Ok {
        return n, true;
    }
    if st == wing_tls::TlsBackendStatus.Closed {
        return 0, true;
    }
    return 0, false;
}

// Reads and decrypts exactly `dst.len` application bytes into `dst`.
coro fn tls_recv_exact(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    dst:        u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    var off: i64 = 0;
    while off < dst.len {
        var rf = tls_recv_record { c, s, dst[off..dst.len], timeout_ms };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let n, st = result(rf);
        if n <= 0 || st != wing_tls::TlsBackendStatus.Ok {
            return false;
        }
        off += n;
    }
    return true;
}

// Sends an RFC 8446 Section 6.1 encrypted `close_notify` alert and flushes it
// over `c`. Idempotent if already sent.
coro fn tls_close_notify(
    c:          seagull::Conn&<u32 in seagull::conns.items>,
    s:          TlsConn&,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    if s.ep.closed {
        return false;
    }
    if !s.close_notify_sent && wing_tls::tls_endpoint_is_established(s.ep) {
        let st = wing_tls::tls_endpoint_shutdown(s.ep);
        if st != wing_tls::TlsBackendStatus.Ok {
            return false;
        }
        s.close_notify_sent = true;
    }
    return tls_flush_wire(c, s, timeout_ms);
}
