// SPDX-License-Identifier: Apache-2.0
// QUIC transport bridge driving Lemon4ksan/goose-wing's Sans-I/O `wing_quic`
// endpoints over `seagull_udp`'s `io_uring` UDP sockets (`PBUF_RING` RECVMSG,
// `UDP_GRO` multi-segment demuxing, SENDMSG, ECN, and CID BPF steering).
namespace seagull_wing_quic;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.tls;
import wing_base.quic;

const DEFAULT_TX_TIMEOUT_MS: u32 = 2000;
const DEFAULT_MAX_TX_BURST:  u32 = 64;
const MAX_DGRAM_BUF_BYTES:   u32 = 2048;
const GSO_MAX_SEGMENTS:      u32 = 32;
const GSO_MAX_BATCH_BYTES:   i64 = 60000;
const GSO_PKT_HEADROOM:      i64 = 1500;

// ---- System QUIC-TLS & Native EVP Crypto Policy (Fail-Closed Default) ----

// Reports whether native EVP QUIC packet crypto (AES-GCM, AES-ECB, HKDF, RAND_bytes) is loaded.
fn quic_system_crypto_available() -> bool {
    return wing_tls::quic_crypto_native_available();
}

// Reports whether a native QUIC-TLS 1.3 backend (OpenSSL 3.5+, BoringSSL, AWS-LC) is loaded.
fn quic_system_tls_available() -> bool {
    return wing_tls::quic_tls_backend_available(wing_tls::TlsBackendKind.SystemOnly);
}

// Reports whether the loaded native crypto provider is operating in FIPS mode.
fn quic_fips_active() -> bool {
    return wing_tls::quic_crypto_fips_active();
}

// Enforces `SystemOnly` unless the caller explicitly opts into `PureGoose`.
// Because `wing_quic`'s raw defaults use `PureGoose` and `Auto` can silently fall back
// to software crypto, both are upgraded to `SystemOnly` when `allow_insecure_pure_goose` is false.
fn quic_harden_backend_kind(
    kind:                      wing_tls::TlsBackendKind,
    allow_insecure_pure_goose: bool = false,
) -> wing_tls::TlsBackendKind {
    if allow_insecure_pure_goose {
        return kind;
    }
    if kind == wing_tls::TlsBackendKind.PureGoose || kind == wing_tls::TlsBackendKind.Auto {
        return wing_tls::TlsBackendKind.SystemOnly;
    }
    return kind;
}

// Returns a fail-closed `QuicEndpointConfig` defaulting to `SystemOnly` (OpenSSL 3.5+ /
// BoringSSL / AWS-LC QUIC-TLS + EVP packet crypto, never silently falling back to `PureGoose`).
fn quic_endpoint_config() -> wing_quic::QuicEndpointConfig {
    return wing_quic::QuicEndpointConfig {
        tls_backend: wing_tls::TlsBackendKind.SystemOnly,
        ..
    };
}

// ---- Address Conversion Helpers (seagull::Addr <-> wing_quic) ----

// Converts `seagull::Addr` (V4/V6) into `wing_quic`'s 16-byte peer IP + port
// representation (IPv4 is stored as RFC 4291 IPv4-mapped IPv6 `::ffff:a.b.c.d`).
fn addr_to_ip16(addr: seagull::Addr, out_ip: u8[16]&) -> u16 {
    for i in 16 { out_ip[i] = 0; }
    return match addr {
        V4 v => {
            out_ip[10] = 0xFF;
            out_ip[11] = 0xFF;
            out_ip[12] = v.ip[0];
            out_ip[13] = v.ip[1];
            out_ip[14] = v.ip[2];
            out_ip[15] = v.ip[3];
            v.port
        },
        V6 v => {
            for i in 16 { out_ip[i] = v.ip[i]; }
            v.port
        },
    };
}

// Converts `wing_quic`'s 16-byte peer IP + port back into `seagull::Addr`.
// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) decode to `Addr.V4`.
fn ip16_to_addr(ip: const u8[16]&, port: u16) -> seagull::Addr {
    var is_v4_mapped = ip[10] == 0xFF && ip[11] == 0xFF;
    if is_v4_mapped {
        for i in 10 {
            if ip[i] != 0 {
                is_v4_mapped = false;
                break;
            }
        }
    }
    if is_v4_mapped {
        return seagull::Addr.V4 {
            ip:   [ip[12], ip[13], ip[14], ip[15]],
            port: port,
        };
    }
    var v6: u8[16] = [0; 16];
    for i in 16 { v6[i] = ip[i]; }
    return seagull::Addr.V6 { ip: v6, port: port };
}

// Constructs a `wing_quic::PathState` directly from a `seagull::Addr`.
fn addr_to_path_state(addr: seagull::Addr, validated: bool = false) -> wing_quic::PathState {
    var ip16: u8[16] = [0; 16];
    let port = addr_to_ip16(addr, ip16);
    return wing_quic::new_path_state(ip16, port, validated);
}

// Formats `seagull::Addr` into `wing_quic`'s ASCII peer IP (`u8[..64]`) + port
// for `quic_server_feed_datagram`, `quic_endpoint_feed_datagram`, and `quic_endpoint_dial`.
fn addr_to_wing_peer(addr: seagull::Addr, out_ip: u8[..64]&) -> u16, bool {
    out_ip.clear();
    var ip = url::IpAddr { .. };
    var port: u16 = 0;
    match addr {
        V4 v => {
            ip.family = url::IpFamily.V4;
            for i in 4 { ip.bytes[i] = v.ip[i]; }
            port = v.port;
        },
        V6 v => {
            ip.family = url::IpFamily.V6;
            for i in 16 { ip.bytes[i] = v.ip[i]; }
            port = v.port;
        },
    }
    let ok = url::format_ip_addr(ip, out_ip);
    return port, ok;
}

// Converts `seagull::Addr` (V4/V6) directly into `wing_quic::QuicWireAddr` (zero ASCII formatting).
fn addr_to_wire_addr(addr: seagull::Addr) -> wing_quic::QuicWireAddr, bool {
    match addr {
        V4 v => { return wing_quic::new_wire_addr(v.ip[..], v.port); },
        V6 v => { return wing_quic::new_wire_addr(v.ip[..], v.port); },
    }
    return wing_quic::QuicWireAddr { .. }, false;
}

// Converts `wing_quic::QuicWireAddr` directly back into `seagull::Addr` (zero ASCII parsing).
fn wire_addr_to_addr(w: const wing_quic::QuicWireAddr&) -> seagull::Addr, bool {
    guard w.port > 0 else { return seagull::addr_any_v4(0), false; }
    let v4, is_v4 = wing_quic::wire_addr_v4_bytes(w);
    if is_v4 {
        return seagull::Addr.V4 { ip: v4, port: w.port }, true;
    }
    guard w.len == 16 else { return seagull::addr_any_v4(0), false; }
    var v6: u8[16] = [0; 16];
    for i in 16 { v6[i] = w.bytes[i]; }
    return seagull::Addr.V6 { ip: v6, port: w.port }, true;
}

// Parses `wing_quic`'s ASCII `peer_ip` + `port` into `seagull::Addr`.
fn wing_peer_to_addr(peer_ip: const u8[:], port: u16) -> seagull::Addr, bool {
    let ip, ok = url::parse_ip_addr(peer_ip);
    guard ok && ip.family != url::IpFamily.Unknown else {
        return seagull::addr_any_v4(0), false;
    }
    if ip.family == url::IpFamily.V4 {
        return seagull::Addr.V4 {
            ip:   [ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3]],
            port: port,
        }, true;
    }
    var v6: u8[16] = [0; 16];
    for i in 16 { v6[i] = ip.bytes[i]; }
    return seagull::Addr.V6 { ip: v6, port: port }, true;
}

fn zero_dgram_meta() -> seagull::DgramMeta {
    return seagull::DgramMeta {
        peer:           seagull::addr_any_v4(0),
        local_ip:       seagull::OptIp.None,
        ecn:            0,
        gro_size:       0,
        payload_offset: 0,
        payload_len:    0,
    };
}

inline fn safe_now_ns(now_ns: u64) -> u64 {
    if now_ns > 0 { return now_ns; }
    let t = seagull::now_ns();
    return if t > 0 { t } else { 1 };
}

// Fast binary equality check for coalescing consecutive QUIC packets to the same peer.
inline fn wire_addr_eq(
    a: const wing_quic::QuicWireAddr&,
    b: const wing_quic::QuicWireAddr&,
) -> bool {
    if a.port != b.port || a.len != b.len {
        return false;
    }
    for i in a.len {
        if a.bytes[i] != b.bytes[i] {
            return false;
        }
    }
    return true;
}

// Non-yielding helper: moves `len` bytes from `src_off` to offset 0 inside `tx_slice(tx_id)`.
fn tx_memmove_front(tx_id: u16, src_off: i64, len: i64) {
    if src_off <= 0 || len <= 0 {
        return;
    }
    let buf = seagull::tx_slice(tx_id);
    if src_off + len > buf.len {
        return;
    }
    for i in len {
        buf[i] = buf[src_off + i];
    }
}

// Allocates a large (64 KiB) TX slab for UDP GSO coalescing when enabled & available,
// falling back cleanly to a small TX slab.
fn alloc_quic_tx_slab(ring: u64, want_gso: bool) -> i32 {
    if want_gso {
        let large_id = seagull::tx_alloc(ring, true);
        if large_id >= 0 {
            return large_id;
        }
    }
    return seagull::tx_alloc(ring, false);
}

// ---- QUIC-Ready UDP Socket Helpers ----

// Binds a non-blocking QUIC-ready UDP socket (PKTINFO, ECN, PMTUDISC_PROBE, UDP_GRO).
fn bind_quic_socket(addr: seagull::Addr, reuseport: bool = true) -> i32 {
    return seagull_udp::udp_bind(addr, reuseport, true);
}

// Attaches the QUIC short-header Connection-ID `SO_ATTACH_REUSEPORT_CBPF` shard filter.
fn attach_cid_filter(fd: i32, shard_count: u32, cid_byte_offset: u32 = 1) -> i32 {
    return seagull_udp::udp_attach_cid_filter(fd, shard_count, cid_byte_offset);
}

// ---- Multi-Client QUIC Server Socket (`wing_quic::QuicServerEndpoint` + `seagull_udp`) ----

struct QuicServerSocket {
    fd:           i32                           = -1,
    fixed:        bool                          = false,
    local_port:   u16                           = 0,
    gso_disabled: bool                          = false,
    ep:           wing_quic::QuicServerEndpoint = wing_quic::QuicServerEndpoint { .. },
    rx_meta:      seagull::DgramMeta            = zero_dgram_meta(),
}

fn server_open(
    addr:                      seagull::Addr,
    alpn_wire:                 const u8[:],
    reuseport:                 bool                     = true,
    max_conns:                 i32                      = 256,
    idle_timeout_ms:           u64                      = 30000,
    enable_retry:              bool                     = false,
    tls_backend:               wing_tls::TlsBackendKind = wing_tls::TlsBackendKind.SystemOnly,
    allow_insecure_pure_goose: bool                     = false,
) -> QuicServerSocket, bool {
    let eff_backend = quic_harden_backend_kind(tls_backend, allow_insecure_pure_goose);
    let fd = bind_quic_socket(addr, reuseport);
    guard fd >= 0 else { return QuicServerSocket { .. }, false; }
    let port_i = seagull::sock_local_port(fd);
    if port_i <= 0 {
        seagull::close_sync(fd);
        return QuicServerSocket { .. }, false;
    }
    let ep = wing_quic::quic_server_open(alpn_wire, max_conns, idle_timeout_ms, enable_retry, eff_backend);
    if ep.slot_idx < 0 || ep.generation == 0 {
        seagull::close_sync(fd);
        return QuicServerSocket { .. }, false;
    }
    return QuicServerSocket {
        fd:         fd,
        fixed:      false,
        local_port: port_i as u16,
        ep:         ep,
        rx_meta:    zero_dgram_meta(),
    }, true;
}

fn server_attach_cid_filter(srv: const QuicServerSocket&, shard_count: u32, cid_byte_offset: u32 = 1) -> i32 {
    return attach_cid_filter(srv.fd, shard_count, cid_byte_offset);
}

fn server_close(srv: QuicServerSocket&) {
    if srv.ep.slot_idx >= 0 {
        wing_quic::quic_server_close(srv.ep);
    }
    if srv.fd >= 0 {
        seagull::close_sync(srv.fd);
        srv.fd = -1;
    }
    srv.local_port = 0;
}

// Feeds all `UDP_GRO` segments from a received `PBUF_RING` buffer into `srv.ep`
// using binary `QuicWireAddr` + zero-copy `dgram_segment_slice` and recycles `rx_id`.
fn server_feed_rx(
    srv:    QuicServerSocket&,
    rx_id:  u16,
    meta:   const seagull::DgramMeta&,
    now_ns: u64,
) -> u32 {
    defer seagull::rx_recycle(seagull::reactor.ring, rx_id);

    let peer, ok_peer = addr_to_wire_addr(meta.peer);
    guard ok_peer else { return 0; }

    let ts = safe_now_ns(now_ns);
    let nseg = seagull_udp::dgram_gro_count(meta);
    var fed: u32 = 0;

    for s in nseg {
        let seg = seagull_udp::dgram_segment_slice(rx_id, meta, s);
        if seg.len == 0 || seg.len > MAX_DGRAM_BUF_BYTES {
            continue;
        }
        let _ = wing_quic::quic_server_feed_datagram_addr(srv.ep, seg, peer, ts);
        fed += 1;
    }
    return fed;
}

// Non-yielding helper: seals one outbound QUIC packet directly into `tx_slice(tx_id)[off..]`.
fn poll_server_tx_at(
    ep:       wing_quic::QuicServerEndpoint&,
    ts:       u64,
    tx_id:    u16,
    off:      i64,
    out_peer: wing_quic::QuicWireAddr&,
) -> i64 {
    let dst = seagull::tx_slice(tx_id);
    if off < 0 || off >= dst.len {
        return 0;
    }
    var pkt_len: i64 = 0;
    guard wing_quic::quic_server_poll_transmit_addr_into(ep, ts, dst[off..], pkt_len, out_peer) else {
        return 0;
    }
    return pkt_len;
}

// Receives one UDP datagram (or `UDP_GRO` batch) via `seagull_udp::recv_dgram`
// and feeds every segment into `srv.ep`. Returns segments fed (>= 0), or -1 on recv error/timeout.
coro fn server_recv_once(
    srv:        QuicServerSocket&,
    timeout_ms: u32,
    now_ns:     u64,
) -> i32 resume seagull::Event {
    srv.rx_meta = zero_dgram_meta();
    var rf = seagull_udp::recv_dgram { srv.fd, srv.fixed, timeout_ms, srv.rx_meta };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let rx_id, ok = result(rf);
    if !ok {
        return -1;
    }
    let fed = server_feed_rx(srv, rx_id, srv.rx_meta, now_ns);
    return fed as i32;
}

// Polls ready outbound encrypted datagrams from `srv.ep` DIRECTLY into a registered
// TX slab (`tx_slice`, zero copy, binary `QuicWireAddr`), automatically coalescing
// consecutive same-peer packets into Linux `UDP_SEGMENT` GSO bursts (up to 32 packets
// per `io_uring` `SENDMSG` SQE), with automatic single-packet fallback if the kernel/NIC
// rejects `UDP_SEGMENT`.
coro fn server_flush_tx(
    srv:        QuicServerSocket&,
    now_ns:     u64,
    max_pkts:   u32 = DEFAULT_MAX_TX_BURST,
    timeout_ms: u32 = DEFAULT_TX_TIMEOUT_MS,
) -> u32 resume seagull::Event {
    let ring = seagull::reactor.ring;
    let raw_tx = alloc_quic_tx_slab(ring, !srv.gso_disabled && max_pkts > 1);
    if raw_tx < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0;
    }
    let tx_id = raw_tx as u16;
    let cap_i64 = seagull::tx_capacity(ring, tx_id) as i64;
    let max_batch_bytes = if cap_i64 < GSO_MAX_BATCH_BYTES { cap_i64 } else { GSO_MAX_BATCH_BYTES };
    let ts = safe_now_ns(now_ns);

    var batch_peer = wing_quic::QuicWireAddr { .. };
    var next_peer  = wing_quic::QuicWireAddr { .. };
    var carry_peer = wing_quic::QuicWireAddr { .. };
    var have_carry = false;
    var carry_off: i64 = 0;
    var carry_len: i64 = 0;
    var sent_cnt:  u32 = 0;
    var polled:    u32 = 0;

    while polled < max_pkts || have_carry {
        var batch_off:  i64 = 0;
        var seg_size:   i64 = 0;
        var batch_segs: u32 = 0;

        if have_carry {
            batch_peer = carry_peer;
            batch_off = carry_len;
            seg_size = carry_len;
            batch_segs = 1;
            have_carry = false;
            carry_off = 0;
            carry_len = 0;
        } else {
            let n0 = poll_server_tx_at(srv.ep, ts, tx_id, 0, batch_peer);
            if n0 <= 0 {
                break;
            }
            polled += 1;
            batch_off = n0;
            seg_size = n0;
            batch_segs = 1;
        }

        // Coalesce subsequent same-peer packets straight behind packet 0 for UDP_SEGMENT GSO.
        if !srv.gso_disabled && seg_size > 0 && seg_size <= GSO_PKT_HEADROOM {
            while polled < max_pkts && batch_segs < GSO_MAX_SEGMENTS &&
                  batch_off + GSO_PKT_HEADROOM <= max_batch_bytes {
                let n = poll_server_tx_at(srv.ep, ts, tx_id, batch_off, next_peer);
                if n <= 0 {
                    break;
                }
                polled += 1;
                if wire_addr_eq(next_peer, batch_peer) && n == seg_size {
                    batch_off += n;
                    batch_segs += 1;
                    continue;
                }
                if wire_addr_eq(next_peer, batch_peer) && n < seg_size {
                    // Valid trailing final GSO segment (must be <= gso_size).
                    batch_off += n;
                    batch_segs += 1;
                    break;
                }
                // Different peer or larger packet: keep safely parked at carry_off until batch sends.
                have_carry = true;
                carry_off = batch_off;
                carry_len = n;
                carry_peer = next_peer;
                break;
            }
        }

        let dst, ok_dst = wire_addr_to_addr(batch_peer);
        if ok_dst {
            let gso_stride: u16 = if batch_segs > 1 { seg_size as u16 } else { 0 };
            let ok_send = seagull_udp::send_dgram(
                srv.fd, srv.fixed, tx_id, batch_off as u32, dst, seagull::OptIp.None, 0, gso_stride, 0, timeout_ms,
            );
            if ok_send {
                sent_cnt += batch_segs;
            } else if gso_stride > 0 {
                // Fallback if interface/kernel rejects UDP_SEGMENT: replay segments individually.
                srv.gso_disabled = true;
                var seg_off: i64 = 0;
                while seg_off < batch_off {
                    let rem = batch_off - seg_off;
                    let slen = if rem < seg_size { rem } else { seg_size };
                    if seg_off > 0 {
                        tx_memmove_front(tx_id, seg_off, slen);
                    }
                    if seagull_udp::send_dgram(
                        srv.fd, srv.fixed, tx_id, slen as u32, dst, seagull::OptIp.None, 0, 0, 0, timeout_ms,
                    ) {
                        sent_cnt += 1;
                    }
                    seg_off += slen;
                }
            }
        }

        if have_carry {
            tx_memmove_front(tx_id, carry_off, carry_len);
        }
    }

    seagull::tx_free(ring, tx_id);
    return sent_cnt;
}

fn server_poll_event(srv: QuicServerSocket&, out_ev: wing_quic::QuicServerEvent&) -> bool {
    return wing_quic::quic_server_poll_event(srv.ep, out_ev);
}

fn server_set_credentials_pem(
    srv:      QuicServerSocket&,
    conn_id:  u64,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    return wing_quic::quic_server_set_credentials_pem(srv.ep, conn_id, cert_pem, key_pem);
}

fn server_stream_read(
    srv:       QuicServerSocket&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[>..]&,
    out_fin:   bool&,
) -> i64 {
    return wing_quic::quic_server_stream_read(srv.ep, conn_id, stream_id, out, out_fin);
}

fn server_stream_read_into(
    srv:       QuicServerSocket&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[:],
    out_fin:   bool&,
) -> i64 {
    return wing_quic::quic_server_stream_read_into(srv.ep, conn_id, stream_id, out, out_fin);
}

fn server_stream_write(
    srv:       QuicServerSocket&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool {
    return wing_quic::quic_server_stream_write(srv.ep, conn_id, stream_id, data, fin);
}

fn server_close_conn(srv: QuicServerSocket&, conn_id: u64, app_error: u64, reason: const u8[:]) {
    wing_quic::quic_server_close_conn(srv.ep, conn_id, app_error, reason);
}

fn server_next_timeout_ns(srv: const QuicServerSocket&) -> u64 {
    return wing_quic::quic_server_next_timeout_ns(srv.ep);
}

fn server_on_timeout(srv: QuicServerSocket&, now_ns: u64) {
    wing_quic::quic_server_on_timeout(srv.ep, safe_now_ns(now_ns));
}

// ---- Bidirectional QUIC Endpoint Socket (`wing_quic::QuicEndpoint` + `seagull_udp`) ----

struct QuicEndpointSocket {
    fd:           i32                     = -1,
    fixed:        bool                    = false,
    local_port:   u16                     = 0,
    gso_disabled: bool                    = false,
    ep:           wing_quic::QuicEndpoint = wing_quic::QuicEndpoint { .. },
    rx_meta:      seagull::DgramMeta      = zero_dgram_meta(),
}

fn endpoint_open(
    addr:                      seagull::Addr,
    cfg:                       const wing_quic::QuicEndpointConfig&,
    reuseport:                 bool = false,
    allow_insecure_pure_goose: bool = false,
) -> QuicEndpointSocket, bool {
    var eff_cfg = copy(cfg);
    eff_cfg.tls_backend = quic_harden_backend_kind(cfg.tls_backend, allow_insecure_pure_goose);
    let fd = bind_quic_socket(addr, reuseport);
    guard fd >= 0 else { return QuicEndpointSocket { .. }, false; }
    let port_i = seagull::sock_local_port(fd);
    if port_i <= 0 {
        seagull::close_sync(fd);
        return QuicEndpointSocket { .. }, false;
    }
    let ep, ok_ep = wing_quic::quic_endpoint_open(eff_cfg);
    if !ok_ep {
        seagull::close_sync(fd);
        return QuicEndpointSocket { .. }, false;
    }
    return QuicEndpointSocket {
        fd:         fd,
        fixed:      false,
        local_port: port_i as u16,
        ep:         ep,
        rx_meta:    zero_dgram_meta(),
    }, true;
}

fn endpoint_attach_cid_filter(sock: const QuicEndpointSocket&, shard_count: u32, cid_byte_offset: u32 = 1) -> i32 {
    return attach_cid_filter(sock.fd, shard_count, cid_byte_offset);
}

fn endpoint_close(sock: QuicEndpointSocket&) {
    if sock.ep.slot_idx >= 0 {
        wing_quic::quic_endpoint_close(sock.ep);
    }
    if sock.fd >= 0 {
        seagull::close_sync(sock.fd);
        sock.fd = -1;
    }
    sock.local_port = 0;
}

// Initiates an outbound client QUIC connection to `peer` on `sock` using binary `QuicWireAddr`.
fn endpoint_dial(
    sock:      QuicEndpointSocket&,
    peer:      seagull::Addr,
    alpn_wire: const u8[:],
    tls_cfg:   const wing_tls::ClientHandshakeConfig&,
    now_ns:    u64,
) -> u64, bool {
    let wpeer, ok_peer = addr_to_wire_addr(peer);
    guard ok_peer else { return 0, false; }
    return wing_quic::quic_endpoint_dial_addr(
        sock.ep, wpeer, alpn_wire, tls_cfg, safe_now_ns(now_ns),
    );
}

// Feeds all `UDP_GRO` segments from a received `PBUF_RING` buffer into `sock.ep`
// using binary `QuicWireAddr` + zero-copy `dgram_segment_slice` and recycles `rx_id`.
fn endpoint_feed_rx(
    sock:   QuicEndpointSocket&,
    rx_id:  u16,
    meta:   const seagull::DgramMeta&,
    now_ns: u64,
) -> u32 {
    defer seagull::rx_recycle(seagull::reactor.ring, rx_id);

    let peer, ok_peer = addr_to_wire_addr(meta.peer);
    guard ok_peer else { return 0; }

    let ts = safe_now_ns(now_ns);
    let nseg = seagull_udp::dgram_gro_count(meta);
    var fed: u32 = 0;

    for s in nseg {
        let seg = seagull_udp::dgram_segment_slice(rx_id, meta, s);
        if seg.len == 0 || seg.len > MAX_DGRAM_BUF_BYTES {
            continue;
        }
        let _ = wing_quic::quic_endpoint_feed_datagram_addr(sock.ep, seg, peer, ts);
        fed += 1;
    }
    return fed;
}

// Non-yielding helper: seals one outbound QUIC packet directly into `tx_slice(tx_id)[off..]`.
fn poll_endpoint_tx_at(
    ep:       wing_quic::QuicEndpoint&,
    ts:       u64,
    tx_id:    u16,
    off:      i64,
    out_peer: wing_quic::QuicWireAddr&,
) -> i64 {
    let dst = seagull::tx_slice(tx_id);
    if off < 0 || off >= dst.len {
        return 0;
    }
    var pkt_len: i64 = 0;
    guard wing_quic::quic_endpoint_poll_transmit_addr_into(ep, ts, dst[off..], pkt_len, out_peer) else {
        return 0;
    }
    return pkt_len;
}

// Receives one UDP datagram (or `UDP_GRO` batch) via `seagull_udp::recv_dgram`
// and feeds every segment into `sock.ep`. Returns segments fed (>= 0), or -1 on recv error/timeout.
coro fn endpoint_recv_once(
    sock:       QuicEndpointSocket&,
    timeout_ms: u32,
    now_ns:     u64,
) -> i32 resume seagull::Event {
    sock.rx_meta = zero_dgram_meta();
    var rf = seagull_udp::recv_dgram { sock.fd, sock.fixed, timeout_ms, sock.rx_meta };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let rx_id, ok = result(rf);
    if !ok {
        return -1;
    }
    let fed = endpoint_feed_rx(sock, rx_id, sock.rx_meta, now_ns);
    return fed as i32;
}

// Polls ready outbound encrypted datagrams from `sock.ep` DIRECTLY into a registered
// TX slab (`tx_slice`, zero copy, binary `QuicWireAddr`), automatically coalescing
// consecutive same-peer packets into Linux `UDP_SEGMENT` GSO bursts (up to 32 packets
// per `io_uring` `SENDMSG` SQE), with automatic single-packet fallback if the kernel/NIC
// rejects `UDP_SEGMENT`.
coro fn endpoint_flush_tx(
    sock:       QuicEndpointSocket&,
    now_ns:     u64,
    max_pkts:   u32 = DEFAULT_MAX_TX_BURST,
    timeout_ms: u32 = DEFAULT_TX_TIMEOUT_MS,
) -> u32 resume seagull::Event {
    let ring = seagull::reactor.ring;
    let raw_tx = alloc_quic_tx_slab(ring, !sock.gso_disabled && max_pkts > 1);
    if raw_tx < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0;
    }
    let tx_id = raw_tx as u16;
    let cap_i64 = seagull::tx_capacity(ring, tx_id) as i64;
    let max_batch_bytes = if cap_i64 < GSO_MAX_BATCH_BYTES { cap_i64 } else { GSO_MAX_BATCH_BYTES };
    let ts = safe_now_ns(now_ns);

    var batch_peer = wing_quic::QuicWireAddr { .. };
    var next_peer  = wing_quic::QuicWireAddr { .. };
    var carry_peer = wing_quic::QuicWireAddr { .. };
    var have_carry = false;
    var carry_off: i64 = 0;
    var carry_len: i64 = 0;
    var sent_cnt:  u32 = 0;
    var polled:    u32 = 0;

    while polled < max_pkts || have_carry {
        var batch_off:  i64 = 0;
        var seg_size:   i64 = 0;
        var batch_segs: u32 = 0;

        if have_carry {
            batch_peer = carry_peer;
            batch_off = carry_len;
            seg_size = carry_len;
            batch_segs = 1;
            have_carry = false;
            carry_off = 0;
            carry_len = 0;
        } else {
            let n0 = poll_endpoint_tx_at(sock.ep, ts, tx_id, 0, batch_peer);
            if n0 <= 0 {
                break;
            }
            polled += 1;
            batch_off = n0;
            seg_size = n0;
            batch_segs = 1;
        }

        if !sock.gso_disabled && seg_size > 0 && seg_size <= GSO_PKT_HEADROOM {
            while polled < max_pkts && batch_segs < GSO_MAX_SEGMENTS &&
                  batch_off + GSO_PKT_HEADROOM <= max_batch_bytes {
                let n = poll_endpoint_tx_at(sock.ep, ts, tx_id, batch_off, next_peer);
                if n <= 0 {
                    break;
                }
                polled += 1;
                if wire_addr_eq(next_peer, batch_peer) && n == seg_size {
                    batch_off += n;
                    batch_segs += 1;
                    continue;
                }
                if wire_addr_eq(next_peer, batch_peer) && n < seg_size {
                    batch_off += n;
                    batch_segs += 1;
                    break;
                }
                have_carry = true;
                carry_off = batch_off;
                carry_len = n;
                carry_peer = next_peer;
                break;
            }
        }

        let dst, ok_dst = wire_addr_to_addr(batch_peer);
        if ok_dst {
            let gso_stride: u16 = if batch_segs > 1 { seg_size as u16 } else { 0 };
            let ok_send = seagull_udp::send_dgram(
                sock.fd, sock.fixed, tx_id, batch_off as u32, dst, seagull::OptIp.None, 0, gso_stride, 0, timeout_ms,
            );
            if ok_send {
                sent_cnt += batch_segs;
            } else if gso_stride > 0 {
                sock.gso_disabled = true;
                var seg_off: i64 = 0;
                while seg_off < batch_off {
                    let rem = batch_off - seg_off;
                    let slen = if rem < seg_size { rem } else { seg_size };
                    if seg_off > 0 {
                        tx_memmove_front(tx_id, seg_off, slen);
                    }
                    if seagull_udp::send_dgram(
                        sock.fd, sock.fixed, tx_id, slen as u32, dst, seagull::OptIp.None, 0, 0, 0, timeout_ms,
                    ) {
                        sent_cnt += 1;
                    }
                    seg_off += slen;
                }
            }
        }

        if have_carry {
            tx_memmove_front(tx_id, carry_off, carry_len);
        }
    }

    seagull::tx_free(ring, tx_id);
    return sent_cnt;
}

fn endpoint_poll_event(sock: QuicEndpointSocket&, out_ev: wing_quic::QuicEndpointEvent&) -> bool {
    return wing_quic::quic_endpoint_poll_event(sock.ep, out_ev);
}

fn endpoint_set_credentials_pem(
    sock:     QuicEndpointSocket&,
    conn_id:  u64,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    return wing_quic::quic_endpoint_set_credentials_pem(sock.ep, conn_id, cert_pem, key_pem);
}

fn endpoint_open_bidi_stream(sock: QuicEndpointSocket&, conn_id: u64) -> u64, bool {
    return wing_quic::quic_endpoint_open_bidi_stream(sock.ep, conn_id);
}

fn endpoint_open_uni_stream(sock: QuicEndpointSocket&, conn_id: u64) -> u64, bool {
    return wing_quic::quic_endpoint_open_uni_stream(sock.ep, conn_id);
}

fn endpoint_stream_read(
    sock:      QuicEndpointSocket&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[>..]&,
    out_fin:   bool&,
) -> i64 {
    return wing_quic::quic_endpoint_stream_read(sock.ep, conn_id, stream_id, out, out_fin);
}

fn endpoint_stream_read_into(
    sock:      QuicEndpointSocket&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[:],
    out_fin:   bool&,
) -> i64 {
    return wing_quic::quic_endpoint_stream_read_into(sock.ep, conn_id, stream_id, out, out_fin);
}

fn endpoint_stream_write(
    sock:      QuicEndpointSocket&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool {
    return wing_quic::quic_endpoint_stream_write(sock.ep, conn_id, stream_id, data, fin);
}

fn endpoint_close_conn(sock: QuicEndpointSocket&, conn_id: u64, app_error: u64, reason: const u8[:]) {
    wing_quic::quic_endpoint_close_conn(sock.ep, conn_id, app_error, reason);
}

fn endpoint_next_timeout_ns(sock: const QuicEndpointSocket&) -> u64 {
    return wing_quic::quic_endpoint_next_timeout_ns(sock.ep);
}

fn endpoint_on_timeout(sock: QuicEndpointSocket&, now_ns: u64) {
    wing_quic::quic_endpoint_on_timeout(sock.ep, safe_now_ns(now_ns));
}
