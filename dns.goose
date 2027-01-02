// Non-blocking DNS-over-UDP client/responder integration over seagull_udp (io_uring)
// and goose-wing's zero-allocation RFC 1035/6891/9460 DNS wire codec (`wing_base.dns`).
namespace seagull_wing_dns;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.dns;

// Maximum DNS UDP payload accepted into the stack receive scratch buffer
// (comfortably exceeds RFC 9715's 1232-byte EDNS0 UDP payload size).
const DNS_UDP_RX_BUF_CAP: u32 = 2048;

// Upper bound on stray / mismatched-tx_id datagrams skipped per query attempt.
const DNS_MAX_STRAY_DGRAMS: u32 = 16;

// Internal helper: construct an empty DgramMeta value.
fn empty_dgram_meta() -> seagull::DgramMeta {
    return seagull::DgramMeta {
        peer:           seagull::addr_any_v4(0),
        local_ip:       seagull::OptIp.None,
        ecn:            0,
        gro_size:       0,
        payload_offset: 0,
        payload_len:    0,
    };
}

// Extracts the primary question (QNAME, QTYPE) and transaction ID from a standard
// RFC 1035 DNS query packet (QR=0, OPCODE=0, QDCOUNT=1, QCLASS=IN).
fn dns_extract_question(
    query:     const u8[:],
    out_qname: u8[..255]&,
    out_qtype: u16&,
    out_tx_id: u16&,
) -> bool {
    guard query.len >= wing_rfc::DNS_HEADER_LEN else { return false; }
    let flags: u16 = ((query[2] as u16) << 8) | query[3];
    // QR must be 0 (query) and OPCODE must be 0 (standard query).
    guard ((flags >> 15) & 1) == 0 && ((flags >> 11) & 0x0F) == 0 else { return false; }
    let qd_count: u16 = ((query[4] as u16) << 8) | query[5];
    guard qd_count == 1 else { return false; }

    var off: i64 = wing_rfc::DNS_HEADER_LEN;
    var qname: u8[..255] = [];
    guard wing_dns::decode_name(query, off, qname) else { return false; }
    guard off + 4 <= query.len else { return false; }

    let qtype: u16 = ((query[off] as u16) << 8) | query[off + 1];
    let qclass: u16 = ((query[off + 2] as u16) << 8) | query[off + 3];
    guard qclass == wing_rfc::DNS_QCLASS_IN else { return false; }

    out_qname.clear();
    guard out_qname.try_append(qname[..]) else { return false; }
    out_qtype = qtype;
    out_tx_id = ((query[0] as u16) << 8) | query[1];
    return true;
}

// Internal helper: writes the 12-byte DNS response header, echoed Question section,
// and 12-byte Answer RR prefix (0xC0 0x0C name pointer, TYPE, CLASS=IN, TTL, RDLENGTH).
fn dns_build_reply_prefix(
    query:          const u8[:],
    expected_qtype: u16,
    rtype:          u16,
    ttl:            u32,
    rdlength:       u16,
    out:            u8[..512]&,
) -> bool {
    out.clear();
    guard query.len >= wing_rfc::DNS_HEADER_LEN else { return false; }
    let flags: u16 = ((query[2] as u16) << 8) | query[3];
    guard ((flags >> 15) & 1) == 0 && ((flags >> 11) & 0x0F) == 0 else { return false; }
    let qd_count: u16 = ((query[4] as u16) << 8) | query[5];
    guard qd_count == 1 else { return false; }

    var off: i64 = wing_rfc::DNS_HEADER_LEN;
    var qname: u8[..255] = [];
    guard wing_dns::decode_name(query, off, qname) else { return false; }
    guard off + 4 <= query.len else { return false; }

    let qtype: u16 = ((query[off] as u16) << 8) | query[off + 1];
    let qclass: u16 = ((query[off + 2] as u16) << 8) | query[off + 3];
    guard qclass == wing_rfc::DNS_QCLASS_IN && qtype == expected_qtype else { return false; }
    let q_end = off + 4;

    var committed = false;
    defer if !committed { out.clear(); };

    // Response flags: QR=1 (0x8000), RA=1 (0x0080), preserve RD (0x0100), NOERROR (0).
    let resp_flags: u16 = 0x8080 | (flags & wing_rfc::DNS_FLAG_RD);
    let hdr: const u8[12] = [
        query[0], query[1],
        (resp_flags >> 8) as u8, (resp_flags & 0xFF) as u8,
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x01, // ANCOUNT = 1
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ];
    guard out.try_append(hdr[..]) else { return false; }
    guard out.try_append(query[wing_rfc::DNS_HEADER_LEN..q_end]) else { return false; }

    let rr_hdr: const u8[12] = [
        0xC0, 0x0C, // Compression pointer to QNAME at offset 12
        (rtype >> 8) as u8, (rtype & 0xFF) as u8,
        (wing_rfc::DNS_QCLASS_IN >> 8) as u8, (wing_rfc::DNS_QCLASS_IN & 0xFF) as u8,
        (ttl >> 24) as u8, (ttl >> 16) as u8, (ttl >> 8) as u8, (ttl & 0xFF) as u8,
        (rdlength >> 8) as u8, (rdlength & 0xFF) as u8,
    ];
    guard out.try_append(rr_hdr[..]) else { return false; }

    committed = true;
    return true;
}

// Builds a single-answer RFC 1035 A record DNS reply matching `query`.
// Leaves `out` empty on failure.
fn dns_build_reply_a(query: const u8[:], ip4: const u8[4], ttl: u32, out: u8[..512]&) -> bool {
    guard dns_build_reply_prefix(
        query, wing_rfc::DNS_QTYPE_A, wing_rfc::DNS_QTYPE_A, ttl, 4, out,
    ) else {
        return false;
    }
    if !out.try_append(ip4[..]) {
        out.clear();
        return false;
    }
    return true;
}

// Builds a single-answer RFC 3596 AAAA record DNS reply matching `query`.
// Leaves `out` empty on failure.
fn dns_build_reply_aaaa(query: const u8[:], ip6: const u8[16], ttl: u32, out: u8[..512]&) -> bool {
    guard dns_build_reply_prefix(
        query, wing_rfc::DNS_QTYPE_AAAA, wing_rfc::DNS_QTYPE_AAAA, ttl, 16, out,
    ) else {
        return false;
    }
    if !out.try_append(ip6[..]) {
        out.clear();
        return false;
    }
    return true;
}

// Builds a single-answer RFC 1035 TXT record DNS reply matching `query`.
// Splits `txt` into <= 255-byte <character-string> chunks per RFC 1035 Section 3.3.14.
// Leaves `out` empty on failure.
fn dns_build_reply_txt(query: const u8[:], txt: const u8[:], ttl: u32, out: u8[..512]&) -> bool {
    let rdata_len: i64 = if txt.len == 0 {
        1
    } else {
        txt.len + ((txt.len + 254) / 255)
    };
    guard rdata_len >= 1 && rdata_len <= 512 else {
        out.clear();
        return false;
    }
    guard dns_build_reply_prefix(
        query, wing_dns::DNS_QTYPE_TXT, wing_dns::DNS_QTYPE_TXT, ttl, rdata_len as u16, out,
    ) else {
        return false;
    }

    var committed = false;
    defer if !committed { out.clear(); };

    if txt.len == 0 {
        guard out.try_push(0 as u8) else { return false; }
    } else {
        var pos: i64 = 0;
        while pos < txt.len {
            let rem = txt.len - pos;
            let chunk: i64 = if rem > 255 { 255 } else { rem };
            guard out.try_push(chunk as u8) else { return false; }
            guard out.try_append(txt[pos..(pos + chunk)]) else { return false; }
            pos += chunk;
        }
    }

    committed = true;
    return true;
}

// Extracts the first A record from `resp` as a `seagull::Addr.V4` with `port`.
fn dns_first_ipv4(resp: const wing_dns::Response&, port: u16) -> seagull::Addr, bool {
    if resp.a_records.len == 0 {
        return seagull::addr_any_v4(0), false;
    }
    let ip = resp.a_records[0];
    return seagull::addr_v4(
        ((ip >> 24) & 0xFF) as u8,
        ((ip >> 16) & 0xFF) as u8,
        ((ip >> 8) & 0xFF) as u8,
        (ip & 0xFF) as u8,
        port,
    ), true;
}

// Extracts the first AAAA record from `resp` as a `seagull::Addr.V6` with `port`.
fn dns_first_ipv6(resp: const wing_dns::Response&, port: u16) -> seagull::Addr, bool {
    if resp.aaaa_records.len == 0 {
        return seagull::addr_any_v6(0), false;
    }
    var ip6: u8[16] = [0; 16];
    let src = resp.aaaa_records[0];
    for i in 16 {
        ip6[i] = src[i];
    }
    return seagull::Addr.V6 { ip: ip6, port: port }, true;
}

// Internal helper: reads raw datagram payload from PBUF_RING, recycles `rx_id`,
// checks `tx_id`, and parses via `wing_dns::parse_response_into`.
// Returns:
//   0 = stray/mismatched tx_id (caller may keep listening)
//   1 = valid matching response parsed into `out_resp`
//  -1 = malformed response for matching tx_id (or read error)
fn dns_consume_rx_dgram(
    rx_id:    u16,
    meta:     const seagull::DgramMeta&,
    tx_id:    u16,
    out_resp: wing_dns::Response&,
) -> i32 {
    let plen = meta.payload_len;
    if plen < wing_rfc::DNS_HEADER_LEN as u32 || plen > DNS_UDP_RX_BUF_CAP {
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return 0;
    }

    let wire = seagull_udp::dgram_payload_slice(rx_id, meta);
    if wire.len != plen {
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return -1;
    }

    let rx_tx_id: u16 = ((wire[0] as u16) << 8) | wire[1];
    if rx_tx_id != tx_id {
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return 0;
    }

    let parsed = wing_dns::parse_response_into(wire, out_resp);
    seagull::rx_recycle(seagull::reactor.ring, rx_id);
    seagull::shard_metrics.rx_recycled += 1;
    if !parsed {
        return -1;
    }
    if !out_resp.is_response || out_resp.tx_id != tx_id {
        return -1;
    }
    return 1;
}

// Non-yielding zero-copy helper: encodes EDNS0 (or plain fallback) DNS query
// directly into Goose-owned `tx_slice(slab_tx_id)` via `wing_dns::build_query*_into`.
fn dns_stage_query_tx(
    slab_tx_id: u16,
    name:       const u8[:],
    qtype:      u16,
    tx_id:      u16,
) -> u32, bool {
    let dst = seagull::tx_slice(slab_tx_id);
    let n_edns, ok_edns = wing_dns::build_query_edns_into(
        name,
        qtype,
        tx_id,
        wing_dns::Edns0Options { .. },
        dst,
    );
    if ok_edns && n_edns > 0 {
        return n_edns as u32, true;
    }
    let n_plain, ok_plain = wing_dns::build_query_into(name, qtype, tx_id, dst);
    if ok_plain && n_plain > 0 {
        return n_plain as u32, true;
    }
    return 0, false;
}

// Shard-local RX metadata written by `recv_dgram` and consumed immediately on resume.
var dns_rx_meta: seagull::DgramMeta = empty_dgram_meta();

// Performs a non-blocking RFC 1035/6891 DNS-over-UDP query over `seagull_udp`.
// Encodes the EDNS0 wire query ONCE directly into a registered TX slab (`tx_slice`)
// via `build_query_edns_into`, transmits via `send_dgram`, waits via `recv_dgram`,
// verifies `tx_id`, parses zero-copy into `out_resp`, recycles `rx_id`, and retries
// on `TimedOut` up to `retries` times.
coro fn dns_query_udp(
    fd:         i32,
    fixed:      bool,
    server:     seagull::Addr,
    name:       const u8[:],
    qtype:      u16,
    tx_id:      u16,
    timeout_ms: u32,
    retries:    u32,
    out_resp:   wing_dns::Response&,
) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    let raw_tx = seagull::tx_alloc(ring, false);
    if raw_tx < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return false;
    }
    let slab_tx_id = raw_tx as u16;
    let qlen, qok = dns_stage_query_tx(slab_tx_id, name, qtype, tx_id);
    if !qok {
        seagull::tx_free(ring, slab_tx_id);
        return false;
    }

    var attempt: u32 = 0;
    while attempt <= retries {
        let sent = seagull_udp::send_dgram(
            fd,
            fixed,
            slab_tx_id,
            qlen,
            server,
            seagull::OptIp.None,
            0,
            0,
            0,
            timeout_ms,
        );
        if !sent {
            seagull::tx_free(ring, slab_tx_id);
            return false;
        }

        var timed_out = false;
        var stray: u32 = 0;
        while stray < DNS_MAX_STRAY_DGRAMS {
            dns_rx_meta = empty_dgram_meta();
            var rf = seagull_udp::recv_dgram { fd, fixed, timeout_ms, dns_rx_meta };
            var ev = seagull::Event.Started;
            loop {
                let w, more = resume(rf, ev);
                guard more else { break; }
                ev = yield w;
            }
            let rx_id, ok = result(rf);
            if !ok {
                let is_timeout = match ev {
                    TimedOut => true,
                    _        => false,
                };
                if is_timeout {
                    timed_out = true;
                    break;
                }
                seagull::tx_free(ring, slab_tx_id);
                return false;
            }

            let status = dns_consume_rx_dgram(rx_id, dns_rx_meta, tx_id, out_resp);
            if status == 1 {
                seagull::tx_free(ring, slab_tx_id);
                return true;
            }
            if status < 0 {
                seagull::tx_free(ring, slab_tx_id);
                return false;
            }
            stray += 1;
        }

        if !timed_out {
            seagull::tx_free(ring, slab_tx_id);
            return false;
        }

        // Drain any pending -ECANCELED CQE from the timed-out RecvMsg before
        // retrying or returning so a late cancel cannot hit the next socket op.
        match yield (seagull::Wait.Sleep { ms: 10 }) as (Received, TimedOut, Closed, Err, Cancel) {
            Received r => {
                seagull::rx_recycle(seagull::reactor.ring, r.rx_id);
                seagull::shard_metrics.rx_recycled += 1;
            },
            TimedOut => {},
            Cancel   => {},
            Closed   => {
                seagull::tx_free(ring, slab_tx_id);
                return false;
            },
            Err      => {
                seagull::tx_free(ring, slab_tx_id);
                return false;
            },
        }

        if attempt >= retries {
            seagull::tx_free(ring, slab_tx_id);
            return false;
        }
        attempt += 1;
    }
    seagull::tx_free(ring, slab_tx_id);

    return false;
}
