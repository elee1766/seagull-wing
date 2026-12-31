// Standalone RFC 1035 + RFC 6891 (EDNS0) DNS-over-UDP conformance server
// built on seagull_wing.dns and seagull.udp (io_uring).
import std;
import os;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
import wing_base.dns;
import seagull_wing from "..";
import seagull_wing.dns;

const DEFAULT_PORT:          u16 = 15353;
const RX_BUF_CAP:            u32 = 4096;
const ZONE_TTL:              u32 = 300;
const MAX_TOTAL_RRS:         u32 = 1024;
const EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;
const DNS_RCODE_NOTIMP:      u8  = 4;
const DNS_FLAG_AA:           u16 = 0x0400;
const DNS_FLAG_QR:           u16 = 0x8000;
const DNS_FLAG_RA:           u16 = 0x0080;
const DNS_OPCODE_RD_MASK:    u16 = 0x7900;

const IP4_EXAMPLE: const u8[4] = [93, 184, 216, 34];
const IP6_V6: const u8[16] = [
    0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];
const TXT_VALUE: const u8[:] = "v=seagull-wing-dns ok";
const IP4_DUAL: const u8[4] = [192, 0, 2, 42];
const IP6_DUAL: const u8[16] = [
    0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x42,
];

struct EdnsInfo {
    present: bool = false,
    version: u8   = 0,
}

fn zero_meta() -> seagull::DgramMeta {
    return seagull::DgramMeta {
        peer:           seagull::addr_any_v4(0),
        local_ip:       seagull::OptIp.None,
        ecn:            0,
        gro_size:       0,
        payload_offset: 0,
        payload_len:    0,
    };
}

inline fn read_be_u16(buf: const u8[:], off: i64) -> u16 {
    return ((buf[off] as u16) << 8) | buf[off + 1];
}

inline fn read_be_u32(buf: const u8[:], off: i64) -> u32 {
    return ((buf[off] as u32) << 24) |
           ((buf[off + 1] as u32) << 16) |
           ((buf[off + 2] as u32) << 8) |
           buf[off + 3];
}

fn eq_ascii_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        let ca = if a[i] >= 'A' && a[i] <= 'Z' { a[i] | 0x20 } else { a[i] };
        let cb = if b[i] >= 'A' && b[i] <= 'Z' { b[i] | 0x20 } else { b[i] };
        if ca != cb {
            return false;
        }
    }
    return true;
}

fn parse_u16_decimal(s: const u8[:]) -> u16, bool {
    if s.len == 0 || s.len > 5 {
        return 0, false;
    }
    var acc: u32 = 0;
    for b in s {
        if b < '0' || b > '9' {
            return 0, false;
        }
        acc = acc * 10 + (b - '0');
        if acc > 65535 {
            return 0, false;
        }
    }
    return acc as u16, true;
}

fn parse_port_prefix(arg: const u8[:]) -> const u8[:], bool {
    let prefix = "--port=";
    if arg.len < prefix.len {
        return arg[..0], false;
    }
    if arg[..prefix.len] != prefix {
        return arg[..0], false;
    }
    return arg[prefix.len..], true;
}

fn wire_name_is_uncompressed(pkt: const u8[:], start: i64, end_off: i64) -> bool {
    var cur = start;
    while cur < end_off {
        let b = pkt[cur];
        if b == 0 {
            return cur + 1 == end_off;
        }
        if (b & 0xC0) != 0 || b > 63 {
            return false;
        }
        cur += 1 + (b as i64);
    }
    return false;
}

// Validates Answer/Authority/Additional sections of a query and extracts EDNS0 OPT metadata.
// Returns false if any section is truncated, has an invalid/looping name, contains an OPT
// record outside Additional, has > 1 OPT record, has a non-root OPT owner name, or has
// malformed EDNS0 option TLV framing.
fn inspect_query_trailing(
    pkt:       const u8[:],
    off_start: i64,
    an_count:  u16,
    ns_count:  u16,
    ar_count:  u16,
    out_edns:  EdnsInfo&,
) -> bool {
    out_edns = EdnsInfo { present: false, version: 0 };
    var off = off_start;
    var rname: u8[..255] = [];

    let skip_total: u32 = (an_count as u32) + ns_count;
    for _ in skip_total {
        rname.clear();
        guard wing_dns::decode_name(pkt, off, rname) else { return false; }
        guard off + 10 <= pkt.len else { return false; }
        let rtype = read_be_u16(pkt, off);
        // RFC 6891 §6.1.1: OPT pseudo-RR must only appear in the Additional section.
        guard rtype != wing_dns::DNS_QTYPE_OPT else { return false; }
        let rdlength = read_be_u16(pkt, off + 8) as i64;
        off += 10;
        guard off + rdlength <= pkt.len else { return false; }
        off += rdlength;
    }

    for _ in ar_count {
        rname.clear();
        guard wing_dns::decode_name(pkt, off, rname) else { return false; }
        guard off + 10 <= pkt.len else { return false; }
        let rtype = read_be_u16(pkt, off);
        let raw_ttl = read_be_u32(pkt, off + 4);
        let rdlength = read_be_u16(pkt, off + 8) as i64;
        off += 10;
        let rdata_start = off;
        let rdata_end = rdata_start + rdlength;
        guard rdata_end <= pkt.len else { return false; }

        if rtype == wing_dns::DNS_QTYPE_OPT {
            // RFC 6891 §6.1.1 / §6.1.2: at most one OPT RR per message and root owner name.
            guard !out_edns.present && rname.len == 0 else { return false; }
            let version = ((raw_ttl >> 16) & 0xFF) as u8;
            if version == 0 {
                var opt_off = rdata_start;
                while opt_off < rdata_end {
                    guard opt_off + 4 <= rdata_end else { return false; }
                    let opt_len = read_be_u16(pkt, opt_off + 2) as i64;
                    opt_off += 4;
                    guard opt_off + opt_len <= rdata_end else { return false; }
                    opt_off += opt_len;
                }
            }
            out_edns.present = true;
            out_edns.version = version;
        }
        off = rdata_end;
    }

    return true;
}

// Builds a 12-byte error response with no sections (FORMERR, NOTIMP).
fn build_header_error_reply(pkt: const u8[:], rcode: u8, out: u8[..512]&) -> bool {
    out.clear();
    guard pkt.len >= wing_rfc::DNS_HEADER_LEN else { return false; }
    let in_flags = read_be_u16(pkt, 2);
    let resp_flags: u16 = DNS_FLAG_QR | (in_flags & DNS_OPCODE_RD_MASK) | (rcode & 0x0F);
    let hdr: const u8[12] = [
        pkt[0], pkt[1],
        (resp_flags >> 8) as u8, (resp_flags & 0xFF) as u8,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
    ];
    return out.try_append(hdr[..]);
}

// Appends the Question section (preserving exact wire case).
fn append_question_wire(
    pkt:            const u8[:],
    qname:          const u8[:],
    qtype:          u16,
    qclass:         u16,
    q_end:          i64,
    uncompressed_q: bool,
    out:            u8[..512]&,
) -> bool {
    if uncompressed_q {
        return out.try_append(pkt[wing_rfc::DNS_HEADER_LEN..q_end]);
    }
    guard wing_dns::encode_name(qname, out) else { return false; }
    let qtail: const u8[4] = [
        (qtype >> 8) as u8, (qtype & 0xFF) as u8,
        (qclass >> 8) as u8, (qclass & 0xFF) as u8,
    ];
    return out.try_append(qtail[..]);
}

// Builds a response with echoed Question, zero answers, and optional EDNS0 OPT RR
// (used for BADVERS, NODATA, and NXDOMAIN).
fn build_empty_answer_reply(
    pkt:            const u8[:],
    qname:          const u8[:],
    qtype:          u16,
    qclass:         u16,
    q_end:          i64,
    uncompressed_q: bool,
    authoritative:  bool,
    rcode_lo:       u8,
    has_opt:        bool,
    opt:            wing_dns::Edns0Options,
    out:            u8[..512]&,
) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let in_flags = read_be_u16(pkt, 2);
    let aa_bit: u16 = if authoritative { DNS_FLAG_AA } else { 0 };
    let resp_flags: u16 = DNS_FLAG_QR | DNS_FLAG_RA | aa_bit |
                          (in_flags & wing_rfc::DNS_FLAG_RD) | (rcode_lo & 0x0F);
    let ar_lo: u8 = if has_opt { 1 } else { 0 };
    let hdr: const u8[12] = [
        pkt[0], pkt[1],
        (resp_flags >> 8) as u8, (resp_flags & 0xFF) as u8,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, ar_lo,
    ];
    guard out.try_append(hdr[..]) else { return false; }
    guard append_question_wire(pkt, qname, qtype, qclass, q_end, uncompressed_q, out) else {
        return false;
    }
    if has_opt {
        guard wing_dns::append_opt_record(opt, out) else { return false; }
    }
    committed = true;
    return true;
}

// Builds a single-answer response when the query QNAME used compression pointers
// (re-encodes QNAME uncompressed so the 0xC0 0x0C answer pointer is always valid).
fn build_uncompressed_answer_reply(
    pkt:      const u8[:],
    qname:    const u8[:],
    rtype:    u16,
    ttl:      u32,
    rdata:    const u8[:],
    is_txt:   bool,
    has_edns: bool,
    out:      u8[..512]&,
) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    let rdlength: i64 = if is_txt {
        if rdata.len == 0 { 1 } else { rdata.len + ((rdata.len + 254) / 255) }
    } else {
        rdata.len
    };
    guard rdlength >= 1 && rdlength <= 512 else { return false; }

    let in_flags = read_be_u16(pkt, 2);
    let resp_flags: u16 = DNS_FLAG_QR | DNS_FLAG_AA | DNS_FLAG_RA |
                          (in_flags & wing_rfc::DNS_FLAG_RD);
    let ar_lo: u8 = if has_edns { 1 } else { 0 };
    let hdr: const u8[12] = [
        pkt[0], pkt[1],
        (resp_flags >> 8) as u8, (resp_flags & 0xFF) as u8,
        0x00, 0x01,
        0x00, 0x01,
        0x00, 0x00,
        0x00, ar_lo,
    ];
    guard out.try_append(hdr[..]) else { return false; }
    guard wing_dns::encode_name(qname, out) else { return false; }
    let qtail: const u8[4] = [
        (rtype >> 8) as u8, (rtype & 0xFF) as u8,
        (wing_rfc::DNS_QCLASS_IN >> 8) as u8, (wing_rfc::DNS_QCLASS_IN & 0xFF) as u8,
    ];
    guard out.try_append(qtail[..]) else { return false; }

    let rdlen_u16 = rdlength as u16;
    let rr_hdr: const u8[12] = [
        0xC0, 0x0C,
        (rtype >> 8) as u8, (rtype & 0xFF) as u8,
        (wing_rfc::DNS_QCLASS_IN >> 8) as u8, (wing_rfc::DNS_QCLASS_IN & 0xFF) as u8,
        (ttl >> 24) as u8, (ttl >> 16) as u8, (ttl >> 8) as u8, (ttl & 0xFF) as u8,
        (rdlen_u16 >> 8) as u8, (rdlen_u16 & 0xFF) as u8,
    ];
    guard out.try_append(rr_hdr[..]) else { return false; }

    if is_txt {
        if rdata.len == 0 {
            guard out.try_push(0 as u8) else { return false; }
        } else {
            var pos: i64 = 0;
            while pos < rdata.len {
                let rem = rdata.len - pos;
                let chunk: i64 = if rem > 255 { 255 } else { rem };
                guard out.try_push(chunk as u8) else { return false; }
                guard out.try_append(rdata[pos..(pos + chunk)]) else { return false; }
                pos += chunk;
            }
        }
    } else {
        guard out.try_append(rdata) else { return false; }
    }

    if has_edns {
        let opt = wing_dns::Edns0Options {
            udp_payload_size: EDNS_UDP_PAYLOAD_SIZE,
            extended_rcode:   0,
            version:          0,
            dnssec_ok:        false,
        };
        guard wing_dns::append_opt_record(opt, out) else { return false; }
    }

    committed = true;
    return true;
}

fn finalize_standard_answer(has_edns: bool, out: u8[..512]&) -> bool {
    guard out.len >= wing_rfc::DNS_HEADER_LEN else { return false; }
    // Mark Authoritative Answer (AA=1) for our served zone.
    out[2] = out[2] | 0x04;
    if has_edns {
        let opt = wing_dns::Edns0Options {
            udp_payload_size: EDNS_UDP_PAYLOAD_SIZE,
            extended_rcode:   0,
            version:          0,
            dnssec_ok:        false,
        };
        if !wing_dns::append_opt_record(opt, out) {
            out.clear();
            return false;
        }
        out[10] = 0x00;
        out[11] = 0x01;
    }
    return true;
}

// Processes one raw UDP datagram according to RFC 1035 + RFC 6891.
// Returns true if `out` holds a response packet to transmit; false to silently drop.
fn handle_dns_packet(pkt: const u8[:], out: u8[..512]&) -> bool {
    out.clear();

    // 1. Packet < 12 bytes: silently drop (RFC 1035).
    if pkt.len < wing_rfc::DNS_HEADER_LEN {
        return false;
    }

    let flags = read_be_u16(pkt, 2);
    // 2. QR == 1 (response, not a query): silently drop.
    if ((flags >> 15) & 1) != 0 {
        return false;
    }

    // 3. OPCODE != 0: respond with RCODE = 4 (NOTIMP).
    let opcode = (flags >> 11) & 0x0F;
    if opcode != 0 {
        return build_header_error_reply(pkt, DNS_RCODE_NOTIMP, out);
    }

    let qd_count = read_be_u16(pkt, 4);
    let an_count = read_be_u16(pkt, 6);
    let ns_count = read_be_u16(pkt, 8);
    let ar_count = read_be_u16(pkt, 10);
    let total_rrs: u32 = (qd_count as u32) + an_count + ns_count + ar_count;
    if qd_count != 1 || total_rrs > MAX_TOTAL_RRS {
        return build_header_error_reply(pkt, wing_rfc::DNS_RCODE_FORMERR, out);
    }

    // 4. Parse Question via seagull_wing_dns::dns_extract_question; malformed -> FORMERR.
    var qname: u8[..255] = [];
    var qtype: u16 = 0;
    var tx_id: u16 = 0;
    if !seagull_wing_dns::dns_extract_question(pkt, qname, qtype, tx_id) {
        return build_header_error_reply(pkt, wing_rfc::DNS_RCODE_FORMERR, out);
    }
    let _ = tx_id;

    // Locate the exact byte offset after the Question section to scan trailing sections.
    var off: i64 = wing_rfc::DNS_HEADER_LEN;
    var qname_check: u8[..255] = [];
    if !wing_dns::decode_name(pkt, off, qname_check) || off + 4 > pkt.len {
        return build_header_error_reply(pkt, wing_rfc::DNS_RCODE_FORMERR, out);
    }
    let qname_end = off;
    let q_end = off + 4;
    let uncompressed_q = wire_name_is_uncompressed(pkt, wing_rfc::DNS_HEADER_LEN, qname_end);

    // 5. Inspect Answer/Authority/Additional sections and EDNS0 OPT record (RFC 6891).
    var edns = EdnsInfo { .. };
    if an_count > 0 || ns_count > 0 || ar_count > 0 {
        if !inspect_query_trailing(pkt, q_end, an_count, ns_count, ar_count, edns) {
            return build_header_error_reply(pkt, wing_rfc::DNS_RCODE_FORMERR, out);
        }
    }

    // 6. EDNS version > 0 -> RCODE = 16 (BADVERS: extended_rcode=1, header rcode=0) + OPT RR.
    if edns.present && edns.version > 0 {
        let badvers_opt = wing_dns::Edns0Options {
            udp_payload_size: EDNS_UDP_PAYLOAD_SIZE,
            extended_rcode:   1,
            version:          0,
            dnssec_ok:        false,
        };
        return build_empty_answer_reply(
            pkt,
            qname[..],
            qtype,
            wing_rfc::DNS_QCLASS_IN,
            q_end,
            uncompressed_q,
            false,
            wing_rfc::DNS_RCODE_NOERROR,
            true,
            badvers_opt,
            out,
        );
    }

    // 7. Authoritative zone lookup (case-insensitive QNAME matching).
    let edns0_opt = wing_dns::Edns0Options {
        udp_payload_size: EDNS_UDP_PAYLOAD_SIZE,
        extended_rcode:   0,
        version:          0,
        dnssec_ok:        false,
    };

    if eq_ascii_ci(qname[..], "example.test") {
        if qtype == wing_rfc::DNS_QTYPE_A {
            if uncompressed_q {
                guard seagull_wing_dns::dns_build_reply_a(pkt, IP4_EXAMPLE, ZONE_TTL, out) else {
                    return false;
                }
                return finalize_standard_answer(edns.present, out);
            }
            return build_uncompressed_answer_reply(
                pkt, qname[..], wing_rfc::DNS_QTYPE_A, ZONE_TTL, IP4_EXAMPLE[..], false, edns.present, out,
            );
        }
        return build_empty_answer_reply(
            pkt, qname[..], qtype, wing_rfc::DNS_QCLASS_IN, q_end, uncompressed_q,
            true, wing_rfc::DNS_RCODE_NOERROR, edns.present, edns0_opt, out,
        );
    }

    if eq_ascii_ci(qname[..], "v6.example.test") {
        if qtype == wing_rfc::DNS_QTYPE_AAAA {
            if uncompressed_q {
                guard seagull_wing_dns::dns_build_reply_aaaa(pkt, IP6_V6, ZONE_TTL, out) else {
                    return false;
                }
                return finalize_standard_answer(edns.present, out);
            }
            return build_uncompressed_answer_reply(
                pkt, qname[..], wing_rfc::DNS_QTYPE_AAAA, ZONE_TTL, IP6_V6[..], false, edns.present, out,
            );
        }
        return build_empty_answer_reply(
            pkt, qname[..], qtype, wing_rfc::DNS_QCLASS_IN, q_end, uncompressed_q,
            true, wing_rfc::DNS_RCODE_NOERROR, edns.present, edns0_opt, out,
        );
    }

    if eq_ascii_ci(qname[..], "txt.example.test") {
        if qtype == wing_dns::DNS_QTYPE_TXT {
            if uncompressed_q {
                guard seagull_wing_dns::dns_build_reply_txt(pkt, TXT_VALUE, ZONE_TTL, out) else {
                    return false;
                }
                return finalize_standard_answer(edns.present, out);
            }
            return build_uncompressed_answer_reply(
                pkt, qname[..], wing_dns::DNS_QTYPE_TXT, ZONE_TTL, TXT_VALUE, true, edns.present, out,
            );
        }
        return build_empty_answer_reply(
            pkt, qname[..], qtype, wing_rfc::DNS_QCLASS_IN, q_end, uncompressed_q,
            true, wing_rfc::DNS_RCODE_NOERROR, edns.present, edns0_opt, out,
        );
    }

    if eq_ascii_ci(qname[..], "dual.example.test") {
        if qtype == wing_rfc::DNS_QTYPE_A {
            if uncompressed_q {
                guard seagull_wing_dns::dns_build_reply_a(pkt, IP4_DUAL, ZONE_TTL, out) else {
                    return false;
                }
                return finalize_standard_answer(edns.present, out);
            }
            return build_uncompressed_answer_reply(
                pkt, qname[..], wing_rfc::DNS_QTYPE_A, ZONE_TTL, IP4_DUAL[..], false, edns.present, out,
            );
        }
        if qtype == wing_rfc::DNS_QTYPE_AAAA {
            if uncompressed_q {
                guard seagull_wing_dns::dns_build_reply_aaaa(pkt, IP6_DUAL, ZONE_TTL, out) else {
                    return false;
                }
                return finalize_standard_answer(edns.present, out);
            }
            return build_uncompressed_answer_reply(
                pkt, qname[..], wing_rfc::DNS_QTYPE_AAAA, ZONE_TTL, IP6_DUAL[..], false, edns.present, out,
            );
        }
        return build_empty_answer_reply(
            pkt, qname[..], qtype, wing_rfc::DNS_QCLASS_IN, q_end, uncompressed_q,
            true, wing_rfc::DNS_RCODE_NOERROR, edns.present, edns0_opt, out,
        );
    }

    // 8. Unknown name -> RCODE = 3 (NXDOMAIN).
    return build_empty_answer_reply(
        pkt, qname[..], qtype, wing_rfc::DNS_QCLASS_IN, q_end, uncompressed_q,
        true, wing_rfc::DNS_RCODE_NXDOMAIN, edns.present, edns0_opt, out,
    );
}

// ---- Reactor state & responder coroutine ----
var g_srv_meta:  seagull::DgramMeta = zero_meta();
var g_srv_reply: u8[..512]          = [];

coro fn dns_server_coro(srv_fd: i32) -> bool resume seagull::Event {
    loop {
        g_srv_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { srv_fd, false, 0, g_srv_meta };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, ev);
            guard more else { break; }
            ev = yield w;
        }
        let rx_id, ok = result(rf);
        if !ok {
            let should_stop = match ev {
                Closed => true,
                Cancel => true,
                _      => false,
            };
            if should_stop {
                break;
            }
            continue;
        }

        // Copy payload and recycle rx_id unconditionally so zero PBUF_RING buffers ever leak.
        var qbuf: u8[4096] = [0; 4096];
        let plen = g_srv_meta.payload_len;
        var read_ok = false;
        if plen > 0 && plen <= RX_BUF_CAP {
            let n = seagull::rx_read(
                seagull::reactor.ring,
                rx_id,
                g_srv_meta.payload_offset,
                qbuf[..plen],
            );
            read_ok = n == plen as i32;
        }
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;

        if !read_ok {
            continue;
        }

        if handle_dns_packet(qbuf[..plen], g_srv_reply) {
            let _ = seagull_udp::send_dgram_bytes(
                srv_fd,
                false,
                g_srv_reply[..],
                g_srv_meta.peer,
                seagull::OptIp.None,
                0,
                0,
                0,
                2000,
            );
        }
    }
    return true;
}

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var g_srv_slot:  u32             = 0;
var g_srv_frame: dns_server_coro = dns_server_coro { 0 };
var g_srv_done:  bool            = false;

fn step_dns(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot != g_srv_slot {
        return seagull::Wait.Yield, false;
    }
    let w, more = resume(g_srv_frame, ev);
    if !more {
        let _ = result(g_srv_frame);
        g_srv_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn usage_exit(msg: const u8[:]) {
    if msg.len > 0 {
        write_stderr(msg);
        write_stderr("\n");
    }
    write_stderr("usage: dns_server [--port <port>]\n");
    exit(2);
}

fn parse_cli_port() -> u16 {
    var port: u16 = DEFAULT_PORT;
    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let a = argv[i];
        let val_eq, is_eq = parse_port_prefix(a);
        if is_eq {
            let p, ok = parse_u16_decimal(val_eq);
            if !ok {
                usage_exit("invalid --port value");
            }
            port = p;
        } else if a == "--port" {
            if i + 1 >= argv.len {
                usage_exit("missing value for --port");
            }
            i += 1;
            let p, ok = parse_u16_decimal(argv[i]);
            if !ok {
                usage_exit("invalid --port value");
            }
            port = p;
        } else if a == "--help" || a == "-h" {
            write_stdout("usage: dns_server [--port <port>]\n");
            flush_stdout();
            exit(0);
        } else {
            usage_exit("unknown argument");
        }
        i += 1;
    }
    return port;
}

fn main() {
    let port = parse_cli_port();

    let ok_init = seagull::reactor_init(seagull::ReactorConfig {
        sq_entries:          256,
        rx_count:            128,
        rx_size:             RX_BUF_CAP,
        tx_small_count:      128,
        tx_small_size:       4096,
        tx_large_count:      4,
        tx_large_size:       65536,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
        enable_latency_ring: true,
        enable_poll_ring:    false,
    });
    if !ok_init {
        write_stderr("dns_server: reactor_init failed\n");
        exit(1);
    }

    let srv_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(port), false, false);
    if srv_fd < 0 {
        write_stderr("dns_server: udp_bind failed\n");
        seagull::reactor_shutdown();
        exit(1);
    }

    let bound_port_i = seagull::sock_local_port(srv_fd);
    let actual_port: u16 = if bound_port_i > 0 { bound_port_i as u16 } else { port };

    print("READY dns ", actual_port);
    flush_stdout();

    g_srv_done = false;
    g_srv_slot = seagull::task_alloc(0);
    g_srv_frame = dns_server_coro { srv_fd };
    seagull::task_wake(g_srv_slot, seagull::Event.Started);

    while !g_srv_done && !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_dns, noop_smp);
    }

    seagull::close_sync(srv_fd);
    seagull::reactor_shutdown();
}
