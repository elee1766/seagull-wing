// SPDX-License-Identifier: Apache-2.0
// HTTP/3 + QPACK protocol bridge layering Lemon4ksan/goose-wing's `wing_http3`
// (RFC 9114 framing, RFC 9204 QPACK, `Connection`, `H3EdgeSession`) onto
// `seagull_wing_quic`'s `io_uring`-driven QUIC streams.
namespace seagull_wing_http3;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import quic;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.quic;
import wing_base.http3;

const H3_ALPN_WIRE: const u8[:] = "\x02h3";

// RFC 9000 §2.1 server-initiated unidirectional QUIC stream IDs (low 2 bits == 0b11).
const SRV_UNI_CTRL_STREAM: u64 = 3;
const SRV_UNI_QENC_STREAM: u64 = 7;
const SRV_UNI_QDEC_STREAM: u64 = 11;

// ---- Server-Side HTTP/3 Session Bridge (`H3EdgeSession` + `QuicServerSocket`) ----

struct H3ServerConn {
    conn_id:        u64                       = 0,
    sess:           wing_http3::H3EdgeSession = wing_http3::H3EdgeSession { .. },
    preambles_sent: bool                      = false,
}

fn h3_server_open(
    conn_id:  u64,
    settings: wing_rfc::H3Settings = wing_rfc::H3Settings { .. },
) -> H3ServerConn, bool {
    var sess = wing_http3::h3_edge_open();
    guard sess.slot_idx >= 0 && sess.generation != 0 else {
        return H3ServerConn { .. }, false;
    }
    if !wing_http3::h3_edge_set_local_settings(sess, settings) {
        wing_http3::h3_edge_close(sess);
        return H3ServerConn { .. }, false;
    }
    return H3ServerConn {
        conn_id:        conn_id,
        sess:           sess,
        preambles_sent: false,
    }, true;
}

fn h3_server_close(h3: H3ServerConn&) {
    if h3.sess.slot_idx >= 0 {
        wing_http3::h3_edge_close(h3.sess);
    }
    h3.conn_id = 0;
    h3.preambles_sent = false;
}

// Emits the three server HTTP/3 unidirectional preambles (Control + SETTINGS,
// QPACK Encoder, QPACK Decoder) onto QUIC streams 3, 7, and 11 with zero heap allocs.
fn h3_server_send_preambles(
    srv: seagull_wing_quic::QuicServerSocket&,
    h3:  H3ServerConn&,
) -> bool {
    if h3.preambles_sent { return true; }
    var ctrl: u8[256] = [0; 256];
    var qenc: u8[64]  = [0; 64];
    var qdec: u8[64]  = [0; 64];
    let n_ctrl, n_qenc, n_qdec, ok_enc = wing_http3::h3_edge_encode_uni_preambles_into(
        h3.sess, ctrl[..], qenc[..], qdec[..],
    );
    guard ok_enc else { return false; }
    let w3, ok3 = seagull_wing_quic::server_stream_write(srv, h3.conn_id, SRV_UNI_CTRL_STREAM, ctrl[..n_ctrl], false);
    let w7, ok7 = seagull_wing_quic::server_stream_write(srv, h3.conn_id, SRV_UNI_QENC_STREAM, qenc[..n_qenc], false);
    let w11, ok11 = seagull_wing_quic::server_stream_write(srv, h3.conn_id, SRV_UNI_QDEC_STREAM, qdec[..n_qdec], false);
    guard ok3 && w3 == n_ctrl && ok7 && w7 == n_qenc && ok11 && w11 == n_qdec else {
        return false;
    }
    h3.preambles_sent = true;
    return true;
}

// Zero-alloc variant: drains available bytes from QUIC `stream_id` into caller-owned
// slice `scratch` via `server_stream_read_into` and feeds `h3.sess`.
fn h3_server_feed_quic_stream_into(
    srv:       seagull_wing_quic::QuicServerSocket&,
    h3:        H3ServerConn&,
    stream_id: u64,
    scratch:   u8[:],
) -> i64, bool {
    let is_uni = wing_quic::is_uni_stream(stream_id);
    let is_bidi = wing_quic::is_bidi_stream(stream_id);
    var total: i64 = 0;
    loop {
        var fin = false;
        let nr = seagull_wing_quic::server_stream_read_into(srv, h3.conn_id, stream_id, scratch, fin);
        guard nr >= 0 else { return -1, false; }
        if nr == 0 && !fin {
            break;
        }
        var ok = true;
        if is_uni {
            ok = wing_http3::h3_edge_feed_uni_stream(h3.sess, stream_id, scratch[..nr], fin);
        } else if is_bidi {
            ok = wing_http3::h3_edge_feed_bidi_stream(h3.sess, stream_id, scratch[..nr], fin);
        }
        guard ok else { return total, false; }
        total += nr;
        if fin || nr < scratch.len {
            break;
        }
    }
    return total, true;
}

// Reads available bytes from QUIC `stream_id` on `srv` and feeds them into `h3.sess`
// (routing unidirectional control/QPACK streams and bidirectional request streams).
fn h3_server_feed_quic_stream(
    srv:       seagull_wing_quic::QuicServerSocket&,
    h3:        H3ServerConn&,
    stream_id: u64,
    scratch:   u8[>..]&,
) -> i64, bool {
    scratch.clear();
    var fin = false;
    let nr = seagull_wing_quic::server_stream_read(srv, h3.conn_id, stream_id, scratch, fin);
    guard nr >= 0 else { return -1, false; }

    var ok = true;
    if wing_quic::is_uni_stream(stream_id) {
        ok = wing_http3::h3_edge_feed_uni_stream(h3.sess, stream_id, scratch[..], fin);
    } else if wing_quic::is_bidi_stream(stream_id) {
        ok = wing_http3::h3_edge_feed_bidi_stream(h3.sess, stream_id, scratch[..], fin);
    }
    return nr, ok;
}

fn h3_server_poll_event(h3: H3ServerConn&, out_ev: wing_http3::H3EdgeEvent&) -> bool {
    return wing_http3::h3_edge_poll_event(h3.sess, out_ev);
}

// Encodes QPACK `HEADERS` + optional header-only `DATA` prefix directly into a stack slice
// (zero heap allocs, zero body copy) and writes headers + `body` straight onto QUIC `stream_id`.
fn h3_server_send_response(
    srv:         seagull_wing_quic::QuicServerSocket&,
    h3:          H3ServerConn&,
    stream_id:   u64,
    status_code: i32,
    headers:     const wing_http::HeaderMap&,
    body:        const u8[:],
    end_stream:  bool = true,
) -> bool {
    var hdr_buf: u8[4096] = [0; 4096];
    let hlen = wing_http3::h3_edge_encode_response_headers_into(
        h3.sess, status_code, headers, hdr_buf[..],
    );
    guard hlen > 0 else { return false; }

    if body.len == 0 {
        let written, ok = seagull_wing_quic::server_stream_write(
            srv, h3.conn_id, stream_id, hdr_buf[..hlen], end_stream,
        );
        return ok && written == hlen;
    }

    let dlen, ok_dh = wing_http3::h3_edge_encode_data_frame_header(
        body.len as u64, hdr_buf[hlen..],
    );
    guard ok_dh && dlen > 0 else { return false; }

    let prefix_len = hlen + dlen;
    let wp, ok_p = seagull_wing_quic::server_stream_write(
        srv, h3.conn_id, stream_id, hdr_buf[..prefix_len], false,
    );
    guard ok_p && wp == prefix_len else { return false; }

    let wb, ok_b = seagull_wing_quic::server_stream_write(
        srv, h3.conn_id, stream_id, body, end_stream,
    );
    return ok_b && wb == body.len;
}

// ---- Client-Side HTTP/3 Connection Bridge (`wing_http3::Connection` + `QuicEndpointSocket`) ----

struct H3ClientConn {
    conn_id:        u64                    = 0,
    conn:           wing_http3::Connection = wing_http3::Connection { .. },
    preambles_sent: bool                   = false,
    ctrl_sid:       u64                    = 0,
    qenc_sid:       u64                    = 0,
    qdec_sid:       u64                    = 0,
}

fn h3_client_open(
    conn_id:  u64,
    settings: wing_rfc::H3Settings = wing_rfc::H3Settings { .. },
) -> H3ClientConn {
    return H3ClientConn {
        conn_id:        conn_id,
        conn:           wing_http3::new_client_connection(settings),
        preambles_sent: false,
        ctrl_sid:       0,
        qenc_sid:       0,
        qdec_sid:       0,
    };
}

fn h3_client_close(h3: H3ClientConn&) {
    wing_http3::close_connection(h3.conn);
    h3.conn_id = 0;
    h3.preambles_sent = false;
}

// Opens the three client HTTP/3 unidirectional streams (Control + SETTINGS,
// QPACK Encoder, QPACK Decoder) and writes their preambles onto `ep`.
fn h3_client_send_preambles(
    ep: seagull_wing_quic::QuicEndpointSocket&,
    h3: H3ClientConn&,
) -> bool {
    if h3.preambles_sent { return true; }

    var ctrl: u8[..256] = [];
    var qenc: u8[..32]  = [];
    var qdec: u8[..32]  = [];
    guard wing_http3::encode_client_preambles(h3.conn, ctrl, qenc, qdec) else {
        return false;
    }

    let c_sid, ok_c = seagull_wing_quic::endpoint_open_uni_stream(ep, h3.conn_id);
    let e_sid, ok_e = seagull_wing_quic::endpoint_open_uni_stream(ep, h3.conn_id);
    let d_sid, ok_d = seagull_wing_quic::endpoint_open_uni_stream(ep, h3.conn_id);
    guard ok_c && ok_e && ok_d else { return false; }

    let wc, ok_wc = seagull_wing_quic::endpoint_stream_write(ep, h3.conn_id, c_sid, ctrl[..], false);
    let we, ok_we = seagull_wing_quic::endpoint_stream_write(ep, h3.conn_id, e_sid, qenc[..], false);
    let wd, ok_wd = seagull_wing_quic::endpoint_stream_write(ep, h3.conn_id, d_sid, qdec[..], false);
    guard ok_wc && wc == ctrl.len && ok_we && we == qenc.len && ok_wd && wd == qdec.len else {
        return false;
    }

    h3.ctrl_sid = c_sid;
    h3.qenc_sid = e_sid;
    h3.qdec_sid = d_sid;
    h3.preambles_sent = true;
    return true;
}

// Encodes a static/literal QPACK HTTP/3 request `HEADERS` frame (RFC 9114 §7.2.2, RFC 9204).
fn encode_request_headers_frame<B>(
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    extra_headers: const wing_http::HeaderMap&,
    out:           B&,
) -> bool {
    var sec: u8[..16384] = [];
    // RFC 9204 §4.5.1: Required Insert Count = 0, Delta Base = 0 (static/literal only).
    guard sec.try_push(0x00) && sec.try_push(0x00) else { return false; }
    guard wing_http3::encode_qpack_field(sec, ":method", method)
        && wing_http3::encode_qpack_field(sec, ":scheme", scheme)
        && wing_http3::encode_qpack_field(sec, ":authority", authority)
        && wing_http3::encode_qpack_field(sec, ":path", path) else {
        return false;
    }
    for &ent in extra_headers.entries {
        let name = wing_http::entry_name(extra_headers, ent);
        let val = wing_http::entry_value(extra_headers, ent);
        var lower: u8[..256] = [];
        name.to_lower_ascii(lower);
        let pol = if wing_http::is_sensitive(ent) {
            wing_http3::QpackIndexingPolicy.NeverIndex
        } else {
            wing_http3::QpackIndexingPolicy.Default
        };
        guard wing_http3::encode_qpack_field(sec, lower[..], val, !wing_http::is_sensitive(ent), pol) else {
            return false;
        }
    }
    return wing_http3::encode_headers_frame(out, sec[..]);
}

// Encodes a static/literal QPACK HTTP/3 response `HEADERS` frame (RFC 9114 §7.2.2, RFC 9204).
fn encode_response_headers_frame<B>(
    status_code: i32,
    headers:     const wing_http::HeaderMap&,
    out:         B&,
) -> bool {
    guard status_code >= 100 && status_code <= 599 && status_code != 101 else {
        return false;
    }
    var status_buf: u8[..16] = [];
    (status_code as u32).format_u32_dec(status_buf);
    var sec: u8[..16384] = [];
    guard sec.try_push(0x00) && sec.try_push(0x00) else { return false; }
    guard wing_http3::encode_qpack_field(sec, ":status", status_buf[..]) else {
        return false;
    }
    for &ent in headers.entries {
        let name = wing_http::entry_name(headers, ent);
        let val = wing_http::entry_value(headers, ent);
        var lower: u8[..256] = [];
        name.to_lower_ascii(lower);
        let pol = if wing_http::is_sensitive(ent) {
            wing_http3::QpackIndexingPolicy.NeverIndex
        } else {
            wing_http3::QpackIndexingPolicy.Default
        };
        guard wing_http3::encode_qpack_field(sec, lower[..], val, !wing_http::is_sensitive(ent), pol) else {
            return false;
        }
    }
    return wing_http3::encode_headers_frame(out, sec[..]);
}

// Opens a bidirectional QUIC request stream, encodes QPACK `HEADERS` (+ optional
// header-only `DATA` prefix directly on the stack — zero heap allocs, zero body copy),
// and writes headers + `body` with FIN onto `ep`. Returns `(stream_id, ok)`.
fn h3_client_send_request(
    ep:            seagull_wing_quic::QuicEndpointSocket&,
    h3:            H3ClientConn&,
    method:        const u8[:],
    scheme:        const u8[:],
    authority:     const u8[:],
    path:          const u8[:],
    extra_headers: const wing_http::HeaderMap&,
    body:          const u8[:],
) -> u64, bool {
    let q_sid, ok_q = seagull_wing_quic::endpoint_open_bidi_stream(ep, h3.conn_id);
    guard ok_q else { return 0, false; }

    let h3_sid, ok_h3 = wing_http3::open_request_stream(h3.conn);
    guard ok_h3 && h3_sid == q_sid else { return 0, false; }

    var hdr_wire: u8[..16384] = [];
    guard encode_request_headers_frame(method, scheme, authority, path, extra_headers, hdr_wire) else {
        return 0, false;
    }
    if body.len > 0 {
        var dhdr: u8[16] = [0; 16];
        let dl, ok_dh = wing_http3::h3_edge_encode_data_frame_header(body.len as u64, dhdr[..]);
        guard ok_dh && dl > 0 && hdr_wire.try_append(dhdr[..dl]) else {
            return 0, false;
        }
    }

    let s_idx, found = wing_http3::find_stream_idx(h3.conn, h3_sid);
    if found && s_idx >= 0 && s_idx < h3.conn.streams.len {
        let st .= h3.conn.streams[s_idx];
        let _ = st.req_method.try_set(method);
        let _ = st.req_scheme.try_set(scheme);
        st.headers_sent = true;
        st.fin_sent = true;
        st.state = if st.fin_received {
            wing_http3::StreamState.Closed
        } else {
            wing_http3::StreamState.HalfClosedLocal
        };
    }

    if body.len == 0 {
        let written, ok_w = seagull_wing_quic::endpoint_stream_write(
            ep, h3.conn_id, q_sid, hdr_wire[..], true,
        );
        guard ok_w && written == hdr_wire.len else { return 0, false; }
    } else {
        let wp, ok_p = seagull_wing_quic::endpoint_stream_write(
            ep, h3.conn_id, q_sid, hdr_wire[..], false,
        );
        guard ok_p && wp == hdr_wire.len else { return 0, false; }
        let wb, ok_b = seagull_wing_quic::endpoint_stream_write(
            ep, h3.conn_id, q_sid, body, true,
        );
        guard ok_b && wb == body.len else { return 0, false; }
    }
    return q_sid, true;
}

// Zero-alloc variant: drains available bytes from QUIC `stream_id` into caller-owned
// slice `scratch` via `endpoint_stream_read_into` and feeds `h3.conn`.
fn h3_client_feed_quic_stream_into(
    ep:        seagull_wing_quic::QuicEndpointSocket&,
    h3:        H3ClientConn&,
    stream_id: u64,
    scratch:   u8[:],
) -> u64, bool {
    let is_bidi = wing_quic::is_bidi_stream(stream_id);
    loop {
        var fin = false;
        let nr = seagull_wing_quic::endpoint_stream_read_into(ep, h3.conn_id, stream_id, scratch, fin);
        guard nr >= 0 else { return wing_rfc::H3_ERR_INTERNAL, false; }
        if nr == 0 && !fin {
            return wing_rfc::H3_ERR_NO_ERROR, true;
        }
        let err = wing_http3::handle_stream_data(h3.conn, stream_id, is_bidi, scratch[..nr], fin);
        if err != wing_rfc::H3_ERR_NO_ERROR {
            return err, false;
        }
        if fin || nr < scratch.len {
            return wing_rfc::H3_ERR_NO_ERROR, true;
        }
    }
}

// Reads available bytes from QUIC `stream_id` on `ep` and feeds them into `h3.conn`.
// Returns `(h3_error_code, ok)` where `ok` is true iff `h3_error_code == H3_ERR_NO_ERROR`.
fn h3_client_feed_quic_stream(
    ep:        seagull_wing_quic::QuicEndpointSocket&,
    h3:        H3ClientConn&,
    stream_id: u64,
    scratch:   u8[>..]&,
) -> u64, bool {
    scratch.clear();
    var fin = false;
    let nr = seagull_wing_quic::endpoint_stream_read(ep, h3.conn_id, stream_id, scratch, fin);
    guard nr >= 0 else { return wing_rfc::H3_ERR_INTERNAL, false; }

    let err = wing_http3::handle_stream_data(
        h3.conn, stream_id, wing_quic::is_bidi_stream(stream_id), scratch[..], fin,
    );
    return err, err == wing_rfc::H3_ERR_NO_ERROR;
}

fn h3_client_response_status(h3: const H3ClientConn&, stream_id: u64) -> i32, bool {
    return wing_http3::get_status_code(h3.conn, stream_id);
}

fn h3_client_response_headers(
    h3:          const H3ClientConn&,
    stream_id:   u64,
    out_headers: wing_http::HeaderMap&,
) -> bool {
    return wing_http3::copy_stream_headers(h3.conn, stream_id, out_headers);
}

fn h3_client_response_body(h3: const H3ClientConn&, stream_id: u64) -> const u8[:], bool {
    return wing_http3::get_response_body(h3.conn, stream_id);
}

fn h3_client_is_stream_finished(h3: const H3ClientConn&, stream_id: u64) -> bool {
    return wing_http3::is_stream_finished(h3.conn, stream_id);
}
