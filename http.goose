// HTTP/1.1 and HTTP/2 (h2c) coroutine bridge over seagull_tcp + wing_spar.
// Drives wing_spar::h1_step and wing_spar::h2_step over Seagull's io_uring
// TCP transport with zero-copy static file splicing (SEND_F_MORE + send_file_splice).
namespace seagull_wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import seagull from "elee1766/seagull@main";
import seagull.tcp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.spar;

const STEP_NEED_BYTES: i32 = 0;
const STEP_CONTINUE:   i32 = 1;
const STEP_DONE:       i32 = 2;
const STEP_SEND:       i32 = 3;
const STEP_DELIVER:    i32 = 4;
const STEP_ERROR:      i32 = -1;

// Decoded HTTP/1.1 request or response metadata (fixed buffers, zero [>..]).
struct H1Message {
    status:         i32      = 0,
    method:         u8[..16] = [],
    path:           u8[..512] = [],
    host:           u8[..256] = [],
    content_type:   u8[..128] = [],
    content_length: i64      = -1,
    keep_alive:     bool     = true,
    body_len:       i64      = 0,
}

// Decoded HTTP/2 event delivered by h2_drive_step (owned copies, valid across yields).
enum H2EventKind {
    None,
    Headers,
    Data,
    Trailers,
    StreamReset,
    GoAway,
    Closed,
}

struct H2Event {
    kind:           H2EventKind = H2EventKind.None,
    stream_id:      u32         = 0,
    end_stream:     bool        = false,
    status:         i32         = 0,
    error_code:     u32         = 0,
    last_stream_id: u32         = 0,
    method:         u8[..16]    = [],
    path:           u8[..512]   = [],
    authority:      u8[..256]   = [],
    content_type:   u8[..128]   = [],
    content_length: i64         = -1,
    data_len:       i64         = 0,
}

// Non-yielding zero-copy RX slice copy helper (keeps slices off coroutine frames).
inline fn http_rx_copy(rx_id: u16, rx_off: u32, dst: u8[:]) -> i64 {
    let src = seagull::rx_slice(rx_id, rx_off, dst.len as u32);
    if src.len == 0 {
        return 0;
    }
    let n = if src.len < dst.len { src.len } else { dst.len };
    dst[..n].copy_from(src[..n]);
    return n;
}

// ---- Pure sans-I/O Quill & buffer helpers ----

fn h1_message_reset(m: H1Message&) {
    m.status = 0;
    m.method.clear();
    m.path.clear();
    m.host.clear();
    m.content_type.clear();
    m.content_length = -1;
    m.keep_alive = true;
    m.body_len = 0;
}

fn h2_event_reset(ev: H2Event&) {
    ev.kind = H2EventKind.None;
    ev.stream_id = 0;
    ev.end_stream = false;
    ev.status = 0;
    ev.error_code = 0;
    ev.last_stream_id = 0;
    ev.method.clear();
    ev.path.clear();
    ev.authority.clear();
    ev.content_type.clear();
    ev.content_length = -1;
    ev.data_len = 0;
}

fn rx_consume_slice(buf: u8[:], len: i64&, n: i64) {
    if n <= 0 {
        return;
    }
    if n >= len {
        len = 0;
        return;
    }
    let rem = len - n;
    for i in rem {
        buf[i] = buf[n + i];
    }
    len = rem;
}

fn quill_push_hdr(
    q: wing_spar::Quill&,
    scratch: u8[..16384]&,
    name: const u8[:],
    val: const u8[:],
    is_h2: bool,
) -> bool {
    let n_off, n_len, ok_n = wing_spar::quill_scratch_append(scratch, name);
    guard ok_n else { return false; }
    let v_off, v_len, ok_v = wing_spar::quill_scratch_append(scratch, val);
    guard ok_v else { return false; }
    let e = wing_spar::QuillEntry {
        name_off: n_off,
        name_len: n_len,
        val_off:  v_off,
        val_len:  v_len,
        src_kind: wing_spar::QUILL_SRC_SCRATCH,
        ..
    };
    return wing_spar::quill_push_validated(q, e, name, val, is_h2, scratch[..]) == wing_spar::ProtoError.None;
}

fn copy_hdr_field_16(dst: u8[..16]&, view: const wing_spar::QuillView&, id: wing_spar::KnownId) {
    dst.clear();
    let idx = wing_spar::quill_find_id(view, id);
    if idx >= 0 && idx < view.entries.len {
        let v = wing_spar::quill_val(view, view.entries[idx]);
        let n = if v.len < dst.cap { v.len } else { dst.cap };
        if n > 0 { dst.append(v[..n]); }
    }
}

fn copy_hdr_field_128(dst: u8[..128]&, view: const wing_spar::QuillView&, id: wing_spar::KnownId) {
    dst.clear();
    let idx = wing_spar::quill_find_id(view, id);
    if idx >= 0 && idx < view.entries.len {
        let v = wing_spar::quill_val(view, view.entries[idx]);
        let n = if v.len < dst.cap { v.len } else { dst.cap };
        if n > 0 { dst.append(v[..n]); }
    }
}

fn copy_hdr_field_256(dst: u8[..256]&, view: const wing_spar::QuillView&, id: wing_spar::KnownId) {
    dst.clear();
    let idx = wing_spar::quill_find_id(view, id);
    if idx >= 0 && idx < view.entries.len {
        let v = wing_spar::quill_val(view, view.entries[idx]);
        let n = if v.len < dst.cap { v.len } else { dst.cap };
        if n > 0 { dst.append(v[..n]); }
    }
}

fn copy_hdr_field_512(dst: u8[..512]&, view: const wing_spar::QuillView&, id: wing_spar::KnownId) {
    dst.clear();
    let idx = wing_spar::quill_find_id(view, id);
    if idx >= 0 && idx < view.entries.len {
        let v = wing_spar::quill_val(view, view.entries[idx]);
        let n = if v.len < dst.cap { v.len } else { dst.cap };
        if n > 0 { dst.append(v[..n]); }
    }
}

fn append_bytes_to_slice(dst: u8[:], len: i64&, src: const u8[:]) -> bool {
    if src.len == 0 {
        return true;
    }
    if len < 0 || src.len > dst.len - len {
        return false;
    }
    dst[len..len + src.len].copy_from(src);
    len += src.len;
    return true;
}

// Formats an HTTP/1.1 response status line and headers into `out` using wing_spar
// (suitable for passing straight into `h1_send_static_file`).
fn h1_format_static_headers(
    status: const u8[:],
    content_type: const u8[:],
    content_len: u64,
    keep_alive: bool,
    out: u8[:],
) -> i64, bool {
    var tmp_conn = wing_spar::H1Conn { role: wing_spar::Role.Server, .. };
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":status", status, true) else { return 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, false; }
    }
    var cl_buf: u8[32] = [0; 32];
    let cl_n = goose_core::fast_u64toa(content_len, cl_buf[..]);
    guard cl_n > 0 else { return 0, false; }
    guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, false; }

    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h1_step(
        tmp_conn,
        wing_spar::Input.SendHead {
            stream_id: wing_spar::H1_STREAM_ID,
            view: view,
            end_stream: content_len == 0,
        },
        dummy,
        out,
        seagull::now_ns(),
    );
    var n: i64 = 0;
    let ok = match eff {
        Send s => { n = s.data.len; true },
        _ => false,
    };
    guard ok && n >= 2 else { return 0, false; }
    if !keep_alive {
        // Insert "connection: close\r\n" before the final "\r\n".
        let close_hdr = "connection: close\r\n\r\n";
        let base = n - 2;
        guard base + close_hdr.len <= out.len else { return 0, false; }
        out[base..base + close_hdr.len].copy_from(close_hdr);
        n = base + close_hdr.len;
    }
    return n, true;
}

// ---- Internal zero-copy TX slab staging (encodes directly into Goose-owned TX arena) ----

fn tx_take_for_size(ring: u64, size: i64) -> i32 {
    let want_large = size > seagull::reactor.tx_small_size;
    let id = seagull::tx_alloc(ring, want_large);
    if id >= 0 {
        return id;
    }
    return seagull::tx_alloc(ring, !want_large);
}

fn stage_slice_to_tx(c: seagull::Conn&, data: const u8[:]) -> u16, u32, bool {
    if data.len == 0 {
        return 0, 0, true;
    }
    let raw_id = tx_take_for_size(c.ring, data.len);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let dst = seagull::tx_slice(tx_id);
    if dst.len < data.len {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    dst[..data.len].copy_from(data);
    seagull::conn_park_tx(c, tx_id);
    return tx_id, data.len as u32, true;
}

// Synchronously encodes an HTTP/1.1 response head via wing_spar::h1_step DIRECTLY
// into Goose-owned `tx_slice(tx_id)` (zero intermediate stack buffer, zero FFI copy).
fn stage_h1_response_head(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    status: const u8[:],
    content_type: const u8[:],
    body_len: i64,
) -> u16, u32, bool {
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":status", status, true) else { return 0, 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, 0, false; }
    }
    if body_len > 0 {
        var cl_buf: u8[32] = [0; 32];
        let cl_n = goose_core::fast_u64toa(body_len as u64, cl_buf[..]);
        guard cl_n > 0 else { return 0, 0, false; }
        guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, 0, false; }
    }

    let raw_id = tx_take_for_size(c.ring, 512);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h1_step(
        conn,
        wing_spar::Input.SendHead {
            stream_id: wing_spar::H1_STREAM_ID,
            view: view,
            end_stream: body_len == 0,
        },
        dummy,
        out,
        seagull::now_ns(),
    );
    var n: i64 = 0;
    let ok = match eff {
        Send s => { n = s.data.len; true },
        _ => false,
    };
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    if n == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, n as u32, true;
}

// Synchronously encodes an HTTP/1.1 request head via wing_spar::h1_step DIRECTLY
// into Goose-owned `tx_slice(tx_id)`.
fn stage_h1_request_head(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    method: const u8[:],
    host: const u8[:],
    path: const u8[:],
    content_type: const u8[:],
    body_len: i64,
) -> u16, u32, bool {
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":method", method, true) else { return 0, 0, false; }
    guard quill_push_hdr(q, sc, ":authority", host, true) else { return 0, 0, false; }
    guard quill_push_hdr(q, sc, ":path", path, true) else { return 0, 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, 0, false; }
    }
    if body_len > 0 {
        var cl_buf: u8[32] = [0; 32];
        let cl_n = goose_core::fast_u64toa(body_len as u64, cl_buf[..]);
        guard cl_n > 0 else { return 0, 0, false; }
        guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, 0, false; }
    }

    let raw_id = tx_take_for_size(c.ring, 512);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h1_step(
        conn,
        wing_spar::Input.SendHead {
            stream_id: wing_spar::H1_STREAM_ID,
            view: view,
            end_stream: body_len == 0,
        },
        dummy,
        out,
        seagull::now_ns(),
    );
    var n: i64 = 0;
    let ok = match eff {
        Send s => { n = s.data.len; true },
        _ => false,
    };
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    if n == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, n as u32, true;
}

// Synchronously encodes one chunk of HTTP/1.1 body via wing_spar::h1_step(SendData)
// DIRECTLY into Goose-owned `tx_slice(tx_id)` (zero intermediate stack buffer, zero FFI copy).
fn stage_h1_data_chunk(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    body: const u8[:],
    off: i64,
) -> u16, u32, i64, bool {
    let rem = body.len - off;
    if rem <= 0 {
        return 0, 0, 0, true;
    }
    let raw_id = tx_take_for_size(c.ring, rem + 32);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let cap = out.len;
    if cap <= 64 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, 0, false;
    }
    let max_chunk = cap - 32;
    let take = if rem < max_chunk { rem } else { max_chunk };
    let is_last = off + take == body.len;

    var dummy: i64 = 0;
    let eff = wing_spar::h1_step(
        conn,
        wing_spar::Input.SendData {
            stream_id: wing_spar::H1_STREAM_ID,
            data: body[off..off + take],
            end_stream: is_last,
        },
        dummy,
        out,
        seagull::now_ns(),
    );
    var dlen: i64 = 0;
    let ok = match eff {
        Send s => {
            dlen = s.data.len;
            dlen <= cap
        },
        _ => false,
    };
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, 0, false;
    }
    if dlen == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, take, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, dlen as u32, take, true;
}

// Synchronously encodes an HTTP/1.1 response (head + body coalesced into ONE TX slab
// when the body fits) directly into Goose-owned `tx_slice(tx_id)` — zero intermediate
// stack buffer, zero FFI copy, and 1 SQE instead of 2 for typical responses.
// Returns `(tx_id, total_wire_len, body_sent_len, ok)`.
fn stage_h1_response_coalesced(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    status: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
) -> u16, u32, i64, bool {
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":status", status, true) else { return 0, 0, 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, 0, 0, false; }
    }
    if body.len > 0 {
        var cl_buf: u8[32] = [0; 32];
        let cl_n = goose_core::fast_u64toa(body.len as u64, cl_buf[..]);
        guard cl_n > 0 else { return 0, 0, 0, false; }
        guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, 0, 0, false; }
    }

    let want_sz = 512 + body.len;
    let raw_id = tx_take_for_size(c.ring, want_sz);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h1_step(
        conn,
        wing_spar::Input.SendHead {
            stream_id: wing_spar::H1_STREAM_ID,
            view: view,
            end_stream: body.len == 0,
        },
        dummy,
        out,
        seagull::now_ns(),
    );
    var h_len: i64 = 0;
    let ok = match eff {
        Send s => { h_len = s.data.len; true },
        _ => false,
    };
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, 0, false;
    }

    // Coalesce entire body (or leading prefix) directly behind headers in the same TX slab!
    var total_len: i64 = h_len;
    var body_sent: i64 = 0;
    if body.len > 0 && out.len - h_len >= body.len + 32 {
        var dummy2: i64 = 0;
        let eff2 = wing_spar::h1_step(
            conn,
            wing_spar::Input.SendData {
                stream_id: wing_spar::H1_STREAM_ID,
                data: body,
                end_stream: true,
            },
            dummy2,
            out[h_len..],
            seagull::now_ns(),
        );
        var b_len: i64 = 0;
        let ok2 = match eff2 {
            Send s2 => { b_len = s2.data.len; h_len + b_len <= out.len },
            _ => false,
        };
        if !ok2 {
            seagull::tx_free(c.ring, tx_id);
            return 0, 0, 0, false;
        }
        total_len = h_len + b_len;
        body_sent = body.len;
    }

    if total_len == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, body_sent, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, total_len as u32, body_sent, true;
}

// ---- HTTP/1.1 Coroutine API ----

// Builds response headers in a local Quill/QuillView, drives wing_spar::h1_step
// with Input.SendHead + Input.SendData (coalesced into a single TX slab & SQE
// whenever the body fits), and flushes Effect.Send over seagull_tcp.
coro fn h1_send_response(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    status: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let h_tx, h_len, body_sent, h_ok = stage_h1_response_coalesced(c, conn, status, content_type, body);
    if !h_ok {
        return false;
    }
    if h_len > 0 {
        let more_body = body_sent < body.len;
        let h_flags: u8 = if more_body { seagull::SEND_F_MORE } else { 0 };
        let sent = seagull_tcp::send_all(c, h_tx, h_len, h_flags, timeout_ms);
        seagull::conn_clear_tx(c);
        if !sent {
            return false;
        }
    }

    var off: i64 = body_sent;
    while off < body.len {
        let d_tx, d_len, take, d_ok = stage_h1_data_chunk(c, conn, body, off);
        if !d_ok {
            return false;
        }
        if d_len > 0 {
            let more = off + take < body.len;
            let d_flags: u8 = if more { seagull::SEND_F_MORE } else { 0 };
            let sent = seagull_tcp::send_all(c, d_tx, d_len, d_flags, timeout_ms);
            seagull::conn_clear_tx(c);
            if !sent {
                return false;
            }
        }
        off += take;
    }
    return true;
}

// Sends HTTP/1.1 response headers with SEND_F_MORE, then zero-copy splices the
// file body from `file_fd` straight into socket `c` via seagull_tcp::send_file_splice.
coro fn h1_send_static_file(
    c: seagull::Conn&,
    status_line_and_hdrs: const u8[:],
    file_fd: i32,
    file_fixed: bool,
    offset: u64,
    total_len: u64,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let hdr_flags: u8 = if total_len > 0 { seagull::SEND_F_MORE } else { 0 };
    let hok = seagull_tcp::send_bytes(c, status_line_and_hdrs, hdr_flags, timeout_ms);
    if !hok {
        return false;
    }
    if total_len == 0 {
        return true;
    }
    return seagull_tcp::send_file_splice(c, file_fd, file_fixed, offset, total_len, timeout_ms);
}

// Builds request headers in a local Quill/QuillView, drives wing_spar::h1_step
// (Role.Client) with Input.SendHead + Input.SendData, and flushes over seagull_tcp.
coro fn h1_send_request(
    c: seagull::Conn&,
    conn: wing_spar::H1Conn&,
    method: const u8[:],
    host: const u8[:],
    path: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let h_tx, h_len, h_ok = stage_h1_request_head(c, conn, method, host, path, content_type, body.len);
    if !h_ok {
        return false;
    }
    if h_len > 0 {
        let h_flags: u8 = if body.len > 0 { seagull::SEND_F_MORE } else { 0 };
        let sent = seagull_tcp::send_all(c, h_tx, h_len, h_flags, timeout_ms);
        seagull::conn_clear_tx(c);
        if !sent {
            return false;
        }
    }

    var off: i64 = 0;
    while off < body.len {
        let d_tx, d_len, take, d_ok = stage_h1_data_chunk(c, conn, body, off);
        if !d_ok {
            return false;
        }
        if d_len > 0 {
            let more = off + take < body.len;
            let d_flags: u8 = if more { seagull::SEND_F_MORE } else { 0 };
            let sent = seagull_tcp::send_all(c, d_tx, d_len, d_flags, timeout_ms);
            seagull::conn_clear_tx(c);
            if !sent {
                return false;
            }
        }
        off += take;
    }
    return true;
}

// Synchronous single-step decoder for HTTP/1.1 inbound bytes (used by both
// h1_read_request and h1_read_response). Extracts all borrowed QuillView/chunk
// slices before returning so nothing borrows rx_scratch across a yield.
fn h1_step_rx_once(
    c: seagull::Conn&,
    h1: wing_spar::H1Conn&,
    rx_scratch: u8[:],
    rx_len: i64&,
    eof: bool,
    out_msg: H1Message&,
    out_body: u8[:],
    err_tx_id: u16&,
    err_tx_len: u32&,
) -> i32 {
    err_tx_id = 0;
    err_tx_len = 0;
    var err_out: u8[512] = [0; 512];
    var consumed: i64 = 0;
    let eff = wing_spar::h1_step(
        h1,
        wing_spar::Input.Bytes { data: rx_scratch[..rx_len], eof: eof },
        consumed,
        err_out[..],
        seagull::now_ns(),
    );

    var rc: i32 = STEP_ERROR;
    match eff {
        Deliver d => {
            match d.ev {
                Headers h => {
                    out_msg.status = h.head.status_code;
                    out_msg.content_length = h.head.cl_val;
                    out_msg.keep_alive = h1.keep_alive;
                    copy_hdr_field_16(out_msg.method, h.head, wing_spar::KnownId.Method);
                    copy_hdr_field_512(out_msg.path, h.head, wing_spar::KnownId.Path);
                    copy_hdr_field_256(out_msg.host, h.head, wing_spar::KnownId.Host);
                    copy_hdr_field_128(out_msg.content_type, h.head, wing_spar::KnownId.ContentType);
                    rc = if h.end_stream { STEP_DONE } else { STEP_CONTINUE };
                },
                Data b => {
                    if !append_bytes_to_slice(out_body, out_msg.body_len, b.chunk) {
                        rc = STEP_ERROR;
                    } else {
                        rc = if b.end_stream { STEP_DONE } else { STEP_CONTINUE };
                    }
                },
                Trailers _ => {
                    rc = STEP_DONE;
                },
                _ => {
                    rc = STEP_CONTINUE;
                },
            }
        },
        Send s => {
            if s.data.len > 0 {
                let tx_id, tx_len, ok = stage_slice_to_tx(c, s.data);
                if ok {
                    err_tx_id = tx_id;
                    err_tx_len = tx_len;
                    rc = STEP_SEND;
                } else {
                    rc = STEP_ERROR;
                }
            } else {
                rc = STEP_ERROR;
            }
        },
        NeedBytes _ => {
            rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
        },
        Timer _ => {
            rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
        },
        Close _ => {
            rc = STEP_ERROR;
        },
    }

    if consumed > 0 {
        rx_consume_slice(rx_scratch, rx_len, consumed);
    }
    return rc;
}

// Zero-copy fast path: parses directly out of kernel PBUF_RING `rx_slice(rx_id, 0, n)`
// when `rx_scratch` is empty (`rx_len == 0`), copying only unconsumed tail bytes (if any)
// into `rx_scratch` before returning.
fn h1_step_rx_direct(
    c: seagull::Conn&,
    h1: wing_spar::H1Conn&,
    rx_id: u16,
    n: u32,
    rx_scratch: u8[:],
    rx_len: i64&,
    out_msg: H1Message&,
    out_body: u8[:],
    err_tx_id: u16&,
    err_tx_len: u32&,
) -> i32 {
    let wire = seagull::rx_slice(rx_id, 0, n);
    var pos: i64 = 0;
    var err_out: u8[512] = [0; 512];
    err_tx_id = 0;
    err_tx_len = 0;

    loop {
        var consumed: i64 = 0;
        let eff = wing_spar::h1_step(
            h1,
            wing_spar::Input.Bytes { data: wire[pos..], eof: false },
            consumed,
            err_out[..],
            seagull::now_ns(),
        );
        pos += consumed;

        var rc: i32 = STEP_ERROR;
        match eff {
            Deliver d => {
                match d.ev {
                    Headers h => {
                        out_msg.status = h.head.status_code;
                        out_msg.content_length = h.head.cl_val;
                        out_msg.keep_alive = h1.keep_alive;
                        copy_hdr_field_16(out_msg.method, h.head, wing_spar::KnownId.Method);
                        copy_hdr_field_512(out_msg.path, h.head, wing_spar::KnownId.Path);
                        copy_hdr_field_256(out_msg.host, h.head, wing_spar::KnownId.Host);
                        copy_hdr_field_128(out_msg.content_type, h.head, wing_spar::KnownId.ContentType);
                        rc = if h.end_stream { STEP_DONE } else { STEP_CONTINUE };
                    },
                    Data b => {
                        if !append_bytes_to_slice(out_body, out_msg.body_len, b.chunk) {
                            rc = STEP_ERROR;
                        } else {
                            rc = if b.end_stream { STEP_DONE } else { STEP_CONTINUE };
                        }
                    },
                    Trailers _ => {
                        rc = STEP_DONE;
                    },
                    _ => {
                        rc = STEP_CONTINUE;
                    },
                }
            },
            Send s => {
                if s.data.len > 0 {
                    let tx_id, tx_len, ok = stage_slice_to_tx(c, s.data);
                    if ok {
                        err_tx_id = tx_id;
                        err_tx_len = tx_len;
                        rc = STEP_SEND;
                    } else {
                        rc = STEP_ERROR;
                    }
                } else {
                    rc = STEP_ERROR;
                }
            },
            NeedBytes _ => {
                rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
            },
            Timer _ => {
                rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
            },
            Close _ => {
                rc = STEP_ERROR;
            },
        }

        if rc == STEP_CONTINUE {
            continue;
        }
        // Stash only unconsumed tail (if any, e.g. partial headers or pipelined next request).
        let rem = wire.len - pos;
        if rem > 0 {
            if rem <= rx_scratch.len {
                rx_scratch[..rem].copy_from(wire[pos..]);
                rx_len = rem;
            } else {
                return STEP_ERROR;
            }
        }
        return rc;
    }
}

// Reads one complete HTTP/1.1 message (request for Role.Server, response for
// Role.Client) over `c` using `wing_spar::h1_step`, preserving trailing keep-alive
// bytes in `rx_scratch[..rx_len]`.
coro fn h1_read_message(
    c: seagull::Conn&,
    h1: wing_spar::H1Conn&,
    rx_scratch: u8[:],
    rx_len: i64&,
    out_msg: H1Message&,
    out_body: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    h1_message_reset(out_msg);
    var got_eof = false;

    loop {
        // Fast skip: if rx_scratch is empty and we haven't seen EOF, go straight to
        // Wait.Recv and parse directly out of zero-copy rx_slice without invoking h1_step twice!
        if rx_len > 0 || got_eof {
            var err_tx_id: u16 = 0;
            var err_tx_len: u32 = 0;
            let rc = h1_step_rx_once(
                c, h1, rx_scratch, rx_len, got_eof, out_msg, out_body, err_tx_id, err_tx_len,
            );
            if rc == STEP_DONE {
                return true;
            }
            if rc == STEP_CONTINUE {
                continue;
            }
            if rc == STEP_SEND {
                if err_tx_len > 0 {
                    let _ = seagull_tcp::send_all(c, err_tx_id, err_tx_len, 0, timeout_ms);
                    seagull::conn_clear_tx(c);
                }
                var dummy_out: u8[16] = [0; 16];
                var dummy_c: i64 = 0;
                let _ = wing_spar::h1_step(h1, wing_spar::Input.Flush, dummy_c, dummy_out[..], seagull::now_ns());
                return false;
            }
            if rc == STEP_ERROR {
                return false;
            }
            if got_eof {
                return false;
            }
        }

        let space = rx_scratch.len - rx_len;
        if space <= 0 {
            return false;
        }
        var rf = seagull_tcp::recv_chunk { c, timeout_ms };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, rok = result(rf);
        if !rok {
            got_eof = true;
            continue;
        }

        // Zero-copy direct parse when rx_scratch is empty (99.9% of keep-alive & short-lived requests).
        if rx_len == 0 {
            var d_tx: u16 = 0;
            var d_len: u32 = 0;
            let drc = h1_step_rx_direct(
                c, h1, rx_id, n, rx_scratch, rx_len, out_msg, out_body, d_tx, d_len,
            );
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            if drc == STEP_DONE {
                return true;
            }
            if drc == STEP_NEED_BYTES {
                continue;
            }
            if drc == STEP_SEND {
                if d_len > 0 {
                    let _ = seagull_tcp::send_all(c, d_tx, d_len, 0, timeout_ms);
                    seagull::conn_clear_tx(c);
                }
                var dummy_out: u8[16] = [0; 16];
                var dummy_c: i64 = 0;
                let _ = wing_spar::h1_step(h1, wing_spar::Input.Flush, dummy_c, dummy_out[..], seagull::now_ns());
                return false;
            }
            return false;
        }

        // Drain rx_id synchronously in chunks that fit into rx_scratch so even a
        // 16 KiB PBUF_RING buffer never overflows a smaller rx_scratch.
        var rx_off: u32 = 0;
        var done_mid_chunk = false;
        var failed_mid_chunk = false;
        while rx_off < n {
            let free = rx_scratch.len - rx_len;
            if free <= 0 {
                failed_mid_chunk = true;
                break;
            }
            let avail = (n - rx_off) as i64;
            let take = if avail < free { avail } else { free };
            let got = http_rx_copy(rx_id, rx_off, rx_scratch[rx_len..rx_len + take]);
            if got <= 0 {
                failed_mid_chunk = true;
                break;
            }
            rx_len += got;
            rx_off += got as u32;

            if rx_off < n {
                loop {
                    var mid_tx: u16 = 0;
                    var mid_len: u32 = 0;
                    let mrc = h1_step_rx_once(
                        c, h1, rx_scratch, rx_len, false, out_msg, out_body, mid_tx, mid_len,
                    );
                    if mrc == STEP_CONTINUE { continue; }
                    if mrc == STEP_DONE { done_mid_chunk = true; break; }
                    if mrc == STEP_NEED_BYTES { break; }
                    if mrc == STEP_SEND && mid_len > 0 {
                        seagull::conn_clear_tx(c);
                    }
                    failed_mid_chunk = true;
                    break;
                }
                if done_mid_chunk || failed_mid_chunk {
                    break;
                }
            }
        }
        // If message finished while more bytes remain in rx_id (e.g. pipelined next req),
        // copy trailing bytes into rx_scratch if room remains before recycling.
        if done_mid_chunk && rx_off < n {
            let rem = (n - rx_off) as i64;
            if rem <= rx_scratch.len - rx_len {
                let got2 = http_rx_copy(rx_id, rx_off, rx_scratch[rx_len..rx_len + rem]);
                if got2 > 0 { rx_len += got2; }
            }
        }
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;

        if done_mid_chunk {
            return true;
        }
        if failed_mid_chunk {
            return false;
        }
    }
    return false;
}

// Reads one complete HTTP/1.1 request on a server connection.
coro fn h1_read_request(
    c: seagull::Conn&,
    h1: wing_spar::H1Conn&,
    rx_scratch: u8[:],
    rx_len: i64&,
    out_req: H1Message&,
    out_body: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    return h1_read_message(c, h1, rx_scratch, rx_len, out_req, out_body, timeout_ms);
}

// Reads one complete HTTP/1.1 response on a client connection.
coro fn h1_read_response(
    c: seagull::Conn&,
    h1: wing_spar::H1Conn&,
    rx_scratch: u8[:],
    rx_len: i64&,
    out_resp: H1Message&,
    out_body: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    return h1_read_message(c, h1, rx_scratch, rx_len, out_resp, out_body, timeout_ms);
}

// Connects to `addr` over seagull_tcp, performs a single HTTP/1.1 request/response
// roundtrip via wing_spar::H1Conn (Role.Client), writes status + body, and closes.
coro fn h1_client_roundtrip(
    addr: seagull::Addr,
    method: const u8[:],
    host: const u8[:],
    path: const u8[:],
    req_body: const u8[:],
    out_status: i32&,
    out_body: u8[:],
    out_body_len: i64&,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    out_status = 0;
    out_body_len = 0;

    var cf = seagull_tcp::tcp_connect { addr, timeout_ms };
    var cev = seagull::Event.Started;
    loop {
        let w, more = resume(cf, cev);
        if !more { break; }
        cev = yield w;
    }
    let fd, cok = result(cf);
    if !cok || fd < 0 {
        return false;
    }

    let cid = seagull::conn_alloc(fd, false, addr);
    if cid == seagull::CONN_NONE {
        seagull::close_sync(fd);
        return false;
    }
    let c .= seagull::conns[cid];

    var h1 = wing_spar::H1Conn { role: wing_spar::Role.Client, .. };
    let h_tx, h_len, h_ok = stage_h1_request_head(c, h1, method, host, path, "", req_body.len);
    if !h_ok {
        seagull::conn_release(cid);
        return false;
    }
    if h_len > 0 {
        let h_flags: u8 = if req_body.len > 0 { seagull::SEND_F_MORE } else { 0 };
        let sent = seagull_tcp::send_all(c, h_tx, h_len, h_flags, timeout_ms);
        seagull::conn_clear_tx(c);
        if !sent {
            seagull::conn_release(cid);
            return false;
        }
    }

    var off: i64 = 0;
    while off < req_body.len {
        let d_tx, d_len, take, d_ok = stage_h1_data_chunk(c, h1, req_body, off);
        if !d_ok {
            seagull::conn_release(cid);
            return false;
        }
        if d_len > 0 {
            let more = off + take < req_body.len;
            let d_flags: u8 = if more { seagull::SEND_F_MORE } else { 0 };
            let sent = seagull_tcp::send_all(c, d_tx, d_len, d_flags, timeout_ms);
            seagull::conn_clear_tx(c);
            if !sent {
                seagull::conn_release(cid);
                return false;
            }
        }
        off += take;
    }

    // Read response into local rx_buf (zero-copy direct parse from rx_slice when rx_len == 0).
    var rx_buf: u8[8192] = [0; 8192];
    var rx_len: i64 = 0;
    var resp = H1Message { .. };
    h1_message_reset(resp);
    var got_eof = false;
    var ok = false;

    loop {
        if rx_len > 0 || got_eof {
            var err_tx_id: u16 = 0;
            var err_tx_len: u32 = 0;
            let rc = h1_step_rx_once(
                c, h1, rx_buf[..], rx_len, got_eof, resp, out_body, err_tx_id, err_tx_len,
            );
            if rc == STEP_DONE {
                ok = true;
                break;
            }
            if rc == STEP_CONTINUE {
                continue;
            }
            if rc == STEP_SEND {
                if err_tx_len > 0 {
                    seagull::conn_clear_tx(c);
                }
                break;
            }
            if rc == STEP_ERROR || got_eof {
                break;
            }
        }

        var rf = seagull_tcp::recv_chunk { c, timeout_ms };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, rok = result(rf);
        if !rok {
            got_eof = true;
            continue;
        }

        if rx_len == 0 {
            var d_tx: u16 = 0;
            var d_len: u32 = 0;
            let drc = h1_step_rx_direct(
                c, h1, rx_id, n, rx_buf[..], rx_len, resp, out_body, d_tx, d_len,
            );
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            if drc == STEP_DONE {
                ok = true;
                break;
            }
            if drc == STEP_NEED_BYTES {
                continue;
            }
            if drc == STEP_SEND && d_len > 0 {
                seagull::conn_clear_tx(c);
            }
            break;
        }

        var rx_off: u32 = 0;
        var done_mid = false;
        var fail_mid = false;
        while rx_off < n {
            let free = rx_buf.len - rx_len;
            if free <= 0 {
                fail_mid = true;
                break;
            }
            let avail = (n - rx_off) as i64;
            let take = if avail < free { avail } else { free };
            let got = http_rx_copy(rx_id, rx_off, rx_buf[rx_len..rx_len + take]);
            if got <= 0 {
                fail_mid = true;
                break;
            }
            rx_len += got;
            rx_off += got as u32;
            if rx_off < n {
                loop {
                    var mtx: u16 = 0;
                    var mlen: u32 = 0;
                    let mrc = h1_step_rx_once(
                        c, h1, rx_buf[..], rx_len, false, resp, out_body, mtx, mlen,
                    );
                    if mrc == STEP_CONTINUE { continue; }
                    if mrc == STEP_DONE { done_mid = true; break; }
                    if mrc == STEP_NEED_BYTES { break; }
                    if mrc == STEP_SEND && mlen > 0 { seagull::conn_clear_tx(c); }
                    fail_mid = true;
                    break;
                }
                if done_mid || fail_mid { break; }
            }
        }
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;

        if done_mid {
            ok = true;
            break;
        }
        if fail_mid {
            break;
        }
    }

    if ok {
        out_status = resp.status;
        out_body_len = resp.body_len;
    }
    seagull::conn_release(cid);
    return ok;
}

// ---- HTTP/2 (h2c) Coroutine API (direct zero-copy RX/TX slabs) ----

fn h2_encode_flush_once(h2: wing_spar::H2Conn&, tx_buf: u8[:]) -> i32, i64 {
    var dummy: i64 = 0;
    let eff = wing_spar::h2_step(h2, wing_spar::Input.Flush, dummy, tx_buf, seagull::now_ns());
    match eff {
        Send s => { return STEP_SEND, s.data.len; },
        NeedBytes _ => { return STEP_NEED_BYTES, 0; },
        Timer _ => { return STEP_NEED_BYTES, 0; },
        Close _ => { return STEP_ERROR, 0; },
        Deliver _ => { return STEP_CONTINUE, 0; },
    }
    return STEP_ERROR, 0;
}

// Non-yielding helper: encodes pending H2 control frames directly into a TX slab (`tx_slice`).
fn stage_h2_flush_tx(c: seagull::Conn&, h2: wing_spar::H2Conn&) -> i32, u16, u32 {
    let raw_id = tx_take_for_size(c.ring, 512);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return STEP_ERROR, 0, 0;
    }
    let tx_id = raw_id as u16;
    let rc, n = h2_encode_flush_once(h2, seagull::tx_slice(tx_id));
    if rc == STEP_SEND && n > 0 {
        seagull::conn_park_tx(c, tx_id);
        return STEP_SEND, tx_id, n as u32;
    }
    seagull::tx_free(c.ring, tx_id);
    return rc, 0, 0;
}

// Flushes pending HTTP/2 control output (client preface, initial SETTINGS, WINDOW_UPDATE)
// directly from Goose-owned TX slabs (zero intermediate `tx_buf` copy).
coro fn h2_flush(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let _ = tx_buf;
    loop {
        let rc, tx_id, n = stage_h2_flush_tx(c, h2);
        if rc == STEP_SEND {
            if n > 0 {
                let ok = seagull_tcp::send_all(c, tx_id, n, 0, timeout_ms);
                seagull::conn_clear_tx(c);
                if !ok { return false; }
            }
            continue;
        }
        if rc == STEP_NEED_BYTES {
            return true;
        }
        if rc == STEP_CONTINUE {
            continue;
        }
        return false;
    }
    return true;
}

fn h2_encode_request_head(
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    method: const u8[:],
    authority: const u8[:],
    path: const u8[:],
    content_type: const u8[:],
    body_len: i64,
    end_stream: bool,
    tx_buf: u8[:],
) -> i64, bool {
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":method", method, true) else { return 0, false; }
    guard quill_push_hdr(q, sc, ":scheme", "http", true) else { return 0, false; }
    guard quill_push_hdr(q, sc, ":authority", authority, true) else { return 0, false; }
    guard quill_push_hdr(q, sc, ":path", path, true) else { return 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, false; }
    }
    if body_len > 0 {
        var cl_buf: u8[32] = [0; 32];
        let cl_n = goose_core::fast_u64toa(body_len as u64, cl_buf[..]);
        guard cl_n > 0 else { return 0, false; }
        guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, false; }
    }

    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h2_step(
        h2,
        wing_spar::Input.SendHead {
            stream_id: stream_id,
            view: view,
            end_stream: end_stream,
        },
        dummy,
        tx_buf,
        seagull::now_ns(),
    );
    match eff {
        Send s => { return s.data.len, true; },
        _ => { return 0, false; },
    }
    return 0, false;
}

fn h2_encode_response_head(
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    status: const u8[:],
    content_type: const u8[:],
    body_len: i64,
    end_stream: bool,
    tx_buf: u8[:],
) -> i64, bool {
    var q = wing_spar::Quill { .. };
    var sc: u8[..16384] = [];
    wing_spar::quill_reset(q, sc);

    guard quill_push_hdr(q, sc, ":status", status, true) else { return 0, false; }
    if content_type.len > 0 {
        guard quill_push_hdr(q, sc, "content-type", content_type, true) else { return 0, false; }
    }
    if body_len >= 0 {
        var cl_buf: u8[32] = [0; 32];
        let cl_n = goose_core::fast_u64toa(body_len as u64, cl_buf[..]);
        guard cl_n > 0 else { return 0, false; }
        guard quill_push_hdr(q, sc, "content-length", cl_buf[..cl_n], true) else { return 0, false; }
    }

    let view = wing_spar::quill_view(q, "", sc[..]);
    var dummy: i64 = 0;
    let eff = wing_spar::h2_step(
        h2,
        wing_spar::Input.SendHead {
            stream_id: stream_id,
            view: view,
            end_stream: end_stream,
        },
        dummy,
        tx_buf,
        seagull::now_ns(),
    );
    match eff {
        Send s => { return s.data.len, true; },
        _ => { return 0, false; },
    }
    return 0, false;
}

fn h2_encode_data_step(
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    data: const u8[:],
    end_stream: bool,
    tx_buf: u8[:],
) -> i32, i64, i64 {
    var consumed: i64 = 0;
    let eff = wing_spar::h2_step(
        h2,
        wing_spar::Input.SendData {
            stream_id: stream_id,
            data: data,
            end_stream: end_stream,
        },
        consumed,
        tx_buf,
        seagull::now_ns(),
    );
    match eff {
        Send s => { return STEP_SEND, s.data.len, consumed; },
        NeedBytes _ => { return STEP_NEED_BYTES, 0, consumed; },
        _ => { return STEP_ERROR, 0, 0; },
    }
    return STEP_ERROR, 0, 0;
}

// Non-yielding zero-copy helper: encodes H2 DATA frame directly into a TX slab (`tx_slice`).
fn stage_h2_data_tx(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    data: const u8[:],
    end_stream: bool,
) -> i32, u16, u32, i64 {
    let raw_id = tx_take_for_size(c.ring, data.len + 16);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return STEP_ERROR, 0, 0, 0;
    }
    let tx_id = raw_id as u16;
    let rc, n, consumed = h2_encode_data_step(h2, stream_id, data, end_stream, seagull::tx_slice(tx_id));
    if rc == STEP_SEND && n > 0 {
        seagull::conn_park_tx(c, tx_id);
        return STEP_SEND, tx_id, n as u32, consumed;
    }
    seagull::tx_free(c.ring, tx_id);
    return rc, 0, 0, consumed;
}

// Non-yielding zero-copy helper: encodes H2 request HEADERS (+ coalesced DATA frame when it
// fits in the same TX slab) directly into `tx_slice`. Returns `(tx_id, wire_len, body_sent, ok)`.
fn stage_h2_request_tx(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    method: const u8[:],
    authority: const u8[:],
    path: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
) -> u16, u32, i64, bool {
    let end_head = body.len == 0;
    let raw_id = tx_take_for_size(c.ring, 512 + body.len);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let h_len, ok_h = h2_encode_request_head(
        h2, stream_id, method, authority, path, content_type, body.len, end_head, out,
    );
    if !ok_h {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, 0, false;
    }
    var total_len = h_len;
    var body_sent: i64 = 0;
    if !end_head && out.len - h_len >= body.len + 16 {
        let drc, dn, consumed = h2_encode_data_step(h2, stream_id, body, true, out[h_len..]);
        if drc == STEP_SEND && dn > 0 {
            total_len = h_len + dn;
            body_sent = consumed;
        }
    }
    if total_len == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, body_sent, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, total_len as u32, body_sent, true;
}

// Non-yielding zero-copy helper: encodes H2 response HEADERS (+ coalesced DATA frame when it
// fits in the same TX slab) directly into `tx_slice`. Returns `(tx_id, wire_len, body_sent, ok)`.
fn stage_h2_response_tx(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    status: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
) -> u16, u32, i64, bool {
    let end_head = body.len == 0;
    let raw_id = tx_take_for_size(c.ring, 512 + body.len);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let out = seagull::tx_slice(tx_id);
    let h_len, ok_h = h2_encode_response_head(
        h2, stream_id, status, content_type, body.len, end_head, out,
    );
    if !ok_h {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, 0, false;
    }
    var total_len = h_len;
    var body_sent: i64 = 0;
    if !end_head && out.len - h_len >= body.len + 16 {
        let drc, dn, consumed = h2_encode_data_step(h2, stream_id, body, true, out[h_len..]);
        if drc == STEP_SEND && dn > 0 {
            total_len = h_len + dn;
            body_sent = consumed;
        }
    }
    if total_len == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, body_sent, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, total_len as u32, body_sent, true;
}

// Non-yielding zero-copy helper: encodes H2 response HEADERS only directly into `tx_slice`.
fn stage_h2_response_head_tx(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    status: const u8[:],
    content_type: const u8[:],
    content_len: i64,
    end_stream: bool,
) -> u16, u32, bool {
    let raw_id = tx_take_for_size(c.ring, 512);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let h_len, ok = h2_encode_response_head(
        h2, stream_id, status, content_type, content_len, end_stream, seagull::tx_slice(tx_id),
    );
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    if h_len == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, h_len as u32, true;
}

// Non-yielding zero-copy helper: encodes H2 GOAWAY directly into `tx_slice`.
fn stage_h2_goaway_tx(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    last_stream_id: u32,
    code: u32,
) -> u16, u32, bool {
    let raw_id = tx_take_for_size(c.ring, 128);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let n, ok = h2_encode_goaway(h2, last_stream_id, code, seagull::tx_slice(tx_id));
    if !ok {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    if n == 0 {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, true;
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, n as u32, true;
}

// Attempts to send HTTP/2 DATA frame(s) for `stream_id` starting at `start_off`,
// encoding directly into Goose-owned TX slabs (zero intermediate `tx_buf` copy).
// Returns the new byte offset (`>= 0`, where `== data.len` means complete and
// `< data.len` means blocked by peer flow-control window), or `-1` on error.
coro fn h2_try_send_data(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    data: const u8[:],
    start_off: i64,
    end_stream: bool,
    tx_buf: u8[:],
    timeout_ms: u32,
) -> i64 resume seagull::Event {
    let _ = tx_buf;
    var off = start_off;
    loop {
        let rc, tx_id, n, consumed = stage_h2_data_tx(
            c, h2, stream_id, data[off..], end_stream,
        );
        if rc == STEP_NEED_BYTES {
            return off;
        }
        if rc != STEP_SEND {
            return -1;
        }
        let more = off + consumed < data.len;
        let flags: u8 = if more { seagull::SEND_F_MORE } else { 0 };
        if n > 0 {
            let ok = seagull_tcp::send_all(c, tx_id, n, flags, timeout_ms);
            seagull::conn_clear_tx(c);
            if !ok { return -1; }
        }
        off += consumed;
        if off >= data.len {
            return off;
        }
    }
    return off;
}

// Non-yielding helper: debits H2 stream + connection flow-control windows via
// `wing_spar::h2_prepare_data_frame`, writes only the 9-byte DATA frame header directly
// into a small TX slab (`tx_slice`), and stages a 2-iovec scatter-gather `send_iov`
// pairing `[IOV_SRC_TX (9B header), payload_src (payload_id @ payload_off, take bytes)]`.
fn stage_h2_data_iov(
    c:           seagull::Conn&,
    h2:          wing_spar::H2Conn&,
    stream_id:   u32,
    payload_src: u8,
    payload_id:  u16,
    payload_off: u32,
    payload_rem: u32,
    end_stream:  bool,
) -> i32, u16, u32, u32 {
    let raw_id = seagull::tx_alloc(c.ring, false);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return STEP_ERROR, 0, 0, 0;
    }
    let hdr_tx = raw_id as u16;
    let hdr_dst = seagull::tx_slice(hdr_tx);
    let take_i64, eff = wing_spar::h2_prepare_data_frame(
        h2, stream_id, payload_rem, end_stream, hdr_dst,
    );
    var hdr_len: u32 = 0;
    let rc = match eff {
        Send s => {
            hdr_len = s.data.len as u32;
            STEP_SEND
        },
        NeedBytes _ => STEP_NEED_BYTES,
        _ => STEP_ERROR,
    };
    if rc != STEP_SEND || hdr_len == 0 {
        seagull::tx_free(c.ring, hdr_tx);
        return rc, 0, 0, 0;
    }
    let take = take_i64 as u32;
    let r0 = seagull::tx_iov_reset(c.ring, hdr_tx);
    let p1 = seagull::tx_iov_push(c.ring, hdr_tx, seagull_tcp::IOV_SRC_TX, hdr_tx, 0, hdr_len);
    var p2: i32 = 0;
    if take > 0 {
        p2 = seagull::tx_iov_push(c.ring, hdr_tx, payload_src, payload_id, payload_off, take);
    }
    if r0 < 0 || p1 < 0 || p2 < 0 {
        seagull::tx_free(c.ring, hdr_tx);
        return STEP_ERROR, 0, 0, 0;
    }
    seagull::conn_park_tx(c, hdr_tx);
    return STEP_SEND, hdr_tx, hdr_len + take, take;
}

// Zero-copy scatter-gather HTTP/2 DATA sender: pairs each 9-byte H2 DATA frame header
// (written directly into a small TX slab via `h2_prepare_data_frame`) with the caller's
// registered slab (`IOV_SRC_DMA`, `IOV_SRC_TX`, or `IOV_SRC_RX`) in one `send_iov` SQE.
// Returns new byte offset (`== total_len` when done, `< total_len` if flow-control blocked,
// or `-1` on error).
coro fn h2_try_send_data_slab(
    c:           seagull::Conn&,
    h2:          wing_spar::H2Conn&,
    stream_id:   u32,
    payload_src: u8,
    payload_id:  u16,
    start_off:   u32,
    total_len:   u32,
    end_stream:  bool,
    flags:       u8,
    timeout_ms:  u32,
) -> i64 resume seagull::Event {
    var off: u32 = start_off;
    loop {
        let rem: u32 = if off < total_len { total_len - off } else { 0 };
        let rc, hdr_tx, wire_len, take = stage_h2_data_iov(
            c, h2, stream_id, payload_src, payload_id, off, rem, end_stream,
        );
        if rc == STEP_NEED_BYTES {
            return off;
        }
        if rc != STEP_SEND {
            return -1;
        }
        let more = off + take < total_len;
        let send_flags: u8 = if more { flags | seagull::SEND_F_MORE } else { flags };
        var sf = seagull_tcp::send_iov { c, hdr_tx, send_flags, timeout_ms };
        var sev = seagull::Event.Started;
        loop {
            let w, more_s = resume(sf, sev);
            if !more_s { break; }
            sev = yield w;
        }
        let sent, ok = result(sf);
        seagull::conn_clear_tx(c);
        if !ok || sent != wire_len {
            return -1;
        }
        off += take;
        if off >= total_len {
            return off;
        }
    }
    return off;
}

// Sends HTTP/2 DATA frame(s) for `stream_id` over `c`.
coro fn h2_send_data(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    data: const u8[:],
    end_stream: bool,
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let sent = h2_try_send_data(c, h2, stream_id, data, 0, end_stream, tx_buf, timeout_ms);
    return sent == data.len;
}

// Sends an HTTP/2 request (HEADERS + optional DATA, coalesced into 1 TX slab / 1 SQE
// when the body fits) on `stream_id` directly from Goose-owned TX slabs.
// Automatically prepends the RFC 9113 client connection preface + SETTINGS on the first call.
coro fn h2_send_request(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    method: const u8[:],
    authority: const u8[:],
    path: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let tx_id, n, body_sent, ok = stage_h2_request_tx(
        c, h2, stream_id, method, authority, path, content_type, body,
    );
    if !ok {
        return false;
    }
    let more_body = body_sent < body.len;
    let flags: u8 = if more_body { seagull::SEND_F_MORE } else { 0 };
    if n > 0 {
        let sent = seagull_tcp::send_all(c, tx_id, n, flags, timeout_ms);
        seagull::conn_clear_tx(c);
        if !sent { return false; }
    }
    if more_body {
        let sent_end = h2_try_send_data(c, h2, stream_id, body, body_sent, true, tx_buf, timeout_ms);
        return sent_end == body.len;
    }
    return true;
}

// Sends HTTP/2 response HEADERS on `stream_id` directly from a Goose-owned TX slab
// (set `end_stream = false` to stream DATA later).
coro fn h2_send_response_head(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    status: const u8[:],
    content_type: const u8[:],
    content_len: i64,
    end_stream: bool,
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let _ = tx_buf;
    let tx_id, n, ok = stage_h2_response_head_tx(
        c, h2, stream_id, status, content_type, content_len, end_stream,
    );
    if !ok {
        return false;
    }
    if n > 0 {
        let sent = seagull_tcp::send_all(c, tx_id, n, 0, timeout_ms);
        seagull::conn_clear_tx(c);
        return sent;
    }
    return true;
}

// Sends a complete HTTP/2 response (HEADERS + optional DATA, coalesced into 1 TX slab / 1 SQE
// when the body fits) on `stream_id` directly from Goose-owned TX slabs.
coro fn h2_send_response(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    stream_id: u32,
    status: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let tx_id, n, body_sent, ok = stage_h2_response_tx(
        c, h2, stream_id, status, content_type, body,
    );
    if !ok {
        return false;
    }
    let more_body = body_sent < body.len;
    let flags: u8 = if more_body { seagull::SEND_F_MORE } else { 0 };
    if n > 0 {
        let sent = seagull_tcp::send_all(c, tx_id, n, flags, timeout_ms);
        seagull::conn_clear_tx(c);
        if !sent { return false; }
    }
    if more_body {
        let sent_end = h2_try_send_data(c, h2, stream_id, body, body_sent, true, tx_buf, timeout_ms);
        return sent_end == body.len;
    }
    return true;
}

fn h2_encode_goaway(h2: wing_spar::H2Conn&, last_stream_id: u32, code: u32, tx_buf: u8[:]) -> i64, bool {
    var dummy: i64 = 0;
    let eff = wing_spar::h2_step(
        h2,
        wing_spar::Input.GoAway { last_stream_id: last_stream_id, code: code },
        dummy,
        tx_buf,
        seagull::now_ns(),
    );
    match eff {
        Send s => { return s.data.len, true; },
        _ => { return 0, false; },
    }
    return 0, false;
}

// Sends an HTTP/2 GOAWAY frame over `c` directly from a Goose-owned TX slab.
coro fn h2_send_goaway(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    last_stream_id: u32,
    code: u32,
    tx_buf: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let _ = tx_buf;
    let tx_id, n, ok = stage_h2_goaway_tx(c, h2, last_stream_id, code);
    if !ok {
        return false;
    }
    if n > 0 {
        let sent = seagull_tcp::send_all(c, tx_id, n, 0, timeout_ms);
        seagull::conn_clear_tx(c);
        return sent;
    }
    return true;
}

// Synchronous single-step HTTP/2 inbound decoder: copies all borrowed HPACK
// headers or DATA bytes into owned `out_ev` / `out_data` before returning.
fn h2_step_rx_once(
    h2: wing_spar::H2Conn&,
    rx_buf: u8[:],
    rx_len: i64&,
    eof: bool,
    tx_buf: u8[:],
    out_ev: H2Event&,
    out_data: u8[:],
) -> i32, i64 {
    h2_event_reset(out_ev);
    var consumed: i64 = 0;
    let eff = wing_spar::h2_step(
        h2,
        wing_spar::Input.Bytes { data: rx_buf[..rx_len], eof: eof },
        consumed,
        tx_buf,
        seagull::now_ns(),
    );

    var rc: i32 = STEP_ERROR;
    var tx_n: i64 = 0;
    match eff {
        Deliver d => {
            match d.ev {
                Headers h => {
                    out_ev.kind = H2EventKind.Headers;
                    out_ev.stream_id = h.stream_id;
                    out_ev.end_stream = h.end_stream;
                    out_ev.status = h.head.status_code;
                    out_ev.content_length = h.head.cl_val;
                    copy_hdr_field_16(out_ev.method, h.head, wing_spar::KnownId.Method);
                    copy_hdr_field_512(out_ev.path, h.head, wing_spar::KnownId.Path);
                    copy_hdr_field_256(out_ev.authority, h.head, wing_spar::KnownId.Authority);
                    copy_hdr_field_128(out_ev.content_type, h.head, wing_spar::KnownId.ContentType);
                    rc = STEP_DELIVER;
                },
                Data b => {
                    out_ev.kind = H2EventKind.Data;
                    out_ev.stream_id = b.stream_id;
                    out_ev.end_stream = b.end_stream;
                    if b.chunk.len > out_data.len {
                        rc = STEP_ERROR;
                    } else {
                        if b.chunk.len > 0 {
                            out_data[..b.chunk.len].copy_from(b.chunk);
                        }
                        out_ev.data_len = b.chunk.len;
                        rc = STEP_DELIVER;
                    }
                },
                Trailers t => {
                    out_ev.kind = H2EventKind.Trailers;
                    out_ev.stream_id = t.stream_id;
                    out_ev.end_stream = true;
                    rc = STEP_DELIVER;
                },
                StreamReset r => {
                    out_ev.kind = H2EventKind.StreamReset;
                    out_ev.stream_id = r.stream_id;
                    out_ev.error_code = r.code;
                    rc = STEP_DELIVER;
                },
                GoAway g => {
                    out_ev.kind = H2EventKind.GoAway;
                    out_ev.last_stream_id = g.last_stream_id;
                    out_ev.error_code = g.code;
                    rc = STEP_DELIVER;
                },
            }
        },
        Send s => {
            tx_n = s.data.len;
            rc = STEP_SEND;
        },
        NeedBytes _ => {
            rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
        },
        Timer _ => {
            rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
        },
        Close cl => {
            out_ev.kind = H2EventKind.Closed;
            out_ev.error_code = cl.wire_code;
            rc = STEP_ERROR;
        },
    }

    if consumed > 0 {
        rx_consume_slice(rx_buf, rx_len, consumed);
    }
    return rc, tx_n;
}

fn h2_needs_window_update(h2: const wing_spar::H2Conn&) -> bool {
    if h2.conn_recv_consumed >= wing_spar::H2_WINDOW_UPDATE_THRESH {
        return true;
    }
    for i in wing_spar::MAX_H2_STREAMS {
        let st = h2.streams[i].state;
        let open_r = st == wing_spar::H2StreamState.Open ||
            st == wing_spar::H2StreamState.HalfClosedLocal;
        if open_r && h2.streams[i].recv_consumed >= wing_spar::H2_WINDOW_UPDATE_THRESH {
            return true;
        }
    }
    return false;
}

// Zero-copy fast path: decodes HTTP/2 frames directly out of kernel PBUF_RING
// `rx_slice(rx_id, 0, n)` when `rx_buf` is empty (`rx_len == 0`), copying only
// unconsumed tail bytes (if any) into `rx_buf` and staging any control reply
// directly into a TX slab (`out_tx_id`, `out_tx_len`).
fn h2_step_rx_direct(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    rx_id: u16,
    n: u32,
    rx_buf: u8[:],
    rx_len: i64&,
    out_ev: H2Event&,
    out_data: u8[:],
    wake_on_control: bool,
    out_tx_id: u16&,
    out_tx_len: u32&,
) -> i32 {
    let wire = seagull::rx_slice(rx_id, 0, n);
    var pos: i64 = 0;
    var ctrl_out: u8[1024] = [0; 1024];
    out_tx_id = 0;
    out_tx_len = 0;

    loop {
        h2_event_reset(out_ev);
        var consumed: i64 = 0;
        let eff = wing_spar::h2_step(
            h2,
            wing_spar::Input.Bytes { data: wire[pos..], eof: false },
            consumed,
            ctrl_out[..],
            seagull::now_ns(),
        );
        pos += consumed;

        var rc: i32 = STEP_ERROR;
        match eff {
            Deliver d => {
                match d.ev {
                    Headers h => {
                        out_ev.kind = H2EventKind.Headers;
                        out_ev.stream_id = h.stream_id;
                        out_ev.end_stream = h.end_stream;
                        out_ev.status = h.head.status_code;
                        out_ev.content_length = h.head.cl_val;
                        copy_hdr_field_16(out_ev.method, h.head, wing_spar::KnownId.Method);
                        copy_hdr_field_512(out_ev.path, h.head, wing_spar::KnownId.Path);
                        copy_hdr_field_256(out_ev.authority, h.head, wing_spar::KnownId.Authority);
                        copy_hdr_field_128(out_ev.content_type, h.head, wing_spar::KnownId.ContentType);
                        rc = STEP_DELIVER;
                    },
                    Data b => {
                        out_ev.kind = H2EventKind.Data;
                        out_ev.stream_id = b.stream_id;
                        out_ev.end_stream = b.end_stream;
                        if b.chunk.len > out_data.len {
                            rc = STEP_ERROR;
                        } else {
                            if b.chunk.len > 0 {
                                out_data[..b.chunk.len].copy_from(b.chunk);
                            }
                            out_ev.data_len = b.chunk.len;
                            rc = STEP_DELIVER;
                        }
                    },
                    Trailers t => {
                        out_ev.kind = H2EventKind.Trailers;
                        out_ev.stream_id = t.stream_id;
                        out_ev.end_stream = true;
                        rc = STEP_DELIVER;
                    },
                    StreamReset r => {
                        out_ev.kind = H2EventKind.StreamReset;
                        out_ev.stream_id = r.stream_id;
                        out_ev.error_code = r.code;
                        rc = STEP_DELIVER;
                    },
                    GoAway g => {
                        out_ev.kind = H2EventKind.GoAway;
                        out_ev.last_stream_id = g.last_stream_id;
                        out_ev.error_code = g.code;
                        rc = STEP_DELIVER;
                    },
                }
            },
            Send s => {
                if s.data.len > 0 {
                    let tx_id, tx_len, ok = stage_slice_to_tx(c, s.data);
                    if ok {
                        out_tx_id = tx_id;
                        out_tx_len = tx_len;
                        rc = STEP_SEND;
                    } else {
                        rc = STEP_ERROR;
                    }
                } else {
                    rc = STEP_SEND;
                }
            },
            NeedBytes _ => {
                rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
            },
            Timer _ => {
                rc = if consumed > 0 { STEP_CONTINUE } else { STEP_NEED_BYTES };
            },
            Close cl => {
                out_ev.kind = H2EventKind.Closed;
                out_ev.error_code = cl.wire_code;
                rc = STEP_ERROR;
            },
        }

        if rc == STEP_CONTINUE && !wake_on_control {
            continue;
        }
        // Copy only unconsumed trailing bytes (e.g. next frame in TCP segment) into rx_buf.
        let rem = wire.len - pos;
        if rem > 0 {
            if rem <= rx_buf.len {
                rx_buf[..rem].copy_from(wire[pos..]);
                rx_len = rem;
            } else {
                out_ev.kind = H2EventKind.Closed;
                return STEP_ERROR;
            }
        }
        return rc;
    }
}

// Drives wing_spar::h2_step over live seagull_tcp until one application-level
// H2Event (Headers, Data, Trailers, StreamReset, GoAway) is delivered or the
// connection closes. Uses zero-copy direct `rx_slice` decoding when `rx_len == 0`
// and direct `tx_slice` slabs for control replies. When `wake_on_control` is true,
// also returns `true` with `H2EventKind.None` after processing inbound control frames
// (WINDOW_UPDATE, SETTINGS, etc.) so callers can immediately flush flow-control-blocked DATA.
coro fn h2_drive_step_ex(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    rx_buf: u8[:],
    rx_len: i64&,
    tx_buf: u8[:],
    out_ev: H2Event&,
    out_data: u8[:],
    timeout_ms: u32,
    wake_on_control: bool,
) -> bool resume seagull::Event {
    var got_eof = false;

    loop {
        if rx_len > 0 || got_eof || h2.pending_close != wing_spar::ProtoError.None {
            let rc, tx_n = h2_step_rx_once(h2, rx_buf, rx_len, got_eof, tx_buf, out_ev, out_data);
            if rc == STEP_DELIVER {
                // Auto-flush any pending connection/stream WINDOW_UPDATE control frames.
                if h2_needs_window_update(h2) {
                    let _ = h2_flush(c, h2, tx_buf, timeout_ms);
                }
                return true;
            }
            if rc == STEP_SEND {
                if tx_n > 0 {
                    let ok = seagull_tcp::send_bytes(c, tx_buf[..tx_n], 0, timeout_ms);
                    if !ok {
                        out_ev.kind = H2EventKind.Closed;
                        return false;
                    }
                }
                if h2.pending_close != wing_spar::ProtoError.None {
                    let _, _ = h2_encode_flush_once(h2, tx_buf);
                    out_ev.kind = H2EventKind.Closed;
                    return false;
                }
                if wake_on_control {
                    h2_event_reset(out_ev);
                    return true;
                }
                continue;
            }
            if rc == STEP_CONTINUE {
                if wake_on_control {
                    h2_event_reset(out_ev);
                    return true;
                }
                continue;
            }
            if rc == STEP_ERROR {
                return false;
            }
            if got_eof {
                out_ev.kind = H2EventKind.Closed;
                return false;
            }
        }

        let space = rx_buf.len - rx_len;
        if space <= 0 {
            out_ev.kind = H2EventKind.Closed;
            return false;
        }

        var rf = seagull_tcp::recv_chunk { c, timeout_ms };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, rok = result(rf);
        if !rok {
            got_eof = true;
            continue;
        }

        // Zero-copy direct parse from PBUF_RING `rx_slice` when `rx_buf` is empty.
        if rx_len == 0 {
            var d_tx: u16 = 0;
            var d_len: u32 = 0;
            let drc = h2_step_rx_direct(
                c, h2, rx_id, n, rx_buf, rx_len, out_ev, out_data, wake_on_control, d_tx, d_len,
            );
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            if drc == STEP_DELIVER {
                if h2_needs_window_update(h2) {
                    let _ = h2_flush(c, h2, tx_buf, timeout_ms);
                }
                return true;
            }
            if drc == STEP_SEND {
                if d_len > 0 {
                    let ok = seagull_tcp::send_all(c, d_tx, d_len, 0, timeout_ms);
                    seagull::conn_clear_tx(c);
                    if !ok {
                        out_ev.kind = H2EventKind.Closed;
                        return false;
                    }
                }
                if h2.pending_close != wing_spar::ProtoError.None {
                    let _, _ = h2_encode_flush_once(h2, tx_buf);
                    out_ev.kind = H2EventKind.Closed;
                    return false;
                }
                if wake_on_control {
                    h2_event_reset(out_ev);
                    return true;
                }
                continue;
            }
            if drc == STEP_CONTINUE {
                if wake_on_control {
                    h2_event_reset(out_ev);
                    return true;
                }
                continue;
            }
            if drc == STEP_NEED_BYTES {
                continue;
            }
            return false;
        }

        if n > space {
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            out_ev.kind = H2EventKind.Closed;
            return false;
        }
        let got = http_rx_copy(rx_id, 0, rx_buf[rx_len..rx_len + n]);
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        if got <= 0 {
            got_eof = true;
            continue;
        }
        rx_len += got;
    }
    return false;
}

coro fn h2_drive_step(
    c: seagull::Conn&,
    h2: wing_spar::H2Conn&,
    rx_buf: u8[:],
    rx_len: i64&,
    tx_buf: u8[:],
    out_ev: H2Event&,
    out_data: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    return h2_drive_step_ex(c, h2, rx_buf, rx_len, tx_buf, out_ev, out_data, timeout_ms, false);
}
