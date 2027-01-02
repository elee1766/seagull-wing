// Standalone live HTTP/1.1 & HTTP/2 (h2c) conformance server for seagull_wing.http.
//
// Usage:
//   ./h1_h2_server [--mode h1|h2c] [--port N]
//
// Defaults: --mode h2c --port 18080 (binds 127.0.0.1:<port>, reuseport=false).
// Prints "READY <mode> <port>" (flushed) once listening.
import std;
import os;
import slot_pool;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import seagull from "elee1766/seagull@main";
import seagull.tcp;
import wing_base from "Lemon4ksan/goose-wing@main";
import wing_base.spar;
import seagull_wing from "..";
import seagull_wing.http;

const MODE_H1:  u8 = 1;
const MODE_H2C: u8 = 2;

const KIND_NONE: u8 = 0;
const KIND_H1:   u8 = 1;
const KIND_H2:   u8 = 2;

const MAX_CONNS:      i64 = 64;
const IO_TIMEOUT_MS:  u32 = 10000;
const H2_ECHO_CAP:    i64 = 4096;

const H1_ROOT_BODY: const u8[:] = "hello from seagull-wing h1\n";
const H1_JSON_BODY: const u8[:] = "{\"ok\":true,\"server\":\"seagull-wing\",\"proto\":\"h1\"}\n";
const H1_404_BODY:  const u8[:] = "not found\n";
const H2_ROOT_BODY: const u8[:] = "hello from seagull-wing h2\n";

// ---- Per-connection static buffer pools (stable addresses across yields) ----

struct H1ConnBuf {
    h1:      wing_spar::H1Conn            = wing_spar::H1Conn { .. },
    req:     seagull_wing_http::H1Message = seagull_wing_http::H1Message { .. },
    rx:      u8[32768]                    = [0; 32768],
    rx_len:  i64                          = 0,
    body:    u8[65536]                    = [0; 65536],
    hdr_out: u8[2048]                     = [0; 2048],
}

struct H2ReqSlot {
    active:        bool         = false,
    stream_id:     u32          = 0,
    is_post:       bool         = false,
    is_head:       bool         = false,
    is_echo:       bool         = false,
    body_overflow: bool         = false,
    tx_pending:    bool         = false,
    tx_off:        i64          = 0,
    body:          u8[..4096]   = [],
}

struct H2ConnBuf {
    h2:     wing_spar::H2Conn          = wing_spar::H2Conn { .. },
    rx:     u8[32768]                  = [0; 32768],
    rx_len: i64                        = 0,
    tx:     u8[24576]                  = [0; 24576],
    ev:     seagull_wing_http::H2Event = seagull_wing_http::H2Event { .. },
    chunk:  u8[16384]                  = [0; 16384],
    reqs:   H2ReqSlot[16]              = [H2ReqSlot { .. }; 16],
}

var g_h1_bufs:     H1ConnBuf[64] = [H1ConnBuf { .. }; 64];
var g_h1_buf_free: u32[>..]      = [];

var g_h2_bufs:     H2ConnBuf[64] = [H2ConnBuf { .. }; 64];
var g_h2_buf_free: u32[>..]      = [];

var g_mode:      u8  = MODE_H2C;
var g_listen_fd: i32 = -1;

fn init_buf_pools() {
    g_h1_buf_free.clear();
    g_h2_buf_free.clear();
    var i: i64 = MAX_CONNS;
    while i > 0 {
        i -= 1;
        g_h1_buf_free.push(i as u32);
        g_h2_buf_free.push(i as u32);
    }
}

fn alloc_h1_buf() -> u32, bool {
    if g_h1_buf_free.len == 0 {
        return 0, false;
    }
    return g_h1_buf_free.pop(), true;
}

fn free_h1_buf(idx: u32) {
    if idx < MAX_CONNS {
        g_h1_buf_free.push(idx);
    }
}

fn alloc_h2_buf() -> u32, bool {
    if g_h2_buf_free.len == 0 {
        return 0, false;
    }
    return g_h2_buf_free.pop(), true;
}

fn free_h2_buf(idx: u32) {
    if idx < MAX_CONNS {
        g_h2_buf_free.push(idx);
    }
}

// ---- Path & H2 request tracking helpers ----

fn strip_query(raw_path: const u8[:]) -> const u8[:] {
    let head, _, found = goose_core::split_once_byte(raw_path, '?');
    if found {
        return head;
    }
    return raw_path;
}

fn h2_reqs_clear(reqs: H2ReqSlot[:]) {
    for i in reqs.len {
        reqs[i].active = false;
        reqs[i].stream_id = 0;
        reqs[i].is_post = false;
        reqs[i].is_head = false;
        reqs[i].is_echo = false;
        reqs[i].body_overflow = false;
        reqs[i].tx_pending = false;
        reqs[i].tx_off = 0;
        reqs[i].body.clear();
    }
}

fn h2_has_pending_tx(reqs: const H2ReqSlot[:]) -> bool {
    for i in reqs.len {
        if reqs[i].active && reqs[i].tx_pending {
            return true;
        }
    }
    return false;
}

fn h2_req_find(reqs: const H2ReqSlot[:], sid: u32) -> i64 {
    for i in reqs.len {
        if reqs[i].active && reqs[i].stream_id == sid {
            return i;
        }
    }
    return -1;
}

fn h2_req_open(
    reqs: H2ReqSlot[:],
    sid: u32,
    is_post: bool,
    is_head: bool,
    is_echo: bool,
) -> i64 {
    let existing = h2_req_find(reqs, sid);
    var idx = existing;
    if idx < 0 {
        for i in reqs.len {
            if !reqs[i].active {
                idx = i;
                break;
            }
        }
    }
    if idx < 0 {
        return -1;
    }
    reqs[idx].active = true;
    reqs[idx].stream_id = sid;
    reqs[idx].is_post = is_post;
    reqs[idx].is_head = is_head;
    reqs[idx].is_echo = is_echo;
    reqs[idx].body_overflow = false;
    reqs[idx].tx_pending = false;
    reqs[idx].tx_off = 0;
    reqs[idx].body.clear();
    return idx;
}

fn h2_req_free(reqs: H2ReqSlot[:], idx: i64) {
    if idx >= 0 && idx < reqs.len {
        reqs[idx].active = false;
        reqs[idx].stream_id = 0;
        reqs[idx].is_post = false;
        reqs[idx].is_head = false;
        reqs[idx].is_echo = false;
        reqs[idx].body_overflow = false;
        reqs[idx].tx_pending = false;
        reqs[idx].tx_off = 0;
        reqs[idx].body.clear();
    }
}

// ---- HTTP/1.1 connection coroutine ----

coro fn h1_send_head_only(
    c: seagull::Conn&,
    hdr_out: u8[:],
    status: const u8[:],
    content_type: const u8[:],
    content_len: u64,
    keep_alive: bool,
) -> bool resume seagull::Event {
    let hlen, hok = seagull_wing_http::h1_format_static_headers(
        status, content_type, content_len, keep_alive, hdr_out,
    );
    if !hok || hlen <= 0 {
        return false;
    }
    return seagull_tcp::send_bytes(c, hdr_out[..hlen], 0, IO_TIMEOUT_MS);
}

// Stages headers + body into ONE TX slab when they fit (1 SQE instead of 2).
fn stage_close_resp_single(c: seagull::Conn&, hdrs: const u8[:], body: const u8[:]) -> u16, u32, bool {
    let total = hdrs.len + body.len;
    let raw_id = seagull_tcp::tx_alloc_best(c.ring, total > 4096);
    if raw_id < 0 {
        return 0, 0, false;
    }
    let tx_id = raw_id as u16;
    let dst = seagull::tx_slice(tx_id);
    if total > dst.len {
        seagull::tx_free(c.ring, tx_id);
        return 0, 0, false;
    }
    dst[..hdrs.len].copy_from(hdrs);
    if body.len > 0 {
        dst[hdrs.len..total].copy_from(body);
    }
    seagull::conn_park_tx(c, tx_id);
    return tx_id, total as u32, true;
}

coro fn h1_send_with_close(
    c: seagull::Conn&,
    hdr_out: u8[:],
    status: const u8[:],
    content_type: const u8[:],
    body: const u8[:],
) -> bool resume seagull::Event {
    let hlen, hok = seagull_wing_http::h1_format_static_headers(
        status, content_type, body.len as u64, false, hdr_out,
    );
    if !hok || hlen <= 0 {
        return false;
    }
    // Single-SQE fast path when headers + body fit in one TX slab.
    let tx_id, total_len, staged = stage_close_resp_single(c, hdr_out[..hlen], body);
    if staged {
        let ok = seagull_tcp::send_all(c, tx_id, total_len, 0, IO_TIMEOUT_MS);
        seagull::conn_clear_tx(c);
        return ok;
    }
    let flags: u8 = if body.len > 0 { seagull::SEND_F_MORE } else { 0 };
    let sent_h = seagull_tcp::send_bytes(c, hdr_out[..hlen], flags, IO_TIMEOUT_MS);
    if !sent_h {
        return false;
    }
    if body.len > 0 {
        return seagull_tcp::send_bytes(c, body, 0, IO_TIMEOUT_MS);
    }
    return true;
}

coro fn h1_conn_handler(
    c: seagull::Conn&,
    bidx: u32,
) -> bool resume seagull::Event {
    wing_spar::h1_reset(g_h1_bufs[bidx].h1, wing_spar::Role.Server, false);
    g_h1_bufs[bidx].rx_len = 0;

    loop {
        let rok = seagull_wing_http::h1_read_request(
            c,
            g_h1_bufs[bidx].h1,
            g_h1_bufs[bidx].rx[..],
            g_h1_bufs[bidx].rx_len,
            g_h1_bufs[bidx].req,
            g_h1_bufs[bidx].body[..],
            IO_TIMEOUT_MS,
        );
        if !rok {
            return true;
        }

        let keep_alive = g_h1_bufs[bidx].req.keep_alive;
        let is_get = g_h1_bufs[bidx].req.method[..] == "GET";
        let is_head = g_h1_bufs[bidx].req.method[..] == "HEAD";
        let is_post = g_h1_bufs[bidx].req.method[..] == "POST";
        let path = strip_query(g_h1_bufs[bidx].req.path[..]);

        var sok = false;
        if is_head && path == "/" {
            sok = h1_send_head_only(
                c, g_h1_bufs[bidx].hdr_out[..], "200", "text/plain", H1_ROOT_BODY.len as u64, keep_alive,
            );
        } else if is_head && path == "/json" {
            sok = h1_send_head_only(
                c, g_h1_bufs[bidx].hdr_out[..], "200", "application/json", H1_JSON_BODY.len as u64, keep_alive,
            );
        } else if is_head {
            sok = h1_send_head_only(
                c, g_h1_bufs[bidx].hdr_out[..], "404", "text/plain", H1_404_BODY.len as u64, keep_alive,
            );
        } else if is_get && path == "/" {
            if keep_alive {
                sok = seagull_wing_http::h1_send_response(
                    c, g_h1_bufs[bidx].h1, "200", "text/plain", H1_ROOT_BODY, IO_TIMEOUT_MS,
                );
            } else {
                sok = h1_send_with_close(
                    c, g_h1_bufs[bidx].hdr_out[..], "200", "text/plain", H1_ROOT_BODY,
                );
            }
        } else if is_get && path == "/json" {
            if keep_alive {
                sok = seagull_wing_http::h1_send_response(
                    c, g_h1_bufs[bidx].h1, "200", "application/json", H1_JSON_BODY, IO_TIMEOUT_MS,
                );
            } else {
                sok = h1_send_with_close(
                    c, g_h1_bufs[bidx].hdr_out[..], "200", "application/json", H1_JSON_BODY,
                );
            }
        } else if is_post && path == "/echo" {
            let blen = g_h1_bufs[bidx].req.body_len;
            let safe_len = if blen >= 0 && blen <= g_h1_bufs[bidx].body.len { blen } else { 0 };
            let ct: const u8[:] = if g_h1_bufs[bidx].req.content_type.len > 0 {
                g_h1_bufs[bidx].req.content_type[..]
            } else {
                "text/plain"
            };
            if keep_alive {
                sok = seagull_wing_http::h1_send_response(
                    c, g_h1_bufs[bidx].h1, "200", ct, g_h1_bufs[bidx].body[..safe_len], IO_TIMEOUT_MS,
                );
            } else {
                sok = h1_send_with_close(
                    c, g_h1_bufs[bidx].hdr_out[..], "200", ct, g_h1_bufs[bidx].body[..safe_len],
                );
            }
        } else {
            if keep_alive {
                sok = seagull_wing_http::h1_send_response(
                    c, g_h1_bufs[bidx].h1, "404", "text/plain", H1_404_BODY, IO_TIMEOUT_MS,
                );
            } else {
                sok = h1_send_with_close(
                    c, g_h1_bufs[bidx].hdr_out[..], "404", "text/plain", H1_404_BODY,
                );
            }
        }

        if !sok || !keep_alive {
            return true;
        }
    }
    return true;
}

// ---- HTTP/2 (h2c prior knowledge) connection coroutine ----

// Sends response HEADERS and attempts DATA transmission; if peer flow-control
// window blocks DATA (STEP_NEED_BYTES), queues remaining body on `reqs[slot]`.
coro fn h2_send_or_queue_resp(
    c: seagull::Conn&,
    bidx: u32,
    sid: u32,
    ridx_in: i64,
    is_head: bool,
    use_req_body: bool,
    static_body: const u8[:],
) -> bool resume seagull::Event {
    var ridx = ridx_in;
    if is_head {
        let ok = seagull_wing_http::h2_send_response_head(
            c, g_h2_bufs[bidx].h2, sid, "200", "text/plain",
            H2_ROOT_BODY.len, true, g_h2_bufs[bidx].tx[..], IO_TIMEOUT_MS,
        );
        h2_req_free(g_h2_bufs[bidx].reqs[..], ridx);
        return ok;
    }

    if !use_req_body {
        if ridx < 0 {
            ridx = h2_req_open(g_h2_bufs[bidx].reqs[..], sid, false, false, false);
        }
        if ridx >= 0 {
            g_h2_bufs[bidx].reqs[ridx].body.clear();
            let _ = g_h2_bufs[bidx].reqs[ridx].body.try_append(static_body);
        }
    }

    let body_len = if ridx >= 0 { g_h2_bufs[bidx].reqs[ridx].body.len } else { static_body.len };
    let end_head = body_len == 0;
    let hok = seagull_wing_http::h2_send_response_head(
        c, g_h2_bufs[bidx].h2, sid, "200", "text/plain",
        body_len, end_head, g_h2_bufs[bidx].tx[..], IO_TIMEOUT_MS,
    );
    if !hok {
        h2_req_free(g_h2_bufs[bidx].reqs[..], ridx);
        return false;
    }
    if end_head {
        h2_req_free(g_h2_bufs[bidx].reqs[..], ridx);
        return true;
    }

    if ridx >= 0 {
        let blen = g_h2_bufs[bidx].reqs[ridx].body.len;
        let new_off = seagull_wing_http::h2_try_send_data(
            c, g_h2_bufs[bidx].h2, sid, g_h2_bufs[bidx].reqs[ridx].body[..],
            0, true, g_h2_bufs[bidx].tx[..], IO_TIMEOUT_MS,
        );
        if new_off >= 0 && new_off < blen {
            g_h2_bufs[bidx].reqs[ridx].tx_pending = true;
            g_h2_bufs[bidx].reqs[ridx].tx_off = new_off;
            return true;
        }
        h2_req_free(g_h2_bufs[bidx].reqs[..], ridx);
        return new_off == blen;
    }
    let sent2 = seagull_wing_http::h2_try_send_data(
        c, g_h2_bufs[bidx].h2, sid, static_body, 0, true, g_h2_bufs[bidx].tx[..], IO_TIMEOUT_MS,
    );
    return sent2 == static_body.len;
}

coro fn h2_flush_pending_tx(
    c: seagull::Conn&,
    bidx: u32,
) -> bool resume seagull::Event {
    for i in g_h2_bufs[bidx].reqs.len {
        if g_h2_bufs[bidx].reqs[i].active && g_h2_bufs[bidx].reqs[i].tx_pending {
            let sid = g_h2_bufs[bidx].reqs[i].stream_id;
            let cur_off = g_h2_bufs[bidx].reqs[i].tx_off;
            let blen = g_h2_bufs[bidx].reqs[i].body.len;
            let new_off = seagull_wing_http::h2_try_send_data(
                c, g_h2_bufs[bidx].h2, sid, g_h2_bufs[bidx].reqs[i].body[..],
                cur_off, true, g_h2_bufs[bidx].tx[..], IO_TIMEOUT_MS,
            );
            if new_off >= 0 && new_off < blen {
                g_h2_bufs[bidx].reqs[i].tx_off = new_off;
            } else {
                h2_req_free(g_h2_bufs[bidx].reqs[..], i);
                if new_off < 0 &&
                   (g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.GoAwaySent ||
                    g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.Closed) {
                    return false;
                }
            }
        }
    }
    return true;
}

coro fn h2_respond_stream(
    c: seagull::Conn&,
    bidx: u32,
    sid: u32,
    ridx: i64,
) -> bool resume seagull::Event {
    var is_head = false;
    var is_post = false;
    var is_echo = false;
    var body_overflow = false;
    var body_len: i64 = 0;

    if ridx >= 0 && ridx < g_h2_bufs[bidx].reqs.len {
        is_head = g_h2_bufs[bidx].reqs[ridx].is_head;
        is_post = g_h2_bufs[bidx].reqs[ridx].is_post;
        is_echo = g_h2_bufs[bidx].reqs[ridx].is_echo;
        body_overflow = g_h2_bufs[bidx].reqs[ridx].body_overflow;
        body_len = g_h2_bufs[bidx].reqs[ridx].body.len;
    }

    let use_echo = ridx >= 0 && is_post && !body_overflow && (body_len > 0 || is_echo);
    return h2_send_or_queue_resp(c, bidx, sid, ridx, is_head, use_echo, H2_ROOT_BODY);
}

coro fn h2_conn_handler(
    c: seagull::Conn&,
    bidx: u32,
) -> bool resume seagull::Event {
    g_h2_bufs[bidx].h2 = wing_spar::H2Conn { role: wing_spar::Role.Server, .. };
    g_h2_bufs[bidx].rx_len = 0;
    h2_reqs_clear(g_h2_bufs[bidx].reqs[..]);

    loop {
        let want_ctrl = h2_has_pending_tx(g_h2_bufs[bidx].reqs[..]);
        let dok = seagull_wing_http::h2_drive_step_ex(
            c,
            g_h2_bufs[bidx].h2,
            g_h2_bufs[bidx].rx[..],
            g_h2_bufs[bidx].rx_len,
            g_h2_bufs[bidx].tx[..],
            g_h2_bufs[bidx].ev,
            g_h2_bufs[bidx].chunk[..],
            IO_TIMEOUT_MS,
            want_ctrl,
        );
        if !dok {
            return true;
        }

        if h2_has_pending_tx(g_h2_bufs[bidx].reqs[..]) {
            if !h2_flush_pending_tx(c, bidx) {
                return true;
            }
        }

        let kind = g_h2_bufs[bidx].ev.kind;
        let sid = g_h2_bufs[bidx].ev.stream_id;
        let end_s = g_h2_bufs[bidx].ev.end_stream;

        if kind == seagull_wing_http::H2EventKind.None {
            continue;
        }

        if kind == seagull_wing_http::H2EventKind.Headers {
            let is_post = g_h2_bufs[bidx].ev.method[..] == "POST";
            let is_head = g_h2_bufs[bidx].ev.method[..] == "HEAD";
            let is_echo = strip_query(g_h2_bufs[bidx].ev.path[..]) == "/echo";

            if end_s {
                let empty_echo = is_post && is_echo;
                let sok = h2_send_or_queue_resp(
                    c, bidx, sid, -1, is_head, false, if empty_echo { "" } else { H2_ROOT_BODY },
                );
                if !sok && (g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.GoAwaySent ||
                            g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.Closed) {
                    return true;
                }
            } else {
                let _ = h2_req_open(g_h2_bufs[bidx].reqs[..], sid, is_post, is_head, is_echo);
            }
        } else if kind == seagull_wing_http::H2EventKind.Data {
            let ridx = h2_req_find(g_h2_bufs[bidx].reqs[..], sid);
            let n = g_h2_bufs[bidx].ev.data_len;
            if ridx >= 0 && g_h2_bufs[bidx].reqs[ridx].is_post &&
               !g_h2_bufs[bidx].reqs[ridx].body_overflow && n > 0 && n <= g_h2_bufs[bidx].chunk.len {
                let avail = H2_ECHO_CAP - g_h2_bufs[bidx].reqs[ridx].body.len;
                if n <= avail {
                    g_h2_bufs[bidx].reqs[ridx].body.append(g_h2_bufs[bidx].chunk[..n]);
                } else {
                    g_h2_bufs[bidx].reqs[ridx].body_overflow = true;
                    g_h2_bufs[bidx].reqs[ridx].body.clear();
                }
            }
            if end_s {
                let sok = h2_respond_stream(c, bidx, sid, ridx);
                if !sok && (g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.GoAwaySent ||
                            g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.Closed) {
                    return true;
                }
            }
        } else if kind == seagull_wing_http::H2EventKind.Trailers {
            let ridx = h2_req_find(g_h2_bufs[bidx].reqs[..], sid);
            let sok = h2_respond_stream(c, bidx, sid, ridx);
            if !sok && (g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.GoAwaySent ||
                        g_h2_bufs[bidx].h2.preface == wing_spar::H2PrefaceState.Closed) {
                return true;
            }
        } else if kind == seagull_wing_http::H2EventKind.StreamReset {
            let ridx = h2_req_find(g_h2_bufs[bidx].reqs[..], sid);
            h2_req_free(g_h2_bufs[bidx].reqs[..], ridx);
        } else if kind == seagull_wing_http::H2EventKind.GoAway {
            // Peer sent GOAWAY: stay alive to answer follow-up PINGs / drain cleanly until EOF.
            continue;
        } else if kind == seagull_wing_http::H2EventKind.Closed {
            return true;
        }
    }
    return true;
}

// ---- Per-slot coroutine frame registry (Design A: linear handles in slot_pools) ----

var h1_frames: slot_pool<h1_conn_handler> = slot_pool<h1_conn_handler> { .. };
var h2_frames: slot_pool<h2_conn_handler> = slot_pool<h2_conn_handler> { .. };

struct SlotEntry {
    kind:    u8,
    has_buf: bool,
    buf_idx: u32,
    h1_f:    linear h1_conn_handler&<u32 in h1_frames.items>?,
    h2_f:    linear h2_conn_handler&<u32 in h2_frames.items>?,
}

var slot_table: SlotEntry[>..] = [];

fn ensure_slot_entry(slot: u32) {
    while slot_table.len <= slot {
        slot_table.push(SlotEntry {
            kind: KIND_NONE,
            has_buf: false,
            buf_idx: 0,
            h1_f: null,
            h2_f: null,
        });
    }
}

fn release_slot_frame(slot: u32) {
    if slot >= slot_table.len {
        return;
    }
    let e .= slot_table[slot];
    let f1 = take(e.h1_f);
    if f1 { h1_frames.release(f1); }
    let f2 = take(e.h2_f);
    if f2 { h2_frames.release(f2); }
    if e.has_buf {
        if e.kind == KIND_H1 {
            free_h1_buf(e.buf_idx);
        } else if e.kind == KIND_H2 {
            free_h2_buf(e.buf_idx);
        }
        e.has_buf = false;
        e.buf_idx = 0;
    }
    e.kind = KIND_NONE;
}

fn on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        // IORING_OP_ACCEPT already sets SOCK_NONBLOCK|SOCK_CLOEXEC and Linux inherits
        // TCP_NODELAY from tcp_listen, avoiding 2 redundant syscalls per connection.
        if g_mode == MODE_H1 {
            let bidx, bok = alloc_h1_buf();
            if !bok {
                seagull::close_sync(fd);
            } else {
                let slot = seagull::task_alloc(0);
                ensure_slot_entry(slot);
                release_slot_frame(slot);
                let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
                if cid == seagull::CONN_NONE {
                    free_h1_buf(bidx);
                    seagull::close_sync(fd);
                } else {
                    let f = h1_frames.take(h1_conn_handler { seagull::conns[cid], bidx });
                    seagull::task_attach_conn(slot, cid);
                    let prev = replace(slot_table[slot].h1_f, f);
                    if prev { h1_frames.release(prev); }
                    slot_table[slot].kind = KIND_H1;
                    slot_table[slot].has_buf = true;
                    slot_table[slot].buf_idx = bidx;
                    seagull::task_wake(slot, seagull::Event.Started);
                }
            }
        } else {
            let bidx, bok = alloc_h2_buf();
            if !bok {
                seagull::close_sync(fd);
            } else {
                let slot = seagull::task_alloc(0);
                ensure_slot_entry(slot);
                release_slot_frame(slot);
                let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
                if cid == seagull::CONN_NONE {
                    free_h2_buf(bidx);
                    seagull::close_sync(fd);
                } else {
                    let f = h2_frames.take(h2_conn_handler { seagull::conns[cid], bidx });
                    seagull::task_attach_conn(slot, cid);
                    let prev = replace(slot_table[slot].h2_f, f);
                    if prev { h2_frames.release(prev); }
                    slot_table[slot].kind = KIND_H2;
                    slot_table[slot].has_buf = true;
                    slot_table[slot].buf_idx = bidx;
                    seagull::task_wake(slot, seagull::Event.Started);
                }
            }
        }
    }
    if !more && !seagull::reactor_should_stop() && g_listen_fd >= 0 {
        let _ = seagull_tcp::tcp_arm_accept(g_listen_fd, false, true);
    }
}

fn on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= slot_table.len {
        return seagull::Wait.Yield, false;
    }
    let kind = slot_table[slot].kind;
    if kind == KIND_H1 {
        let f .= slot_table[slot].h1_f;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            release_slot_frame(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == KIND_H2 {
        let f .= slot_table[slot].h2_f;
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

// ---- CLI argument parsing ----

fn parse_port(s: const u8[:]) -> u16, bool {
    let v, ok = goose_core::parse_u64_dec(s);
    if !ok || v > 65535 {
        return 0, false;
    }
    return v as u16, true;
}

fn parse_mode(s: const u8[:]) -> u8, bool {
    if s == "h1" {
        return MODE_H1, true;
    }
    if s == "h2c" {
        return MODE_H2C, true;
    }
    return 0, false;
}

fn main() {
    var mode: u8 = MODE_H2C;
    var port: u16 = 18080;

    let argv = args();
    var i: i64 = 1;
    while i < argv.len {
        let a = argv[i];
        if a == "--mode" {
            if i + 1 >= argv.len {
                write_stderr("error: --mode requires an argument (h1 or h2c)\n");
                exit(2);
            }
            let m, ok = parse_mode(argv[i + 1]);
            if !ok {
                write_stderr("error: invalid --mode (expected h1 or h2c)\n");
                exit(2);
            }
            mode = m;
            i += 2;
        } else if a.starts_with("--mode=") {
            let m, ok = parse_mode(a[7..]);
            if !ok {
                write_stderr("error: invalid --mode (expected h1 or h2c)\n");
                exit(2);
            }
            mode = m;
            i += 1;
        } else if a == "--port" {
            if i + 1 >= argv.len {
                write_stderr("error: --port requires an argument (0..65535)\n");
                exit(2);
            }
            let p, ok = parse_port(argv[i + 1]);
            if !ok {
                write_stderr("error: invalid --port (expected 0..65535)\n");
                exit(2);
            }
            port = p;
            i += 2;
        } else if a.starts_with("--port=") {
            let p, ok = parse_port(a[7..]);
            if !ok {
                write_stderr("error: invalid --port (expected 0..65535)\n");
                exit(2);
            }
            port = p;
            i += 1;
        } else {
            write_stderr("usage: h1_h2_server [--mode h1|h2c] [--port N]\n");
            exit(2);
        }
    }

    g_mode = mode;
    init_buf_pools();

    let _ = seagull::block_shutdown_signals();
    let sfd = seagull::signalfd_create();

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 512;
    cfg.rx_count = 256;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 256;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 32;
    cfg.tx_large_size = 65536;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 256;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    cfg.signal_fd = sfd;

    if !seagull::reactor_init(cfg) {
        if sfd >= 0 { seagull::close_sync(sfd); }
        write_stderr("error: failed to initialize seagull io_uring reactor\n");
        exit(1);
    }

    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(port), 512, false, false);
    if g_listen_fd < 0 {
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
        write_stderr("error: failed to bind/listen on 127.0.0.1\n");
        exit(1);
    }

    let actual_port = seagull::sock_local_port(g_listen_fd);
    if actual_port <= 0 {
        seagull::close_sync(g_listen_fd);
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
        write_stderr("error: failed to determine bound local port\n");
        exit(1);
    }

    if seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) != 0 {
        seagull::close_sync(g_listen_fd);
        if sfd >= 0 { seagull::close_sync(sfd); }
        seagull::reactor_shutdown();
        write_stderr("error: failed to arm initial TCP accept\n");
        exit(1);
    }

    let mode_str: const u8[:] = if mode == MODE_H1 { "h1" } else { "h2c" };
    print("READY ", mode_str, " ", actual_port);
    flush_stdout();

    while !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    for k in slot_table.len {
        release_slot_frame(k as u32);
        seagull::task_release(k as u32);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    seagull::close_sync(g_listen_fd);
    if sfd >= 0 { seagull::close_sync(sfd); }
    seagull::reactor_shutdown();
}
