// End-to-end loopback test suite for seagull_wing_http over a real single-shard
// seagull io_uring reactor (HTTP/1.1 keep-alive, zero-copy static file splice,
// and HTTP/2 h2c multiplexed streams 1 & 3).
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

const TEST_TIMEOUT_MS: u32 = 5000;
const STATIC_SIZE:     i64 = 16384;

const HTML_BODY:  const u8[:] = "<!doctype html><h1>Hello Seagull Wing!</h1>";
const JSON_BODY:  const u8[:] = "{\"engine\":\"wing_spar\",\"transport\":\"seagull_tcp\",\"ok\":true}";
const ECHO_BODY:  const u8[:] = "echo-payload-over-keep-alive-io-uring-12345";
const H2_S1_BODY: const u8[:] = "{\"stream\":1,\"proto\":\"h2c\"}";
const H2_S3_REQ:  const u8[:] = "h2-multiplex-payload-stream-3";
const H2_S3_RESP: const u8[:] = "echo:h2-multiplex-payload-stream-3";

// ---- Shared per-shard test state & stable scratch buffers ----
var g_listen_fd:  i32  = -1;
var g_port:       u16  = 0;
var g_static_fd:  i32  = -1;
var g_test_stage: i32  = 0; // 1=H1 keep-alive, 2=H1 static splice, 3=H2 mux
var g_srv_done:   bool = false;
var g_cli_done:   bool = false;
var g_srv_ok:     bool = false;
var g_cli_ok:     bool = false;

// Stable server state/buffers (keeps coroutine frames small & non-self-referential).
var g_srv_h1:      wing_spar::H1Conn           = wing_spar::H1Conn { .. };
var g_srv_req:     seagull_wing_http::H1Message = seagull_wing_http::H1Message { .. };
var g_srv_rx:      u8[16384]                    = [0; 16384];
var g_srv_rx_len:  i64                          = 0;
var g_srv_body:    u8[8192]                     = [0; 8192];
var g_srv_hdr_out: u8[2048]                     = [0; 2048];

var g_srv_h2:       wing_spar::H2Conn          = wing_spar::H2Conn { .. };
var g_srv_h2_rx:    u8[24576]                  = [0; 24576];
var g_srv_h2_rxlen: i64                        = 0;
var g_srv_h2_tx:    u8[20480]                  = [0; 20480];
var g_srv_h2_ev:    seagull_wing_http::H2Event = seagull_wing_http::H2Event { .. };
var g_srv_h2_chunk: u8[16384]                  = [0; 16384];
var g_srv_s3_body:  u8[256]                    = [0; 256];
var g_srv_s3_len:   i64                        = 0;

// Stable client state/buffers.
var g_cli_h1:       wing_spar::H1Conn           = wing_spar::H1Conn { .. };
var g_cli_resp:     seagull_wing_http::H1Message = seagull_wing_http::H1Message { .. };
var g_cli_rx:       u8[16384]                    = [0; 16384];
var g_cli_rx_len:   i64                          = 0;
var g_cli_body:     u8[20480]                    = [0; 20480];
var g_cli_status:   i32                          = 0;
var g_cli_body_len: i64                          = 0;

var g_cli_h2:       wing_spar::H2Conn          = wing_spar::H2Conn { .. };
var g_cli_h2_rx:    u8[24576]                  = [0; 24576];
var g_cli_h2_rxlen: i64                        = 0;
var g_cli_h2_tx:    u8[20480]                  = [0; 20480];
var g_cli_h2_ev:    seagull_wing_http::H2Event = seagull_wing_http::H2Event { .. };
var g_cli_h2_chunk: u8[16384]                  = [0; 16384];
var g_cli_s1_body:  u8[256]                    = [0; 256];
var g_cli_s1_len:   i64                        = 0;
var g_cli_s3_body:  u8[256]                    = [0; 256];
var g_cli_s3_len:   i64                        = 0;

// ---- Server coroutine handling all 3 test stages ----
coro fn server_handler(
    c: seagull::Conn&,
    stage: i32,
) -> bool resume seagull::Event {
    if stage == 1 {
        // Stage 1: HTTP/1.1 keep-alive GET (/hello.html, /api/data.json) + POST (/echo).
        wing_spar::h1_reset(g_srv_h1, wing_spar::Role.Server, false);
        g_srv_rx_len = 0;
        var req_count: i32 = 0;

        loop {
            let rok = seagull_wing_http::h1_read_request(
                c, g_srv_h1, g_srv_rx[..], g_srv_rx_len, g_srv_req, g_srv_body[..], TEST_TIMEOUT_MS,
            );
            if !rok {
                break;
            }
            req_count += 1;

            if g_srv_req.method[..] == "GET" && g_srv_req.path[..] == "/hello.html" {
                let sok = seagull_wing_http::h1_send_response(
                    c, g_srv_h1, "200", "text/html; charset=utf-8", HTML_BODY, TEST_TIMEOUT_MS,
                );
                assert(sok);
            } else if g_srv_req.method[..] == "GET" && g_srv_req.path[..] == "/api/data.json" {
                let sok = seagull_wing_http::h1_send_response(
                    c, g_srv_h1, "200", "application/json", JSON_BODY, TEST_TIMEOUT_MS,
                );
                assert(sok);
            } else if g_srv_req.method[..] == "POST" && g_srv_req.path[..] == "/echo" {
                assert(g_srv_req.content_type[..] == "text/plain");
                assert(g_srv_req.body_len == ECHO_BODY.len);
                let sok = seagull_wing_http::h1_send_response(
                    c, g_srv_h1, "200", "text/plain", g_srv_body[..g_srv_req.body_len], TEST_TIMEOUT_MS,
                );
                assert(sok);
            } else {
                let sok = seagull_wing_http::h1_send_response(
                    c, g_srv_h1, "404", "text/plain", "not found", TEST_TIMEOUT_MS,
                );
                assert(sok);
            }
        }

        assert(req_count == 3);
        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    if stage == 2 {
        // Stage 2: HTTP/1.1 zero-copy static file response (SEND_F_MORE + send_file_splice).
        wing_spar::h1_reset(g_srv_h1, wing_spar::Role.Server, false);
        g_srv_rx_len = 0;

        let rok = seagull_wing_http::h1_read_request(
            c, g_srv_h1, g_srv_rx[..], g_srv_rx_len, g_srv_req, g_srv_body[..], TEST_TIMEOUT_MS,
        );
        assert(rok);
        assert(g_srv_req.method[..] == "GET");
        assert(g_srv_req.path[..] == "/static/image.bin");
        assert(g_static_fd >= 0);

        let hlen, hok = seagull_wing_http::h1_format_static_headers(
            "200", "application/octet-stream", STATIC_SIZE as u64, false, g_srv_hdr_out[..],
        );
        assert(hok && hlen > 0);

        let sok = seagull_wing_http::h1_send_static_file(
            c, g_srv_hdr_out[..hlen], g_static_fd, false, 0, STATIC_SIZE as u64, TEST_TIMEOUT_MS,
        );
        assert(sok);

        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    if stage == 3 {
        // Stage 3: HTTP/2 (h2c prior knowledge) server handling 2 multiplexed streams (1 & 3).
        g_srv_h2 = wing_spar::H2Conn { role: wing_spar::Role.Server, .. };
        g_srv_h2_rxlen = 0;
        g_srv_s3_len = 0;

        var s1_done = false;
        var s3_head = false;
        var s3_done = false;

        while !(s1_done && s3_done) {
            let dok = seagull_wing_http::h2_drive_step(
                c,
                g_srv_h2,
                g_srv_h2_rx[..],
                g_srv_h2_rxlen,
                g_srv_h2_tx[..],
                g_srv_h2_ev,
                g_srv_h2_chunk[..],
                TEST_TIMEOUT_MS,
            );
            assert(dok);

            if g_srv_h2_ev.kind == seagull_wing_http::H2EventKind.Headers {
                if g_srv_h2_ev.stream_id == 1 {
                    assert(g_srv_h2_ev.method[..] == "GET");
                    assert(g_srv_h2_ev.path[..] == "/h2/alpha");
                    assert(g_srv_h2_ev.authority[..] == "h2.local");
                    assert(g_srv_h2_ev.end_stream);
                    s1_done = true;
                } else if g_srv_h2_ev.stream_id == 3 {
                    assert(g_srv_h2_ev.method[..] == "POST");
                    assert(g_srv_h2_ev.path[..] == "/h2/beta");
                    assert(g_srv_h2_ev.authority[..] == "h2.local");
                    assert(g_srv_h2_ev.content_type[..] == "text/plain");
                    assert(!g_srv_h2_ev.end_stream);
                    s3_head = true;
                } else {
                    assert(false);
                }
            } else if g_srv_h2_ev.kind == seagull_wing_http::H2EventKind.Data {
                assert(g_srv_h2_ev.stream_id == 3 && s3_head);
                let n = g_srv_h2_ev.data_len;
                assert(g_srv_s3_len + n <= g_srv_s3_body.len);
                if n > 0 {
                    g_srv_s3_body[g_srv_s3_len..g_srv_s3_len + n].copy_from(g_srv_h2_chunk[..n]);
                    g_srv_s3_len += n;
                }
                if g_srv_h2_ev.end_stream {
                    s3_done = true;
                }
            }
        }

        assert(g_srv_s3_len == H2_S3_REQ.len);
        assert(g_srv_s3_body[..g_srv_s3_len] == H2_S3_REQ);

        // Respond interleaved across streams 3 and 1 to verify true H2 multiplexing:
        // 1) Stream 3 response HEADERS (end_stream = false)
        let r3h_ok = seagull_wing_http::h2_send_response_head(
            c, g_srv_h2, 3, "200", "text/plain", H2_S3_RESP.len, false, g_srv_h2_tx[..], TEST_TIMEOUT_MS,
        );
        assert(r3h_ok);

        // 2) Stream 1 complete response (HEADERS + DATA, end_stream = true)
        let r1_ok = seagull_wing_http::h2_send_response(
            c, g_srv_h2, 1, "200", "application/json", H2_S1_BODY, g_srv_h2_tx[..], TEST_TIMEOUT_MS,
        );
        assert(r1_ok);

        // 3) Stream 3 response DATA (end_stream = true)
        let r3d_ok = seagull_wing_http::h2_send_data(
            c, g_srv_h2, 3, H2_S3_RESP, true, g_srv_h2_tx[..], TEST_TIMEOUT_MS,
        );
        assert(r3d_ok);

        // Wait for peer GOAWAY or clean EOF.
        let _ = seagull_wing_http::h2_drive_step(
            c,
            g_srv_h2,
            g_srv_h2_rx[..],
            g_srv_h2_rxlen,
            g_srv_h2_tx[..],
            g_srv_h2_ev,
            g_srv_h2_chunk[..],
            TEST_TIMEOUT_MS,
        );

        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    g_srv_done = true;
    return false;
}

// ---- Client coroutine driving each test stage ----
coro fn client_handler(
    slot: u32,
    port: u16,
    stage: i32,
) -> bool resume seagull::Event {
    if stage == 1 {
        // Stage 1: single keep-alive TCP connection carrying GET + GET + POST.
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

        wing_spar::h1_reset(g_cli_h1, wing_spar::Role.Client, false);
        g_cli_rx_len = 0;

        // 1a. GET /hello.html
        let s1 = seagull_wing_http::h1_send_request(
            c, g_cli_h1, "GET", "localhost", "/hello.html", "", "", TEST_TIMEOUT_MS,
        );
        assert(s1);
        let r1 = seagull_wing_http::h1_read_response(
            c, g_cli_h1, g_cli_rx[..], g_cli_rx_len, g_cli_resp, g_cli_body[..], TEST_TIMEOUT_MS,
        );
        assert(r1);
        assert(g_cli_resp.status == 200);
        assert(g_cli_resp.content_type[..] == "text/html; charset=utf-8");
        assert(g_cli_resp.body_len == HTML_BODY.len);
        assert(g_cli_body[..g_cli_resp.body_len] == HTML_BODY);

        // 1b. GET /api/data.json (reusing keep-alive connection)
        let s2 = seagull_wing_http::h1_send_request(
            c, g_cli_h1, "GET", "localhost", "/api/data.json", "", "", TEST_TIMEOUT_MS,
        );
        assert(s2);
        let r2 = seagull_wing_http::h1_read_response(
            c, g_cli_h1, g_cli_rx[..], g_cli_rx_len, g_cli_resp, g_cli_body[..], TEST_TIMEOUT_MS,
        );
        assert(r2);
        assert(g_cli_resp.status == 200);
        assert(g_cli_resp.content_type[..] == "application/json");
        assert(g_cli_resp.body_len == JSON_BODY.len);
        assert(g_cli_body[..g_cli_resp.body_len] == JSON_BODY);

        // 1c. POST /echo (reusing keep-alive connection)
        let s3 = seagull_wing_http::h1_send_request(
            c, g_cli_h1, "POST", "localhost", "/echo", "text/plain", ECHO_BODY, TEST_TIMEOUT_MS,
        );
        assert(s3);
        let r3 = seagull_wing_http::h1_read_response(
            c, g_cli_h1, g_cli_rx[..], g_cli_rx_len, g_cli_resp, g_cli_body[..], TEST_TIMEOUT_MS,
        );
        assert(r3);
        assert(g_cli_resp.status == 200);
        assert(g_cli_resp.content_type[..] == "text/plain");
        assert(g_cli_resp.body_len == ECHO_BODY.len);
        assert(g_cli_body[..g_cli_resp.body_len] == ECHO_BODY);

        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    if stage == 2 {
        // Stage 2: fetch 16 KiB zero-copy spliced file via h1_client_roundtrip.
        let ok = seagull_wing_http::h1_client_roundtrip(
            seagull::addr_loopback_v4(port),
            "GET",
            "localhost",
            "/static/image.bin",
            "",
            g_cli_status,
            g_cli_body[..],
            g_cli_body_len,
            TEST_TIMEOUT_MS,
        );
        assert(ok);
        assert(g_cli_status == 200);
        assert(g_cli_body_len == STATIC_SIZE);
        for i in STATIC_SIZE {
            let want = ((i * 53 + 17) & 0xFF) as u8;
            assert(g_cli_body[i] == want);
        }

        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    if stage == 3 {
        // Stage 3: HTTP/2 (h2c prior knowledge) client with 2 multiplexed streams (1 & 3).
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

        g_cli_h2 = wing_spar::H2Conn { role: wing_spar::Role.Client, .. };
        g_cli_h2_rxlen = 0;
        g_cli_s1_len = 0;
        g_cli_s3_len = 0;

        // Send Stream 1 (GET /h2/alpha) + Stream 3 (POST /h2/beta) back-to-back.
        let req1_ok = seagull_wing_http::h2_send_request(
            c, g_cli_h2, 1, "GET", "h2.local", "/h2/alpha", "", "", g_cli_h2_tx[..], TEST_TIMEOUT_MS,
        );
        assert(req1_ok);

        let req3_ok = seagull_wing_http::h2_send_request(
            c,
            g_cli_h2,
            3,
            "POST",
            "h2.local",
            "/h2/beta",
            "text/plain",
            H2_S3_REQ,
            g_cli_h2_tx[..],
            TEST_TIMEOUT_MS,
        );
        assert(req3_ok);

        var s1_status: i32 = 0;
        var s3_status: i32 = 0;
        var s1_ct_ok = false;
        var s3_ct_ok = false;
        var s1_done = false;
        var s3_done = false;

        while !(s1_done && s3_done) {
            let dok = seagull_wing_http::h2_drive_step(
                c,
                g_cli_h2,
                g_cli_h2_rx[..],
                g_cli_h2_rxlen,
                g_cli_h2_tx[..],
                g_cli_h2_ev,
                g_cli_h2_chunk[..],
                TEST_TIMEOUT_MS,
            );
            assert(dok);

            if g_cli_h2_ev.kind == seagull_wing_http::H2EventKind.Headers {
                if g_cli_h2_ev.stream_id == 1 {
                    s1_status = g_cli_h2_ev.status;
                    s1_ct_ok = g_cli_h2_ev.content_type[..] == "application/json";
                    if g_cli_h2_ev.end_stream { s1_done = true; }
                } else if g_cli_h2_ev.stream_id == 3 {
                    s3_status = g_cli_h2_ev.status;
                    s3_ct_ok = g_cli_h2_ev.content_type[..] == "text/plain";
                    if g_cli_h2_ev.end_stream { s3_done = true; }
                } else {
                    assert(false);
                }
            } else if g_cli_h2_ev.kind == seagull_wing_http::H2EventKind.Data {
                let n = g_cli_h2_ev.data_len;
                if g_cli_h2_ev.stream_id == 1 {
                    assert(g_cli_s1_len + n <= g_cli_s1_body.len);
                    if n > 0 {
                        g_cli_s1_body[g_cli_s1_len..g_cli_s1_len + n].copy_from(g_cli_h2_chunk[..n]);
                        g_cli_s1_len += n;
                    }
                    if g_cli_h2_ev.end_stream { s1_done = true; }
                } else if g_cli_h2_ev.stream_id == 3 {
                    assert(g_cli_s3_len + n <= g_cli_s3_body.len);
                    if n > 0 {
                        g_cli_s3_body[g_cli_s3_len..g_cli_s3_len + n].copy_from(g_cli_h2_chunk[..n]);
                        g_cli_s3_len += n;
                    }
                    if g_cli_h2_ev.end_stream { s3_done = true; }
                } else {
                    assert(false);
                }
            }
        }

        assert(s1_status == 200 && s1_ct_ok);
        assert(g_cli_s1_len == H2_S1_BODY.len);
        assert(g_cli_s1_body[..g_cli_s1_len] == H2_S1_BODY);

        assert(s3_status == 200 && s3_ct_ok);
        assert(g_cli_s3_len == H2_S3_RESP.len);
        assert(g_cli_s3_body[..g_cli_s3_len] == H2_S3_RESP);

        let gok = seagull_wing_http::h2_send_goaway(
            c, g_cli_h2, 0, wing_spar::H2_ERR_NO_ERROR, g_cli_h2_tx[..], TEST_TIMEOUT_MS,
        );
        assert(gok);

        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    g_cli_done = true;
    return false;
}

// ---- Per-slot coroutine frame registry (Design A: linear handles in slot_pools) ----
const KIND_NONE:   u8 = 0;
const KIND_SERVER: u8 = 1;
const KIND_CLIENT: u8 = 2;

var srv_frames: slot_pool<server_handler> = slot_pool<server_handler> { .. };
var cli_frames: slot_pool<client_handler> = slot_pool<client_handler> { .. };

struct SlotEntry {
    kind: u8,
    srv:  linear server_handler&<u32 in srv_frames.items>?,
    cli:  linear client_handler&<u32 in cli_frames.items>?,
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
    let f = srv_frames.take(server_handler { seagull::conns[cid], g_test_stage });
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

fn run_stage(stage: i32, label: const u8[:]) {
    g_test_stage = stage;
    g_srv_done = false;
    g_cli_done = false;
    g_srv_ok = false;
    g_cli_ok = false;

    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, false) == 0);

    let cslot = seagull::task_alloc(0);
    ensure_slot_entry(cslot);
    let cf = cli_frames.take(client_handler { cslot, g_port, stage });
    let prev = replace(slot_table[cslot].cli, cf);
    if prev { cli_frames.release(prev); }
    slot_table[cslot].kind = KIND_CLIENT;
    seagull::task_wake(cslot, seagull::Event.Started);

    let deadline = seagull::now_ns() + 10_000_000_000;
    while !(g_srv_done && g_cli_done) {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
        assert(seagull::now_ns() < deadline);
    }
    // Pump one non-blocking turn so any queued OP_CLOSE SQEs flush cleanly.
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    assert(g_srv_ok && g_cli_ok);
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] ", label);
}

fn main() {
    print("Running seagull_wing_http end-to-end io_uring loopback tests...");

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 64;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 64;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 16;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 64;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;

    assert(seagull::reactor_init(cfg));

    // Create 16 KiB temp file for zero-copy static/image splice test.
    let tmp_path = "/tmp/seagull_wing_http_static_test.bin";
    {
        var fdata: u8[>..] = [];
        for i in STATIC_SIZE {
            fdata.push(((i * 53 + 17) & 0xFF) as u8);
        }
        assert(write_file(tmp_path, fdata[..]));
    }
    g_static_fd = seagull::file_open_raw(tmp_path, seagull::OPEN_READ, 0);
    assert(g_static_fd >= 0);

    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 128, false, false);
    assert(g_listen_fd >= 0);
    let lp = seagull::sock_local_port(g_listen_fd);
    assert(lp > 0);
    g_port = lp as u16;

    run_stage(1, "HTTP/1.1 keep-alive GET (/hello.html, /api/data.json) + POST (/echo)");
    run_stage(2, "HTTP/1.1 zero-copy static file splice (16 KiB, SEND_F_MORE + send_file_splice)");
    run_stage(3, "HTTP/2 (h2c) multiplexed streams 1 & 3 (HPACK headers + interleaved responses)");

    // Cleanup all frames, sockets, temp file, and reactor.
    for i in slot_table.len {
        release_slot_frame(i as u32);
    }
    seagull::close_sync(g_listen_fd);
    seagull::close_sync(g_static_fd);
    let _ = seagull::file_unlink_raw(tmp_path);
    seagull::reactor_shutdown();

    print("ALL SEAGULL_WING_HTTP TESTS PASSED");
}
