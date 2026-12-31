// End-to-end tests for seagull_wing_dns on seagull's live io_uring UDP reactor:
//   1. Pure sans-I/O RFC 1035/6891 reply builders (A, AAAA, TXT), question extraction,
//      and wing_dns::Response -> seagull::Addr conversion helpers
//   2. Live io_uring UDP loopback DNS responder + client coroutines via dns_query_udp:
//        - A    ("example.test"     -> 93.184.216.34, dns_first_ipv4 -> Addr.V4)
//        - AAAA ("v6.example.test"  -> 2001:db8::1,   dns_first_ipv6 -> Addr.V6)
//        - TXT  ("txt.example.test" -> "seagull-dns-ok", including TimedOut retry)
import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import seagull from "elee1766/seagull@main";
import seagull.udp;
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
import wing_base.dns;
import seagull_wing from "..";
import seagull_wing.dns;

const EXPECT_V4: const u8[4]  = [93, 184, 216, 34];
const EXPECT_V6: const u8[16] = [
    0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];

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

fn assert_addr_v4(addr: seagull::Addr, expect_ip: const u8[4], expect_port: u16) {
    match addr {
        V4 v => {
            for i in 4 {
                assert(v.ip[i] == expect_ip[i]);
            }
            assert(v.port == expect_port);
        },
        V6 => { assert(false); },
    }
}

fn assert_addr_v6(addr: seagull::Addr, expect_ip: const u8[16], expect_port: u16) {
    match addr {
        V6 v => {
            for i in 16 {
                assert(v.ip[i] == expect_ip[i]);
            }
            assert(v.port == expect_port);
        },
        V4 => { assert(false); },
    }
}

// ---- Test 1: Pure sans-I/O reply builders & address conversion ----
fn test_dns_codec_helpers() {
    // A query -> A reply -> parse_response -> dns_first_ipv4
    var qa: u8[..512] = [];
    assert(wing_dns::build_query_edns("example.test", wing_rfc::DNS_QTYPE_A, 0xCAFE, wing_dns::Edns0Options { .. }, qa));

    var qname: u8[..255] = [];
    var qtype: u16 = 0;
    var tx_id: u16 = 0;
    assert(seagull_wing_dns::dns_extract_question(qa[..], qname, qtype, tx_id));
    assert(qname[..] == "example.test");
    assert(qtype == wing_rfc::DNS_QTYPE_A);
    assert(tx_id == 0xCAFE);

    var ra: u8[..512] = [];
    assert(seagull_wing_dns::dns_build_reply_a(qa[..], EXPECT_V4, 300, ra));
    // Mismatched qtype must fail cleanly
    var bad_r: u8[..512] = [];
    assert(!seagull_wing_dns::dns_build_reply_aaaa(qa[..], EXPECT_V6, 300, bad_r));
    assert(bad_r.len == 0);

    let resp_a, ok_a = wing_dns::parse_response(ra[..]);
    assert(ok_a);
    assert(resp_a.tx_id == 0xCAFE && resp_a.rcode == wing_rfc::DNS_RCODE_NOERROR);
    assert(resp_a.qname[..] == "example.test" && resp_a.min_ttl_sec == 300);
    let addr4, ok4 = seagull_wing_dns::dns_first_ipv4(resp_a, 443);
    assert(ok4);
    assert_addr_v4(addr4, EXPECT_V4, 443);
    let _, no6 = seagull_wing_dns::dns_first_ipv6(resp_a, 443);
    assert(!no6);

    // AAAA query -> AAAA reply -> parse_response -> dns_first_ipv6
    var q6: u8[..512] = [];
    assert(wing_dns::build_query("v6.example.test", wing_rfc::DNS_QTYPE_AAAA, 0xBEEF, q6));
    var r6: u8[..512] = [];
    assert(seagull_wing_dns::dns_build_reply_aaaa(q6[..], EXPECT_V6, 600, r6));
    let resp_6, ok_6 = wing_dns::parse_response(r6[..]);
    assert(ok_6);
    assert(resp_6.tx_id == 0xBEEF && resp_6.qname[..] == "v6.example.test" && resp_6.min_ttl_sec == 600);
    let addr6, ok6 = seagull_wing_dns::dns_first_ipv6(resp_6, 8443);
    assert(ok6);
    assert_addr_v6(addr6, EXPECT_V6, 8443);
    let _, no4 = seagull_wing_dns::dns_first_ipv4(resp_6, 8443);
    assert(!no4);

    // TXT query -> TXT reply (normal and empty)
    var qt: u8[..512] = [];
    assert(wing_dns::build_query_edns("txt.example.test", wing_dns::DNS_QTYPE_TXT, 0x7788, wing_dns::Edns0Options { .. }, qt));
    var rt: u8[..512] = [];
    assert(seagull_wing_dns::dns_build_reply_txt(qt[..], "seagull-dns-ok", 120, rt));
    let resp_t, ok_t = wing_dns::parse_response(rt[..]);
    assert(ok_t);
    assert(resp_t.tx_id == 0x7788 && resp_t.txt_records.len == 1);
    assert(resp_t.txt_records[0].data[..] == "seagull-dns-ok");
    assert(resp_t.min_ttl_sec == 120);

    var rt_empty: u8[..512] = [];
    assert(seagull_wing_dns::dns_build_reply_txt(qt[..], "", 60, rt_empty));
    let resp_te, ok_te = wing_dns::parse_response(rt_empty[..]);
    assert(ok_te && resp_te.txt_records.len == 1 && resp_te.txt_records[0].data.len == 0);

    print("  [ok] dns_build_reply_{a,aaaa,txt} + dns_first_ipv{4,6}");
}

// ---- Test 2: Live io_uring UDP loopback DNS responder & client ----
var g_srv_meta:    seagull::DgramMeta = zero_meta();
var g_srv_reply:   u8[..512]          = [];
var g_cli_resp:    wing_dns::Response = wing_dns::Response { .. };
var g_dropped_txt: bool               = false;

coro fn dns_responder_coro(srv_fd: i32, expect_replies: u32) -> bool resume seagull::Event {
    var replied: u32 = 0;
    while replied < expect_replies {
        g_srv_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { srv_fd, false, 2000, g_srv_meta };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, ev);
            guard more else { break; }
            ev = yield w;
        }
        let rx_id, ok = result(rf);
        assert(ok);
        assert(g_srv_meta.payload_len >= 12 && g_srv_meta.payload_len <= 512);

        var qbuf: u8[512] = [0; 512];
        let plen = g_srv_meta.payload_len;
        let n = seagull::rx_read(seagull::reactor.ring, rx_id, g_srv_meta.payload_offset, qbuf[..plen]);
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        assert(n == plen as i32);

        var qname: u8[..255] = [];
        var qtype: u16 = 0;
        var tx_id: u16 = 0;
        assert(seagull_wing_dns::dns_extract_question(qbuf[..plen], qname, qtype, tx_id));

        if qtype == wing_rfc::DNS_QTYPE_A && qname[..] == "example.test" {
            assert(seagull_wing_dns::dns_build_reply_a(qbuf[..plen], EXPECT_V4, 300, g_srv_reply));
        } else if qtype == wing_rfc::DNS_QTYPE_AAAA && qname[..] == "v6.example.test" {
            assert(seagull_wing_dns::dns_build_reply_aaaa(qbuf[..plen], EXPECT_V6, 600, g_srv_reply));
        } else if qtype == wing_dns::DNS_QTYPE_TXT && qname[..] == "txt.example.test" {
            // Drop the very first TXT query once to exercise dns_query_udp's TimedOut retry path.
            if !g_dropped_txt {
                g_dropped_txt = true;
                continue;
            }
            assert(seagull_wing_dns::dns_build_reply_txt(qbuf[..plen], "seagull-dns-ok", 120, g_srv_reply));
        } else {
            assert(false);
        }

        let sent = seagull_udp::send_dgram_bytes(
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
        assert(sent);
        replied += 1;
    }
    return true;
}

coro fn dns_client_coro(cli_fd: i32, srv_port: u16) -> bool resume seagull::Event {
    let server = seagull::addr_loopback_v4(srv_port);

    // 1. A lookup: example.test -> 93.184.216.34
    {
        var qf = seagull_wing_dns::dns_query_udp {
            cli_fd, false, server, "example.test",
            wing_rfc::DNS_QTYPE_A, 0x1122, 500, 1, g_cli_resp,
        };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(qf, ev);
            guard more else { break; }
            ev = yield w;
        }
        assert(result(qf));
        assert(g_cli_resp.tx_id == 0x1122);
        assert(g_cli_resp.rcode == wing_rfc::DNS_RCODE_NOERROR);
        assert(g_cli_resp.qname[..] == "example.test");
        assert(g_cli_resp.a_records.len == 1);
        assert(g_cli_resp.min_ttl_sec == 300);

        let addr4, ok4 = seagull_wing_dns::dns_first_ipv4(g_cli_resp, 443);
        assert(ok4);
        assert_addr_v4(addr4, EXPECT_V4, 443);
        let _, no6 = seagull_wing_dns::dns_first_ipv6(g_cli_resp, 443);
        assert(!no6);
    }

    // 2. AAAA lookup: v6.example.test -> 2001:db8::1
    {
        var qf = seagull_wing_dns::dns_query_udp {
            cli_fd, false, server, "v6.example.test",
            wing_rfc::DNS_QTYPE_AAAA, 0x3344, 500, 1, g_cli_resp,
        };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(qf, ev);
            guard more else { break; }
            ev = yield w;
        }
        assert(result(qf));
        assert(g_cli_resp.tx_id == 0x3344);
        assert(g_cli_resp.rcode == wing_rfc::DNS_RCODE_NOERROR);
        assert(g_cli_resp.qname[..] == "v6.example.test");
        assert(g_cli_resp.aaaa_records.len == 1);
        assert(g_cli_resp.min_ttl_sec == 600);

        let addr6, ok6 = seagull_wing_dns::dns_first_ipv6(g_cli_resp, 8443);
        assert(ok6);
        assert_addr_v6(addr6, EXPECT_V6, 8443);
        let _, no4 = seagull_wing_dns::dns_first_ipv4(g_cli_resp, 8443);
        assert(!no4);
    }

    // 3. TXT lookup: txt.example.test -> "seagull-dns-ok" (drops first attempt, succeeds on retry)
    {
        var qf = seagull_wing_dns::dns_query_udp {
            cli_fd, false, server, "txt.example.test",
            wing_dns::DNS_QTYPE_TXT, 0x5566, 60, 2, g_cli_resp,
        };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(qf, ev);
            guard more else { break; }
            ev = yield w;
        }
        assert(result(qf));
        assert(g_dropped_txt);
        assert(g_cli_resp.tx_id == 0x5566);
        assert(g_cli_resp.rcode == wing_rfc::DNS_RCODE_NOERROR);
        assert(g_cli_resp.qname[..] == "txt.example.test");
        assert(g_cli_resp.txt_records.len == 1);
        assert(g_cli_resp.txt_records[0].data[..] == "seagull-dns-ok");
        assert(g_cli_resp.min_ttl_sec == 120);
    }

    return true;
}

// ---- Reactor callbacks ----
fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var g_srv_slot:  u32                = 0;
var g_cli_slot:  u32                = 0;
var g_srv_frame: dns_responder_coro = dns_responder_coro { 0, 0 };
var g_cli_frame: dns_client_coro    = dns_client_coro { 0, 0 };
var g_srv_done:  bool               = false;
var g_cli_done:  bool               = false;

fn step_dns(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == g_srv_slot {
        let w, more = resume(g_srv_frame, ev);
        if !more {
            assert(result(g_srv_frame));
            g_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == g_cli_slot);
    let w, more = resume(g_cli_frame, ev);
    if !more {
        assert(result(g_cli_frame));
        g_cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_dns_udp_loopback() {
    let ok_init = seagull::reactor_init(seagull::ReactorConfig {
        sq_entries:          128,
        rx_count:            64,
        rx_size:             4096,
        tx_small_count:      32,
        tx_small_size:       4096,
        tx_large_count:      4,
        tx_large_size:       65536,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
        enable_latency_ring: true,
        enable_poll_ring:    false,
    });
    assert(ok_init);

    let srv_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    let cli_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    assert(srv_fd >= 0 && cli_fd >= 0);

    let srv_port_i = seagull::sock_local_port(srv_fd);
    assert(srv_port_i > 0);
    let srv_port = srv_port_i as u16;

    g_srv_done = false;
    g_cli_done = false;
    g_dropped_txt = false;

    g_srv_slot = seagull::task_alloc(0);
    g_srv_frame = dns_responder_coro { srv_fd, 3 };

    g_cli_slot = seagull::task_alloc(0);
    g_cli_frame = dns_client_coro { cli_fd, srv_port };

    let t0 = seagull::now_ns();
    seagull::task_wake(g_srv_slot, seagull::Event.Started);
    seagull::task_wake(g_cli_slot, seagull::Event.Started);

    while !g_srv_done || !g_cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_dns, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] io_uring UDP loopback DNS (A, AAAA, TXT + TimedOut retry)");

    seagull::close_sync(srv_fd);
    seagull::close_sync(cli_fd);
    seagull::reactor_shutdown();
}

fn main() {
    test_dns_codec_helpers();
    test_dns_udp_loopback();
    print("ALL SEAGULL_WING_DNS TESTS PASSED");
}
