# seagull-wing

Protocol integration package bridging [Lemon4ksan/goose-wing](https://github.com/Lemon4ksan/goose-wing)'s Sans-I/O RFC protocol engines onto [elee1766/seagull](https://github.com/elee1766/seagull)'s Seastar/Glommio `io_uring` L4 transports.

Keeping this package in a separate repository preserves `seagull`'s zero-dependency core while letting applications import only the exact `seagull_wing.<protocol>` submodules they need:

## Usage

```goose
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";     // only needed for tls/quic/http3
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";       // only needed for tls/quic/http3
import seagull from "elee1766/seagull@main";
import seagull.tcp;                                  // for http / tls
import seagull.udp;                                  // for dns / quic / http3
import wing_base from "Lemon4ksan/goose-wing@v0.9.0";
import wing_base.spar;
import wing_base.dns;
import wing_base.tls;
import wing_base.quic;
import wing_base.http3;
import seagull_wing from "elee1766/seagull-wing@main";
import seagull_wing.http;   // namespace seagull_wing_http
import seagull_wing.dns;    // namespace seagull_wing_dns
import seagull_wing.tls;    // namespace seagull_wing_tls
import seagull_wing.quic;   // namespace seagull_wing_quic
import seagull_wing.http3;  // namespace seagull_wing_http3
```

## Submodules

| Import | Namespace | `seagull` L4 | `goose-wing` Engine | Scope |
|---|---|---|---|---|
| `seagull_wing.http` | `seagull_wing_http` | `seagull.tcp` | `wing_base.spar` | Sans-I/O HTTP/1.1 & HTTP/2 (`h2c`, HPACK) + zero-copy `send_file_splice` static/image serving |
| `seagull_wing.dns` | `seagull_wing_dns` | `seagull.udp` | `wing_base.dns` | Non-blocking DNS-over-UDP client/responder (`io_uring` UDP + `wing_dns` wire codec) |
| `seagull_wing.tls` | `seagull_wing_tls` | `seagull.tcp` | `wing_base.tls` | Sans-I/O TLS 1.3 coroutine stream (`TlsConn`) over `seagull.tcp` (**fail-closed `SystemOnly` default** — OpenSSL 3 / BoringSSL / AWS-LC via `WING_OPENSSL_LIB` & `WING_CRYPTO_LIB`; never falls back to `PureGoose` unless `allow_insecure_pure_goose = true`) |
| `seagull_wing.quic` | `seagull_wing_quic` | `seagull.udp` | `wing_base.quic` | Full RFC 9000 encrypted QUIC v1 client/server endpoints over `seagull.udp` (`PBUF_RING` `RECVMSG`, `UDP_GRO`, ECN, BPF CID steering) |
| `seagull_wing.http3` | `seagull_wing_http3` | `seagull.udp` | `wing_base.http3` | RFC 9114 HTTP/3 + QPACK (RFC 9204) layered on `seagull_wing.quic` |

## Build & Test

Requires Goose `v2026.7+` and Linux `io_uring`:

```sh
make fetch         # fetch remote elee1766/seagull@main + Lemon4ksan/goose-wing@v0.9.0
make test-sandbox  # check + build all tests + run combined smoke test
make test-host     # run live io_uring loopback tests (DNS, TLS 1.3, HTTP/1.1+2, QUIC+HTTP/3)
```
