GOOSE ?= $(shell if [ -x "$(HOME)/.local/share/mise/installs/github-aardappel-goose/2026.8/goose" ]; then echo "$(HOME)/.local/share/mise/installs/github-aardappel-goose/2026.8/goose"; elif [ -x /home/a/repo/github.com/aardappel/goose/build/goose ]; then echo /home/a/repo/github.com/aardappel/goose/build/goose; else command -v goose 2>/dev/null || echo "$(HOME)/.local/share/mise/installs/github-aardappel-goose/latest/goose"; fi)
GOOSE_FLAGS ?= --offline

TEST_BINS := \
	test/test_wing_dns \
	test/test_wing_tls \
	test/test_wing_http \
	test/test_wing_quic_h3 \
	examples/all_protocols_smoke

.PHONY: all fetch check build-all test-sandbox test-host clean

all: build-all

fetch:
	$(GOOSE) fetch --update examples/all_protocols_smoke.goose

check:
	$(GOOSE) check $(GOOSE_FLAGS) seagull_wing.goose
	$(GOOSE) check $(GOOSE_FLAGS) dns.goose
	$(GOOSE) check $(GOOSE_FLAGS) tls.goose
	$(GOOSE) check $(GOOSE_FLAGS) http.goose
	$(GOOSE) check $(GOOSE_FLAGS) quic.goose
	$(GOOSE) check $(GOOSE_FLAGS) http3.goose
	$(GOOSE) check $(GOOSE_FLAGS) examples/all_protocols_smoke.goose

build-all: check
	$(GOOSE) build $(GOOSE_FLAGS) -o test/test_wing_dns test/test_wing_dns.goose
	$(GOOSE) build $(GOOSE_FLAGS) -o test/test_wing_tls test/test_wing_tls.goose
	$(GOOSE) build $(GOOSE_FLAGS) -o test/test_wing_http test/test_wing_http.goose
	$(GOOSE) build $(GOOSE_FLAGS) -o test/test_wing_quic_h3 test/test_wing_quic_h3.goose
	$(GOOSE) build $(GOOSE_FLAGS) -o examples/all_protocols_smoke examples/all_protocols_smoke.goose

test-sandbox: build-all
	./examples/all_protocols_smoke

test-host:
	./examples/all_protocols_smoke
	./test/test_wing_dns
	./test/test_wing_tls
	./test/test_wing_http
	./test/test_wing_quic_h3

clean:
	rm -f $(TEST_BINS)
