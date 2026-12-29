GO ?= go
BIN := bin/syn4ps3
RELEASE_BIN ?= syn4ps3
VERIFY_BIN := bin/verify_core
VERIFY_V2_BIN := bin/verify_v2
VERIFY_SYS_BIN := bin/verify_sys

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
export VERSION
export COMMIT
LDFLAGS ?= -X main.version=$${VERSION} -X main.commit=$${COMMIT}
RELEASE_TARGETS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64
DIST ?= dist
RELEASE_LDFLAGS ?= -s -w $(LDFLAGS)

.PHONY: all vmlinux generate build train v2-train sys-train python-env check verify-static verify-kernel verify verify-arm64 \
	test test-bpf test-sys test-sys-redteam test-sys-swarm test-e2e test-chain test-offload test-v2 test-swarm test-swarm-l3 \
	bench-e2e bench-v2 bench-sys eval-sys-corpus eval-sys-blind test-all \
	vm-up vm-down vm-clean vm-status vm-isolate vm-expose vm-ssh-source vm-ssh-target \
	vm-web-up vm-web-provision vm-web-capture-benign vm-web-verify-live vm-web-status vm-web-down vm-web-clean \
	release-gate release-binaries verify-release release clean

all: build

vmlinux: bpf/vmlinux.h

bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h.tmp && mv bpf/vmlinux.h.tmp bpf/vmlinux.h

generate: vmlinux
	go generate ./internal/bpf

# Uses committed CO-RE eBPF objects (no Clang/bpftool needed for Go builds).
build:
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/syn4ps3

# Creates .venv with CPU-only PyTorch + NumPy for tools/export_weights.py (.pt/.pth/.npz).
python-env:
	@if command -v uv >/dev/null 2>&1; then \
	  uv venv .venv; \
	  uv pip install --python .venv/bin/python --index-strategy unsafe-best-match -r tools/requirements-export.txt; \
	else \
	  python3 -m venv .venv; \
	  .venv/bin/pip install --upgrade pip; \
	  .venv/bin/pip install -r tools/requirements-export.txt; \
	fi

train: build
	./$(BIN) train --out-weights testdata/weights_trained.json --out-samples testdata/samples_trained.json

v2-train: build
	./$(BIN) v2-train --seed 2026 --epochs 200 --out-weights testdata/v2_weights_0.json --out-samples testdata/v2_samples.json
	./$(BIN) v2-train --seed 9999 --epochs 200 --out-weights testdata/v2_weights_1.json --out-samples ""
	./$(BIN) v2-train-flow --seed 4242 --epochs 220 --out-weights testdata/v2_flow_model.json
	./$(BIN) v2-train-swarm --seed 7777 --epochs 200 --out-weights testdata/v2_swarm_model.json

sys-train: build
	./$(BIN) sys-train --seed 2026 --epochs 200 --out-weights testdata/v2_sys_model.json --out-samples ""

check:
	@unformatted=$$(gofmt -l .); if [ -n "$$unformatted" ]; then echo "gofmt needed: $$unformatted" >&2; exit 1; fi
	@set -e; for t in $(RELEASE_TARGETS); do \
	  GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 $(GO) vet ./...; \
	done

verify-static: build
	@echo "[1/4] Running Clang Static Analyzer on bpf/nn_core.h + bpf/v2_core.h + bpf/sys_core.h..."
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_core.c
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_v2.c
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_sys.c
	@echo "[2/4] Running v1 UBSan/ASan bounds & checksum proof harness (120,000 trials)..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_core.c -o $(VERIFY_BIN)
	./$(VERIFY_BIN)
	@echo "[3/4] Running v2 3-layer residual GELU/Softmax UBSan/ASan harness (26.88M MACs)..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_v2.c -lm -o $(VERIFY_V2_BIN)
	./$(VERIFY_V2_BIN)
	@echo "[4/4] Running sys host-event feature/MLP UBSan/ASan harness..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_sys.c -lm -o $(VERIFY_SYS_BIN)
	./$(VERIFY_SYS_BIN)
	./$(BIN) verify

verify-kernel: build
	@echo "[4/4] Auditing CO-RE BTF metadata and Linux kernel eBPF verifier proofs (38 programs)..."
	sudo ./$(BIN) verify

verify: verify-static verify-kernel

verify-arm64:
	./scripts/verify_arm64_qemu.sh

# Local 2-VM QEMU/KVM lab (source + target) with an isolated point-to-point L2 link (eth-lab).
vm-up: build
	./scripts/vmlab.sh up

vm-down:
	./scripts/vmlab.sh down

vm-clean:
	./scripts/vmlab.sh clean

vm-status:
	./scripts/vmlab.sh status

vm-isolate:
	./scripts/vmlab.sh isolate

vm-expose:
	./scripts/vmlab.sh expose

vm-ssh-source:
	./scripts/vmlab.sh ssh source

vm-ssh-target:
	./scripts/vmlab.sh ssh target

# Isolated benign web-framework 2-VM lab (.vmlab-web/, leaves .vmlab/ untouched).
vm-web-up: build
	./scripts/vmlab_web.sh up

vm-web-provision:
	./scripts/vmlab_web.sh provision

vm-web-capture-benign:
	./scripts/vmlab_web.sh capture-benign

vm-web-verify-live: build
	./scripts/verify_vmlab_web_live.sh

vm-web-status:
	./scripts/vmlab_web.sh status

vm-web-down:
	./scripts/vmlab_web.sh down

vm-web-clean:
	./scripts/vmlab_web.sh clean

test:
	$(GO) test -race -count=1 ./...

test-bpf:
	sudo env "PATH=$$PATH" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" $(GO) test -v -count=1 ./internal/bpf

test-sys: build
	sudo ./scripts/test_sys.sh

test-sys-redteam: build
	sudo ./scripts/test_sys_redteam.sh

test-sys-swarm: build
	sudo ./scripts/test_sys_swarm.sh

test-e2e: build
	sudo ./scripts/test_netns.sh

test-chain: build
	sudo ./scripts/test_chain.sh

test-offload: build
	sudo ./scripts/test_offload.sh

test-v2: build
	sudo ./scripts/test_v2_netns.sh

test-swarm: build
	sudo ./scripts/test_swarm.sh

test-swarm-l3: build
	sudo ./scripts/test_swarm_l3_routed.sh

bench-e2e: build
	sudo ./scripts/bench_netns.sh

bench-v2: build
	sudo ./scripts/bench_v2_netns.sh

bench-sys: build
	sudo ./scripts/bench_sys.sh

eval-sys-corpus: build
	sudo ./scripts/eval_sys_corpus.sh

eval-sys-blind: build
	sudo env "PATH=$$PATH" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" "GOCACHE=$$(go env GOCACHE)" ./scripts/eval_sys_blind.sh

test-all: verify test test-bpf test-sys test-e2e test-chain test-offload test-v2 test-swarm test-swarm-l3 bench-e2e

# The gate a tag must pass before release binaries are built or published.
release-gate: check test
	sh tools/release/tag-check_test.sh
	@ext=$$($(GO) list -f '{{range .Deps}}{{println .}}{{end}}' ./pkg/syn4ps3 | xargs $(GO) list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' | grep -v '^github\.com/fr0g-66723067-io/syn4ps3/' || true); if [ -n "$$ext" ]; then echo "pkg/syn4ps3 must have zero third-party deps: $$ext" >&2; exit 1; fi

release: release-binaries verify-release

release-binaries:
	sh tools/release/tag-check.sh "$${VERSION}"
	rm -rf "$(DIST)"
	mkdir -p "$(DIST)"
	@set -e; for t in $(RELEASE_TARGETS); do \
	  goos=$${t%/*}; goarch=$${t#*/}; \
	  out="$(DIST)/$(RELEASE_BIN)_$${VERSION}_$${goos}_$${goarch}"; \
	  [ "$$goos" = windows ] && out="$$out.exe"; \
	  echo "  build $$out"; \
	  GOOS=$$goos GOARCH=$$goarch CGO_ENABLED=0 $(GO) build -trimpath \
	    -ldflags "$(RELEASE_LDFLAGS)" -o "$$out" ./cmd/syn4ps3; \
	done
	cd "$(DIST)" && sha256sum "$(RELEASE_BIN)"_* | sort -k2 > SHA256SUMS
	@echo "  $(DIST)/SHA256SUMS"

verify-release:
	sh tools/release/verify.sh "$(DIST)" "$${VERSION}"

clean:
	rm -rf bin $(DIST) bpf/vmlinux.h
