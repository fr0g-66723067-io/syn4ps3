BIN := bin/syn4ps3
VERIFY_BIN := bin/verify_core

.PHONY: all vmlinux generate build train verify test test-bpf test-e2e test-chain test-offload bench-e2e test-all clean

all: build

vmlinux: bpf/vmlinux.h

bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate: vmlinux
	go generate ./internal/bpf

build: generate
	mkdir -p bin
	go build -o $(BIN) ./cmd/syn4ps3

train: build
	./$(BIN) train --out-weights testdata/weights_trained.json --out-samples testdata/samples_trained.json

verify: build
	@echo "[1/3] Running Clang Static Analyzer on bpf/nn_core.h + verify/verify_core.c..."
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_core.c
	@echo "[2/3] Running UBSan/ASan bounds & checksum verification harness (120,000 trials)..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_core.c -o $(VERIFY_BIN)
	./$(VERIFY_BIN)
	@echo "[3/3] Auditing CO-RE BTF metadata and Linux kernel eBPF verifier proofs..."
	sudo ./$(BIN) verify

test: generate
	go test -v -race ./...

test-bpf: generate
	sudo env "PATH=$$PATH" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" go test -v ./internal/bpf -run TestXDPProgTestRun

test-e2e: build
	sudo ./scripts/test_netns.sh

test-chain: build
	sudo ./scripts/test_chain.sh

test-offload: build
	sudo ./scripts/test_offload.sh

bench-e2e: build
	sudo ./scripts/bench_netns.sh

test-all: verify test test-bpf test-e2e test-chain test-offload bench-e2e

clean:
	rm -rf bin bpf/vmlinux.h internal/bpf/xdpnn_bpfel.go internal/bpf/xdpnn_bpfel.o
