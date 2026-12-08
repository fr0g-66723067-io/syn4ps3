BIN := bin/syn4ps3
VERIFY_BIN := bin/verify_core
VERIFY_V2_BIN := bin/verify_v2

.PHONY: all vmlinux generate build train v2-train verify test test-bpf test-e2e test-chain test-offload test-v2 test-swarm bench-e2e test-all clean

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

v2-train: build
	./$(BIN) v2-train --seed 2026 --epochs 200 --out-weights testdata/v2_weights_0.json --out-samples testdata/v2_samples.json
	./$(BIN) v2-train --seed 9999 --epochs 200 --out-weights testdata/v2_weights_1.json --out-samples ""
	./$(BIN) v2-train-flow --seed 4242 --epochs 220 --out-weights testdata/v2_flow_model.json
	./$(BIN) v2-train-swarm --seed 7777 --epochs 200 --out-weights testdata/v2_swarm_model.json

verify: build
	@echo "[1/4] Running Clang Static Analyzer on bpf/nn_core.h + bpf/v2_core.h..."
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_core.c
	clang --analyze -Xanalyzer -analyzer-output=text -Wall -Werror -Wextra -o /dev/null verify/verify_v2.c
	@echo "[2/4] Running v1 UBSan/ASan bounds & checksum proof harness (120,000 trials)..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_core.c -o $(VERIFY_BIN)
	./$(VERIFY_BIN)
	@echo "[3/4] Running v2 3-layer residual GELU/Softmax UBSan/ASan harness (26.88M MACs)..."
	clang -O2 -Wall -Werror -Wextra -fsanitize=address,undefined,signed-integer-overflow,shift,bounds -fno-sanitize-recover=all verify/verify_v2.c -lm -o $(VERIFY_V2_BIN)
	./$(VERIFY_V2_BIN)
	@echo "[4/4] Auditing CO-RE BTF metadata and Linux kernel eBPF verifier proofs (10 programs)..."
	sudo ./$(BIN) verify

test: generate
	go test -v -race ./...

test-bpf: generate
	sudo env "PATH=$$PATH" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" go test -v ./internal/bpf -run 'TestXDP(ProgTestRun|V2TailCallSuite)'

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

test-all: verify test test-bpf test-e2e test-chain test-offload test-v2 test-swarm test-swarm-l3 bench-e2e

clean:
	rm -rf bin bpf/vmlinux.h internal/bpf/xdpnn_bpfel.go internal/bpf/xdpnn_bpfel.o internal/bpf/xdpv2_bpfel.go internal/bpf/xdpv2_bpfel.o internal/bpf/xdpplug_bpfel.go internal/bpf/xdpplug_bpfel.o
