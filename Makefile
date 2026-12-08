BIN := bin/syn4ps3

.PHONY: all generate build train test test-bpf test-e2e test-chain bench-e2e test-all clean

all: build

generate:
	go generate ./internal/bpf

build: generate
	mkdir -p bin
	go build -o $(BIN) ./cmd/syn4ps3

train: build
	./$(BIN) train --out-weights testdata/weights_trained.json --out-samples testdata/samples_trained.json

test: generate
	go test -v -race ./...

test-bpf: generate
	sudo env "PATH=$$PATH" "GOPATH=$$(go env GOPATH)" "GOMODCACHE=$$(go env GOMODCACHE)" go test -v ./internal/bpf -run TestXDPProgTestRun

test-e2e: build
	sudo ./scripts/test_netns.sh

test-chain: build
	sudo ./scripts/test_chain.sh

bench-e2e: build
	sudo ./scripts/bench_netns.sh

test-all: test test-bpf test-e2e test-chain bench-e2e

clean:
	rm -rf bin internal/bpf/xdpnn_bpfel.go internal/bpf/xdpnn_bpfel.o
