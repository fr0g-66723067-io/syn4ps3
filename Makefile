BIN := bin/syn4ps3

.PHONY: all generate build test test-e2e clean

all: build

generate:
	go generate ./internal/bpf

build: generate
	mkdir -p bin
	go build -o $(BIN) ./cmd/syn4ps3

test: generate
	go test -v -race ./...

test-e2e: build
	sudo ./scripts/test_netns.sh

clean:
	rm -rf bin internal/bpf/xdpnn_bpfel.go internal/bpf/xdpnn_bpfel.o
