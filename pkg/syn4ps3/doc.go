// Package syn4ps3 provides the public, cross-platform Go SDK for syn4ps3.
//
// It exposes:
//   - v1 ("SYN4", UDP :9999) and v2 ("SYN5", UDP :9998) binary wire frames,
//     domain-separated SipHash-2-4 authentication, and UDP inference/control clients;
//   - multi-node Swarm Coordinator RPCs (latent intent dispatch, zero-copy XDP
//     kernel forwarding, hot-pluggable eBPF plugins, replicated KV, quorum locks,
//     and chunked binary blob/model sync);
//   - unprivileged userspace v1 UDP baseline server for local testing and
//     non-Linux fallback;
//   - bring-your-own-dataset (CSV, JSON, JSONL/NDJSON) loading, deterministic
//     feature scaling, MLP training, and external float64 weight quantization
//     matching the Linux XDP eBPF data plane bit-for-bit.
//
// This package is pure Go (CGO_ENABLED=0) and compiles on linux/amd64,
// linux/arm64, darwin/amd64, darwin/arm64, and windows/amd64.
package syn4ps3
