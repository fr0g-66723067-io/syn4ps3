// Package syn4ps3 provides the public, cross-platform Go SDK for syn4ps3.
//
// It exposes:
//   - v1 ("SYN4", UDP :9999) and dual-stack IPv4/IPv6 v2 ("SYN5", UDP :9998)
//     binary wire frames, domain-separated SipHash-2-4 authentication, and UDP
//     inference/control clients;
//   - multi-node Swarm Coordinator RPCs (latent intent dispatch, zero-copy XDP
//     kernel forwarding, hot-pluggable eBPF plugins, replicated KV, quorum locks,
//     and chunked binary blob/model/sys_model sync);
//   - unprivileged cross-OS userspace v1 and v2 UDP servers for local testing
//     and non-Linux fallback;
//   - bring-your-own-dataset (CSV, JSON, JSONL/NDJSON) and PCAP/PCAPNG flow
//     loading, deterministic feature scaling, MLP training (XDP and host sys),
//     and external float64 weight quantization matching the Linux eBPF data
//     plane bit-for-bit;
//   - Ed25519 "SYNS" v1/v2 model signing, fail-closed verification, monotonic
//     anti-rollback epoch enforcement, and canonical 2,928-byte binary V2Model
//     serialization.
//
// This package uses only the Go standard library (zero third-party
// dependencies, CGO_ENABLED=0) and compiles on linux/amd64, linux/arm64,
// darwin/amd64, darwin/arm64, and windows/amd64.
package syn4ps3
