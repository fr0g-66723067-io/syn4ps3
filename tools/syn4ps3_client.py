#!/usr/bin/env python3
"""Zero-dependency pure-Python client for the syn4ps3 v2 ("SYN5") UDP/XDP wire protocol.

Implements bit-exact 272-byte "SYN5" framing and domain-separated SipHash-2-4
authentication matching bpf/xdp_v2.c and internal/wire/v2.go, over both IPv4
and IPv6, using only the Python 3 standard library.

Example:
    from tools.syn4ps3_client import Syn4ps3Client

    with Syn4ps3Client("127.0.0.1", 9998, auth_key_file="/etc/syn4ps3/swarm.key") as cl:
        pong = cl.ping()
        res = cl.infer([0] * 64)
        print(res.pred_class, res.confidence, res.logits)
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import ipaddress
import os
import secrets
import socket
import struct
import time
from typing import Iterable, Optional, Sequence, Tuple

V2_MAGIC = 0x53594E35  # "SYN5"
V2_VERSION = 2
V2_DEFAULT_PORT = 9998
V2_IN_DIM = 64
V2_H2_DIM = 16
V2_OUT_DIM = 8
V2_MAX_MODELS = 8
V2_MAX_BATCH = 4
V2_HEADER_SIZE = 16
V2_BODY_LEN = 256
V2_FRAME_SIZE = 272

V2_OP_INFER = 0x01
V2_OP_BATCH_INFER = 0x02
V2_OP_POLICY_ENFORCE = 0x03
V2_OP_FLOW_INFER = 0x04
V2_OP_PING = 0x05
V2_OP_STATS = 0x06
V2_OP_WEIGHT_DELTA = 0x07
V2_OP_POLICY_SET = 0x08
V2_OP_FLOW_RESET = 0x09
V2_OP_SWARM_INTENT = 0x0A
V2_OP_PLUGIN_EXEC = 0x0B
V2_OP_SWARM_FORWARD = 0x0C
V2_OP_RESP_BIT = 0x80

DOMAIN_MAGIC = 0x53594E3500000000
DOMAIN_CTRL = 0x01
DOMAIN_REPLY = 0x02
DOMAIN_FWD = 0x03
DOMAIN_SWR1 = 0x04
DOMAIN_SYNK = 0x05

_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x: int, b: int) -> int:
    return ((x << b) | (x >> (64 - b))) & _MASK64


def _sipround(v0: int, v1: int, v2: int, v3: int) -> Tuple[int, int, int, int]:
    v0 = (v0 + v1) & _MASK64
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & _MASK64
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & _MASK64
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & _MASK64
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24(k0: int, k1: int, msg: bytes) -> int:
    """Standard 64-bit SipHash-2-4 matching bpf/v2_core.h and internal/wire/siphash.go."""
    v0 = 0x736F6D6570736575 ^ (k0 & _MASK64)
    v1 = 0x646F72616E646F6D ^ (k1 & _MASK64)
    v2 = 0x6C7967656E657261 ^ (k0 & _MASK64)
    v3 = 0x7465646279746573 ^ (k1 & _MASK64)

    nblocks = len(msg) // 8
    for i in range(nblocks):
        (m,) = struct.unpack_from("<Q", msg, i * 8)
        v3 ^= m
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= m

    b = (len(msg) & 0xFF) << 56
    rem = msg[nblocks * 8 :]
    for idx, ch in enumerate(rem):
        b |= ch << (8 * idx)
    v3 ^= b
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & _MASK64


def siphash24_domain(k0: int, k1: int, domain: int, msg: bytes) -> int:
    """Domain-separated SipHash-2-4 prepending LE64(DOMAIN_MAGIC | domain)."""
    prefix = struct.pack("<Q", DOMAIN_MAGIC | (domain & 0xFF))
    return siphash24(k0, k1, prefix + msg)


def parse_hex_key128(hex_key: str) -> Tuple[int, int]:
    """Parse a 32-hex-char 128-bit SipHash-2-4 key into little-endian (k0, k1)."""
    cleaned = hex_key.strip()
    if len(cleaned) != 32:
        raise ValueError(f"128-bit hex key must be 32 hex chars, got {len(cleaned)}")
    raw = bytes.fromhex(cleaned)
    k0, k1 = struct.unpack("<QQ", raw)
    if k0 == 0 and k1 == 0:
        raise ValueError("all-zero 128-bit SipHash auth key is rejected")
    return k0, k1


def generate_key128() -> Tuple[str, int, int]:
    """Generate a cryptographically random non-zero 128-bit SipHash-2-4 key."""
    while True:
        raw = secrets.token_bytes(16)
        k0, k1 = struct.unpack("<QQ", raw)
        if k0 != 0 or k1 != 0:
            return raw.hex(), k0, k1


def _equal_mac64(a: int, b: int) -> bool:
    return hmac.compare_digest(
        struct.pack(">Q", a & _MASK64), struct.pack(">Q", b & _MASK64)
    )


def _clamp_i8(v: int) -> int:
    iv = int(v)
    if iv < -128:
        return -128
    if iv > 127:
        return 127
    return iv


@dataclass
class InferItem:
    logits: Tuple[int, ...]
    pred_class: int
    confidence: int
    active_slot: int
    model_id: int


@dataclass
class PingReply:
    ktime_ns: int
    active_slot: int
    max_models: int
    inline_enforce: bool
    eval_stride: int
    conf_threshold: int
    rtt_s: float


@dataclass
class StatsReply:
    rx_valid: int
    tx_ok: int
    policy_drop: int
    tail_calls: int
    weight_update: int
    flow_packets: int
    ring_emit: int
    inline_allow: int
    inline_drop: int


@dataclass
class FlowSummary:
    packets: int
    bytes_total: int
    ewma_iat_us: int
    ewma_len: int
    port_changes: int


@dataclass
class V2Frame:
    opcode: int
    seq: int
    model_id: int = 0
    batch_len: int = 1
    ack: int = 0
    body: bytearray = None  # type: ignore[assignment]
    magic: int = V2_MAGIC
    version: int = V2_VERSION

    def __post_init__(self) -> None:
        if self.body is None:
            self.body = bytearray(V2_BODY_LEN)
        elif not isinstance(self.body, bytearray):
            self.body = bytearray(self.body)
        if len(self.body) != V2_BODY_LEN:
            raise ValueError(f"body must be {V2_BODY_LEN} bytes, got {len(self.body)}")

    def marshal(self) -> bytes:
        hdr = struct.pack(
            ">IBBBBII",
            self.magic,
            self.version & 0xFF,
            self.opcode & 0xFF,
            self.model_id & 0xFF,
            self.batch_len & 0xFF,
            self.seq & 0xFFFFFFFF,
            self.ack & 0xFFFFFFFF,
        )
        return hdr + bytes(self.body)

    @classmethod
    def unmarshal(cls, raw: bytes) -> "V2Frame":
        if len(raw) < V2_FRAME_SIZE:
            raise ValueError(f"SYN5 frame too short: {len(raw)} < {V2_FRAME_SIZE}")
        magic, ver, op, mid, blen, seq, ack = struct.unpack_from(">IBBBBII", raw, 0)
        if magic != V2_MAGIC:
            raise ValueError(f"bad SYN5 magic: 0x{magic:08x}")
        if ver != V2_VERSION:
            raise ValueError(f"unsupported SYN5 version: {ver}")
        return cls(
            opcode=op,
            seq=seq,
            model_id=mid,
            batch_len=blen,
            ack=ack,
            body=bytearray(raw[16:V2_FRAME_SIZE]),
            magic=magic,
            version=ver,
        )

    def sign_control(self, k0: int, k1: int) -> None:
        if k0 == 0 and k1 == 0:
            struct.pack_into(">Q", self.body, 0, 0)
            return
        auth_buf = (
            struct.pack(
                ">IBBBB",
                self.seq & 0xFFFFFFFF,
                self.opcode & 0xFF,
                self.model_id & 0xFF,
                self.batch_len & 0xFF,
                self.version & 0xFF,
            )
            + bytes(self.body[8:256])
        )
        tag = siphash24_domain(k0, k1, DOMAIN_CTRL, auth_buf)
        struct.pack_into(">Q", self.body, 0, tag)

    def verify_control(self, k0: int, k1: int) -> bool:
        if k0 == 0 and k1 == 0:
            return False
        auth_buf = (
            struct.pack(
                ">IBBBB",
                self.seq & 0xFFFFFFFF,
                self.opcode & 0xFF,
                self.model_id & 0xFF,
                self.batch_len & 0xFF,
                self.version & 0xFF,
            )
            + bytes(self.body[8:256])
        )
        expected = siphash24_domain(k0, k1, DOMAIN_CTRL, auth_buf)
        (provided,) = struct.unpack_from(">Q", self.body, 0)
        return _equal_mac64(expected, provided)

    def verify_reply(self, k0: int, k1: int) -> bool:
        if k0 == 0 and k1 == 0:
            return False
        auth_buf = (
            struct.pack(
                ">IBBBBII",
                self.seq & 0xFFFFFFFF,
                self.opcode & 0xFF,
                self.model_id & 0xFF,
                self.batch_len & 0xFF,
                self.version & 0xFF,
                self.ack & 0xFFFFFFFF,
                self.magic & 0xFFFFFFFF,
            )
            + bytes(self.body[0:24])
            + bytes(self.body[32:256])
        )
        expected = siphash24_domain(k0, k1, DOMAIN_REPLY, auth_buf)
        (provided,) = struct.unpack_from(">Q", self.body, 24)
        return _equal_mac64(expected, provided)

    def decode_infer_results(self) -> list[InferItem]:
        n = max(1, min(self.batch_len, V2_MAX_BATCH))
        items: list[InferItem] = []
        for i in range(n):
            off = i * 16
            logits = struct.unpack_from("<8b", self.body, off)
            pred = self.body[off + 8] & (V2_OUT_DIM - 1)
            conf = self.body[off + 9]
            slot = self.body[off + 10] & 1
            mid = self.body[off + 11] & (V2_MAX_MODELS - 1)
            items.append(InferItem(logits=logits, pred_class=pred, confidence=conf, active_slot=slot, model_id=mid))
        return items

    def decode_flow_summary(self) -> FlowSummary:
        pkts, nbytes, iat, flen, pchanges = struct.unpack_from(">QQIII", self.body, 16)
        return FlowSummary(
            packets=pkts,
            bytes_total=nbytes,
            ewma_iat_us=iat,
            ewma_len=flen,
            port_changes=pchanges,
        )

    def decode_stats(self) -> StatsReply:
        vals = struct.unpack_from(">9Q", self.body, 0)
        return StatsReply(*vals)


class Syn4ps3Client:
    """Dual-stack (IPv4/IPv6) zero-dependency UDP client for syn4ps3 v2 ("SYN5")."""

    def __init__(
        self,
        host: str,
        port: int = V2_DEFAULT_PORT,
        *,
        auth_key: Optional[str] = None,
        auth_key_file: Optional[str] = None,
        timeout: float = 0.5,
        retries: int = 2,
    ) -> None:
        self._k0 = 0
        self._k1 = 0
        if auth_key_file:
            with open(auth_key_file, "r", encoding="utf-8") as fh:
                self._k0, self._k1 = parse_hex_key128(fh.read())
        elif auth_key:
            self._k0, self._k1 = parse_hex_key128(auth_key)
        elif os.environ.get("SYN4PS3_AUTH_KEY"):
            self._k0, self._k1 = parse_hex_key128(os.environ["SYN4PS3_AUTH_KEY"])

        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        if not infos:
            raise OSError(f"could not resolve {host}:{port}")
        family, socktype, proto, _, sockaddr = infos[0]
        self._sock = socket.socket(family, socktype, proto)
        self._sock.settimeout(timeout)
        self._sock.connect(sockaddr)
        self._retries = max(1, int(retries))
        self._seq = 0

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> "Syn4ps3Client":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFFFFFF
        if self._seq == 0:
            self._seq = 1
        return self._seq

    def exchange(self, frame: V2Frame) -> Tuple[V2Frame, float]:
        payload = frame.marshal()
        want_op = frame.opcode | V2_OP_RESP_BIT
        last_err: Optional[Exception] = None
        for _ in range(self._retries):
            t0 = time.monotonic()
            self._sock.send(payload)
            try:
                while True:
                    raw = self._sock.recv(1024)
                    resp = V2Frame.unmarshal(raw)
                    if resp.ack == frame.seq and resp.opcode == want_op:
                        return resp, time.monotonic() - t0
            except (socket.timeout, TimeoutError) as exc:
                last_err = exc
        raise TimeoutError(f"SYN5 opcode 0x{frame.opcode:02x} seq={frame.seq} timed out") from last_err

    def ping(self, model_id: int = 0) -> PingReply:
        req = V2Frame(opcode=V2_OP_PING, seq=self.next_seq(), model_id=model_id & 7)
        resp, rtt = self.exchange(req)
        (ktime_ns,) = struct.unpack_from(">Q", resp.body, 0)
        return PingReply(
            ktime_ns=ktime_ns,
            active_slot=resp.body[8],
            max_models=resp.body[9],
            inline_enforce=resp.body[10] != 0,
            eval_stride=resp.body[11],
            conf_threshold=resp.body[12],
            rtt_s=rtt,
        )

    def stats(self, model_id: int = 0) -> StatsReply:
        req = V2Frame(opcode=V2_OP_STATS, seq=self.next_seq(), model_id=model_id & 7)
        resp, _ = self.exchange(req)
        return resp.decode_stats()

    def infer(self, features: Sequence[int], model_id: int = 0) -> InferItem:
        if len(features) != V2_IN_DIM:
            raise ValueError(f"expected {V2_IN_DIM} int8 features, got {len(features)}")
        req = V2Frame(opcode=V2_OP_INFER, seq=self.next_seq(), model_id=model_id & 7)
        struct.pack_into("<64b", req.body, 0, *(_clamp_i8(v) for v in features))
        resp, _ = self.exchange(req)
        return resp.decode_infer_results()[0]

    def batch_infer(self, vectors: Sequence[Sequence[int]], model_id: int = 0) -> list[InferItem]:
        if not (1 <= len(vectors) <= V2_MAX_BATCH):
            raise ValueError(f"batch size must be in [1..{V2_MAX_BATCH}], got {len(vectors)}")
        req = V2Frame(
            opcode=V2_OP_BATCH_INFER,
            seq=self.next_seq(),
            model_id=model_id & 7,
            batch_len=len(vectors),
        )
        for idx, vec in enumerate(vectors):
            if len(vec) != V2_IN_DIM:
                raise ValueError(f"vector[{idx}] must have {V2_IN_DIM} features, got {len(vec)}")
            struct.pack_into("<64b", req.body, idx * V2_IN_DIM, *(_clamp_i8(v) for v in vec))
        resp, _ = self.exchange(req)
        return resp.decode_infer_results()

    def policy_enforce(self, features: Sequence[int], model_id: int = 0) -> Optional[InferItem]:
        if len(features) != V2_IN_DIM:
            raise ValueError(f"expected {V2_IN_DIM} int8 features, got {len(features)}")
        req = V2Frame(opcode=V2_OP_POLICY_ENFORCE, seq=self.next_seq(), model_id=model_id & 7)
        struct.pack_into("<64b", req.body, 0, *(_clamp_i8(v) for v in features))
        try:
            resp, _ = self.exchange(req)
        except TimeoutError:
            return None
        return resp.decode_infer_results()[0]

    def flow_infer(self, target_ip: Optional[str] = None, model_id: int = 0) -> Tuple[InferItem, FlowSummary]:
        req = V2Frame(opcode=V2_OP_FLOW_INFER, seq=self.next_seq(), model_id=model_id & 7)
        if target_ip:
            addr = ipaddress.ip_address(target_ip)
            if isinstance(addr, ipaddress.IPv4Address):
                req.body[0:4] = addr.packed
            else:
                req.body[4] = 6
                req.body[5:21] = addr.packed
        resp, _ = self.exchange(req)
        return resp.decode_infer_results()[0], resp.decode_flow_summary()

    def _require_key(self) -> Tuple[int, int]:
        if self._k0 == 0 and self._k1 == 0:
            raise ValueError("authenticated control opcode requires auth_key or auth_key_file")
        return self._k0, self._k1

    def set_policy(
        self,
        update_seq: int,
        policy_mask: int,
        *,
        inline_enforce: bool = False,
        eval_stride: int = 8,
        conf_threshold: int = 80,
        inline_model_id: int = 0,
        model_id: int = 0,
    ) -> V2Frame:
        k0, k1 = self._require_key()
        req = V2Frame(opcode=V2_OP_POLICY_SET, seq=self.next_seq(), model_id=model_id & 7)
        struct.pack_into(">II", req.body, 8, update_seq & 0xFFFFFFFF, policy_mask & 0xFFFFFFFF)
        req.body[16] = 1 if inline_enforce else 0
        req.body[17] = max(1, min(64, int(eval_stride)))
        req.body[18] = max(0, min(255, int(conf_threshold)))
        req.body[19] = inline_model_id & 7
        req.sign_control(k0, k1)
        resp, _ = self.exchange(req)
        if not resp.verify_reply(k0, k1):
            raise ValueError("OP_POLICY_SET reply SipHash-2-4 MAC verification failed")
        return resp

    def weight_delta(
        self,
        update_seq: int,
        neuron: int,
        dw3: Iterable[int],
        db3: int = 0,
        *,
        model_id: int = 0,
    ) -> V2Frame:
        k0, k1 = self._require_key()
        dw3_list = [_clamp_i8(v) for v in dw3]
        if len(dw3_list) != V2_H2_DIM:
            raise ValueError(f"dw3 must have {V2_H2_DIM} int8 deltas, got {len(dw3_list)}")
        req = V2Frame(opcode=V2_OP_WEIGHT_DELTA, seq=self.next_seq(), model_id=model_id & 7)
        struct.pack_into(">I", req.body, 8, update_seq & 0xFFFFFFFF)
        req.body[12] = neuron & (V2_OUT_DIM - 1)
        struct.pack_into("<16b", req.body, 13, *dw3_list)
        struct.pack_into(">i", req.body, 29, int(db3))
        req.sign_control(k0, k1)
        resp, _ = self.exchange(req)
        if not resp.verify_reply(k0, k1):
            raise ValueError("OP_WEIGHT_DELTA reply SipHash-2-4 MAC verification failed")
        return resp

    def flow_reset(
        self,
        update_seq: int,
        target_ip: Optional[str] = None,
        *,
        model_id: int = 0,
    ) -> V2Frame:
        k0, k1 = self._require_key()
        req = V2Frame(opcode=V2_OP_FLOW_RESET, seq=self.next_seq(), model_id=model_id & 7)
        struct.pack_into(">I", req.body, 8, update_seq & 0xFFFFFFFF)
        if target_ip:
            addr = ipaddress.ip_address(target_ip)
            if isinstance(addr, ipaddress.IPv4Address):
                req.body[12:16] = addr.packed
            else:
                req.body[16] = 6
                req.body[17:33] = addr.packed
        req.sign_control(k0, k1)
        resp, _ = self.exchange(req)
        if not resp.verify_reply(k0, k1):
            raise ValueError("OP_FLOW_RESET reply SipHash-2-4 MAC verification failed")
        return resp
