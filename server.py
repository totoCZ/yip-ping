#!/usr/bin/env python3
import argparse
import json
import os
import selectors
import socket
import struct
import time
from collections import defaultdict

MAGIC = b"YIPPRB1\x00"
MARKER_STRUCT = struct.Struct(">8sQQ")
IDLE_TIMEOUT_S = 3.0


def classify_first_byte(first_byte: int) -> str:
    if (first_byte & 0xC0) == 0xC0:
        return "quic-long"
    if (first_byte & 0xC0) == 0x40:
        return "quic-short"
    return "other"


def extract_marker(data: bytes):
    for offset in (0, 16):
        if len(data) >= offset + MARKER_STRUCT.size:
            if data[offset : offset + 8] == MAGIC:
                _, seq, tx_ns = MARKER_STRUCT.unpack_from(data, offset)
                return seq, tx_ns, ("quic-hdr" if offset == 16 else "raw")
    return None, None, "unknown"


class FlowStats:
    def __init__(self, port: int, peer: tuple, start_ts: float):
        self.port = port
        self.peer = peer
        self.start_ts = start_ts
        self.last_ts = start_ts
        self.packets = 0
        self.bytes = 0
        self.min_size = None
        self.max_size = 0
        self.buckets = defaultdict(lambda: [0, 0])
        self.mode_counts = defaultdict(int)
        self.header_counts = defaultdict(int)
        self.has_seq = False
        self.max_seq = -1
        self.min_seq = None
        self.seen_seqs = 0
        self.dup_count = 0
        self.ooo_count = 0
        self._recent_seqs = set()
        self.max_gap_ms = 0.0
        self.last_pkt_ts = None

    def add(self, data: bytes, now: float):
        size = len(data)
        self.packets += 1
        self.bytes += size
        if self.min_size is None or size < self.min_size:
            self.min_size = size
        if size > self.max_size:
            self.max_size = size

        sec = int(now - self.start_ts)
        self.buckets[sec][0] += 1
        self.buckets[sec][1] += size

        if size > 0:
            self.header_counts[classify_first_byte(data[0])] += 1

        if self.last_pkt_ts is not None:
            gap_ms = (now - self.last_pkt_ts) * 1000.0
            if gap_ms > self.max_gap_ms:
                self.max_gap_ms = gap_ms
        self.last_pkt_ts = now
        self.last_ts = now

        seq, _, mode = extract_marker(data)
        self.mode_counts[mode] += 1
        if seq is not None:
            self.has_seq = True
            self.seen_seqs += 1
            if self.min_seq is None or seq < self.min_seq:
                self.min_seq = seq
            if seq < self.max_seq:
                self.ooo_count += 1
            if seq in self._recent_seqs:
                self.dup_count += 1
            else:
                self._recent_seqs.add(seq)
                if len(self._recent_seqs) > 10000:
                    cutoff = max(0, self.max_seq - 5000)
                    self._recent_seqs = {s for s in self._recent_seqs if s >= cutoff}
            if seq > self.max_seq:
                self.max_seq = seq

    def summary(self) -> dict:
        duration = max(self.last_ts - self.start_ts, 1e-6)
        avg_mbps = (self.bytes * 8.0) / (duration * 1_000_000.0)
        avg_pps = self.packets / duration

        first5_bytes = sum(v[1] for k, v in self.buckets.items() if k < 5)
        first5_secs = min(duration, 5.0)
        first5_mbps = (first5_bytes * 8.0) / (first5_secs * 1_000_000.0) if first5_secs > 0 else 0.0

        rest_bytes = sum(v[1] for k, v in self.buckets.items() if k >= 5)
        rest_secs = duration - 5.0
        rest_mbps = (rest_bytes * 8.0) / (rest_secs * 1_000_000.0) if rest_secs > 1.0 else None

        res = {
            "ended_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "port": self.port,
            "peer": f"[{self.peer[0]}]:{self.peer[1]}",
            "duration_s": round(duration, 3),
            "packets": self.packets,
            "bytes": self.bytes,
            "avg_mbps": round(avg_mbps, 3),
            "avg_pps": round(avg_pps, 1),
            "first_5s_mbps": round(first5_mbps, 3),
            "after_5s_mbps": round(rest_mbps, 3) if rest_mbps is not None else None,
            "min_pkt_bytes": self.min_size or 0,
            "max_pkt_bytes": self.max_size,
            "max_gap_ms": round(self.max_gap_ms, 2),
            "modes": dict(self.mode_counts),
            "header_types": dict(self.header_counts),
        }
        if self.has_seq and self.min_seq is not None:
            expected = (self.max_seq - self.min_seq) + 1
            unique_est = self.seen_seqs - self.dup_count
            lost = max(0, expected - unique_est)
            loss_pct = (lost / expected * 100.0) if expected > 0 else 0.0
            res.update(
                {
                    "seq_min": self.min_seq,
                    "seq_max": self.max_seq,
                    "seq_expected": expected,
                    "seq_lost": lost,
                    "loss_pct": round(loss_pct, 3),
                    "out_of_order": self.ooo_count,
                    "duplicates": self.dup_count,
                }
            )
        res["per_second"] = {
            str(sec): {"pkts": self.buckets[sec][0], "mbps": round(self.buckets[sec][1] * 8.0 / 1_000_000.0, 3)}
            for sec in sorted(self.buckets)
        }
        return res


def format_summary(s: dict) -> str:
    lines = [
        f"=== FLOW END {s['ended_at']} | port={s['port']} peer={s['peer']} mode={s['modes']} ===",
        f"duration={s['duration_s']}s  packets={s['packets']}  bytes={s['bytes']}  "
        f"avg={s['avg_mbps']} Mbps ({s['avg_pps']} pps)",
        f"burst check: first_5s={s['first_5s_mbps']} Mbps"
        + (f"  after_5s={s['after_5s_mbps']} Mbps" if s["after_5s_mbps"] is not None else ""),
        f"pkt_size={s['min_pkt_bytes']}..{s['max_pkt_bytes']}B  max_gap={s['max_gap_ms']}ms  "
        f"headers={s['header_types']}",
    ]
    if "loss_pct" in s:
        lines.append(
            f"seq={s['seq_min']}..{s['seq_max']} expected={s['seq_expected']} "
            f"lost={s['seq_lost']} ({s['loss_pct']}%) ooo={s['out_of_order']} dup={s['duplicates']}"
        )
    sec_preview = " ".join(f"{k}s:{v['mbps']:.1f}" for k, v in s["per_second"].items())
    lines.append(f"per_sec_mbps: {sec_preview}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True)
    parser.add_argument("--ports", nargs="+", type=int, default=[443, 45000])
    parser.add_argument("--log-dir", default="/tmp/udp-quic-probe")
    args = parser.parse_args()

    os.makedirs(args.log_dir, exist_ok=True)
    log_path = os.path.join(args.log_dir, "results.log")
    jsonl_path = os.path.join(args.log_dir, "results.jsonl")

    sel = selectors.DefaultSelector()
    socks = []
    for port in args.ports:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        except OSError:
            pass
        sock.bind((args.bind, port))
        sock.setblocking(False)
        sel.register(sock, selectors.EVENT_READ, data=port)
        socks.append(sock)

    print(f"Listening on [{args.bind}] UDP ports {args.ports}", flush=True)
    flows = {}

    def flush_idle(now: float):
        expired = [k for k, f in flows.items() if now - f.last_ts >= IDLE_TIMEOUT_S]
        for k in expired:
            f = flows.pop(k)
            s = f.summary()
            text = format_summary(s)
            print(text, flush=True)
            try:
                os.makedirs(args.log_dir, exist_ok=True)
                with open(log_path, "a") as lf:
                    lf.write(text + "\n\n")
                with open(jsonl_path, "a") as jf:
                    jf.write(json.dumps(s) + "\n")
            except OSError as e:
                print(f"warn: failed to write log: {e}", flush=True)

    try:
        while True:
            events = sel.select(timeout=1.0)
            now = time.monotonic()
            for key, _ in events:
                port = key.data
                sock = key.fileobj
                while True:
                    try:
                        data, peer = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    fk = (port, peer[0], peer[1])
                    f = flows.get(fk)
                    if f is None:
                        f = FlowStats(port, peer, now)
                        flows[fk] = f
                    f.add(data, now)
            flush_idle(time.monotonic())
    except KeyboardInterrupt:
        pass
    finally:
        flush_idle(time.monotonic() + IDLE_TIMEOUT_S + 1)
        for sock in socks:
            sock.close()


if __name__ == "__main__":
    main()
