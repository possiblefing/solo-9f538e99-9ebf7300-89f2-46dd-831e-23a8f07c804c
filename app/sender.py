"""Local fixed-length UDP telemetry sample sender.

Packet layout (all multi-byte fields big-endian), total length fixed to
``size`` bytes (default 128, minimum 24)::

    offset 0  char[4]  magic "TLM1"
    offset 4  u32      sequence number (starts at seq_start)
    offset 8  u64      sender timestamp in nanoseconds
    offset 16 u32      telemetry reading, scaled x100 (baseline 2500 = 25.00)
    offset 20 u32      flags (bit 0: jump marker once the jump is active)
    offset 24 bytes...  deterministic fill pattern to reach ``size``

The receiver treats datagrams as opaque bytes; the PCAP therefore carries the
exact fixed-length payload and Wireshark can inspect it after decoding UDP.
"""
from __future__ import annotations

import argparse
import socket
import struct
import time
from typing import Callable, Optional

MAGIC = b"TLM1"
HEADER_STRUCT = struct.Struct(">4sIQII")  # magic(4) + seq(4) + ts_ns(8) + reading(4) + flags(4) = 24
HEADER_LEN = HEADER_STRUCT.size  # 24

BASE_READING = 2500      # 25.00
JUMP_READING = 9876      # 98.76 —— 遥测突然跳变


def build_packet(seq: int, size: int = 128, reading: int = BASE_READING,
                 flags: int = 0, now_ns: Optional[int] = None) -> bytes:
    """Build one fixed-length sample datagram."""
    if size < HEADER_LEN:
        raise ValueError(f"packet size must be >= {HEADER_LEN} bytes")
    if now_ns is None:
        now_ns = time.time_ns()
    header = HEADER_STRUCT.pack(MAGIC, seq & 0xFFFFFFFF, now_ns,
                                reading & 0xFFFFFFFF, flags & 0xFFFFFFFF)
    body_len = size - HEADER_LEN
    # Deterministic fill: rotating pattern that stays byte-aligned with seq.
    fill = bytes((seq + i) & 0xFF for i in range(body_len))
    return header + fill


def send_burst(host: str, port: int, count: int, interval: float = 0.05,
               size: int = 128, jump_at: Optional[int] = None,
               seq_start: int = 1,
               on_sent: Optional[Callable[[int, int], None]] = None,
               stop_event=None) -> int:
    """Send ``count`` fixed-length datagrams to ``host:port``.

    ``jump_at`` is the 1-based sequence (within this burst) at which the
    reading jumps from baseline to the spike. Returns the number sent.
    """
    if count < 1:
        return 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sent = 0
        for i in range(count):
            if stop_event is not None and stop_event.is_set():
                break
            seq = seq_start + i
            jumped = jump_at is not None and (i + 1) >= jump_at
            reading = JUMP_READING if jumped else BASE_READING
            flags = 1 if jumped else 0
            pkt = build_packet(seq, size=size, reading=reading, flags=flags)
            sock.sendto(pkt, (host, int(port)))
            sent += 1
            if on_sent is not None:
                on_sent(sent, count)
            if interval > 0 and i + 1 < count:
                if stop_event is not None:
                    if stop_event.wait(interval):
                        break
                else:
                    time.sleep(interval)
        return sent
    finally:
        sock.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send fixed-length TLM1 UDP telemetry sample packets.")
    parser.add_argument("--host", default="127.0.0.1", help="receiver host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9999, help="receiver UDP port (default: 9999)")
    parser.add_argument("--count", type=int, default=60, help="number of packets (default: 60)")
    parser.add_argument("--interval", type=float, default=0.05,
                        help="seconds between packets (default: 0.05)")
    parser.add_argument("--size", type=int, default=128, help="fixed payload length (default: 128)")
    parser.add_argument("--jump-at", type=int, default=None,
                        help="1-based packet index where the reading jumps (default: none)")
    parser.add_argument("--seq-start", type=int, default=1, help="first sequence number")
    args = parser.parse_args(argv)

    print(f"[udp-sender] -> {args.host}:{args.port} "
          f"count={args.count} size={args.size}B interval={args.interval}s "
          f"jump_at={args.jump_at} seq_start={args.seq_start}")
    sent = send_burst(
        args.host, args.port, args.count, interval=args.interval, size=args.size,
        jump_at=args.jump_at, seq_start=args.seq_start,
        on_sent=lambda n, total: print(f"[udp-sender] sent {n}/{total}", flush=True)
        if n % 10 == 0 or n == total else None,
    )
    print(f"[udp-sender] done, {sent} packets sent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
