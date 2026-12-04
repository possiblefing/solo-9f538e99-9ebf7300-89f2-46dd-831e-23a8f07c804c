"""Shared slot pool, rolling buffer and capture sessions.

Slot model (the accounting required by the task)
-------------------------------------------------
* The total pool has ``slot_total`` (S) slots. A slot holds one unique
  received packet **body** (the UDP datagram bytes plus metadata).
* A packet body is stored exactly once. Multiple owners reference the same
  body — the rolling window (owner key ``"rolling"``) and zero or more
  *collecting* captures (owner key = capture id). A body referenced by the
  rolling window and several overlapping captures therefore occupies exactly
  one slot.
* ``used_slots`` is the number of live bodies (``len(_bodies)``).
* ``reserved_slots`` is the sum over collecting captures of the number of
  post-marker packets they still need (M - already received). It is a
  per-capture quota commitment; overlapping captures may share the actual
  incoming body, but each quota is counted conservatively.
* Acceptance of a new capture requires:
  1. history sufficiency: the rolling window holds N packets
     (i.e. at least N datagrams have been received since start);
  2. whole-segment room: ``used + reserved + M <= S``.
  The N history bodies already live in the pool (counted in ``used``) and are
  pinned by the new capture; the M future packets are added to ``reserved``.
* Rejected captures are never created; rolling reception and every already
  accepted capture keep running.
* When a capture receives its M-th packet the PCAP is generated in real
  reception order (frozen N history in arrival order, then the M post packets)
  and sealed on the record. The capture's body references are then released:
  the PCAP blob is the self-contained deliverable, and bodies still needed by
  the rolling window or other collecting captures remain shared in the pool.
  Completed captures can be downloaded or deleted from the web page.
"""
from __future__ import annotations

import itertools
import struct
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from .pcap import build_pcap

HISTORY_INSUFFICIENT = "HISTORY_INSUFFICIENT"
SLOTS_FULL = "SLOTS_FULL"


class CaptureRejected(Exception):
    """Raised when a capture request fails admission."""

    def __init__(self, reason: str, message: str, details: Optional[dict] = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.details = details or {}


class CaptureInProgress(Exception):
    """Raised when trying to delete a capture that is still collecting."""


def decode_sample_seq(data: bytes) -> int:
    """Return the TLM1 sequence number if the payload is our sample format."""
    try:
        if len(data) >= 8 and data[:4] == b"TLM1":
            return struct.unpack(">I", data[4:8])[0]
    except struct.error:
        pass
    return 0


@dataclass(frozen=True)
class Packet:
    pid: int                 # monotonic ingestion id = identity of this datagram
    seq: int                 # sample sequence (0 for non-sample traffic)
    data: bytes              # exact UDP payload (fixed length for the sample)
    recv_ts: float           # reception wall-clock seconds
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass
class Capture:
    id: str
    number: int
    created_at: float
    n_history: int
    m_post: int
    history_pids: list[int]
    post_pids: list[int] = field(default_factory=list)
    status: str = "collecting"          # collecting | completed
    completed_at: Optional[float] = None
    pcap_bytes: Optional[bytes] = None
    pcap_name: str = ""
    pcap_size: int = 0

    @property
    def collected(self) -> int:
        return len(self.post_pids)

    @property
    def total_packets(self) -> int:
        return self.n_history + self.m_post


class CaptureManager:
    def __init__(self, config):
        self.cfg = config
        self.lock = threading.RLock()

        self._pid_seq = itertools.count(1)
        self._cap_seq = itertools.count(1)

        # slot store: pid -> unique body; owners: pid -> set(owner keys)
        self._bodies: dict[int, Packet] = {}
        self._owners: dict[int, set[str]] = {}

        self._rolling: deque[int] = deque()
        self._captures: dict[str, Capture] = {}
        self._order: list[str] = []

        self.total_received = 0
        self.rejected_count = 0
        self.last_rejection: Optional[dict] = None

    # ------------------------------------------------------------------ ingest
    def ingest(self, data: bytes, recv_ts: Optional[float] = None,
               src: tuple[str, int] = ("0.0.0.0", 0),
               dst: tuple[str, int] = ("0.0.0.0", 0)) -> Packet:
        """Store one received datagram and fan it out to active captures."""
        if recv_ts is None:
            recv_ts = time.time()
        data = bytes(data)
        with self.lock:
            pid = next(self._pid_seq)
            pkt = Packet(
                pid=pid,
                seq=decode_sample_seq(data),
                data=data,
                recv_ts=recv_ts,
                src_ip=src[0],
                src_port=int(src[1]),
                dst_ip=dst[0],
                dst_port=int(dst[1]),
            )
            # Allocate the one shared body slot.
            self._bodies[pid] = pkt
            self._owners[pid] = {"rolling"}
            self._rolling.append(pid)
            self.total_received += 1

            # Slide the rolling window to the latest N; release bodies that no
            # longer have any owner (a capture snapshot keeps its own refs).
            while len(self._rolling) > self.cfg.n_history:
                old_pid = self._rolling.popleft()
                owners = self._owners.get(old_pid)
                if owners is not None:
                    owners.discard("rolling")
                    if not owners:
                        self._owners.pop(old_pid, None)
                        self._bodies.pop(old_pid, None)

            # Every collecting capture takes every following packet until M.
            for cap in list(self._captures.values()):
                if cap.status != "collecting":
                    continue
                cap.post_pids.append(pid)
                self._owners.setdefault(pid, set()).add(cap.id)
                if len(cap.post_pids) >= cap.m_post:
                    self._complete_locked(cap)

            return pkt

    def _complete_locked(self, cap: Capture) -> None:
        cap.status = "completed"
        cap.completed_at = time.time()
        ordered_pids = cap.history_pids + cap.post_pids
        packets = [self._bodies[pid] for pid in ordered_pids]
        pcap = build_pcap(packets)
        cap.pcap_bytes = pcap
        cap.pcap_size = len(pcap)
        cap.pcap_name = f"telemetry-{cap.number:04d}-{cap.id[:8]}.pcap"

        # Seal done: the PCAP is the artifact. Drop this capture's body
        # references; shared bodies survive via rolling / other captures.
        for pid in ordered_pids:
            owners = self._owners.get(pid)
            if owners is None:
                continue
            owners.discard(cap.id)
            if not owners:
                self._owners.pop(pid, None)
                self._bodies.pop(pid, None)

    # ---------------------------------------------------------------- captures
    def create_capture(self, note: str = "") -> Capture:
        """Admit a new capture or raise :class:`CaptureRejected`."""
        with self.lock:
            n = self.cfg.n_history
            m = self.cfg.m_post
            s = self.cfg.slot_total

            if len(self._rolling) < n:
                self.rejected_count += 1
                details = {
                    "reason": HISTORY_INSUFFICIENT,
                    "rolling_count": len(self._rolling),
                    "need_history": n,
                    "total_received": self.total_received,
                }
                self.last_rejection = {"at": time.time(), **details}
                raise CaptureRejected(
                    HISTORY_INSUFFICIENT,
                    f"历史不足：滚动窗口仅有 {len(self._rolling)} 包，"
                    f"需要冻结最近 {n} 包（累计实收 {self.total_received} 包）。",
                    details,
                )

            used = len(self._bodies)
            reserved = self._reserved_locked()
            if used + reserved + m > s:
                self.rejected_count += 1
                details = {
                    "reason": SLOTS_FULL,
                    "used_slots": used,
                    "reserved_slots": reserved,
                    "need_post_slots": m,
                    "slot_total": s,
                    "admission_headroom": s - used - reserved,
                }
                self.last_rejection = {"at": time.time(), **details}
                raise CaptureRejected(
                    SLOTS_FULL,
                    f"槽位不足，留不出整段空间：已用 {used} + 预留 {reserved} "
                    f"+ 本次后续 {m} = {used + reserved + m} > 总槽 {s}。",
                    details,
                )

            cap = Capture(
                id=uuid.uuid4().hex,
                number=next(self._cap_seq),
                created_at=time.time(),
                n_history=n,
                m_post=m,
                history_pids=list(self._rolling),  # exact N newest at marker
            )
            self._captures[cap.id] = cap
            self._order.append(cap.id)
            for pid in cap.history_pids:
                self._owners.setdefault(pid, set()).add(cap.id)
            return cap

    def delete_capture(self, capture_id: str) -> None:
        with self.lock:
            cap = self._captures.get(capture_id)
            if cap is None:
                raise KeyError(capture_id)
            if cap.status == "collecting":
                raise CaptureInProgress(capture_id)
            # Completed captures already released their body references at
            # completion; dropping the record removes the sealed PCAP.
            cap.pcap_bytes = None
            self._captures.pop(capture_id, None)
            if capture_id in self._order:
                self._order.remove(capture_id)

    def get_capture(self, capture_id: str) -> Optional[Capture]:
        with self.lock:
            return self._captures.get(capture_id)

    def list_captures(self) -> list[Capture]:
        with self.lock:
            return [self._captures[cid] for cid in reversed(self._order)
                    if cid in self._captures]

    def pcap_bytes(self, capture_id: str) -> bytes:
        with self.lock:
            cap = self._captures.get(capture_id)
            if cap is None:
                raise KeyError(capture_id)
            if cap.status != "completed" or cap.pcap_bytes is None:
                raise CaptureInProgress(capture_id)
            return cap.pcap_bytes

    # ------------------------------------------------------------------ stats
    def _reserved_locked(self) -> int:
        return sum(
            max(0, c.m_post - len(c.post_pids))
            for c in self._captures.values()
            if c.status == "collecting"
        )

    def capture_summary(self, cap: Capture, detail: bool = False) -> dict:
        data = {
            "id": cap.id,
            "number": cap.number,
            "status": cap.status,
            "created_at": cap.created_at,
            "completed_at": cap.completed_at,
            "n_history": cap.n_history,
            "m_post": cap.m_post,
            "collected": cap.collected,
            "total_packets": cap.total_packets if cap.status == "completed"
            else cap.n_history + cap.m_post,
            "progress": round(cap.collected / cap.m_post, 4) if cap.m_post else 1.0,
            "pcap_size": cap.pcap_size,
            "pcap_name": cap.pcap_name,
            "can_download": cap.status == "completed" and cap.pcap_bytes is not None,
            "download_url": f"/api/captures/{cap.id}/pcap",
        }
        if detail:
            with self.lock:
                data["history_seq"] = [self._bodies[p].seq for p in cap.history_pids
                                       if p in self._bodies]
                data["post_seq"] = [self._bodies[p].seq for p in cap.post_pids
                                    if p in self._bodies]
        return data

    def stats(self) -> dict:
        with self.lock:
            used = len(self._bodies)
            reserved = self._reserved_locked()
            rolling = []
            for pid in self._rolling:
                pkt = self._bodies.get(pid)
                if pkt is None:
                    continue
                rolling.append({
                    "pid": pkt.pid,
                    "seq": pkt.seq,
                    "size": pkt.size,
                    "ts": pkt.recv_ts,
                    "src": f"{pkt.src_ip}:{pkt.src_port}",
                    "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                })
            return {
                "config": self.cfg.public(),
                "total_received": self.total_received,
                "rolling_count": len(self._rolling),
                "rolling": rolling,
                "used_slots": used,
                "reserved_slots": reserved,
                "slot_total": self.cfg.slot_total,
                "free_slots": max(0, self.cfg.slot_total - used),
                "admission_headroom": self.cfg.slot_total - used - reserved,
                "rejected_count": self.rejected_count,
                "last_rejection": self.last_rejection,
                "captures": [self.capture_summary(c) for c in self.list_captures()],
            }
