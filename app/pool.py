"""Shared slot pool, rolling buffer and capture sessions.

Slot model (the accounting required by the task)
-------------------------------------------------
* The total pool has ``slot_total`` (S) slots. A slot holds one unique
  received packet **body** (the UDP datagram bytes plus metadata).
* A packet body is stored exactly once. Multiple owners reference the same
  body — the rolling window (owner key ``"rolling"``) and zero or more
  active captures (owner key = capture id). A body referenced by the rolling
  window and several overlapping captures therefore occupies exactly one slot.
  "Active" means *collecting* **or** *sealing*: a capture whose PCAP is being
  serialized still pins the exact bodies it will write.
* ``used_slots`` is the number of live bodies (``len(_bodies)``).
* ``reserved_slots`` is the sum over **collecting** captures of the number of
  post-marker packets they still need (M - already received). It is a
  per-capture quota commitment; overlapping captures may share the actual
  incoming body, but each quota is counted conservatively.
* ``seal_limit`` (L) is the number of captures that may simultaneously hold a
  seal slot. Every admitted capture takes one seal slot while it is collecting
  or sealing; the slot is returned as soon as PCAP generation succeeds or
  fails. This is separate from the packet slot pool S.
* Acceptance of a new capture requires all of:
  1. history sufficiency: the rolling window holds N packets;
  2. seal capacity: ``seal_used < seal_limit``;
  3. whole-segment room: ``used + reserved + M <= S``.
  A rejected request is never created; rolling reception and every already
  accepted capture keep running.

Sealing is asynchronous
-----------------------
When a capture receives its M-th packet it moves from ``collecting`` to
``sealing`` under the manager lock, takes an immutable snapshot of the packet
objects in reception order (frozen N history, then the M post packets) and
submits the PCAP build to a worker thread. ``build_pcap`` runs **without the
manager lock**, so:

* the UDP receiver keeps ingesting datagrams;
* other accepted captures keep collecting their own M packets;
* ``/api/stats`` stays responsive;
* already completed captures remain downloadable.

The worker re-acquires the lock only to publish the result. On success the
capture becomes ``completed`` (PCAP bytes, name and size attached; sticky body
references released). On failure it becomes ``failed`` with the error text;
its body references are released just the same and its seal slot is returned,
so a new capture can be admitted again. Failed captures can be deleted but not
downloaded.

PCAP records are always in real reception order: the frozen history snapshot
in the order it appeared in the rolling window, followed by each post-marker
packet in arrival order.
"""
from __future__ import annotations

import itertools
import struct
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

from .pcap import build_pcap

HISTORY_INSUFFICIENT = "HISTORY_INSUFFICIENT"
SLOTS_FULL = "SLOTS_FULL"
SEAL_FULL = "SEAL_FULL"

COLLECTING = "collecting"
SEALING = "sealing"
COMPLETED = "completed"
FAILED = "failed"

_ACTIVE_STATES = (COLLECTING, SEALING)


class CaptureRejected(Exception):
    """Raised when a capture request fails admission."""

    def __init__(self, reason: str, message: str, details: Optional[dict] = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.details = details or {}


class CaptureInProgress(Exception):
    """Raised for a capture that is still collecting or sealing."""


class CaptureFailed(Exception):
    """Raised when downloading a capture whose PCAP generation failed."""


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
    status: str = COLLECTING          # collecting | sealing | completed | failed
    sealing_at: Optional[float] = None
    completed_at: Optional[float] = None
    pcap_bytes: Optional[bytes] = None
    pcap_name: str = ""
    pcap_size: int = 0
    error: Optional[str] = None

    @property
    def collected(self) -> int:
        return len(self.post_pids)

    @property
    def total_packets(self) -> int:
        return self.n_history + self.m_post

    @property
    def holds_seal_slot(self) -> bool:
        return self.status in _ACTIVE_STATES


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

        # PCAP serialization runs off-lock. Workers are bounded by the seal
        # limit (capped so a huge L cannot spawn an unreasonable thread count).
        workers = max(1, min(int(self.cfg.seal_limit), 8))
        self._seal_pool = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="pcap-seal")

    def close(self, wait: bool = False) -> None:
        """Release the sealing executor (call on process shutdown)."""
        self._seal_pool.shutdown(wait=wait, cancel_futures=True)

    # ------------------------------------------------------------------ ingest
    def ingest(self, data: bytes, recv_ts: Optional[float] = None,
               src: tuple[str, int] = ("0.0.0.0", 0),
               dst: tuple[str, int] = ("0.0.0.0", 0)) -> Packet:
        """Store one received datagram and fan it out to active captures.

        The manager lock is only held for bookkeeping / snapshotting; the
        (potentially large) PCAP serialization is handed to a worker thread.
        """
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
            # Sealing captures take no more packets but keep their refs.
            for cap in list(self._captures.values()):
                if cap.status != COLLECTING:
                    continue
                cap.post_pids.append(pid)
                self._owners.setdefault(pid, set()).add(cap.id)
                if len(cap.post_pids) >= cap.m_post:
                    self._begin_seal_locked(cap)

            return pkt

    # --------------------------------------------------------------- sealing
    def _begin_seal_locked(self, cap: Capture) -> None:
        """Snapshot the segment and queue PCAP generation (lock still held)."""
        cap.status = SEALING
        cap.sealing_at = time.time()
        # Immutable Packet objects, in exact reception order. Bodies stay
        # referenced (one copy each) until the worker publishes the result.
        packets = [self._bodies[pid] for pid in cap.history_pids + cap.post_pids]
        try:
            self._seal_pool.submit(self._seal_worker, cap.id, packets)
        except RuntimeError as exc:
            # Executor already shut down (process exiting): don't leave the
            # capture wedged in sealing; mark it failed and release its refs.
            self._finish_failed_locked(cap, f"RuntimeError: {exc}")

    def _seal_worker(self, capture_id: str, packets: list[Packet]) -> None:
        """Build the PCAP off-lock, then publish success/failure under lock."""
        try:
            blob = build_pcap(packets)
        except Exception as exc:  # noqa: BLE001 - failure must not kill the pool
            with self.lock:
                cap = self._captures.get(capture_id)
                if cap is not None and cap.status == SEALING:
                    self._finish_failed_locked(
                        cap, f"{type(exc).__name__}: {exc}")
            return

        with self.lock:
            cap = self._captures.get(capture_id)
            if cap is None or cap.status != SEALING:
                return
            cap.pcap_bytes = blob
            cap.pcap_size = len(blob)
            cap.pcap_name = f"telemetry-{cap.number:04d}-{cap.id[:8]}.pcap"
            cap.status = COMPLETED
            cap.completed_at = time.time()
            cap.error = None
            self._release_body_refs_locked(cap)

    def _finish_failed_locked(self, cap: Capture, error: str) -> None:
        cap.status = FAILED
        cap.completed_at = time.time()
        cap.error = error
        cap.pcap_bytes = None
        cap.pcap_size = 0
        self._release_body_refs_locked(cap)

    def _release_body_refs_locked(self, cap: Capture) -> None:
        """Drop this capture's refs; bodies shared with rolling/others survive."""
        for pid in cap.history_pids + cap.post_pids:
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
            seal_limit = self.cfg.seal_limit
            seal_used = self._seal_used_locked()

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
            if seal_used >= seal_limit:
                self.rejected_count += 1
                details = {
                    "reason": SEAL_FULL,
                    "seal_used": seal_used,
                    "seal_limit": seal_limit,
                    "seal_available": 0,
                    "used_slots": used,
                    "reserved_slots": reserved,
                    "slot_total": s,
                    "admission_headroom": s - used - reserved,
                    "need_post_slots": m,
                }
                self.last_rejection = {"at": time.time(), **details}
                raise CaptureRejected(
                    SEAL_FULL,
                    f"封盘名额已满：{seal_used}/{seal_limit} 个抓包正在收包或生成 PCAP；"
                    f"报文槽尚可（已用 {used} + 预留 {reserved} / 总槽 {s}），"
                    f"等有抓包生成成功或失败归还名额后即可再开。",
                    details,
                )

            if used + reserved + m > s:
                self.rejected_count += 1
                details = {
                    "reason": SLOTS_FULL,
                    "used_slots": used,
                    "reserved_slots": reserved,
                    "need_post_slots": m,
                    "slot_total": s,
                    "admission_headroom": s - used - reserved,
                    "seal_used": seal_used,
                    "seal_limit": seal_limit,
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
        """Delete a finished record (completed or failed)."""
        with self.lock:
            cap = self._captures.get(capture_id)
            if cap is None:
                raise KeyError(capture_id)
            if cap.status in _ACTIVE_STATES:
                raise CaptureInProgress(capture_id)
            # Finished captures already released their body references; dropping
            # the record removes the sealed PCAP / failure entry.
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
            if cap.status in _ACTIVE_STATES:
                raise CaptureInProgress(capture_id)
            if cap.status == FAILED or cap.pcap_bytes is None:
                raise CaptureFailed(capture_id)
            return cap.pcap_bytes

    # ------------------------------------------------------------------ stats
    def _reserved_locked(self) -> int:
        return sum(
            max(0, c.m_post - len(c.post_pids))
            for c in self._captures.values()
            if c.status == COLLECTING
        )

    def _seal_used_locked(self) -> int:
        return sum(1 for c in self._captures.values() if c.holds_seal_slot)

    def capture_summary(self, cap: Capture, detail: bool = False) -> dict:
        can_download = cap.status == COMPLETED and cap.pcap_bytes is not None
        data = {
            "id": cap.id,
            "number": cap.number,
            "status": cap.status,
            "created_at": cap.created_at,
            "sealing_at": cap.sealing_at,
            "completed_at": cap.completed_at,
            "n_history": cap.n_history,
            "m_post": cap.m_post,
            "collected": cap.collected,
            "total_packets": cap.n_history + cap.m_post,
            "progress": round(cap.collected / cap.m_post, 4) if cap.m_post else 1.0,
            "pcap_size": cap.pcap_size,
            "pcap_name": cap.pcap_name,
            "error": cap.error,
            "can_download": can_download,
            "can_delete": cap.status not in _ACTIVE_STATES,
            "holds_seal_slot": cap.holds_seal_slot,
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
            seal_used = self._seal_used_locked()
            counts = {COLLECTING: 0, SEALING: 0, COMPLETED: 0, FAILED: 0}
            for cap in self._captures.values():
                counts[cap.status] = counts.get(cap.status, 0) + 1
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
                "seal_limit": self.cfg.seal_limit,
                "seal_used": seal_used,
                "seal_available": max(0, self.cfg.seal_limit - seal_used),
                "collecting_count": counts[COLLECTING],
                "sealing_count": counts[SEALING],
                "completed_count": counts[COMPLETED],
                "failed_count": counts[FAILED],
                "rejected_count": self.rejected_count,
                "last_rejection": self.last_rejection,
                "captures": [self.capture_summary(c) for c in self.list_captures()],
            }
