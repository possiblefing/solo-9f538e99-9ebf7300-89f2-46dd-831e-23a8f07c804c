#!/usr/bin/env python3
"""Self-test for the telemetry capture bench.

Two layers:
  1. Direct CaptureManager tests: history rejection, overlapping captures,
     body sharing (one body -> one slot), SLOTS_FULL rejection, PCAP order.
  2. End-to-end tests against a real `python -m app.main` subprocess with
     Flask + UDP receiver on random ports, driven over HTTP and real UDP.

Run with the project venv (Flask installed):
    /tmp/pcapvenv/bin/python tests/selftest.py
or:
    bash tests/run_selftest.sh
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app.pool as pool_mod  # noqa: E402
from app.config import Config  # noqa: E402
from app.pcap import extract_udp_payload, read_pcap  # noqa: E402
from app.pool import (CaptureFailed, CaptureInProgress, CaptureRejected,  # noqa: E402
                      CaptureManager)
from app.sender import build_packet, send_burst  # noqa: E402

FAILURES: list[str] = []
PASSES = 0


def check(cond: bool, msg: str) -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {msg}")
    else:
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}")


def make_config(n=4, m=4, s=16, port=1, seal_limit=4):
    return Config(
        n_history=n, m_post=m, slot_total=s, seal_limit=seal_limit, packet_size=128,
        udp_host="127.0.0.1", udp_port=port, web_host="127.0.0.1",
        web_port=port + 1, sample_target_host="127.0.0.1",
    )


def feed(mgr: CaptureManager, count: int, seq_start: int = 1, ts0: float = 1000.0,
         src_base: int = 5000) -> None:
    for i in range(count):
        pkt = build_packet(seq_start + i, size=128)
        mgr.ingest(
            pkt, recv_ts=ts0 + i * 0.01,
            src=("127.0.0.1", src_base + i), dst=("127.0.0.1", 9999),
        )


def wait_status(mgr: CaptureManager, cap, status: str, timeout: float = 15.0) -> bool:
    """Wait until the async seal worker publishes the given status."""
    end = time.time() + timeout
    while time.time() < end:
        with mgr.lock:
            if cap.status == status:
                return True
        time.sleep(0.01)
    with mgr.lock:
        return cap.status == status


def pcap_seqs(blob: bytes) -> list[int]:
    seqs = []
    for rec in read_pcap(blob):
        payload = extract_udp_payload(rec.frame)
        if payload[:4] == b"TLM1" and len(payload) >= 8:
            seqs.append(int.from_bytes(payload[4:8], "big"))
    return seqs


# --------------------------------------------------- slow-build instrumentation
_real_build_pcap = pool_mod.build_pcap


def slow_build_pcap(packets, *args, **kwargs):
    """Slow PCAP serializer used to observe the sealing window deterministically.

    It deliberately sleeps while building, *without* holding the manager lock,
    and sets a threading.Event once it has entered the build. That lets the test
    prove ingest and stats keep flowing during generation.
    """
    packets = list(packets)
    slow_build_pcap.entered.set()
    if slow_build_pcap.delay:
        time.sleep(slow_build_pcap.delay)
    return _real_build_pcap(packets, *args, **kwargs)


slow_build_pcap.entered = threading.Event()
slow_build_pcap.delay = 0.0


# --------------------------------------------------------------------- unit
def run_unit_tests() -> None:
    print("\n=== Part 1: CaptureManager / slot pool (in-process) ===")

    # --- scenario U1: history insufficient -> reject, then accept + order
    cfg = make_config(n=4, m=4, s=8)
    mgr = CaptureManager(cfg)
    feed(mgr, 2)
    try:
        mgr.create_capture()
        check(False, "U1 history<N must be rejected")
    except CaptureRejected as exc:
        check(exc.reason == "HISTORY_INSUFFICIENT", f"U1 history rejection reason={exc.reason}")
    check(mgr.stats()["used_slots"] == 2, "U1 two rolling bodies occupy 2 slots")

    feed(mgr, 2, seq_start=3)
    check(mgr.stats()["rolling_count"] == 4, "U1 rolling reaches N=4")
    cap = mgr.create_capture()
    check(cap is not None, "U1 capture accepted once history is complete")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 4,
          f"U1 ledger after accept: used={st['used_slots']} reserved={st['reserved_slots']}")

    feed(mgr, 4, seq_start=5, ts0=2000.0)
    check(wait_status(mgr, cap, "completed"), "U1 capture completes (async seal) after M=4 post packets")
    check(cap.status == "completed", "U1 capture status completed")
    blob = mgr.pcap_bytes(cap.id)
    recs = read_pcap(blob)
    check(len(recs) == 8, f"U1 PCAP has N+M=8 records (got {len(recs)})")
    check(pcap_seqs(blob) == list(range(1, 9)), f"U1 PCAP order is reception order seqs 1..8 (got {pcap_seqs(blob)})")
    check(blob[:4] == b"\xd4\xc3\xb2\xa1", "U1 PCAP has little-endian pcap magic")
    st = mgr.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U1 after seal: only rolling N bodies remain counted (used={st['used_slots']})")
    mgr.delete_capture(cap.id)
    check(mgr.list_captures() == [], "U1 completed capture deleted")

    # --- scenario U2: overlapping captures share one body -> one slot
    cfg2 = make_config(n=4, m=4, s=16)
    m2 = CaptureManager(cfg2)
    feed(m2, 4)
    a = m2.create_capture()
    b = m2.create_capture()  # same frozen history, fully overlapping
    check(a.history_pids == b.history_pids, "U2 overlapping captures freeze the same N packets")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
          f"U2 two accepts: used=4 (shared history) reserved=8 (2xM) got {st['used_slots']}/{st['reserved_slots']}")

    feed(m2, 2, seq_start=5, ts0=2000.0)
    st = m2.stats()
    check(st["used_slots"] == 6,
          f"U2 after 2 shared post packets unique bodies=6 (two captures share them) got {st['used_slots']}")
    check(st["reserved_slots"] == 4, f"U2 remaining quotas 2+2=4 got {st['reserved_slots']}")
    # Each capture references 6 packet occurrences already, but only 6 bodies exist.
    total_refs = len(a.history_pids) + len(a.post_pids) + len(b.history_pids) + len(b.post_pids)
    check(total_refs == 12 and len(m2._bodies) == 6,
          f"U2 12 capture/rolling? capture refs=12 map to 6 unique bodies (bodies={len(m2._bodies)})")

    feed(m2, 2, seq_start=7, ts0=3000.0)
    check(wait_status(m2, a, "completed") and wait_status(m2, b, "completed"),
          "U2 both overlapped captures complete")
    pa, pb = m2.pcap_bytes(a.id), m2.pcap_bytes(b.id)
    check(pcap_seqs(pa) == list(range(1, 9)), "U2 capture A PCAP order 1..8")
    check(pcap_seqs(pb) == list(range(1, 9)), "U2 capture B PCAP order 1..8")
    check(pa == pb, "U2 shared identical bodies produce byte-identical PCAPs")
    st = m2.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U2 post-completion pool back to rolling N=4 (used={st['used_slots']})")

    # --- scenario U3: full-segment rejection, accepted captures keep going
    cfg3 = make_config(n=4, m=4, s=12)
    m3 = CaptureManager(cfg3)
    feed(m3, 4)
    ca = m3.create_capture()   # 4 + 0 + 4 = 8 <= 12
    cb = m3.create_capture()   # 4 + 4 + 4 = 12 <= 12
    rejected = None
    try:
        m3.create_capture()    # 4 + 8 + 4 = 16 > 12
    except CaptureRejected as exc:
        rejected = exc
    check(rejected is not None and rejected.reason == "SLOTS_FULL",
          f"U3 third overlapping capture rejected SLOTS_FULL (got {getattr(rejected, 'reason', None)})")
    if rejected:
        d = rejected.details
        check(d["used_slots"] == 4 and d["reserved_slots"] == 8 and d["slot_total"] == 12,
              f"U3 rejection details carry ledger: {d}")
    check(len(m3.list_captures()) == 2 and m3.rejected_count == 1,
          "U3 rejected capture not recorded; accepted two remain")

    feed(m3, 4, seq_start=5, ts0=2000.0)
    check(wait_status(m3, ca, "completed") and wait_status(m3, cb, "completed"),
          "U3 accepted captures complete normally after the rejection")
    check(len(read_pcap(m3.pcap_bytes(ca.id))) == 8, "U3 accepted capture A PCAP intact")
    check(m3.total_received == 8, "U3 rolling reception counted all 8 packets")

    feed(m3, 3, seq_start=9, ts0=4000.0)
    st = m3.stats()
    rolling_seqs = [p["seq"] for p in st["rolling"]]
    check(rolling_seqs == [8, 9, 10, 11],
          f"U3 rolling keeps sliding to latest N after completion/rejection (got {rolling_seqs})")
    check(st["used_slots"] + st["reserved_slots"] <= cfg3.slot_total,
          "U3 invariant used+reserved <= S holds")
    m3.close()

    # --- scenario U4: seal quota limit rejects, frees on completion, then admits
    cfg4 = make_config(n=4, m=4, s=40, seal_limit=2)
    m4 = CaptureManager(cfg4)
    feed(m4, 4)
    c4a = m4.create_capture()
    c4b = m4.create_capture()
    st = m4.stats()
    check(st["seal_used"] == 2 and st["seal_available"] == 0 and st["seal_limit"] == 2,
          f"U4 two accepts fill seal quota (used={st['seal_used']} avail={st['seal_available']})")
    rejected = None
    try:
        m4.create_capture()
    except CaptureRejected as exc:
        rejected = exc
    check(rejected is not None and rejected.reason == "SEAL_FULL",
          f"U4 third capture rejected SEAL_FULL (got {getattr(rejected, 'reason', None)})")
    if rejected:
        check(rejected.details.get("slot_total") == 40 and rejected.details.get("seal_limit") == 2
              and rejected.details.get("seal_used") == 2,
              f"U4 SEAL_FULL details explain quota: {rejected.details}")
    check(len(m4.list_captures()) == 2, "U4 SEAL_FULL rejection never creates a record")
    # Plenty of packet slots, but no seal quota: message must say quota, not slots.
    check(rejected and "封盘名额" in rejected.message,
          "U4 SEAL_FULL message explains the seal quota reason")

    feed(m4, 4, seq_start=5, ts0=2000.0)
    check(wait_status(m4, c4a, "completed") and wait_status(m4, c4b, "completed"),
          "U4 accepted captures complete and return their seal quota")
    st = m4.stats()
    check(st["seal_used"] == 0 and st["seal_available"] == 2,
          f"U4 seal quota returned after success (used={st['seal_used']})")
    st = m4.stats()
    check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
          f"U4 bodies released after seal, rolling N remains (used={st['used_slots']})")
    c4c = m4.create_capture()
    check(c4c.status == "collecting", "U4 new capture admitted once seal quota is free")
    feed(m4, 4, seq_start=9, ts0=4000.0)
    check(wait_status(m4, c4c, "completed"), "U4 new capture after quota release completes")
    m4.close()

    # --- scenario U5: big PCAP generation overlaps with live reception/stats
    old_build = pool_mod.build_pcap
    pool_mod.build_pcap = slow_build_pcap
    try:
        slow_build_pcap.entered.clear()
        slow_build_pcap.delay = 0.6
        cfg5 = make_config(n=4, m=4, s=64, seal_limit=2)
        m5 = CaptureManager(cfg5)
        feed(m5, 4)
        a5 = m5.create_capture()
        b5 = m5.create_capture()             # overlaps A; still collecting
        feed(m5, 4, seq_start=5, ts0=2000.0)  # A and B both hit M=4
        check(wait_status(m5, a5, "sealing") and wait_status(m5, b5, "sealing"),
              "U5 both captures entered sealing (async)")
        check(slow_build_pcap.entered.wait(2.0), "U5 generator actually started building")
        # During generation the lock must be free: ingest + stats respond fast.
        t0 = time.time()
        feed(m5, 6, seq_start=9, ts0=5000.0)   # overlap window, extra datagrams
        ingest_dt = time.time() - t0
        t0 = time.time()
        st = m5.stats()
        stats_dt = time.time() - t0
        check(ingest_dt < 0.4, f"U5 ingest during 0.6s PCAP build is not blocked ({ingest_dt:.3f}s)")
        check(stats_dt < 0.4, f"U5 /stats during 0.6s PCAP build stays responsive ({stats_dt:.3f}s)")
        check(st["total_received"] == 14 and st["rolling_count"] == 4,
              f"U5滚动窗口继续更新 total={st['total_received']} rolling={st['rolling_count']}")
        check(st["sealing_count"] == 2 and st["collecting_count"] == 0,
              f"U5 stats expose sealing=2 (got sealing={st['sealing_count']} collecting={st['collecting_count']})")
        check([p["seq"] for p in st["rolling"]] == [11, 12, 13, 14],
              f"U5 rolling window slid to the newest N while sealing (got {[p['seq'] for p in st['rolling']]})")
        # While sealing, the PCAP is not yet downloadable and delete is refused.
        try:
            m5.pcap_bytes(a5.id)
            check(False, "U5 sealing capture download must be NOT_READY")
        except CaptureInProgress:
            check(True, "U5 sealing capture reports in-progress (download refused)")
        try:
            m5.delete_capture(a5.id)
            check(False, "U5 sealing capture delete must be refused")
        except CaptureInProgress:
            check(True, "U5 sealing capture delete refused")
        # Wait for builds; original reception order must hold.
        check(wait_status(m5, a5, "completed") and wait_status(m5, b5, "completed"),
              "U5 both slow builds complete")
        blob_a = m5.pcap_bytes(a5.id)
        check(pcap_seqs(blob_a) == [1, 2, 3, 4, 5, 6, 7, 8],
              f"U5 PCAP keeps real reception order 1..8 (got {pcap_seqs(blob_a)})")
        check(len(m5.pcap_bytes(a5.id)) > 0, "U5 sealed PCAP non-empty after async build")
        m5.close()
    finally:
        pool_mod.build_pcap = old_build
        slow_build_pcap.delay = 0.0

    # --- scenario U6: PCAP generation failure -> failed, quota returned, re-admit
    def boom_build(packets, *args, **kwargs):
        raise RuntimeError("simulated PCAP write failure")

    old_build = pool_mod.build_pcap
    pool_mod.build_pcap = boom_build
    try:
        cfg6 = make_config(n=4, m=4, s=24, seal_limit=1)
        m6 = CaptureManager(cfg6)
        feed(m6, 4)
        a6 = m6.create_capture()
        rejected = None
        try:
            m6.create_capture()               # only 1 seal slot, occupied by A
        except CaptureRejected as exc:
            rejected = exc
        check(rejected is not None and rejected.reason == "SEAL_FULL",
              "U6 second capture refused while the single seal slot is held")
        feed(m6, 4, seq_start=5, ts0=2000.0)
        check(wait_status(m6, a6, "failed"), "U6 generation failure marks capture failed")
        st = m6.stats()
        check(a6.error and "simulated PCAP write failure" in a6.error,
              f"U6 failure reason recorded ({a6.error})")
        check(st["seal_used"] == 0 and st["failed_count"] == 1,
              f"U6 failed capture returns its seal quota (seal_used={st['seal_used']})")
        check(st["used_slots"] == 4 and st["reserved_slots"] == 0,
              f"U6 failed capture releases body refs (used={st['used_slots']})")
        try:
            m6.pcap_bytes(a6.id)
            check(False, "U6 failed capture download must error")
        except CaptureFailed as exc:
            check(str(exc) == a6.id, "U6 failed capture reports CaptureFailed on download")
        # Quota is free again -> a new capture is admitted.
        b6 = m6.create_capture()
        check(b6.status == "collecting", "U6 re-admitted a new capture after failure freed quota")
        m6.delete_capture(a6.id)              # failed record can be deleted
        check(len(m6.list_captures()) == 1, "U6 failed record deletable")
        # Restore a working builder and let B complete normally.
        pool_mod.build_pcap = old_build
        feed(m6, 4, seq_start=9, ts0=4000.0)
        check(wait_status(m6, b6, "completed"), "U6 capture admitted after failure completes")
        m6.close()
    finally:
        pool_mod.build_pcap = old_build

    # --- scenario U7: quota overlapped with slot exhaustion; message precedence
    cfg7 = make_config(n=4, m=4, s=12, seal_limit=8)
    m7 = CaptureManager(cfg7)
    feed(m7, 4)
    m7.create_capture()   # used 4 + reserved 0 + 4 = 8
    m7.create_capture()   # used 4 + reserved 4 + 4 = 12
    rejected = None
    try:
        m7.create_capture()  # slots exhausted while seal quota still free
    except CaptureRejected as exc:
        rejected = exc
    check(rejected is not None and rejected.reason == "SLOTS_FULL",
          f"U7 seal quota free but slots full -> SLOTS_FULL (got {getattr(rejected, 'reason', None)})")
    check(rejected is not None and "槽位" in rejected.message,
          "U7 slot rejection message explains packet-slot reason")
    check(m7.stats()["seal_available"] > 0, "U7 seal quota unaffected by SLOTS_FULL")
    m7.close()

    # --- scenario U8: submitting to a shut-down seal pool fails cleanly
    cfg8 = make_config(n=4, m=4, s=24, seal_limit=1)
    m8 = CaptureManager(cfg8)
    feed(m8, 4)
    c8 = m8.create_capture()
    m8.close()   # simulate process shutdown before the M-th packet arrives
    feed(m8, 4, seq_start=5, ts0=2000.0)
    check(c8.status == "failed", f"U8 executor shutdown -> capture failed, not stuck sealing ({c8.status})")
    st = m8.stats()
    check(st["seal_used"] == 0 and st["used_slots"] == 4,
          f"U8 shutdown failure releases seal quota and bodies (seal={st['seal_used']} used={st['used_slots']})")


# --------------------------------------------------------------------- e2e
def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method: str, url: str, body=None, timeout: float = 10.0):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def run_e2e_tests() -> None:
    print("\n=== Part 2: real Flask + UDP subprocess (HTTP & wire) ===")
    try:
        import flask  # noqa: F401
    except ImportError:
        print("  [SKIP] flask not importable in this interpreter; e2e skipped")
        return

    web_port = free_port()
    udp_port = free_port()
    base = f"http://127.0.0.1:{web_port}"
    log_path = Path(tempfile.gettempdir()) / "pcap-selftest-server.log"
    env = dict(os.environ)
    env.update({
        "N_HISTORY": "4", "M_POST": "4", "SLOT_TOTAL": "16", "SEAL_LIMIT": "2",
        "PACKET_SIZE": "128",
        "WEB_HOST": "127.0.0.1", "WEB_PORT": str(web_port),
        "UDP_HOST": "127.0.0.1", "UDP_PORT": str(udp_port),
        "PYTHONPATH": str(ROOT) + os.pathsep + env.get("PYTHONPATH", ""),
        "PYTHONUNBUFFERED": "1",
    })

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"], cwd=str(ROOT), env=env,
        stdout=log_f, stderr=subprocess.STDOUT,
    )
    try:
        # wait for HTTP
        up = False
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                status, raw = http("GET", f"{base}/api/config")
                if status == 200:
                    cfg = json.loads(raw)["config"]
                    up = True
                    break
            except OSError:
                pass
            time.sleep(0.3)
        if not up:
            log_f.flush()
            print(log_path.read_text(errors="replace")[-4000:])
            check(False, "e2e server became ready")
            return
        check(cfg["n_history"] == 4 and cfg["m_post"] == 4 and cfg["slot_total"] == 16
              and cfg["seal_limit"] == 2 and cfg["udp_port"] == udp_port,
              f"e2e /api/config reflects startup env N=4 M=4 S=16 L=2 udp={udp_port}")

        def stats():
            status, raw = http("GET", f"{base}/api/stats")
            assert status == 200, raw
            return json.loads(raw)["stats"]

        def wait_stats(pred, timeout=20.0, label="condition"):
            end = time.time() + timeout
            last = None
            while time.time() < end:
                last = stats()
                if pred(last):
                    return last
                time.sleep(0.15)
            raise AssertionError(f"timed out waiting for {label}; last={json.dumps(last, ensure_ascii=False)[:800]}")

        def post_capture():
            status, raw = http("POST", f"{base}/api/captures", {})
            return status, json.loads(raw)

        # E1: history insufficient via HTTP
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E1 empty-history capture -> 409 HISTORY_INSUFFICIENT (status={status})")

        # E2: feed 2 -> still insufficient
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=1, size=128)
        wait_stats(lambda s: s["rolling_count"] == 2, label="rolling=2")
        status, body = post_capture()
        check(status == 409 and body.get("reason") == "HISTORY_INSUFFICIENT",
              f"E2 rolling=2<N=4 capture rejected (status={status}, reason={body.get('reason')})")

        # E3: feed 2 more -> accept two overlapping captures
        send_burst("127.0.0.1", udp_port, 2, interval=0.01, seq_start=3, size=128)
        wait_stats(lambda s: s["rolling_count"] == 4 and s["total_received"] == 4,
                   label="rolling=4")
        status_a, body_a = post_capture()
        check(status_a == 201 and body_a["ok"], f"E3 capture A accepted (status={status_a})")
        id_a = body_a["capture"]["id"]
        status_b, body_b = post_capture()
        check(status_b == 201 and body_b["ok"], f"E3 overlapping capture B accepted (status={status_b})")
        id_b = body_b["capture"]["id"]
        st = stats()
        check(st["used_slots"] == 4 and st["reserved_slots"] == 8,
              f"E3 live ledger used=4 reserved=8 after two overlaps (got {st['used_slots']}/{st['reserved_slots']})")
        check(st["seal_used"] == 2 and st["seal_available"] == 0,
              f"E3 both accepted captures hold a seal slot (seal_used={st['seal_used']})")

        # E4: third capture -> seal quota full (packet slots are still available)
        status_c, body_c = post_capture()
        check(status_c == 409 and body_c.get("reason") == "SEAL_FULL",
              f"E4 third overlap -> 409 SEAL_FULL (status={status_c} reason={body_c.get('reason')})")
        check(body_c.get("details", {}).get("seal_limit") == 2
              and body_c.get("details", {}).get("seal_used") == 2
              and body_c.get("details", {}).get("admission_headroom", 0) >= 4,
              f"E4 rejection explains seal quota while packet slots remain: {body_c.get('details')}")
        check("封盘名额" in body_c.get("error", ""),
              f"E4 SEAL_FULL error message names the seal quota: {body_c.get('error')}")
        st = stats()
        check(st["rejected_count"] >= 2 and st["last_rejection"]["reason"] == "SEAL_FULL",
              "E4 rejection counted and exposed in stats")
        check(len(st["captures"]) == 2, "E4 rejected third capture not recorded")

        # E5: send the M=4 post packets -> A and B complete, PCAP order verified
        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=5, size=128)
        done = wait_stats(
            lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_a) == "completed"
            and {c["id"]: c["status"] for c in s["captures"]}.get(id_b) == "completed",
            label="A and B completed",
        )
        check(done["used_slots"] + done["reserved_slots"] <= 16,
              f"E5 invariant used+reserved<=S after completion ({done['used_slots']}+{done['reserved_slots']})")
        check(done["used_slots"] == 4 and done["reserved_slots"] == 0,
              f"E5 sealed captures release body refs; rolling N=4 remains (used={done['used_slots']})")

        st_a, raw_a = http("GET", f"{base}/api/captures/{id_a}/pcap")
        st_b, raw_b = http("GET", f"{base}/api/captures/{id_b}/pcap")
        check(st_a == 200 and raw_a[:4] == b"\xd4\xc3\xb2\xa1", "E6 download A PCAP 200 with pcap magic")
        check(st_b == 200, "E6 download B PCAP 200")
        seqs_a = pcap_seqs(raw_a)
        seqs_b = pcap_seqs(raw_b)
        check(seqs_a == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 A PCAP seqs in real order 1..8 (got {seqs_a})")
        check(seqs_b == [1, 2, 3, 4, 5, 6, 7, 8], f"E6 B PCAP seqs in real order 1..8 (got {seqs_b})")
        check(raw_a == raw_b, "E6 overlapping captures sharing bodies yield identical PCAP bytes")
        recs = read_pcap(raw_a)
        check(all(len(r.frame) == 14 + 20 + 8 + 128 for r in recs),
              "E6 every PCAP record is Ethernet+IPv4+UDP+128B payload")

        # E7: delete flow
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 200, f"E7 delete completed A -> 200 (got {status})")
        status, _ = http("GET", f"{base}/api/captures/{id_a}/pcap")
        check(status == 404, f"E7 deleted A PCAP -> 404 (got {status})")
        status, _ = http("DELETE", f"{base}/api/captures/{id_a}")
        check(status == 404, f"E7 delete again -> 404 (got {status})")

        # E8: new capture after deletion; deleting a collecting capture is refused
        status_d, body_d = post_capture()
        check(status_d == 201, f"E8 new capture D admitted after A deleted (status={status_d})")
        id_d = body_d["capture"]["id"]
        status, raw_del = http("DELETE", f"{base}/api/captures/{id_d}")
        body_del = json.loads(raw_del)
        check(status == 409 and body_del.get("reason") == "IN_PROGRESS",
              f"E8 deleting collecting D -> 409 IN_PROGRESS (got {status}/{body_del.get('reason')})")

        send_burst("127.0.0.1", udp_port, 4, interval=0.02, seq_start=9, size=128)
        wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_d) == "completed",
                   label="D completed")
        _, raw_d = http("GET", f"{base}/api/captures/{id_d}/pcap")
        seqs_d = pcap_seqs(raw_d)
        check(seqs_d == [5, 6, 7, 8, 9, 10, 11, 12],
              f"E8 D freezes current rolling [5..8] then post [9..12] (got {seqs_d})")

        status, _ = http("DELETE", f"{base}/api/captures/{id_b}")
        check(status == 200, "E8 delete B -> 200")

        # E8b: while one capture's PCAP is being generated (sealing), UDP ingest
        # and /api/stats keep flowing and the already-finished capture stays
        # downloadable. D is kept completed for this check (deleted at the end).
        status_e, body_e = post_capture()
        check(status_e == 201, f"E8b capture E admitted after quota was returned (status={status_e})")
        id_e = body_e["capture"]["id"]

        status_f, body_f = post_capture()
        check(status_f == 201, f"E8b overlapping capture F admitted (status={status_f})")
        id_f = body_f["capture"]["id"]
        st_ef = stats()
        check(st_ef["seal_used"] == 2 and st_ef["seal_available"] == 0,
              f"E8b E and F each hold a seal slot before their M packets "
              f"(seal_used={st_ef['seal_used']})")

        send_burst("127.0.0.1", udp_port, 4, interval=0.005, seq_start=13, size=128)
        # Immediately after M packets, stats must still answer and show the
        # capture as sealing or completed, never block.
        t0 = time.time()
        live = wait_stats(lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_e)
                          in ("sealing", "completed"), timeout=10, label="E sealing/completed")
        stats_dt = time.time() - t0
        check(stats_dt < 3.0, f"E8b stats answered while sealing ({stats_dt:.3f}s)")
        statuses = {c["id"]: c["status"] for c in live["captures"]}
        check(all(statuses.get(cid) in ("sealing", "completed") for cid in (id_e, id_f)),
              f"E8b both overlapping captures reached M and are sealing/completed: "
              f"{ {k[:6]: v for k, v in statuses.items()} }")
        # The completed earlier capture D remains downloadable during this window.
        status, raw_old = http("GET", f"{base}/api/captures/{id_d}/pcap")
        check(status == 200 and raw_old[:4] == b"\xd4\xc3\xb2\xa1",
              f"E8b previously completed capture stays downloadable during new seal (status={status})")
        seqs_old = pcap_seqs(raw_old)
        check(seqs_old == [5, 6, 7, 8, 9, 10, 11, 12],
              f"E8b completed capture PCAP unchanged (got {seqs_old})")

        done_e = wait_stats(
            lambda s: {c["id"]: c["status"] for c in s["captures"]}.get(id_e) == "completed"
            and {c["id"]: c["status"] for c in s["captures"]}.get(id_f) == "completed",
            label="E and F completed")
        check(done_e["seal_used"] == 0 and done_e["seal_available"] == 2,
              f"E8b seal quota fully returned after completion (seal_used={done_e['seal_used']})")
        for cid in (id_e, id_f, id_d):
            status, _ = http("DELETE", f"{base}/api/captures/{cid}")
            check(status == 200, f"E8b delete {cid[:6]} -> 200")

        # E9: in-page sample sender endpoint
        status, raw_sample = http("POST", f"{base}/api/sample/send",
                                  {"count": 3, "interval_ms": 5, "size": 128})
        body = json.loads(raw_sample)
        check(status == 202 and body.get("ok"), f"E9 web sample burst accepted (status={status})")
        job_id = body["job"]["id"]

        def job_done():
            st, raw_jobs = http("GET", f"{base}/api/sample/jobs")
            jobs = {j["id"]: j for j in json.loads(raw_jobs)["jobs"]}
            return jobs.get(job_id, {}).get("status") == "done"

        wait_stats(lambda s: True, timeout=1)  # small flush
        end = time.time() + 10
        while time.time() < end and not job_done():
            time.sleep(0.2)
        check(job_done(), "E9 web-triggered sample job finished")
        final = wait_stats(lambda s: s["total_received"] == 19, timeout=10,
                           label="all 19 datagrams ingested")
        check(final["total_received"] == 19, f"E9 total received 19 datagrams (got {final['total_received']})")
        check(final["rolling_count"] == 4, "E9 rolling window still exactly N=4")
        check(final["used_slots"] + final["reserved_slots"] <= 16,
              f"E9 final slot invariant holds (used={final['used_slots']} reserved={final['reserved_slots']})")

        # E10: 404 for unknown capture
        status, _ = http("GET", f"{base}/api/captures/deadbeef/pcap")
        check(status == 404, f"E10 unknown capture download -> 404 (got {status})")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_f.close()
        if FAILURES:
            print(f"\n  server log tail ({log_path}):")
            try:
                print("\n".join(log_path.read_text(errors="replace").splitlines()[-25:]))
            except OSError:
                pass


def main() -> int:
    print("=" * 72)
    print("Telemetry capture bench — self-test")
    print(f"python: {sys.executable}")
    print("=" * 72)
    run_unit_tests()
    run_e2e_tests()
    print("\n" + "=" * 72)
    print(f"RESULT: {PASSES} checks passed, {len(FAILURES)} failed")
    for f in FAILURES:
        print(f"  FAILED: {f}")
    print("=" * 72)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
