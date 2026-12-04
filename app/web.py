"""Flask web UI and JSON API for the telemetry capture bench."""
from __future__ import annotations

import logging
import threading
import time
import uuid

from flask import Flask, Response, jsonify, render_template, request

from . import sender as sender_mod
from .config import Config
from .pool import (CaptureFailed, CaptureInProgress, CaptureRejected,
                   CaptureManager)

log = logging.getLogger("web")


def _err(status: int, reason: str, message: str, details: dict | None = None):
    body = {"ok": False, "reason": reason, "error": message}
    if details:
        body["details"] = details
    return jsonify(body), status


class SampleJobRegistry:
    """Tracks fire-and-forget sample bursts triggered from the web page."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._jobs: list[dict] = []

    def start(self, payload: dict) -> dict:
        try:
            count = int(payload.get("count", 60) or 60)
        except (TypeError, ValueError):
            count = 60
        count = max(1, min(count, 100000))
        try:
            interval_ms = float(payload.get("interval_ms", 40) or 40)
        except (TypeError, ValueError):
            interval_ms = 40.0
        interval = max(0.0, min(interval_ms / 1000.0, 10.0))
        try:
            size = int(payload.get("size", self.cfg.packet_size) or self.cfg.packet_size)
        except (TypeError, ValueError):
            size = self.cfg.packet_size
        size = max(24, min(size, 65507))
        jump_at = payload.get("jump_at")
        try:
            jump_at = int(jump_at) if jump_at not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            jump_at = None
        host = str(payload.get("host") or self.cfg.sample_target_host)

        job = {
            "id": uuid.uuid4().hex[:8],
            "count": count,
            "sent": 0,
            "status": "running",
            "host": host,
            "port": self.cfg.udp_port,
            "size": size,
            "interval_ms": int(interval * 1000),
            "jump_at": jump_at,
            "started_at": time.time(),
            "finished_at": None,
            "error": None,
        }
        with self._lock:
            self._jobs.append(job)
            del self._jobs[:-20]

        def work():
            try:
                sent = sender_mod.send_burst(
                    host, self.cfg.udp_port, count, interval=interval, size=size,
                    jump_at=jump_at,
                    on_sent=lambda n, _total: job.update(sent=n),
                )
                job["sent"] = sent
                job["status"] = "done"
            except Exception as exc:  # noqa: BLE001
                job["status"] = "error"
                job["error"] = str(exc)
                log.exception("web sample burst failed")
            finally:
                job["finished_at"] = time.time()

        threading.Thread(target=work, name=f"sample-sender-{job['id']}",
                         daemon=True).start()
        return dict(job)

    def list_jobs(self) -> list[dict]:
        with self._lock:
            return [dict(j) for j in reversed(self._jobs)]


def create_app(config: Config | None = None,
               manager: CaptureManager | None = None) -> Flask:
    cfg = config or Config.from_env()
    mgr = manager or CaptureManager(cfg)
    sample_jobs = SampleJobRegistry(cfg)

    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config["CAPTURE_MANAGER"] = mgr
    app.config["SAMPLE_JOBS"] = sample_jobs

    # ------------------------------------------------------------------ page
    @app.get("/")
    def index():
        return render_template("index.html", cfg=cfg.public())

    # ----------------------------------------------------------------- config
    @app.get("/api/config")
    def api_config():
        return jsonify({"ok": True, "config": cfg.public()})

    # ----------------------------------------------------------------- stats
    @app.get("/api/stats")
    def api_stats():
        return jsonify({"ok": True, "stats": mgr.stats()})

    # -------------------------------------------------------------- captures
    @app.post("/api/captures")
    def api_create_capture():
        payload = request.get_json(silent=True) or {}
        try:
            cap = mgr.create_capture(note=str(payload.get("note", ""))[:200])
        except CaptureRejected as exc:
            return _err(409, exc.reason, exc.message, exc.details)
        return jsonify({"ok": True, "capture": mgr.capture_summary(cap)}), 201

    @app.get("/api/captures")
    def api_list_captures():
        return jsonify({"ok": True,
                        "captures": [mgr.capture_summary(c) for c in mgr.list_captures()]})

    @app.get("/api/captures/<cid>")
    def api_capture_detail(cid: str):
        cap = mgr.get_capture(cid)
        if cap is None:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        return jsonify({"ok": True, "capture": mgr.capture_summary(cap, detail=True)})

    @app.get("/api/captures/<cid>/pcap")
    def api_download_pcap(cid: str):
        cap = mgr.get_capture(cid)
        if cap is None:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        try:
            blob = mgr.pcap_bytes(cid)
        except CaptureInProgress:
            state = "生成中" if cap.status == "sealing" else "收集中"
            return _err(409, "NOT_READY", f"抓包仍在{state}，PCAP 尚未生成")
        except CaptureFailed:
            return _err(409, "PCAP_FAILED",
                        f"该抓包生成 PCAP 失败：{cap.error or '未知错误'}")
        return Response(
            blob,
            mimetype="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": f'attachment; filename="{cap.pcap_name}"'},
        )

    @app.delete("/api/captures/<cid>")
    def api_delete_capture(cid: str):
        try:
            mgr.delete_capture(cid)
        except KeyError:
            return _err(404, "NOT_FOUND", "抓包记录不存在")
        except CaptureInProgress:
            return _err(409, "IN_PROGRESS", "抓包仍在收包或生成中，完成后才能删除")
        return jsonify({"ok": True, "stats": mgr.stats()})

    # -------------------------------------------------------- sample sender
    @app.post("/api/sample/send")
    def api_send_sample():
        payload = request.get_json(silent=True) or {}
        job = sample_jobs.start(payload)
        return jsonify({"ok": True, "job": job}), 202

    @app.get("/api/sample/jobs")
    def api_sample_jobs():
        return jsonify({"ok": True, "jobs": sample_jobs.list_jobs()})

    @app.get("/api/health")
    def api_health():
        return jsonify({"ok": True, "time": time.time()})

    return app
