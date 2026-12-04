"""Process entrypoint: start the UDP receiver and the Flask web server."""
from __future__ import annotations

import logging
import signal
import sys

from .config import Config
from .pool import CaptureManager
from .udp_receiver import UdpReceiver
from .web import create_app


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    log = logging.getLogger("main")

    cfg = Config.from_env()
    log.info(
        "starting telemetry capture bench: N=%s M=%s S=%s seal_limit=%s "
        "packet_size=%sB udp=%s:%s web=%s:%s",
        cfg.n_history, cfg.m_post, cfg.slot_total, cfg.seal_limit,
        cfg.packet_size, cfg.udp_host, cfg.udp_port, cfg.web_host, cfg.web_port,
    )
    if cfg.slot_total < cfg.n_history:
        log.error(
            "SLOT_TOTAL=%s < N_HISTORY=%s: 槽位连滚动 N 包都放不下，"
            "请调大 SLOT_TOTAL（建议 >= N+M=%s）",
            cfg.slot_total, cfg.n_history, cfg.n_history + cfg.m_post,
        )
    elif cfg.slot_total < cfg.n_history + cfg.m_post:
        log.warning(
            "SLOT_TOTAL=%s < N+M=%s：首个抓包也会因“整段空间不足”被拒绝；"
            "滚动收包不受影响。如需正常抓包请设置 SLOT_TOTAL>=N+M。",
            cfg.slot_total, cfg.n_history + cfg.m_post,
        )

    manager = CaptureManager(cfg)
    receiver = UdpReceiver(manager, cfg.udp_host, cfg.udp_port).start()
    app = create_app(cfg, manager)

    def _shutdown(signum, _frame):
        log.info("received signal %s, shutting down", signum)
        receiver.stop()
        # Do not block shutdown on in-flight PCAP builds.
        manager.close(wait=False)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        # Lab/demo tool: Flask's threaded dev server is sufficient and keeps
        # the whole stack (UDP thread + HTTP) in one container process.
        app.run(host=cfg.web_host, port=cfg.web_port,
                threaded=True, use_reloader=False, debug=False)
    finally:
        receiver.stop()
        manager.close(wait=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
