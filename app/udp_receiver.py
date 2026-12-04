"""Background UDP receiver thread.

Receives datagrams on the configured UDP port and hands every payload to the
:class:`~app.pool.CaptureManager`. Uses ``recvmsg`` + ``IP_PKTINFO`` on Linux
to learn the actual destination address so generated PCAP frames carry
correct src/dst IP:port pairs. Falls back to ``recvfrom`` elsewhere.
"""
from __future__ import annotations

import logging
import socket
import sys
import threading
import time

log = logging.getLogger("udp-receiver")

# socket.IP_PKTINFO is exposed on some Python builds but missing on others
# (e.g. Debian's Python 3.11); the Linux value is 8.
_IP_PKTINFO = getattr(socket, "IP_PKTINFO",
                      8 if sys.platform.startswith("linux") else None)


class UdpReceiver:
    def __init__(self, manager, host: str, port: int):
        self.manager = manager
        self.host = host
        self.port = int(port)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sock: socket.socket | None = None
        self._pktinfo = False
        self.started_at: float | None = None

    def start(self) -> "UdpReceiver":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            if _IP_PKTINFO is not None:
                sock.setsockopt(socket.IPPROTO_IP, _IP_PKTINFO, 1)
                self._pktinfo = True
        except (OSError, AttributeError):
            self._pktinfo = False
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self.sock = sock
        self.started_at = time.time()
        self._thread = threading.Thread(
            target=self._run, name="udp-receiver", daemon=True)
        self._thread.start()
        log.info("UDP receiver listening on %s:%s (pktinfo=%s)",
                 self.host, self.port, self._pktinfo)
        return self

    def stop(self) -> None:
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _dst_address(self, ancdata, fallback_ip: str) -> str:
        for level, ctype, cdata in ancdata:
            if level == socket.IPPROTO_IP and ctype == _IP_PKTINFO and len(cdata) >= 12:
                # struct in_pktinfo { int ifindex; in_addr spec_dst; in_addr addr; }
                # ipi_addr at offset 8 is the original destination address.
                try:
                    return socket.inet_ntoa(cdata[8:12])
                except OSError:
                    pass
        return fallback_ip

    def _run(self) -> None:
        sock = self.sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                if self._pktinfo:
                    data, ancdata, _flags, addr = sock.recvmsg(65535, 4096)
                    dst_ip = self._dst_address(ancdata, sock.getsockname()[0])
                else:
                    data, addr = sock.recvfrom(65535)
                    dst_ip = sock.getsockname()[0]
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                log.warning("UDP recv error: %s", exc)
                time.sleep(0.05)
                continue

            src_ip, src_port = addr[0], addr[1]
            try:
                self.manager.ingest(
                    data,
                    recv_ts=time.time(),
                    src=(src_ip, src_port),
                    dst=(dst_ip, self.port),
                )
            except Exception:  # noqa: BLE001 - receiver must never die on one packet
                log.exception("failed to ingest UDP datagram")
