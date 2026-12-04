"""Startup configuration.

N (history), M (post-marker) and the total slot count S are fixed at
process start via environment variables (or CLI overrides in tests).
Changing them requires restarting the service, as required by the spec.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


def _int_env(env: dict, name: str, default: int, minimum: int = 1) -> int:
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        value = default
    else:
        try:
            value = int(str(raw).strip())
        except ValueError:
            value = default
    return max(minimum, value)


@dataclass(frozen=True)
class Config:
    n_history: int          # N: rolling-retained / frozen history packets
    m_post: int             # M: packets received after the capture marker
    slot_total: int         # S: shared slot pool capacity
    seal_limit: int         # L: max captures holding a seal quota (collecting/sealing)
    packet_size: int        # fixed length of the sample UDP payload
    udp_host: str
    udp_port: int
    web_host: str
    web_port: int
    sample_target_host: str  # host used by the in-page sample sender

    @classmethod
    def from_env(cls, environ: dict | None = None) -> "Config":
        env = dict(os.environ if environ is None else environ)
        return cls(
            n_history=_int_env(env, "N_HISTORY", 20),
            m_post=_int_env(env, "M_POST", 20),
            slot_total=_int_env(env, "SLOT_TOTAL", 200),
            seal_limit=_int_env(env, "SEAL_LIMIT", 4),
            packet_size=_int_env(env, "PACKET_SIZE", 128, minimum=24),
            udp_host=env.get("UDP_HOST", "0.0.0.0"),
            udp_port=_int_env(env, "UDP_PORT", 9999),
            web_host=env.get("WEB_HOST", "0.0.0.0"),
            web_port=_int_env(env, "WEB_PORT", 8000),
            sample_target_host=env.get("SAMPLE_TARGET_HOST", "127.0.0.1"),
        )

    def public(self) -> dict:
        return {
            "n_history": self.n_history,
            "m_post": self.m_post,
            "slot_total": self.slot_total,
            "seal_limit": self.seal_limit,
            "packet_size": self.packet_size,
            "udp_host": self.udp_host,
            "udp_port": self.udp_port,
            "web_host": self.web_host,
            "web_port": self.web_port,
        }
