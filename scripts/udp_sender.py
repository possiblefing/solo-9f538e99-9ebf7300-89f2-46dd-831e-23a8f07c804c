#!/usr/bin/env python3
"""Host-side wrapper for the fixed-length UDP telemetry sample sender.

Examples:
    python3 scripts/udp_sender.py --count 60 --interval 0.05
    python3 scripts/udp_sender.py --host 127.0.0.1 --port 9999 \
        --count 120 --size 128 --jump-at 60

Run inside the compose image instead:
    docker compose exec pcap-web python -m app.sender --count 60
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.sender import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
