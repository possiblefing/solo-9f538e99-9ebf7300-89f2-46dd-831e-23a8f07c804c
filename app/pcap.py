"""Minimal dependency-free PCAP writer/reader.

Captured UDP payloads are encapsulated as Ethernet + IPv4 + UDP frames so the
resulting ``.pcap`` opens directly in Wireshark with full protocol decoding.
The link type is ``DLT_EN10MB`` (1, Ethernet).
"""
from __future__ import annotations

import struct
import socket
from dataclasses import dataclass

PCAP_MAGIC = 0xA1B2C3D4
DLT_EN10MB = 1

ETH_DST_MAC = bytes.fromhex("020000000001")
ETH_SRC_MAC = bytes.fromhex("020000000002")

_PCAP_GLOBAL_HEADER_LE = struct.Struct("<IHHiIII")
_PCAP_RECORD_HEADER_LE = struct.Struct("<IIII")
_PCAP_GLOBAL_HEADER_BE = struct.Struct(">IHHiIII")
_PCAP_RECORD_HEADER_BE = struct.Struct(">IIII")


def internet_checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4_bytes(ip: str) -> bytes:
    try:
        return socket.inet_aton(ip)
    except OSError:
        return socket.inet_aton("0.0.0.0")


def build_frame(packet) -> bytes:
    """Build one Ethernet/IPv4/UDP frame for a :class:`~app.pool.Packet`."""
    payload: bytes = packet.data
    src_ip = _ipv4_bytes(packet.src_ip)
    dst_ip = _ipv4_bytes(packet.dst_ip)

    udp_len = 8 + len(payload)
    # UDP header with checksum 0 first, then compute the real checksum.
    udp_zero = struct.pack("!HHHH", packet.src_port, packet.dst_port, udp_len, 0) + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, socket.IPPROTO_UDP, udp_len)
    udp_cksum = internet_checksum(pseudo + udp_zero)
    if udp_cksum == 0:
        udp_cksum = 0  # IPv4 allows a zero UDP checksum
    udp = struct.pack("!HHHH", packet.src_port, packet.dst_port, udp_len, udp_cksum) + payload

    ip_total = 20 + udp_len
    ip_without_cksum = struct.pack(
        "!BBHHHBBH",
        0x45,            # version 4, IHL 5
        0,               # DSCP/ECN
        ip_total,
        packet.pid & 0xFFFF,
        0x4000,          # Don't Fragment
        64,              # TTL
        socket.IPPROTO_UDP,
        0,               # header checksum placeholder
    ) + src_ip + dst_ip
    ip_cksum = internet_checksum(ip_without_cksum)
    ip_header = struct.pack(
        "!BBHHHBBH",
        0x45, 0, ip_total, packet.pid & 0xFFFF, 0x4000, 64,
        socket.IPPROTO_UDP, ip_cksum,
    ) + src_ip + dst_ip

    ethernet = ETH_DST_MAC + ETH_SRC_MAC + struct.pack("!H", 0x0800)
    return ethernet + ip_header + udp


def build_pcap(packets, snaplen: int = 65535) -> bytes:
    """Serialize packets (in the given reception order) to a PCAP blob."""
    out = bytearray(
        _PCAP_GLOBAL_HEADER_LE.pack(PCAP_MAGIC, 2, 4, 0, 0, snaplen, DLT_EN10MB)
    )
    for pkt in packets:
        frame = build_frame(pkt)
        sec = int(pkt.recv_ts)
        usec = int(round((pkt.recv_ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        out += _PCAP_RECORD_HEADER_LE.pack(sec, usec, len(frame), len(frame))
        out += frame
    return bytes(out)


@dataclass
class PcapRecord:
    ts_sec: int
    ts_usec: int
    frame: bytes


def read_pcap(blob: bytes) -> list[PcapRecord]:
    """Parse a PCAP blob written by :func:`build_pcap` (also tolerant of BE)."""
    if len(blob) < 24:
        raise ValueError("not a pcap: too short")
    magic = blob[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        gh, rh = _PCAP_GLOBAL_HEADER_LE, _PCAP_RECORD_HEADER_LE
    elif magic == b"\xa1\xb2\xc3\xd4":
        gh, rh = _PCAP_GLOBAL_HEADER_BE, _PCAP_RECORD_HEADER_BE
    elif magic == b"\x4d\x3c\xb2\xa1" or magic == b"\xa1\xb2\x3c\x4d":
        raise ValueError("pcap-ng / nanosecond pcap is not supported by this reader")
    else:
        raise ValueError(f"unknown pcap magic: {magic!r}")

    _magic, _major, _minor, _zone, _sigfigs, _snaplen, network = gh.unpack(blob[:24])
    if network != DLT_EN10MB:
        raise ValueError(f"unsupported link type {network}")

    records: list[PcapRecord] = []
    off = 24
    while off + 16 <= len(blob):
        ts_sec, ts_usec, incl_len, orig_len = rh.unpack(blob[off:off + 16])
        off += 16
        frame = blob[off:off + incl_len]
        off += incl_len
        if len(frame) < incl_len:
            break
        records.append(PcapRecord(ts_sec, ts_usec, frame))
    return records


def extract_udp_payload(frame: bytes) -> bytes:
    """Extract the UDP payload from an Ethernet/IPv4/UDP frame."""
    if len(frame) < 14 + 20 + 8:
        return b""
    if frame[12:14] != b"\x08\x00":
        return b""
    ihl = (frame[14] & 0x0F) * 4
    if frame[14 + 9] != socket.IPPROTO_UDP:
        return b""
    udp_off = 14 + ihl
    if len(frame) < udp_off + 8:
        return b""
    udp_len = struct.unpack("!H", frame[udp_off + 4:udp_off + 6])[0]
    end = udp_off + max(8, udp_len)
    return frame[udp_off + 8:min(end, len(frame))]
