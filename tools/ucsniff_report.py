#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Privacy-conscious, offline SIP/SDP exposure summary for UCSniff captures.

This helper reads classic PCAP and PCAPNG files using only the Python standard
library. It does not transmit packets, decode media, or emit addresses, phone
numbers, Call-IDs, or payloads in its report.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Dict, Iterator, List, Optional, Tuple

TOOL_VERSION = "0.1.0"
MAX_PACKET_SIZE = 16 * 1024 * 1024
MAX_SDP_SIZE = 1024 * 1024
MAX_BLOCK_SIZE = 32 * 1024 * 1024
MAX_INTERFACES = 256

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanoseconds
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAPNG_BYTE_ORDER = {
    b"\x4d\x3c\x2b\x1a": "<",
    b"\x1a\x2b\x3c\x4d": ">",
}

SIP_METHODS = {
    "ACK",
    "BYE",
    "CANCEL",
    "INFO",
    "INVITE",
    "MESSAGE",
    "NOTIFY",
    "OPTIONS",
    "PRACK",
    "PUBLISH",
    "REFER",
    "REGISTER",
    "SUBSCRIBE",
    "UPDATE",
}
SECURE_RTP_PROFILES = {
    "RTP/SAVP",
    "RTP/SAVPF",
    "UDP/TLS/RTP/SAVP",
    "UDP/TLS/RTP/SAVPF",
}
STANDARD_RTP_PROFILES = {"RTP/AVP", "RTP/AVPF"}


class CaptureError(Exception):
    """Raised when a capture is truncated, malformed, or unsupported."""


class UnsupportedLinkType(ValueError):
    """Raised when a capture uses an unrecognized link-layer encoding."""


@dataclass(frozen=True)
class PacketRecord:
    timestamp: Optional[float]
    link_type: int
    data: bytes


@dataclass
class InterfaceInfo:
    link_type: int
    timestamp_scale: float = 1e-6
    timestamp_offset: int = 0
    snaplen: int = 0


@dataclass
class Analyzer:
    packet_count: int = 0
    ipv4_count: int = 0
    ipv6_count: int = 0
    udp_count: int = 0
    tcp_count: int = 0
    other_network_count: int = 0
    unsupported_link_type_count: int = 0
    malformed_count: int = 0
    sip_methods: Counter = field(default_factory=Counter)
    sip_responses: Counter = field(default_factory=Counter)
    sdp_media: Counter = field(default_factory=Counter)
    standard_rtp_profiles: int = 0
    secure_rtp_profiles: int = 0
    start_time: Optional[float] = None
    end_time: Optional[float] = None

    def add(self, packet: PacketRecord) -> None:
        self.packet_count += 1
        if packet.timestamp is not None:
            self.start_time = (
                packet.timestamp
                if self.start_time is None
                else min(self.start_time, packet.timestamp)
            )
            self.end_time = (
                packet.timestamp
                if self.end_time is None
                else max(self.end_time, packet.timestamp)
            )

        try:
            network, transport, payload = decode_packet(packet.data, packet.link_type)
        except UnsupportedLinkType:
            self.unsupported_link_type_count += 1
            return
        except ValueError:
            self.malformed_count += 1
            return

        if network == "ipv4":
            self.ipv4_count += 1
        elif network == "ipv6":
            self.ipv6_count += 1
        else:
            self.other_network_count += 1

        if transport == "udp":
            self.udp_count += 1
        elif transport == "tcp":
            self.tcp_count += 1
        else:
            return

        sip = parse_sip_message(payload)
        if sip is None:
            return
        kind, value, body = sip
        if kind == "method":
            self.sip_methods[value] += 1
        else:
            self.sip_responses[value] += 1
        self._add_sdp(body)

    def _add_sdp(self, body: bytes) -> None:
        if not body or len(body) > MAX_SDP_SIZE:
            return
        text = body.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or not line.startswith("m="):
                continue
            fields = line[2:].split()
            if len(fields) < 3:
                continue
            media_type = fields[0].lower()
            profile = fields[2].upper()
            if media_type in {"audio", "video"}:
                self.sdp_media[media_type] += 1
            else:
                self.sdp_media["other"] += 1
            if profile in STANDARD_RTP_PROFILES:
                self.standard_rtp_profiles += 1
            elif profile in SECURE_RTP_PROFILES:
                self.secure_rtp_profiles += 1

    def as_dict(self, capture_format: str) -> Dict[str, object]:
        duration = None
        if self.start_time is not None and self.end_time is not None:
            duration = round(max(0.0, self.end_time - self.start_time), 6)
        methods = dict(sorted(self.sip_methods.items()))
        responses = dict(sorted(self.sip_responses.items()))
        media = {
            "audio": self.sdp_media.get("audio", 0),
            "video": self.sdp_media.get("video", 0),
            "other": self.sdp_media.get("other", 0),
        }
        total_sip = sum(self.sip_methods.values()) + sum(self.sip_responses.values())
        findings: List[Dict[str, object]] = []
        if total_sip:
            findings.append(
                {
                    "severity": "info",
                    "id": "readable-sip",
                    "count": total_sip,
                    "message": (
                        "Readable SIP messages were present in the capture. "
                        "This report does not retain message contents or identities."
                    ),
                }
            )
        if self.standard_rtp_profiles:
            findings.append(
                {
                    "severity": "warning",
                    "id": "standard-rtp-profile",
                    "count": self.standard_rtp_profiles,
                    "message": (
                        "SDP advertised RTP/AVP or RTP/AVPF media. These standard "
                        "profiles do not provide media encryption themselves. "
                        "Confirm the intended protection with the call endpoints."
                    ),
                }
            )
        if self.secure_rtp_profiles:
            findings.append(
                {
                    "severity": "info",
                    "id": "secure-rtp-profile",
                    "count": self.secure_rtp_profiles,
                    "message": (
                        "SDP advertised a secure RTP profile. A capture alone does "
                        "not verify that media protection was successfully negotiated."
                    ),
                }
            )
        if not findings:
            findings.append(
                {
                    "severity": "info",
                    "id": "no-readable-sip-sdp",
                    "count": 0,
                    "message": (
                        "No readable SIP/SDP was recognized. This does not prove "
                        "that the capture contains no VoIP traffic; it may be "
                        "encrypted, incomplete, or use an unsupported transport."
                    ),
                }
            )

        return {
            "tool": {"name": "ucsniff-report", "version": TOOL_VERSION},
            "capture": {
                "format": capture_format,
                "packets": self.packet_count,
                "duration_seconds": duration,
            },
            "protocols": {
                "ipv4_packets": self.ipv4_count,
                "ipv6_packets": self.ipv6_count,
                "udp_packets": self.udp_count,
                "tcp_packets": self.tcp_count,
                "other_network_packets": self.other_network_count,
                "unsupported_link_type_packets": self.unsupported_link_type_count,
                "malformed_or_truncated_packets": self.malformed_count,
            },
            "sip": {
                "readable_messages": total_sip,
                "methods": methods,
                "responses": responses,
            },
            "sdp": {
                "media_sections": sum(media.values()),
                "media_types": media,
                "standard_rtp_profile_sections": self.standard_rtp_profiles,
                "secure_rtp_profile_sections": self.secure_rtp_profiles,
            },
            "findings": findings,
            "privacy": {
                "payloads_included": False,
                "addresses_included": False,
                "phone_numbers_or_call_ids_included": False,
            },
        }


def _read_exact(stream: BinaryIO, size: int, context: str) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise CaptureError("truncated " + context)
    return data


def _parse_classic_pcap(stream: BinaryIO) -> Iterator[PacketRecord]:
    header = _read_exact(stream, 24, "PCAP global header")
    magic = header[:4]
    if magic not in PCAP_MAGICS:
        raise CaptureError("unsupported PCAP byte order or timestamp format")
    endian, timestamp_denominator = PCAP_MAGICS[magic]
    major, minor, _zone, _sigfigs, snaplen, link_type = struct.unpack(
        endian + "HHiiII", header[4:]
    )
    if major != 2 or minor > 4:
        raise CaptureError("unsupported PCAP version {}.{}".format(major, minor))
    if snaplen > MAX_PACKET_SIZE:
        # Large snap lengths are legal but do not need to be trusted or allocated.
        snaplen = MAX_PACKET_SIZE

    while True:
        record_header = stream.read(16)
        if not record_header:
            return
        if len(record_header) != 16:
            raise CaptureError("truncated PCAP packet header")
        seconds, fraction, captured_length, original_length = struct.unpack(
            endian + "IIII", record_header
        )
        if captured_length > MAX_PACKET_SIZE:
            raise CaptureError("PCAP packet exceeds the 16 MiB safety limit")
        if captured_length > snaplen and snaplen:
            raise CaptureError("PCAP packet length exceeds the declared snap length")
        if original_length < captured_length:
            raise CaptureError("PCAP original packet length is smaller than captured length")
        if fraction >= timestamp_denominator:
            raise CaptureError("invalid PCAP packet timestamp fraction")
        frame = _read_exact(stream, captured_length, "PCAP packet data")
        timestamp = seconds + fraction / timestamp_denominator
        yield PacketRecord(timestamp, link_type, frame)


def _iter_options(data: bytes, endian: str) -> Iterator[Tuple[int, bytes]]:
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, offset)
        offset += 4
        if code == 0:
            return
        padded_length = (length + 3) & ~3
        if offset + padded_length > len(data):
            raise CaptureError("truncated PCAPNG option")
        yield code, data[offset : offset + length]
        offset += padded_length
    if offset != len(data) and any(data[offset:]):
        raise CaptureError("malformed PCAPNG option padding")


def _parse_pcapng(stream: BinaryIO) -> Iterator[PacketRecord]:
    endian: Optional[str] = None
    interfaces: List[InterfaceInfo] = []
    saw_section = False

    while True:
        block_type_bytes = stream.read(4)
        if not block_type_bytes:
            if not saw_section:
                raise CaptureError("PCAPNG file contains no section header")
            return
        if len(block_type_bytes) != 4:
            raise CaptureError("truncated PCAPNG block type")

        if block_type_bytes == PCAPNG_MAGIC:
            raw_length = _read_exact(stream, 4, "PCAPNG section header")
            byte_order = _read_exact(stream, 4, "PCAPNG byte-order magic")
            endian = PCAPNG_BYTE_ORDER.get(byte_order)
            if endian is None:
                raise CaptureError("invalid PCAPNG byte-order magic")
            total_length = struct.unpack(endian + "I", raw_length)[0]
            if total_length < 28 or total_length > MAX_BLOCK_SIZE or total_length % 4:
                raise CaptureError("invalid PCAPNG section-header length")
            remainder = _read_exact(stream, total_length - 12, "PCAPNG section header")
            if struct.unpack(endian + "I", remainder[-4:])[0] != total_length:
                raise CaptureError("PCAPNG section length trailer mismatch")
            major, minor = struct.unpack_from(endian + "HH", remainder, 0)
            if major != 1 or minor not in {0, 1}:
                raise CaptureError("unsupported PCAPNG version {}.{}".format(major, minor))
            interfaces = []
            saw_section = True
            continue

        if endian is None:
            raise CaptureError("PCAPNG data block appears before a section header")
        block_type = struct.unpack(endian + "I", block_type_bytes)[0]
        raw_length = _read_exact(stream, 4, "PCAPNG block header")
        total_length = struct.unpack(endian + "I", raw_length)[0]
        if total_length < 12 or total_length > MAX_BLOCK_SIZE or total_length % 4:
            raise CaptureError("invalid PCAPNG block length")
        remainder = _read_exact(stream, total_length - 8, "PCAPNG block")
        if struct.unpack(endian + "I", remainder[-4:])[0] != total_length:
            raise CaptureError("PCAPNG block length trailer mismatch")
        body = remainder[:-4]

        if block_type == 1:  # Interface Description Block
            if len(body) < 8:
                raise CaptureError("short PCAPNG interface description")
            if len(interfaces) >= MAX_INTERFACES:
                raise CaptureError("PCAPNG file has too many interfaces")
            link_type, _reserved, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            interface = InterfaceInfo(link_type=link_type, snaplen=snaplen)
            for code, value in _iter_options(body[8:], endian):
                if code == 9 and len(value) == 1:  # if_tsresol
                    resolution = value[0]
                    if resolution & 0x80:
                        interface.timestamp_scale = 1.0 / (2 ** (resolution & 0x7F))
                    else:
                        interface.timestamp_scale = 10.0 ** (-resolution)
                elif code == 14 and len(value) == 8:  # if_tsoffset
                    interface.timestamp_offset = struct.unpack(endian + "q", value)[0]
            interfaces.append(interface)
            continue

        if block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                raise CaptureError("short PCAPNG enhanced packet block")
            interface_id, high, low, captured_length, original_length = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if interface_id >= len(interfaces):
                raise CaptureError("PCAPNG packet references an unknown interface")
            interface = interfaces[interface_id]
            if captured_length > MAX_PACKET_SIZE:
                raise CaptureError("PCAPNG packet exceeds the 16 MiB safety limit")
            if interface.snaplen and captured_length > interface.snaplen:
                raise CaptureError("PCAPNG packet length exceeds the declared snap length")
            if original_length < captured_length:
                raise CaptureError("PCAPNG original length is smaller than captured length")
            padded_length = (captured_length + 3) & ~3
            if 20 + padded_length > len(body):
                raise CaptureError("truncated PCAPNG packet data")
            timestamp_ticks = (high << 32) | low
            timestamp = (
                interface.timestamp_offset
                + timestamp_ticks * interface.timestamp_scale
            )
            frame = body[20 : 20 + captured_length]
            yield PacketRecord(timestamp, interface.link_type, frame)
            continue

        if block_type == 3:  # Simple Packet Block has no timestamp.
            if not interfaces or len(body) < 4:
                raise CaptureError("invalid PCAPNG simple packet block")
            original_length = struct.unpack_from(endian + "I", body, 0)[0]
            interface = interfaces[0]
            captured_length = original_length
            if interface.snaplen:
                captured_length = min(captured_length, interface.snaplen)
            if captured_length > MAX_PACKET_SIZE:
                raise CaptureError("PCAPNG packet exceeds the 16 MiB safety limit")
            if 4 + captured_length > len(body):
                raise CaptureError("truncated PCAPNG simple packet data")
            yield PacketRecord(None, interface.link_type, body[4 : 4 + captured_length])

        # Unknown block types are safely skipped using their validated length.


def _link_payload(frame: bytes, link_type: int) -> Tuple[int, int]:
    """Return (EtherType, network offset) for supported PCAP link types."""
    if link_type == 1:  # DLT_EN10MB
        if len(frame) < 14:
            raise ValueError("short ethernet frame")
        ether_type = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        while ether_type in {0x8100, 0x88A8, 0x9100}:
            if offset + 4 > len(frame):
                raise ValueError("short VLAN frame")
            ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return ether_type, offset
    if link_type == 113:  # DLT_LINUX_SLL
        if len(frame) < 16:
            raise ValueError("short Linux cooked frame")
        return struct.unpack_from("!H", frame, 14)[0], 16
    if link_type == 276:  # DLT_LINUX_SLL2
        if len(frame) < 20:
            raise ValueError("short Linux cooked v2 frame")
        return struct.unpack_from("!H", frame, 0)[0], 20
    if link_type in {12, 101}:  # DLT_RAW variants
        if not frame:
            raise ValueError("empty raw IP frame")
        version = frame[0] >> 4
        if version == 4:
            return 0x0800, 0
        if version == 6:
            return 0x86DD, 0
        raise ValueError("unknown raw IP version")
    if link_type == 228:  # DLT_IPV4
        return 0x0800, 0
    if link_type == 229:  # DLT_IPV6
        return 0x86DD, 0
    raise UnsupportedLinkType("unsupported link type")


def decode_packet(frame: bytes, link_type: int) -> Tuple[str, str, bytes]:
    """Decode enough link/IP/transport headers to inspect SIP messages."""
    ether_type, offset = _link_payload(frame, link_type)
    if ether_type == 0x0800:
        network = "ipv4"
        if offset + 20 > len(frame) or frame[offset] >> 4 != 4:
            raise ValueError("short or invalid IPv4 header")
        header_length = (frame[offset] & 0x0F) * 4
        total_length = struct.unpack_from("!H", frame, offset + 2)[0]
        if header_length < 20 or total_length < header_length:
            raise ValueError("invalid IPv4 lengths")
        end = min(len(frame), offset + total_length)
        if offset + header_length > end:
            raise ValueError("truncated IPv4 options")
        fragment = struct.unpack_from("!H", frame, offset + 6)[0] & 0x1FFF
        protocol = frame[offset + 9]
        if fragment:
            return network, "other", b""
        offset += header_length
    elif ether_type == 0x86DD:
        network = "ipv6"
        if offset + 40 > len(frame) or frame[offset] >> 4 != 6:
            raise ValueError("short or invalid IPv6 header")
        payload_length = struct.unpack_from("!H", frame, offset + 4)[0]
        end = min(len(frame), offset + 40 + payload_length)
        protocol = frame[offset + 6]
        offset += 40
        extension_count = 0
        while protocol in {0, 43, 44, 51, 60}:
            extension_count += 1
            if extension_count > 16 or offset + 2 > end:
                raise ValueError("invalid IPv6 extension chain")
            following = frame[offset]
            if protocol == 44:
                if offset + 8 > end:
                    raise ValueError("truncated IPv6 fragment header")
                fragment_bits = struct.unpack_from("!H", frame, offset + 2)[0]
                if fragment_bits & 0xFFF8:
                    return network, "other", b""
                extension_length = 8
            elif protocol == 51:  # Authentication Header
                extension_length = (frame[offset + 1] + 2) * 4
            else:
                extension_length = (frame[offset + 1] + 1) * 8
            if extension_length < 8 or offset + extension_length > end:
                raise ValueError("invalid IPv6 extension length")
            protocol = following
            offset += extension_length
    else:
        return "other", "other", b""

    if protocol == 17:  # UDP
        if offset + 8 > end:
            raise ValueError("short UDP header")
        udp_length = struct.unpack_from("!H", frame, offset + 4)[0]
        if udp_length < 8:
            raise ValueError("invalid UDP length")
        udp_end = min(end, offset + udp_length)
        return network, "udp", frame[offset + 8 : udp_end]
    if protocol == 6:  # TCP
        if offset + 20 > end:
            raise ValueError("short TCP header")
        tcp_header_length = (frame[offset + 12] >> 4) * 4
        if tcp_header_length < 20 or offset + tcp_header_length > end:
            raise ValueError("invalid TCP header length")
        return network, "tcp", frame[offset + tcp_header_length : end]
    return network, "other", b""


def parse_sip_message(payload: bytes) -> Optional[Tuple[str, str, bytes]]:
    """Recognize a single readable SIP message; do not retain its headers."""
    if not payload:
        return None
    header_end = payload.find(b"\r\n\r\n")
    separator_length = 4
    if header_end < 0:
        header_end = payload.find(b"\n\n")
        separator_length = 2
    if header_end >= 0:
        headers = payload[:header_end]
        body = payload[header_end + separator_length :]
    else:
        headers = payload
        body = b""

    first_line = headers.partition(b"\n")[0].strip()
    if len(first_line) > 1024:
        return None
    try:
        tokens = first_line.decode("ascii").split()
    except UnicodeDecodeError:
        return None
    if (
        len(tokens) >= 3
        and tokens[0].upper() in SIP_METHODS
        and tokens[-1].upper().startswith("SIP/2.0")
    ):
        return "method", tokens[0].upper(), body
    if (
        len(tokens) >= 2
        and tokens[0].upper() == "SIP/2.0"
        and len(tokens[1]) == 3
        and tokens[1].isdigit()
    ):
        return "response", tokens[1], body
    return None


def _detect_format(stream: BinaryIO) -> str:
    magic = stream.read(4)
    stream.seek(0)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise CaptureError("unrecognized capture format (expected PCAP or PCAPNG)")


def analyze_capture(path: Path) -> Dict[str, object]:
    analyzer = Analyzer()
    try:
        with path.open("rb") as stream:
            capture_format = _detect_format(stream)
            records = (
                _parse_classic_pcap(stream)
                if capture_format == "pcap"
                else _parse_pcapng(stream)
            )
            for record in records:
                analyzer.add(record)
    except OSError as exc:
        raise CaptureError("cannot read capture: {}".format(exc)) from exc
    return analyzer.as_dict(capture_format)


def render_text(report: Dict[str, object]) -> str:
    capture = report["capture"]
    protocols = report["protocols"]
    sip = report["sip"]
    sdp = report["sdp"]
    lines = [
        "UCSniff Offline Exposure Report",
        "=" * 32,
        "Format: {} | Packets: {} | Duration: {}".format(
            capture["format"],
            capture["packets"],
            "unknown"
            if capture["duration_seconds"] is None
            else "{} s".format(capture["duration_seconds"]),
        ),
        "IPv4: {} | IPv6: {} | UDP: {} | TCP: {}".format(
            protocols["ipv4_packets"],
            protocols["ipv6_packets"],
            protocols["udp_packets"],
            protocols["tcp_packets"],
        ),
        "Readable SIP messages: {}".format(sip["readable_messages"]),
        "SDP media sections: {} (audio {}, video {}, other {})".format(
            sdp["media_sections"],
            sdp["media_types"]["audio"],
            sdp["media_types"]["video"],
            sdp["media_types"]["other"],
        ),
        "",
        "Findings:",
    ]
    for finding in report["findings"]:
        lines.append(
            "  [{:7}] {} ({}): {}".format(
                finding["severity"].upper(),
                finding["id"],
                finding["count"],
                finding["message"],
            )
        )
    lines.extend(
        [
            "",
            "Privacy: report omits packet payloads, addresses, phone numbers, and Call-IDs.",
            "Note: this is a metadata summary, not proof that a network is secure or insecure.",
        ]
    )
    return "\n".join(lines)


def _write_output(text: str, destination: Optional[Path]) -> None:
    if destination is None:
        print(text)
        return
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(destination), flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                fd = -1
                stream.write(text)
                stream.write("\n")
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError as exc:
        raise CaptureError("cannot write report: {}".format(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Summarize readable SIP/SDP security metadata from a PCAP or PCAPNG "
            "file. The tool is offline and does not decode or export media."
        )
    )
    parser.add_argument("capture", type=Path, help="input PCAP or PCAPNG file")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", type=Path, help="write report to a private file (mode 0600)"
    )
    parser.add_argument(
        "--version",
        action="version",
        version="ucsniff-report {}".format(TOOL_VERSION),
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = analyze_capture(args.capture)
        if args.format == "json":
            output = json.dumps(report, indent=2, sort_keys=True)
        else:
            output = render_text(report)
        _write_output(output, args.output)
    except CaptureError as exc:
        print("ucsniff-report: {}".format(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
