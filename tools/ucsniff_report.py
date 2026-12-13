#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Privacy-conscious, offline SIP/SDP exposure summary for UCSniff captures.

This helper reads classic PCAP and PCAPNG files using only the Python standard
library. It does not transmit packets or decode media. Automatically generated
fields omit packet payloads and raw identities; user-authored annotations are
preserved verbatim and may contain sensitive text.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import html
import io
import json
import math
import os
import secrets
import stat
import struct
import sys
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Deque, Dict, Iterator, List, Optional, Set, Tuple

TOOL_VERSION = "0.2.0"
MAX_PACKET_SIZE = 16 * 1024 * 1024
MAX_SDP_SIZE = 1024 * 1024
MAX_BLOCK_SIZE = 32 * 1024 * 1024
MAX_INTERFACES = 256
MAX_TRACKED_CALLS = 10_000
MAX_TRACKED_ENDPOINTS = 20_000
MAX_ENDPOINTS_PER_DIALOG = 64
MAX_TRACKED_RTP_STREAMS = 5_000
MAX_TRACKED_RTP_FLOWS = 20_000
MAX_TRACKED_SIP_FINGERPRINTS = 50_000
MAX_RECENT_RTP_SEQUENCES = 64
MAX_CALL_EVENTS = 20_000
MAX_EVENTS_PER_CALL = 256
MAX_POLICY_SIZE = 64 * 1024
MAX_INPUT_CAPTURES = 100
MAX_MANIFEST_SIZE = 1024 * 1024
POSSIBLY_LEGACY_CODECS = {
    "PCMU", "PCMA", "GSM", "G723", "G728", "G729", "G729A", "G729B",
    "G729D", "G729E", "DVI4", "LPC",
}
KNOWN_CODEC_NAMES = {
    "PCMU", "PCMA", "GSM", "G723", "G723.1", "G726", "G728", "G729", "G729A",
    "G729B", "G729D", "G729E", "DVI4", "LPC", "G722", "G7221", "L16", "L8", "L24", "OPUS", "AMR", "AMR-WB",
    "ILBC", "ISAC", "H264", "H263", "H263-1998", "H263-2000", "H261", "VP8",
    "VP9", "AV1", "MPV", "MP2T", "MPA", "JPEG", "CELB", "NV", "QCELP",
    "TELEPHONE-EVENT", "CN", "RED", "ULPFEC", "RTX", "FLEXFEC-03",
    "MPEG4-GENERIC", "G729D", "G729E",
}
STATIC_RTP_CODECS = {
    0: ("PCMU", 8000),
    3: ("GSM", 8000),
    4: ("G723", 8000),
    5: ("DVI4", 8000),
    6: ("DVI4", 16000),
    7: ("LPC", 8000),
    8: ("PCMA", 8000),
    9: ("G722", 8000),
    10: ("L16", 44100),
    11: ("L16", 44100),
    12: ("QCELP", 8000),
    13: ("CN", 8000),
    14: ("MPA", 90000),
    15: ("G728", 8000),
    16: ("DVI4", 11025),
    17: ("DVI4", 22050),
    18: ("G729", 8000),
    25: ("CELB", 90000),
    26: ("JPEG", 90000),
    28: ("NV", 90000),
    31: ("H261", 90000),
    32: ("MPV", 90000),
    33: ("MP2T", 90000),
    34: ("H263", 90000),
}
STUN_MAGIC_COOKIE = 0x2112A442
STUN_METHOD_NAMES = {
    0x001: "binding",
    0x003: "allocate",
    0x004: "refresh",
    0x006: "send",
    0x007: "data",
    0x008: "create-permission",
    0x009: "channel-bind",
}
STUN_CLASS_NAMES = {0: "request", 1: "indication", 2: "success", 3: "error"}
DTLS_VERSIONS = {
    b"\xfe\xff": "DTLS 1.0",
    b"\xfe\xfd": "DTLS 1.2",
    b"\xfe\xfc": "DTLS 1.3",
}
TLS_RECORD_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2 or TLS 1.3 legacy record version",
    0x0304: "unexpected TLS 1.3 version value in record header",
}
DTLS_RECORD_TYPES = {
    20: "change-cipher-spec",
    21: "alert",
    22: "handshake",
    23: "application-data",
    24: "heartbeat",
}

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
    interface_id: Optional[int] = None
    truncated: bool = False


@dataclass(frozen=True)
class DecodedPacket:
    network: str
    transport: str
    payload: bytes
    source_address: Optional[bytes] = None
    destination_address: Optional[bytes] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    dscp: Optional[int] = None
    vlan_pcp: Optional[int] = None


@dataclass
class RtpStreamState:
    last_sequence: Optional[int] = None
    recent_sequences: Set[int] = field(default_factory=set)
    sequence_order: Deque[int] = field(default_factory=deque)
    sequence_gaps: int = 0
    duplicates: int = 0
    reordered: int = 0
    unique_packets: int = 0
    last_transit: Optional[int] = None
    jitter_units: float = 0.0
    jitter_samples: int = 0
    clock_rate: Optional[int] = None

    def add(self, sequence: int, rtp_timestamp: int, capture_time: Optional[float], clock_rate: Optional[int]) -> None:
        if sequence in self.recent_sequences:
            self.duplicates += 1
            return
        self.recent_sequences.add(sequence)
        self.sequence_order.append(sequence)
        if len(self.sequence_order) > MAX_RECENT_RTP_SEQUENCES:
            self.recent_sequences.discard(self.sequence_order.popleft())

        if self.last_sequence is None:
            self.last_sequence = sequence
        else:
            delta = (sequence - self.last_sequence) & 0xFFFF
            if 0 < delta < 0x8000:
                if delta > 1:
                    self.sequence_gaps += delta - 1
                self.last_sequence = sequence
            elif delta >= 0x8000:
                self.reordered += 1
        self.unique_packets += 1

        if capture_time is not None and clock_rate:
            transit = (int(capture_time * clock_rate) - rtp_timestamp) & 0xFFFFFFFF
            if self.last_transit is not None:
                difference = (transit - self.last_transit) & 0xFFFFFFFF
                if difference >= 0x80000000:
                    difference = 0x100000000 - difference
                self.jitter_units += (difference - self.jitter_units) / 16.0
                self.jitter_samples += 1
            self.last_transit = transit
            self.clock_rate = clock_rate


@dataclass
class InterfaceInfo:
    link_type: int
    timestamp_scale: float = 1e-6
    timestamp_offset: int = 0
    snaplen: int = 0


def parse_stun_header(payload: bytes) -> Optional[Tuple[str, str]]:
    """Return method and class names for a structurally plausible STUN message."""
    if len(payload) < 20 or payload[0] & 0xC0:
        return None
    message_type, body_length, cookie = struct.unpack_from("!HHI", payload, 0)
    if cookie != STUN_MAGIC_COOKIE or body_length % 4 or 20 + body_length != len(payload):
        return None
    method = (
        (message_type & 0x000F)
        | ((message_type & 0x00E0) >> 1)
        | ((message_type & 0x3E00) >> 2)
    )
    message_class = ((message_type & 0x0010) >> 4) | ((message_type & 0x0100) >> 7)
    method_name = STUN_METHOD_NAMES.get(method, "method-0x{:03x}".format(method))
    return method_name, STUN_CLASS_NAMES[message_class]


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
    malformed_or_truncated_count: int = 0
    sip_methods: Counter = field(default_factory=Counter)
    sip_responses: Counter = field(default_factory=Counter)
    sip_failure_responses: Counter = field(default_factory=Counter)
    authentication_mechanisms: Counter = field(default_factory=Counter)
    sip_register_messages: int = 0
    malformed_sip_messages: int = 0
    repeated_sip_payloads: int = 0
    sip_fingerprints: Set[bytes] = field(default_factory=set, repr=False)
    sdp_media: Counter = field(default_factory=Counter)
    codec_counts: Counter = field(default_factory=Counter)
    legacy_codec_counts: Counter = field(default_factory=Counter)
    ice_candidate_types: Counter = field(default_factory=Counter)
    dscp_counts: Counter = field(default_factory=Counter)
    vlan_pcp_counts: Counter = field(default_factory=Counter)
    service_port_hints: Counter = field(default_factory=Counter)
    interface_packets: Counter = field(default_factory=Counter)
    endpoint_inventory: Dict[str, Dict[str, object]] = field(default_factory=dict, repr=False)
    endpoint_tracking_limit_reached: bool = False
    rtp_tracking_limit_reached: bool = False
    rtp_flow_tracking_limit_reached: bool = False
    rtp_stream_tracking_limit_reached: bool = False
    dialog_tracking_limit_reached: bool = False
    sip_fingerprint_limit_reached: bool = False
    rtp_streams: Dict[Tuple[object, ...], RtpStreamState] = field(default_factory=dict, repr=False)
    rtp_flow_directions: Dict[str, Set[str]] = field(default_factory=dict, repr=False)
    rtp_flow_packets: Counter = field(default_factory=Counter)
    stun_methods: Counter = field(default_factory=Counter)
    stun_classes: Counter = field(default_factory=Counter)
    dtls_record_types: Counter = field(default_factory=Counter)
    dtls_versions: Counter = field(default_factory=Counter)
    dtls_handshake_types: Counter = field(default_factory=Counter)
    tls_record_versions: Counter = field(default_factory=Counter)
    ice_ufrag_attributes: int = 0
    ice_pwd_attributes: int = 0
    dtls_fingerprint_attributes: int = 0
    rtp_candidate_packets: int = 0
    rtp_payload_types: Counter = field(default_factory=Counter)
    rtcp_packets: int = 0
    rtcp_report_blocks: int = 0
    rtcp_fraction_lost_total: int = 0
    rtcp_fraction_lost_samples: int = 0
    rtcp_cumulative_lost_total: int = 0
    rtcp_max_reported_jitter: int = 0
    standard_rtp_profiles: int = 0
    secure_rtp_profiles: int = 0
    call_salt: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    privacy_salt: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    dialogs: Dict[str, Dict[str, object]] = field(default_factory=dict, repr=False)
    call_events_stored: int = 0
    timestamp_last_by_interface: Dict[int, float] = field(default_factory=dict, repr=False)
    timestamp_regressions: int = 0
    duplicate_timestamps: int = 0
    gaps_over_one_second: int = 0
    truncated_records: int = 0
    start_time: Optional[float] = None
    end_time: Optional[float] = None

    def add(self, packet: PacketRecord) -> None:
        self.packet_count += 1
        if packet.interface_id is not None:
            self.interface_packets[packet.interface_id] += 1
        if packet.truncated:
            self.truncated_records += 1
            self.malformed_or_truncated_count += 1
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
            time_key = packet.interface_id if packet.interface_id is not None else -1
            previous = self.timestamp_last_by_interface.get(time_key)
            if previous is not None:
                if packet.timestamp < previous:
                    self.timestamp_regressions += 1
                elif packet.timestamp == previous:
                    self.duplicate_timestamps += 1
                elif packet.timestamp - previous > 1.0:
                    self.gaps_over_one_second += 1
            self.timestamp_last_by_interface[time_key] = packet.timestamp

        try:
            decoded = decode_packet(packet.data, packet.link_type)
        except UnsupportedLinkType:
            self.unsupported_link_type_count += 1
            return
        except ValueError:
            self.malformed_count += 1
            if not packet.truncated:
                self.malformed_or_truncated_count += 1
            return

        if decoded.network == "ipv4":
            self.ipv4_count += 1
        elif decoded.network == "ipv6":
            self.ipv6_count += 1
        else:
            self.other_network_count += 1

        if decoded.transport == "udp":
            self.udp_count += 1
        elif decoded.transport == "tcp":
            self.tcp_count += 1
        else:
            return

        source_id = None
        destination_id = None
        if decoded.source_address is not None and decoded.destination_address is not None:
            source_id = self._record_endpoint(
                decoded.network, decoded.source_address, decoded.transport
            )
            destination_id = self._record_endpoint(
                decoded.network, decoded.destination_address, decoded.transport
            )
        if decoded.dscp is not None:
            self.dscp_counts[decoded.dscp] += 1
        if decoded.vlan_pcp is not None:
            self.vlan_pcp_counts[decoded.vlan_pcp] += 1
        self._record_port_hint(decoded.source_port, decoded.destination_port)

        payload = decoded.payload
        if decoded.transport == "udp":
            stun = parse_stun_header(payload)
            if stun is not None:
                method, message_class = stun
                self.stun_methods[method] += 1
                self.stun_classes[message_class] += 1
            self._inspect_dtls(payload)
            self._inspect_rtcp(payload)
            self._inspect_rtp_candidate(
                payload,
                packet.timestamp,
                decoded.network,
                decoded.source_address,
                decoded.source_port,
                decoded.destination_address,
                decoded.destination_port,
            )
        elif decoded.transport == "tcp":
            self._inspect_tls(payload)

        sip = parse_sip_message(payload)
        if sip is None:
            if looks_like_sip(payload):
                self.malformed_sip_messages += 1
            return
        kind, value, body, call_id, cseq, cseq_method = sip
        if kind == "method":
            self.sip_methods[value] += 1
            if value == "REGISTER":
                self.sip_register_messages += 1
        else:
            self.sip_responses[value] += 1
            if int(value) >= 300:
                self.sip_failure_responses[value] += 1
        for mechanism in sip_authentication_mechanisms(payload):
            self.authentication_mechanisms[mechanism] += 1
        fingerprint = hmac.new(
            self.privacy_salt, b"sip-payload:" + payload, hashlib.sha256
        ).digest()
        if fingerprint in self.sip_fingerprints:
            self.repeated_sip_payloads += 1
        elif len(self.sip_fingerprints) < MAX_TRACKED_SIP_FINGERPRINTS:
            self.sip_fingerprints.add(fingerprint)
        else:
            self.sip_fingerprint_limit_reached = True
        if call_id is not None:
            self._record_dialog(
                call_id,
                kind,
                value,
                packet.timestamp,
                source_id,
                destination_id,
                cseq,
                cseq_method,
            )
        self._add_sdp(body)

    def _endpoint_identifier(self, network: str, address: bytes) -> str:
        material = network.encode("ascii") + b":" + address
        digest = hmac.new(self.privacy_salt, b"endpoint:" + material, hashlib.sha256)
        return "endpoint-" + digest.hexdigest()[:24]

    def _record_endpoint(
        self, network: str, address: bytes, transport: str
    ) -> Optional[str]:
        identifier = self._endpoint_identifier(network, address)
        entry = self.endpoint_inventory.get(identifier)
        if entry is None:
            if len(self.endpoint_inventory) >= MAX_TRACKED_ENDPOINTS:
                self.endpoint_tracking_limit_reached = True
                return None
            entry = {"packets": 0, "tcp_packets": 0, "udp_packets": 0}
            self.endpoint_inventory[identifier] = entry
        entry["packets"] += 1
        entry[transport + "_packets"] += 1
        return identifier

    def _record_port_hint(self, source_port: Optional[int], destination_port: Optional[int]) -> None:
        port_hints = {
            5060: "sip",
            5061: "sip-tls-or-sips",
            1719: "h323-ras",
            1720: "h323-call-signaling",
            2000: "sccp",
            3478: "stun-turn",
            5349: "stun-turn-tls",
        }
        for port in {source_port, destination_port} - {None}:
            hint = port_hints.get(port)
            if hint is not None:
                self.service_port_hints[hint] += 1

    def _record_dialog(
        self,
        call_id: bytes,
        message_kind: str,
        value: str,
        timestamp: Optional[float],
        source_id: Optional[str],
        destination_id: Optional[str],
        cseq: Optional[int],
        cseq_method: Optional[str],
    ) -> None:
        key = hmac.new(self.call_salt, b"call-id:" + call_id, hashlib.sha256).hexdigest()
        dialog = self.dialogs.get(key)
        if dialog is None:
            if len(self.dialogs) >= MAX_TRACKED_CALLS:
                self.dialog_tracking_limit_reached = True
                return
            dialog = {
                "id": "call-" + key[:20],
                "first_seen": timestamp,
                "last_seen": timestamp,
                "invite_seen": False,
                "invite_at": None,
                "invite_cseq": None,
                "bye_seen": False,
                "bye_at": None,
                "success_response_seen": False,
                "success_at": None,
                "message_count": 0,
                "register_count": 0,
                "methods": Counter(),
                "response_codes": Counter(),
                "failure_responses": 0,
                "endpoints": set(),
                "endpoints_truncated": False,
                "events": [],
                "events_truncated": False,
            }
            self.dialogs[key] = dialog
        dialog["message_count"] += 1
        if timestamp is not None:
            if dialog["first_seen"] is None or timestamp < dialog["first_seen"]:
                dialog["first_seen"] = timestamp
            if dialog["last_seen"] is None or timestamp > dialog["last_seen"]:
                dialog["last_seen"] = timestamp
        for endpoint_id in (source_id, destination_id):
            if not endpoint_id or endpoint_id in dialog["endpoints"]:
                continue
            if len(dialog["endpoints"]) < MAX_ENDPOINTS_PER_DIALOG:
                dialog["endpoints"].add(endpoint_id)
            else:
                dialog["endpoints_truncated"] = True
        if message_kind == "method":
            dialog["methods"][value] += 1
            if value == "REGISTER":
                dialog["register_count"] += 1
            if value == "INVITE":
                dialog["invite_seen"] = True
                earliest_invite = timestamp is not None and (
                    dialog["invite_at"] is None or timestamp < dialog["invite_at"]
                )
                untimed_initial_invite = (
                    timestamp is None
                    and dialog["invite_at"] is None
                    and dialog["invite_cseq"] is None
                )
                if earliest_invite or untimed_initial_invite:
                    dialog["invite_at"] = timestamp
                    invite_cseq = cseq if cseq_method == "INVITE" else None
                    if dialog["invite_cseq"] != invite_cseq:
                        dialog["success_response_seen"] = False
                        dialog["success_at"] = None
                    elif (
                        timestamp is not None
                        and dialog["success_at"] is not None
                        and dialog["success_at"] < timestamp
                    ):
                        dialog["success_at"] = None
                    dialog["invite_cseq"] = invite_cseq
            elif value == "BYE":
                dialog["bye_seen"] = True
                if timestamp is not None and (
                    dialog["bye_at"] is None or timestamp < dialog["bye_at"]
                ):
                    dialog["bye_at"] = timestamp
        else:
            dialog["response_codes"][value] += 1
            if int(value) >= 300:
                dialog["failure_responses"] += 1
            if (
                value.startswith("2")
                and cseq_method == "INVITE"
                and cseq is not None
                and cseq == dialog["invite_cseq"]
            ):
                dialog["success_response_seen"] = True
                if timestamp is not None and (
                    dialog["invite_at"] is None or timestamp >= dialog["invite_at"]
                ) and (
                    dialog["success_at"] is None or timestamp < dialog["success_at"]
                ):
                    dialog["success_at"] = timestamp

        if (
            timestamp is not None
            and self.start_time is not None
            and self.call_events_stored < MAX_CALL_EVENTS
            and len(dialog["events"]) < MAX_EVENTS_PER_CALL
        ):
            dialog["events"].append(
                {
                    "time_offset_seconds": round(max(0.0, timestamp - self.start_time), 6),
                    "kind": message_kind,
                    "value": value,
                    "cseq": cseq,
                    "cseq_method": cseq_method,
                    "source": source_id,
                    "destination": destination_id,
                }
            )
            self.call_events_stored += 1
        else:
            dialog["events_truncated"] = True

    def _inspect_dtls(self, payload: bytes) -> None:
        offset = 0
        while offset + 13 <= len(payload):
            version = payload[offset + 1 : offset + 3]
            if version not in DTLS_VERSIONS:
                return
            record_length = struct.unpack_from("!H", payload, offset + 11)[0]
            content_start = offset + 13
            record_end = content_start + record_length
            if record_end > len(payload):
                return
            record_type = payload[offset]
            name = DTLS_RECORD_TYPES.get(record_type)
            if name is None:
                return
            self.dtls_record_types[name] += 1
            self.dtls_versions[DTLS_VERSIONS[version]] += 1
            if record_type == 22 and record_length >= 12:
                self.dtls_handshake_types[str(payload[content_start])] += 1
            offset = record_end
        if offset != len(payload):
            return

    def _inspect_rtcp(self, payload: bytes) -> bool:
        offset = 0
        packet_count = 0
        report_samples = []
        while offset + 4 <= len(payload):
            first, packet_type, length_words = struct.unpack_from("!BBH", payload, offset)
            if first >> 6 != 2 or not 192 <= packet_type <= 223:
                return False
            packet_length = (length_words + 1) * 4
            if packet_length < 4 or offset + packet_length > len(payload):
                return False
            packet_end = offset + packet_length
            data_end = packet_end
            if first & 0x20:
                if packet_end != len(payload):
                    return False
                padding = payload[packet_end - 1]
                if padding == 0 or padding > packet_length - 4:
                    return False
                data_end -= padding
            count = first & 0x1F
            if packet_type == 200:
                report_offset = offset + 28
                if data_end < report_offset:
                    return False
            elif packet_type == 201:
                report_offset = offset + 8
                if data_end < report_offset:
                    return False
            else:
                report_offset = data_end
            if packet_type in {200, 201}:
                if report_offset + count * 24 > data_end:
                    return False
                for index in range(count):
                    block_offset = report_offset + index * 24
                    fraction_lost = payload[block_offset + 4]
                    cumulative = int.from_bytes(
                        payload[block_offset + 5 : block_offset + 8], "big", signed=False
                    )
                    if cumulative & 0x800000:
                        cumulative -= 1 << 24
                    jitter = struct.unpack_from("!I", payload, block_offset + 12)[0]
                    report_samples.append((fraction_lost, cumulative, jitter))
            packet_count += 1
            offset = packet_end
        if offset != len(payload) or packet_count == 0:
            return False
        self.rtcp_packets += packet_count
        for fraction_lost, cumulative, jitter in report_samples:
            self.rtcp_report_blocks += 1
            self.rtcp_fraction_lost_total += fraction_lost
            self.rtcp_fraction_lost_samples += 1
            self.rtcp_cumulative_lost_total += cumulative
            self.rtcp_max_reported_jitter = max(self.rtcp_max_reported_jitter, jitter)
        return True

    def _inspect_tls(self, payload: bytes) -> None:
        if len(payload) < 5 or payload[0] not in {20, 21, 22, 23}:
            return
        version = struct.unpack_from("!H", payload, 1)[0]
        name = TLS_RECORD_VERSIONS.get(version)
        if name is not None:
            self.tls_record_versions[name] += 1

    def _inspect_rtp_candidate(
        self,
        payload: bytes,
        capture_time: Optional[float],
        network: str,
        source_address: Optional[bytes],
        source_port: Optional[int],
        destination_address: Optional[bytes],
        destination_port: Optional[int],
    ) -> None:
        if len(payload) < 12 or payload[0] >> 6 != 2:
            return
        payload_type = payload[1] & 0x7F
        # RFC 5761 reserves this second-octet range for RTCP in muxed sessions;
        # leaving it out avoids one known RTP/RTCP ambiguity, not all false matches.
        if 192 <= payload[1] <= 223:
            return
        csrc_count = payload[0] & 0x0F
        header_length = 12 + csrc_count * 4
        if header_length > len(payload):
            return
        if payload[0] & 0x10:
            if header_length + 4 > len(payload):
                return
            extension_words = struct.unpack_from("!H", payload, header_length + 2)[0]
            header_length += 4 + extension_words * 4
            if header_length > len(payload):
                return
        if payload[0] & 0x20:
            padding = payload[-1]
            if padding == 0 or padding > len(payload) - header_length:
                return

        self.rtp_candidate_packets += 1
        self.rtp_payload_types[str(payload_type)] += 1
        if (
            source_address is None
            or source_port is None
            or destination_address is None
            or destination_port is None
        ):
            return

        source = (source_address, source_port)
        destination = (destination_address, destination_port)
        source_material = self._flow_endpoint_material(network, *source)
        destination_material = self._flow_endpoint_material(network, *destination)
        if source_material <= destination_material:
            canonical = source_material + destination_material
            direction = "a-to-b"
        else:
            canonical = destination_material + source_material
            direction = "b-to-a"
        flow_id = "flow-" + hmac.new(
            self.privacy_salt, b"rtp-flow:" + canonical, hashlib.sha256
        ).hexdigest()[:24]
        if flow_id in self.rtp_flow_directions:
            self.rtp_flow_packets[flow_id] += 1
            self.rtp_flow_directions[flow_id].add(direction)
        elif len(self.rtp_flow_directions) < MAX_TRACKED_RTP_FLOWS:
            self.rtp_flow_packets[flow_id] += 1
            self.rtp_flow_directions[flow_id] = {direction}
        else:
            self.rtp_tracking_limit_reached = True
            self.rtp_flow_tracking_limit_reached = True

        ssrc = struct.unpack_from("!I", payload, 8)[0]
        stream_key = (canonical, source_material, ssrc)
        state = self.rtp_streams.get(stream_key)
        if state is None:
            if len(self.rtp_streams) >= MAX_TRACKED_RTP_STREAMS:
                self.rtp_tracking_limit_reached = True
                self.rtp_stream_tracking_limit_reached = True
                return
            state = RtpStreamState()
            self.rtp_streams[stream_key] = state
        static_codec = STATIC_RTP_CODECS.get(payload_type)
        clock_rate = static_codec[1] if static_codec is not None else None
        sequence, rtp_timestamp = struct.unpack_from("!HI", payload, 2)
        state.add(sequence, rtp_timestamp, capture_time, clock_rate)

    @staticmethod
    def _flow_endpoint_material(network: str, address: bytes, port: int) -> bytes:
        return (
            network.encode("ascii")
            + bytes((len(address),))
            + address
            + struct.pack("!H", port)
        )

    def _count_codec(self, codec: str) -> None:
        normalized = codec.upper()
        if normalized not in KNOWN_CODEC_NAMES:
            normalized = "OTHER"
        self.codec_counts[normalized] += 1
        if normalized in POSSIBLY_LEGACY_CODECS:
            self.legacy_codec_counts[normalized] += 1

    def _add_sdp(self, body: bytes) -> None:
        if not body or len(body) > MAX_SDP_SIZE:
            return
        text = body.decode("utf-8", errors="replace")
        lines = [raw_line.strip() for raw_line in text.splitlines()]
        explicit_payloads = set()
        for line in lines:
            lower = line.lower()
            if lower.startswith("a=rtpmap:"):
                fields = line.split(":", 1)[1].split(None, 1)
                if not fields:
                    continue
                try:
                    explicit_payloads.add(int(fields[0]))
                except ValueError:
                    continue
        for line in lines:
            if line.startswith("m="):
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
                for payload_value in fields[3:]:
                    try:
                        payload_type = int(payload_value)
                    except ValueError:
                        continue
                    static_codec = STATIC_RTP_CODECS.get(payload_type)
                    if static_codec is not None and payload_type not in explicit_payloads:
                        self._count_codec(static_codec[0])
            elif line.lower().startswith("a=rtpmap:"):
                fields = line.split(":", 1)[1].split(None, 1)
                if len(fields) != 2:
                    continue
                codec = fields[1].split("/", 1)[0]
                if codec and len(codec) <= 32 and all(
                    character.isalnum() or character in "._+-" for character in codec
                ):
                    self._count_codec(codec)
            elif line.lower().startswith("a=candidate:"):
                fields = line.split()
                for index, field_value in enumerate(fields[:-1]):
                    if field_value.lower() == "typ":
                        candidate_type = fields[index + 1].lower()
                        if candidate_type in {"host", "srflx", "prflx", "relay"}:
                            self.ice_candidate_types[candidate_type] += 1
                        break
            elif line.lower().startswith("a=ice-ufrag:"):
                self.ice_ufrag_attributes += 1
            elif line.lower().startswith("a=ice-pwd:"):
                self.ice_pwd_attributes += 1
            elif line.lower().startswith("a=fingerprint:"):
                self.dtls_fingerprint_attributes += 1

    def as_dict(self, capture_format: str) -> Dict[str, object]:
        duration = None
        if self.start_time is not None and self.end_time is not None:
            duration = round(max(0.0, self.end_time - self.start_time), 6)
        total_sip = sum(self.sip_methods.values()) + sum(self.sip_responses.values())
        dialog_states = list(self.dialogs.values())
        media = {
            "audio": self.sdp_media.get("audio", 0),
            "video": self.sdp_media.get("video", 0),
            "other": self.sdp_media.get("other", 0),
        }

        def relative_time(value: Optional[float]) -> Optional[float]:
            if value is None or self.start_time is None:
                return None
            return round(max(0.0, value - self.start_time), 6)

        def elapsed(start: Optional[float], end: Optional[float]) -> Optional[float]:
            if start is None or end is None or end < start:
                return None
            return round(end - start, 6)

        sessions = []
        for dialog in dialog_states:
            setup_seconds = elapsed(dialog["invite_at"], dialog["success_at"])
            duration_seconds = elapsed(dialog["invite_at"], dialog["bye_at"])
            events = sorted(
                dialog["events"], key=lambda item: item["time_offset_seconds"]
            )
            sessions.append(
                {
                    "id": dialog["id"],
                    "first_seen_offset_seconds": relative_time(dialog["first_seen"]),
                    "last_seen_offset_seconds": relative_time(dialog["last_seen"]),
                    "invite_to_success_seconds": setup_seconds,
                    "invite_to_bye_seconds": duration_seconds,
                    "message_count": dialog["message_count"],
                    "register_messages": dialog["register_count"],
                    "request_counts": dict(sorted(dialog["methods"].items())),
                    "response_code_counts": dict(sorted(dialog["response_codes"].items())),
                    "failed_final_responses": dialog["failure_responses"],
                    "pseudonymous_endpoints": sorted(dialog["endpoints"]),
                    "pseudonymous_endpoints_truncated": dialog["endpoints_truncated"],
                    "call_flow": events,
                    "call_flow_truncated": dialog["events_truncated"],
                }
            )
        sessions.sort(
            key=lambda session: (
                session["first_seen_offset_seconds"] is None,
                session["first_seen_offset_seconds"] or 0.0,
                session["id"],
            )
        )

        setup_samples = [
            elapsed(dialog["invite_at"], dialog["success_at"])
            for dialog in dialog_states
            if elapsed(dialog["invite_at"], dialog["success_at"]) is not None
        ]
        rtp_jitter = [
            state.jitter_units * 1000.0 / state.clock_rate
            for state in self.rtp_streams.values()
            if state.clock_rate and state.jitter_samples
        ]
        rtp_sequence_gaps = sum(state.sequence_gaps for state in self.rtp_streams.values())
        rtp_duplicates = sum(state.duplicates for state in self.rtp_streams.values())
        rtp_reordered = sum(state.reordered for state in self.rtp_streams.values())
        rtp_single_direction_flows = sum(
            len(directions) == 1 for directions in self.rtp_flow_directions.values()
        )
        average_fraction_lost = None
        if self.rtcp_fraction_lost_samples:
            average_fraction_lost = round(
                self.rtcp_fraction_lost_total
                / self.rtcp_fraction_lost_samples
                / 255.0
                * 100.0,
                3,
            )
        findings: List[Dict[str, object]] = []

        def add_finding(
            severity: str, finding_id: str, count: int, message: str, remediation: str
        ) -> None:
            findings.append(
                {
                    "severity": severity,
                    "id": finding_id,
                    "count": count,
                    "message": message,
                    "explanation": message,
                    "remediation": remediation,
                }
            )

        if total_sip:
            add_finding(
                "warning",
                "readable-sip",
                total_sip,
                "Readable SIP signaling was present at the capture point; the helper does not inspect encrypted SIP contents.",
                "Confirm signaling transport and protection requirements with the service owner; use TLS where required and validate endpoints.",
            )
        if self.standard_rtp_profiles:
            add_finding(
                "warning",
                "standard-rtp-profile",
                self.standard_rtp_profiles,
                "SDP advertised RTP/AVP or RTP/AVPF media. These profiles do not provide media encryption themselves.",
                "Confirm the approved media-protection policy and negotiate SRTP when required; compare offer and answer before drawing conclusions.",
            )
        if self.secure_rtp_profiles:
            add_finding(
                "info",
                "secure-rtp-profile",
                self.secure_rtp_profiles,
                "SDP advertised a secure RTP profile; an advertisement does not prove successful protected-media negotiation.",
                "Validate the final SDP exchange and endpoint configuration. Do not treat profile counts as proof of encrypted media.",
            )
        if self.rtp_candidate_packets:
            add_finding(
                "info",
                "rtp-candidates",
                self.rtp_candidate_packets,
                "UDP packets with RTP-shaped headers were observed; this heuristic does not confirm a media stream.",
                "Correlate with authorized call signaling and capture-health data before using packet-quality estimates operationally.",
            )
        if self.sip_failure_responses:
            add_finding(
                "warning",
                "sip-failure-responses",
                sum(self.sip_failure_responses.values()),
                "SIP final responses with status codes 300 or higher were observed.",
                "Review the response-code summary with the authorized service owner; this offline report does not infer root cause.",
            )
        if self.malformed_sip_messages or self.malformed_count or self.truncated_records:
            add_finding(
                "warning",
                "malformed-or-truncated-input",
                self.malformed_sip_messages + self.malformed_count + self.truncated_records,
                "Some packets or SIP-like payloads were malformed, truncated, or incomplete at the capture point.",
                "Check capture snap length, interface health, and the source traffic. Re-capture only when authorized and necessary.",
            )
        if self.timestamp_regressions:
            add_finding(
                "warning",
                "timestamp-regressions",
                self.timestamp_regressions,
                "Packet timestamps moved backwards within one observed capture interface.",
                "Check sensor clock synchronization and PCAPNG interface timestamp resolution before interpreting timing results.",
            )
        if sum(self.stun_methods.values()):
            add_finding(
                "info",
                "stun-activity",
                sum(self.stun_methods.values()),
                "Structurally plausible STUN messages were observed; address attributes, credentials, and transaction IDs are not reported.",
                "Review ICE/TURN policy and signaling with the authorized service owner; no candidate-pair selection is inferred.",
            )
        legacy_tls = sum(
            count
            for version, count in self.tls_record_versions.items()
            if version in {"SSL 3.0", "TLS 1.0", "TLS 1.1"}
        )
        if legacy_tls:
            add_finding(
                "warning",
                "legacy-tls-record-version",
                legacy_tls,
                "Records using legacy TLS record versions were observed; a record version alone does not prove the negotiated TLS version.",
                "Validate the actual TLS configuration and endpoint support using an approved configuration audit; this helper does not decrypt or reassemble TLS.",
            )
        if not findings:
            add_finding(
                "info",
                "no-readable-sip-sdp",
                0,
                "No readable SIP/SDP was recognized. Traffic may be encrypted, incomplete, or use an unsupported transport.",
                "No action is implied. Confirm capture scope and supported protocols if UC traffic was expected.",
            )

        endpoints = [
            {"id": identifier, **entry}
            for identifier, entry in sorted(self.endpoint_inventory.items())
        ]
        report = {
            "tool": {"name": "ucsniff-report", "version": TOOL_VERSION},
            "capture": {
                "format": capture_format,
                "packets": self.packet_count,
                "duration_seconds": duration,
                "interfaces_observed": len(self.interface_packets),
                "interface_packet_counts": {
                    str(interface_id): count
                    for interface_id, count in sorted(self.interface_packets.items())
                },
                "health": {
                    "timestamp_regressions": self.timestamp_regressions,
                    "duplicate_timestamps": self.duplicate_timestamps,
                    "gaps_over_one_second": self.gaps_over_one_second,
                    "records_truncated_by_capture": self.truncated_records,
                    "malformed_network_packets": self.malformed_count,
                    "malformed_sip_like_payloads": self.malformed_sip_messages,
                    "drop_count_available": False,
                    "note": "Timestamp gaps and malformed packets do not establish device packet loss.",
                },
            },
            "protocols": {
                "ipv4_packets": self.ipv4_count,
                "ipv6_packets": self.ipv6_count,
                "udp_packets": self.udp_count,
                "tcp_packets": self.tcp_count,
                "other_network_packets": self.other_network_count,
                "unsupported_link_type_packets": self.unsupported_link_type_count,
                "malformed_or_truncated_packets": self.malformed_or_truncated_count,
                "observed_port_hints": dict(sorted(self.service_port_hints.items())),
            },
            "endpoints": {
                "pseudonymization": "per-analysis HMAC; identifiers are not stable between runs",
                "entries": endpoints,
                "tracking_limit": MAX_TRACKED_ENDPOINTS,
                "tracking_limit_reached": self.endpoint_tracking_limit_reached,
            },
            "qos": {
                "dscp_values": {
                    str(value): count for value, count in sorted(self.dscp_counts.items())
                },
                "vlan_pcp_values": {
                    str(value): count for value, count in sorted(self.vlan_pcp_counts.items())
                },
                "call_policy_evaluated": False,
            },
            "sip": {
                "readable_messages": total_sip,
                "methods": dict(sorted(self.sip_methods.items())),
                "responses": dict(sorted(self.sip_responses.items())),
                "failure_response_codes": dict(sorted(self.sip_failure_responses.items())),
                "register_messages": self.sip_register_messages,
                "identical_payload_repeats": self.repeated_sip_payloads,
                "repeat_tracking_limit_reached": self.sip_fingerprint_limit_reached,
                "authentication_challenge_schemes": dict(
                    sorted(self.authentication_mechanisms.items())
                ),
                "authentication_values_included": False,
                "dialogs": {
                    "grouping_note": "Groups readable SIP messages by Call-ID; dialog tags, forks, and full SIP state are not tracked.",
                    "setup_timing_note": "Invite-to-success estimates require a 2xx response with a matching CSeq number and INVITE method; they are not full transaction correlation.",
                    "unique_dialogs": len(dialog_states),
                    "invite_dialogs": sum(bool(dialog["invite_seen"]) for dialog in dialog_states),
                    "bye_dialogs": sum(bool(dialog["bye_seen"]) for dialog in dialog_states),
                    "dialogs_with_success_response": sum(
                        bool(dialog["success_response_seen"]) for dialog in dialog_states
                    ),
                    "dialogs_with_failure_response": sum(
                        dialog["failure_responses"] > 0 for dialog in dialog_states
                    ),
                    "invite_to_success_samples": len(setup_samples),
                    "mean_invite_to_success_seconds": (
                        round(sum(setup_samples) / len(setup_samples), 6)
                        if setup_samples
                        else None
                    ),
                    "tracking_limit": MAX_TRACKED_CALLS,
                    "tracking_limit_reached": self.dialog_tracking_limit_reached,
                    "endpoint_list_limit_per_dialog": MAX_ENDPOINTS_PER_DIALOG,
                    "session_index": sessions,
                    "call_flow_events_recorded": self.call_events_stored,
                    "call_flow_event_limit": MAX_CALL_EVENTS,
                    "call_flow_event_limit_per_dialog": MAX_EVENTS_PER_CALL,
                },
            },
            "sdp": {
                "media_sections": sum(media.values()),
                "media_types": media,
                "standard_rtp_profile_sections": self.standard_rtp_profiles,
                "secure_rtp_profile_sections": self.secure_rtp_profiles,
                "codec_counts": dict(sorted(self.codec_counts.items())),
                "possible_legacy_codec_counts": dict(
                    sorted(self.legacy_codec_counts.items())
                ),
            },
            "rtp": {
                "candidate_packets": self.rtp_candidate_packets,
                "payload_types": dict(sorted(self.rtp_payload_types.items())),
                "candidate_flows_tracked": len(self.rtp_flow_directions),
                "streams_estimated": len(self.rtp_streams),
                "flow_tracking_limit": MAX_TRACKED_RTP_FLOWS,
                "stream_tracking_limit": MAX_TRACKED_RTP_STREAMS,
                "flow_tracking_limit_reached": self.rtp_flow_tracking_limit_reached,
                "stream_tracking_limit_reached": self.rtp_stream_tracking_limit_reached,
                "tracking_limit_reached": self.rtp_tracking_limit_reached,
                "sequence_gaps_estimated": rtp_sequence_gaps,
                "duplicate_packets_estimated": rtp_duplicates,
                "reordered_packets_estimated": rtp_reordered,
                "single_direction_candidate_flows": rtp_single_direction_flows,
                "jitter_rfc3550_static_clock_only": {
                    "streams_with_estimate": len(rtp_jitter),
                    "mean_ms": round(sum(rtp_jitter) / len(rtp_jitter), 3) if rtp_jitter else None,
                    "maximum_ms": round(max(rtp_jitter), 3) if rtp_jitter else None,
                },
                "metrics_caveat": "RTP-shaped heuristics only; excludes capture-drop correction and dynamic payload clock rates.",
                "mos_available": False,
            },
            "rtcp": {
                "packets": self.rtcp_packets,
                "report_blocks": self.rtcp_report_blocks,
                "average_fraction_lost_percent": average_fraction_lost,
                "sum_cumulative_packets_lost": self.rtcp_cumulative_lost_total,
                "maximum_reported_jitter_rtp_clock_units": self.rtcp_max_reported_jitter,
                "caveat": "Summarized from RTCP sender/receiver report blocks; no SSRC or endpoint values are emitted.",
            },
            "webrtc": {
                "stun_messages": sum(self.stun_methods.values()),
                "stun_methods": dict(sorted(self.stun_methods.items())),
                "stun_classes": dict(sorted(self.stun_classes.items())),
                "ice_candidate_types": dict(sorted(self.ice_candidate_types.items())),
                "ice_credential_attributes_observed": {
                    "ufrag_count": self.ice_ufrag_attributes,
                    "password_count": self.ice_pwd_attributes,
                    "values_included": False,
                },
                "dtls_fingerprint_attributes": self.dtls_fingerprint_attributes,
                "dtls_record_types": dict(sorted(self.dtls_record_types.items())),
                "dtls_versions": dict(sorted(self.dtls_versions.items())),
                "dtls_handshake_types": dict(sorted(self.dtls_handshake_types.items())),
                "turn_methods": {
                    name: count
                    for name, count in sorted(self.stun_methods.items())
                    if name in {"allocate", "refresh", "send", "data", "create-permission", "channel-bind"}
                },
                "tls_record_versions": dict(sorted(self.tls_record_versions.items())),
                "turn_path_selection_available": False,
                "ice_pair_selection_available": False,
                "dtls_srtp_negotiation_available": False,
            },
            "findings": findings,
            "privacy": {
                "packet_payloads_included": False,
                "raw_packet_addresses_included": False,
                "endpoint_ids_are_ephemeral_pseudonyms": True,
                "raw_call_ids_included": False,
                "call_dialog_ids_are_ephemeral_pseudonyms": True,
                "packet_derived_phone_numbers_included": False,
                "ice_values_included": False,
                "ssrcs_included": False,
                "pseudonymous_ids_included": True,
                "annotations_are_user_supplied": False,
            },
        }
        return report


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
        yield PacketRecord(
            timestamp,
            link_type,
            frame,
            truncated=captured_length < original_length,
        )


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
    interface_global_ids: List[int] = []
    next_global_interface_id = 0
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
            interface_global_ids = []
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
            if next_global_interface_id >= MAX_INTERFACES:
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
            interface_global_ids.append(next_global_interface_id)
            next_global_interface_id += 1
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
            yield PacketRecord(
                timestamp,
                interface.link_type,
                frame,
                interface_id=interface_global_ids[interface_id],
                truncated=captured_length < original_length,
            )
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
            yield PacketRecord(
                None,
                interface.link_type,
                body[4 : 4 + captured_length],
                interface_id=interface_global_ids[0],
                truncated=captured_length < original_length,
            )

        # Unknown block types are safely skipped using their validated length.


def _link_payload(frame: bytes, link_type: int) -> Tuple[int, int, Optional[int]]:
    """Return EtherType, network offset, and an observed VLAN PCP if present."""
    if link_type == 1:  # DLT_EN10MB
        if len(frame) < 14:
            raise ValueError("short ethernet frame")
        ether_type = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        vlan_pcp = None
        while ether_type in {0x8100, 0x88A8, 0x9100}:
            if offset + 4 > len(frame):
                raise ValueError("short VLAN frame")
            tci = struct.unpack_from("!H", frame, offset)[0]
            if vlan_pcp is None:
                vlan_pcp = (tci >> 13) & 0x7
            ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return ether_type, offset, vlan_pcp
    if link_type == 113:  # DLT_LINUX_SLL
        if len(frame) < 16:
            raise ValueError("short Linux cooked frame")
        return struct.unpack_from("!H", frame, 14)[0], 16, None
    if link_type == 276:  # DLT_LINUX_SLL2
        if len(frame) < 20:
            raise ValueError("short Linux cooked v2 frame")
        return struct.unpack_from("!H", frame, 0)[0], 20, None
    if link_type in {12, 101}:  # DLT_RAW variants
        if not frame:
            raise ValueError("empty raw IP frame")
        version = frame[0] >> 4
        if version == 4:
            return 0x0800, 0, None
        if version == 6:
            return 0x86DD, 0, None
        raise ValueError("unknown raw IP version")
    if link_type == 228:  # DLT_IPV4
        return 0x0800, 0, None
    if link_type == 229:  # DLT_IPV6
        return 0x86DD, 0, None
    raise UnsupportedLinkType("unsupported link type")


def decode_packet(frame: bytes, link_type: int) -> DecodedPacket:
    """Decode link, IP, and transport metadata without retaining raw addresses."""
    ether_type, offset, vlan_pcp = _link_payload(frame, link_type)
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
        fragment_bits = struct.unpack_from("!H", frame, offset + 6)[0]
        protocol = frame[offset + 9]
        source_address = frame[offset + 12 : offset + 16]
        destination_address = frame[offset + 16 : offset + 20]
        dscp = frame[offset + 1] >> 2
        if fragment_bits & 0x3FFF:
            return DecodedPacket(
                network, "other", b"", source_address, destination_address,
                dscp=dscp, vlan_pcp=vlan_pcp
            )
        offset += header_length
    elif ether_type == 0x86DD:
        network = "ipv6"
        if offset + 40 > len(frame) or frame[offset] >> 4 != 6:
            raise ValueError("short or invalid IPv6 header")
        payload_length = struct.unpack_from("!H", frame, offset + 4)[0]
        end = min(len(frame), offset + 40 + payload_length)
        traffic_class = ((frame[offset] & 0x0F) << 4) | (frame[offset + 1] >> 4)
        dscp = traffic_class >> 2
        source_address = frame[offset + 8 : offset + 24]
        destination_address = frame[offset + 24 : offset + 40]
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
                if fragment_bits & 0xFFF9:
                    return DecodedPacket(
                        network, "other", b"", source_address, destination_address,
                        dscp=dscp, vlan_pcp=vlan_pcp
                    )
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
        return DecodedPacket("other", "other", b"", vlan_pcp=vlan_pcp)

    if protocol == 17:  # UDP
        if offset + 8 > end:
            raise ValueError("short UDP header")
        source_port, destination_port, udp_length = struct.unpack_from("!HHH", frame, offset)
        if udp_length < 8:
            raise ValueError("invalid UDP length")
        udp_end = min(end, offset + udp_length)
        return DecodedPacket(
            network,
            "udp",
            frame[offset + 8 : udp_end],
            source_address,
            destination_address,
            source_port,
            destination_port,
            dscp,
            vlan_pcp,
        )
    if protocol == 6:  # TCP
        if offset + 20 > end:
            raise ValueError("short TCP header")
        source_port, destination_port = struct.unpack_from("!HH", frame, offset)
        tcp_header_length = (frame[offset + 12] >> 4) * 4
        if tcp_header_length < 20 or offset + tcp_header_length > end:
            raise ValueError("invalid TCP header length")
        return DecodedPacket(
            network,
            "tcp",
            frame[offset + tcp_header_length : end],
            source_address,
            destination_address,
            source_port,
            destination_port,
            dscp,
            vlan_pcp,
        )
    return DecodedPacket(
        network,
        "other",
        b"",
        source_address,
        destination_address,
        dscp=dscp,
        vlan_pcp=vlan_pcp,
    )


def parse_sip_message(
    payload: bytes,
) -> Optional[Tuple[str, str, bytes, Optional[bytes], Optional[int], Optional[str]]]:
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

    if len(headers) > 64 * 1024:
        return None
    first_line = headers.partition(b"\n")[0].strip()
    if len(first_line) > 1024:
        return None
    try:
        tokens = first_line.decode("ascii").split()
    except UnicodeDecodeError:
        return None

    call_id = None
    cseq = None
    cseq_method = None
    for header_line in headers.splitlines()[1:]:
        if b":" not in header_line:
            continue
        name, value = header_line.split(b":", 1)
        normalized_name = name.strip().lower()
        if normalized_name in {b"call-id", b"i"}:
            candidate = value.strip()
            if candidate and len(candidate) <= 1024:
                call_id = candidate
        elif normalized_name == b"cseq":
            parts = value.strip().split(None, 1)
            if (
                parts
                and len(parts[0]) <= 10
                and parts[0].isascii()
                and parts[0].isdigit()
                and int(parts[0]) <= 0xFFFFFFFF
            ):
                cseq = int(parts[0])
                if len(parts) == 2:
                    candidate_method = parts[1].decode("ascii", errors="ignore").upper()
                    if candidate_method in SIP_METHODS:
                        cseq_method = candidate_method

    if (
        len(tokens) >= 3
        and tokens[0].upper() in SIP_METHODS
        and tokens[-1].upper() == "SIP/2.0"
    ):
        return "method", tokens[0].upper(), body, call_id, cseq, cseq_method
    if (
        len(tokens) >= 2
        and tokens[0].upper() == "SIP/2.0"
        and len(tokens[1]) == 3
        and tokens[1].isdigit()
    ):
        return "response", tokens[1], body, call_id, cseq, cseq_method
    return None


def looks_like_sip(payload: bytes) -> bool:
    first_line = payload.partition(b"\n")[0][:1024]
    tokens = first_line.split()
    if not tokens:
        return False
    token = tokens[0].upper()
    return token in SIP_METHODS or token == b"SIP/2.0"


def sip_authentication_mechanisms(payload: bytes) -> List[str]:
    """Return authentication scheme names only; never retain values or tokens."""
    header_end = payload.find(b"\r\n\r\n")
    if header_end < 0:
        header_end = payload.find(b"\n\n")
    if header_end < 0 or header_end > 64 * 1024:
        return []
    mechanisms = []
    for line in payload[:header_end].splitlines()[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        if name.strip().lower() not in {b"www-authenticate", b"proxy-authenticate"}:
            continue
        parts = value.strip().split(None, 1)
        if not parts:
            continue
        try:
            scheme = parts[0].decode("ascii").lower()
        except UnicodeDecodeError:
            continue
        if len(scheme) <= 32 and scheme.isalnum():
            mechanisms.append(
                scheme if scheme in {"basic", "digest", "bearer", "negotiate", "ntlm"} else "other"
            )
    return mechanisms


def _detect_format(stream: BinaryIO) -> str:
    magic = stream.read(4)
    stream.seek(0)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise CaptureError("unrecognized capture format (expected PCAP or PCAPNG)")


def analyze_capture(path: Path, include_hash: bool = False) -> Dict[str, object]:
    analyzer = Analyzer()
    digest = hashlib.sha256() if include_hash else None
    fd = -1
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise CaptureError("capture input must be a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            if digest is not None:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                stream.seek(0)
            capture_format = _detect_format(stream)
            records = (
                _parse_classic_pcap(stream)
                if capture_format == "pcap"
                else _parse_pcapng(stream)
            )
            for record in records:
                analyzer.add(record)
            after = os.fstat(stream.fileno())
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise CaptureError("capture changed while it was being analyzed")
    except CaptureError:
        raise
    except OSError as exc:
        raise CaptureError("cannot read capture: {}".format(exc)) from exc
    finally:
        if fd >= 0:
            os.close(fd)
    report = analyzer.as_dict(capture_format)
    report["capture"]["size_bytes"] = before.st_size
    if digest is not None:
        report["capture"]["sha256"] = digest.hexdigest()
    return report

def render_text(report: Dict[str, object]) -> str:
    if "captures" in report:
        aggregate = report["batch"]["aggregate"]
        sections = [
            "UCSniff Batch Report",
            "====================",
            "Analyzed captures: {}".format(report["batch"]["capture_count"]),
            "Packets (summed, not deduplicated): {} | SIP messages: {} | RTP-shaped UDP: {}".format(
                aggregate["packet_count_sum"],
                aggregate["readable_sip_messages_sum"],
                aggregate["rtp_candidate_packets_sum"],
            ),
        ]
        if "comparison" in report:
            sections.append("Comparison against capture 1:")
            for comparison in report["comparison"]["comparisons"]:
                deltas = comparison["metrics"]
                sections.append(
                    "  capture {}: packets {:+d}, SIP {:+d}, RTP candidates {:+d}".format(
                        comparison["capture_index"],
                        deltas["packets"]["delta"],
                        deltas["readable_sip_messages"]["delta"],
                        deltas["rtp_candidate_packets"]["delta"],
                    )
                )
        for item in report["captures"]:
            sections.append("\n--- Capture {} ---".format(item["index"]))
            sections.append(render_text(item["report"]))
        return "\n".join(sections)

    capture = report["capture"]
    protocols = report["protocols"]
    sip = report["sip"]
    sdp = report["sdp"]
    rtp = report["rtp"]
    webrtc = report["webrtc"]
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
        "Call dialogs: {} | RTP-shaped UDP: {} | STUN: {} | DTLS records: {}".format(
            sip["dialogs"]["unique_dialogs"],
            rtp["candidate_packets"],
            webrtc["stun_messages"],
            sum(webrtc["dtls_record_types"].values()),
        ),
        "RTP estimates: {} sequence gaps, {} duplicates, {} reordered; jitter max {} ms".format(
            rtp["sequence_gaps_estimated"],
            rtp["duplicate_packets_estimated"],
            rtp["reordered_packets_estimated"],
            rtp["jitter_rfc3550_static_clock_only"]["maximum_ms"],
        ),
        "RTCP report blocks: {} | Average fraction lost: {}%".format(
            report["rtcp"]["report_blocks"],
            report["rtcp"]["average_fraction_lost_percent"],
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
            "Privacy: packet-derived fields omit payloads, raw addresses, phone numbers, and Call-IDs; pseudonym handles may appear.",
            "Note: metrics are capture-limited metadata estimates, not proof that a network is secure or insecure.",
        ]
    )
    return "\n".join(lines)


def _flatten_report(value: object, prefix: str = "") -> Iterator[Tuple[str, str]]:
    if isinstance(value, dict):
        for key, nested in value.items():
            path = "{}.{}".format(prefix, key) if prefix else str(key)
            yield from _flatten_report(nested, path)
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            path = "{}[{}]".format(prefix, index)
            yield from _flatten_report(nested, path)
    else:
        yield prefix, "" if value is None else str(value)


def render_csv(report: Dict[str, object]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("field", "value"))
    rows = []
    for field_name, value in _flatten_report(report):
        safe_field = _csv_safe_cell(field_name)
        safe_value = _csv_safe_cell(value)
        rows.append((safe_field, safe_value))
    writer.writerows(rows)
    return output.getvalue().rstrip("\n")


def _csv_safe_cell(value: str) -> str:
    if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def render_html(report: Dict[str, object]) -> str:
    rows = []
    for field_name, value in _flatten_report(report):
        rows.append(
            "<tr><th scope=\"row\">{}</th><td>{}</td></tr>".format(
                html.escape(field_name), html.escape(value)
            )
        )
    return """<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">
<title>UCSniff analysis report</title>
<style>
body {{ background:#f4f7fb; color:#172033; font:16px/1.5 system-ui,sans-serif; margin:2rem auto; max-width:1100px; padding:0 1rem; }}
h1 {{ color:#183153; }} table {{ border-collapse:collapse; width:100%; background:white; box-shadow:0 4px 20px #14233a14; }}
th,td {{ border-bottom:1px solid #e4e9f0; padding:.55rem .75rem; text-align:left; vertical-align:top; }}
th {{ color:#33445e; width:35%; }} tr:hover {{ background:#f8fbff; }}
</style>
</head>
<body>
<h1>🛡️ UCSniff Analysis Report</h1>
<p>Metadata-only summary. It does not establish that a network is secure or insecure.</p>
<table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>{}</tbody></table>
</body>
</html>""".format("\n".join(rows))


COMPARISON_METRICS = (
    ("packets", ("capture", "packets")),
    ("readable_sip_messages", ("sip", "readable_messages")),
    ("unique_call_dialogs", ("sip", "dialogs", "unique_dialogs")),
    ("rtp_candidate_packets", ("rtp", "candidate_packets")),
    ("estimated_rtp_sequence_gaps", ("rtp", "sequence_gaps_estimated")),
    ("stun_messages", ("webrtc", "stun_messages")),
    ("rtcp_report_blocks", ("rtcp", "report_blocks")),
)


def build_quality_trends(reports: List[Dict[str, object]]) -> Dict[str, object]:
    rows = []
    for index, report in enumerate(reports, 1):
        rows.append(
            {
                "capture_index": index,
                "rtp_candidate_packets": report["rtp"]["candidate_packets"],
                "estimated_sequence_gaps": report["rtp"]["sequence_gaps_estimated"],
                "estimated_duplicate_packets": report["rtp"]["duplicate_packets_estimated"],
                "estimated_reordered_packets": report["rtp"]["reordered_packets_estimated"],
                "estimated_mean_jitter_ms": report["rtp"]["jitter_rfc3550_static_clock_only"]["mean_ms"],
                "rtcp_average_fraction_lost_percent": report["rtcp"]["average_fraction_lost_percent"],
            }
        )
    return {
        "per_capture": rows,
        "note": "Batch trends are capture summaries, not a continuous timeline; inputs are not deduplicated.",
    }


def compare_reports(reports: List[Dict[str, object]]) -> Dict[str, object]:
    if len(reports) < 2:
        raise CaptureError("capture comparison requires at least two inputs")

    def value_at(report: Dict[str, object], path: Tuple[str, ...]) -> int:
        value = report
        for key in path:
            value = value[key]
        return int(value)

    baseline = reports[0]
    comparisons = []
    for index, report in enumerate(reports[1:], 2):
        metrics = {}
        for name, path in COMPARISON_METRICS:
            baseline_value = value_at(baseline, path)
            observed_value = value_at(report, path)
            metrics[name] = {
                "baseline": baseline_value,
                "observed": observed_value,
                "delta": observed_value - baseline_value,
            }
        comparisons.append({"baseline_capture_index": 1, "capture_index": index, "metrics": metrics})
    return {
        "baseline_capture_index": 1,
        "comparisons": comparisons,
        "note": "Aggregate count deltas only; per-run pseudonyms are not correlated across captures.",
    }


def load_annotations(path: Path, capture_count: int) -> List[Dict[str, object]]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(256 * 1024 + 1)
    except OSError as exc:
        raise CaptureError("cannot read annotations: {}".format(exc)) from exc
    if len(raw) > 256 * 1024:
        raise CaptureError("annotation file exceeds the 256 KiB limit")
    try:
        annotations = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError("invalid annotation JSON or encoding: {}".format(exc)) from exc
    if not isinstance(annotations, list) or len(annotations) > 500:
        raise CaptureError("annotations must be a JSON list with at most 500 entries")
    checked = []
    for index, annotation in enumerate(annotations, 1):
        if not isinstance(annotation, dict) or set(annotation) != {
            "capture_index",
            "time_offset_seconds",
            "label",
            "note",
        }:
            raise CaptureError("annotation {} has an invalid object shape".format(index))
        capture_index = annotation["capture_index"]
        offset = annotation["time_offset_seconds"]
        label = annotation["label"]
        note = annotation["note"]
        if (
            isinstance(capture_index, bool)
            or not isinstance(capture_index, int)
            or not 1 <= capture_index <= capture_count
        ):
            raise CaptureError("annotation {} has an invalid capture_index".format(index))
        if (
            isinstance(offset, bool)
            or not isinstance(offset, (int, float))
            or not math.isfinite(offset)
            or offset < 0
        ):
            raise CaptureError("annotation {} has an invalid time offset".format(index))
        if not isinstance(label, str) or not label or len(label) > 128:
            raise CaptureError("annotation {} label must contain 1 to 128 characters".format(index))
        if not isinstance(note, str) or len(note) > 1000:
            raise CaptureError("annotation {} note must contain at most 1000 characters".format(index))
        checked.append(
            {
                "capture_index": capture_index,
                "time_offset_seconds": round(float(offset), 6),
                "label": label,
                "note": note,
            }
        )
    return checked


def apply_annotations(
    report: Dict[str, object], annotations: List[Dict[str, object]]
) -> Dict[str, object]:
    if "captures" in report:
        indexed = {item["index"]: item["report"] for item in report["captures"]}
    else:
        indexed = {1: report}
    for annotation in annotations:
        capture_report = indexed[annotation["capture_index"]]
        duration = capture_report["capture"]["duration_seconds"]
        if duration is not None and annotation["time_offset_seconds"] > duration:
            raise CaptureError("annotation time offset exceeds capture duration")
    for capture_index, capture_report in indexed.items():
        capture_report["annotations"] = [
            {key: value for key, value in annotation.items() if key != "capture_index"}
            for annotation in annotations
            if annotation["capture_index"] == capture_index
        ]
        capture_report["privacy"]["annotations_are_user_supplied"] = bool(
            capture_report["annotations"]
        )
    return report


def apply_redaction_profile(report: Dict[str, object], profile: str) -> Dict[str, object]:
    if profile not in {"pseudonymous", "strict"}:
        raise CaptureError("unsupported redaction profile")
    if "captures" in report:
        report["redaction_profile"] = profile
        for item in report["captures"]:
            apply_redaction_profile(item["report"], profile)
        return report
    report["redaction_profile"] = profile
    if profile == "pseudonymous":
        return report
    entries = report["endpoints"]["entries"]
    report["endpoints"]["entries_omitted_by_profile"] = len(entries)
    report["endpoints"]["entries"] = []
    for session in report["sip"]["dialogs"]["session_index"]:
        session.pop("id", None)
        session.pop("pseudonymous_endpoints", None)
        for event in session["call_flow"]:
            event.pop("source", None)
            event.pop("destination", None)
    report["privacy"]["pseudonymous_ids_included"] = False
    report["redaction_profile"] = "strict"
    return report


def load_policy(path: Path) -> Dict[str, object]:
    try:
        with path.open("rb") as stream:
            raw_bytes = stream.read(MAX_POLICY_SIZE + 1)
    except OSError as exc:
        raise CaptureError("cannot read policy: {}".format(exc)) from exc
    if len(raw_bytes) > MAX_POLICY_SIZE:
        raise CaptureError("policy file exceeds the 64 KiB limit")
    try:
        raw = raw_bytes.decode("utf-8")
        policy = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError("invalid policy JSON or encoding: {}".format(exc)) from exc
    if not isinstance(policy, dict):
        raise CaptureError("policy must be a JSON object")
    allowed = {
        "require_secure_rtp_profile",
        "max_standard_rtp_profile_sections",
        "max_readable_sip_messages",
        "max_malformed_or_truncated_packets",
        "max_malformed_sip_messages",
        "max_unsupported_link_type_packets",
        "max_calls_per_capture",
        "max_register_messages",
        "max_sip_failure_responses",
        "max_rtp_sequence_gaps",
        "max_single_direction_rtp_flows",
        "max_average_rtcp_fraction_lost_percent",
        "allowed_dscp_values",
    }
    unknown = set(policy) - allowed
    if unknown:
        raise CaptureError("unknown policy key(s): {}".format(", ".join(sorted(unknown))))
    for name, value in policy.items():
        if name == "require_secure_rtp_profile":
            if not isinstance(value, bool):
                raise CaptureError("policy require_secure_rtp_profile must be true or false")
        elif name == "allowed_dscp_values":
            if (
                not isinstance(value, list)
                or any(
                    isinstance(item, bool)
                    or not isinstance(item, int)
                    or not 0 <= item <= 63
                    for item in value
                )
                or len(set(value)) != len(value)
            ):
                raise CaptureError("policy allowed_dscp_values must be unique integers from 0 to 63")
        elif isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise CaptureError("policy {} must be a non-negative integer".format(name))
        elif name == "max_average_rtcp_fraction_lost_percent" and value > 100:
            raise CaptureError("policy max_average_rtcp_fraction_lost_percent must not exceed 100")
    return policy


def apply_policy(
    report: Dict[str, object], policy: Dict[str, object]
) -> Dict[str, object]:
    result = dict(report)
    checks = []
    if "require_secure_rtp_profile" in policy:
        required = policy["require_secure_rtp_profile"]
        observed = result["sdp"]["secure_rtp_profile_sections"]
        passed = not required or observed > 0
        checks.append(
            {
                "rule": "require_secure_rtp_profile",
                "passed": passed,
                "observed": observed,
                "expected": "at least one secure RTP profile" if required else "not required",
                "note": "SDP advertisement is not proof of successful media protection.",
            }
        )
    metric_paths = {
        "max_standard_rtp_profile_sections": ("sdp", "standard_rtp_profile_sections"),
        "max_readable_sip_messages": ("sip", "readable_messages"),
        "max_malformed_or_truncated_packets": (
            "protocols",
            "malformed_or_truncated_packets",
        ),
        "max_unsupported_link_type_packets": ("protocols", "unsupported_link_type_packets"),
        "max_malformed_sip_messages": (
            "capture",
            "health",
            "malformed_sip_like_payloads",
        ),
        "max_calls_per_capture": ("sip", "dialogs", "unique_dialogs"),
        "max_register_messages": ("sip", "register_messages"),
        "max_rtp_sequence_gaps": ("rtp", "sequence_gaps_estimated"),
        "max_single_direction_rtp_flows": (
            "rtp",
            "single_direction_candidate_flows",
        ),
    }
    for rule, path in metric_paths.items():
        if rule not in policy:
            continue
        observed = result
        for key in path:
            observed = observed[key]
        limit = policy[rule]
        checks.append(
            {
                "rule": rule,
                "passed": observed <= limit,
                "observed": observed,
                "expected_maximum": limit,
            }
        )
    if "max_sip_failure_responses" in policy:
        observed = sum(result["sip"]["failure_response_codes"].values())
        limit = policy["max_sip_failure_responses"]
        checks.append(
            {
                "rule": "max_sip_failure_responses",
                "passed": observed <= limit,
                "observed": observed,
                "expected_maximum": limit,
            }
        )
    if "max_average_rtcp_fraction_lost_percent" in policy:
        observed = result["rtcp"]["average_fraction_lost_percent"]
        limit = policy["max_average_rtcp_fraction_lost_percent"]
        checks.append(
            {
                "rule": "max_average_rtcp_fraction_lost_percent",
                "passed": observed is not None and observed <= limit,
                "observed": observed,
                "expected_maximum": limit,
                "note": "A missing RTCP report yields an unknown check and fails closed.",
            }
        )
    if "allowed_dscp_values" in policy:
        observed = sorted(int(value) for value in result["qos"]["dscp_values"])
        allowed = set(policy["allowed_dscp_values"])
        unexpected = sorted(set(observed) - allowed)
        checks.append(
            {
                "rule": "allowed_dscp_values",
                "passed": not unexpected,
                "observed_values": observed,
                "unexpected_values": unexpected,
                "expected_values": sorted(allowed),
            }
        )

    result["policy"] = {
        "passed": all(check["passed"] for check in checks),
        "checks": checks,
        "note": "A passing local threshold report is not a compliance certification.",
    }
    for check in checks:
        if not check["passed"]:
            result["findings"] = list(result["findings"]) + [
                {
                    "severity": "error",
                    "id": "policy-" + check["rule"],
                    "count": 1,
                    "message": "A configured local policy rule was not satisfied.",
                    "explanation": "The observed capture summary exceeded, or could not evaluate, the configured threshold.",
                    "remediation": "Review this capture and the local baseline with the authorized service owner; tune policy only through an approved change process.",
                }
            ]
    return result


def load_local_signing_key(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise CaptureError("cannot open local signing key: {}".format(exc)) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CaptureError("local signing key must be a regular file")
        if os.name == "posix" and info.st_mode & 0o077:
            raise CaptureError("local signing key permissions must be owner-only (0600 or stricter)")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            key = stream.read(4097)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(key) < 32 or len(key) > 4096:
        raise CaptureError("local signing key must contain between 32 and 4096 bytes")
    return key


def build_evidence_manifest(
    captures: List[Path], reports: List[Dict[str, object]], signing_key: Optional[bytes] = None
) -> Dict[str, object]:
    if len(captures) != len(reports):
        raise CaptureError("evidence manifest inputs do not match analyzed reports")
    if len(reports) > MAX_INPUT_CAPTURES:
        raise CaptureError("evidence manifest exceeds the 100-capture limit")
    entries = []
    for index, report in enumerate(reports, 1):
        entries.append(
            {
                "capture_index": index,
                "sha256": report["capture"]["sha256"],
                "size_bytes": report["capture"]["size_bytes"],
                "format": report["capture"]["format"],
                "packet_count": report["capture"]["packets"],
            }
        )
    manifest = {
        "manifest_version": 1,
        "tool": {"name": "ucsniff-report", "version": TOOL_VERSION},
        "captures": entries,
    }
    if signing_key is not None:
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
        key_id = hmac.new(signing_key, b"ucsniff-manifest-key-id", hashlib.sha256).hexdigest()[:16]
        manifest["signature"] = {
            "algorithm": "HMAC-SHA256",
            "key_id": key_id,
            "value": signature,
            "note": "Symmetric local integrity check; not a public-key signature or non-repudiation proof.",
        }
    return manifest


def load_evidence_manifest(path: Path) -> Dict[str, object]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_MANIFEST_SIZE + 1)
    except OSError as exc:
        raise CaptureError("cannot read evidence manifest: {}".format(exc)) from exc
    if len(raw) > MAX_MANIFEST_SIZE:
        raise CaptureError("evidence manifest exceeds the 1 MiB limit")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError("invalid evidence manifest JSON or encoding: {}".format(exc)) from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get("manifest_version") != 1
        or not isinstance(manifest.get("captures"), list)
        or len(manifest["captures"]) > MAX_INPUT_CAPTURES
    ):
        raise CaptureError("unsupported or malformed evidence manifest")
    return manifest


def verify_evidence_manifest(manifest: Dict[str, object], signing_key: bytes) -> bool:
    signature = manifest.get("signature")
    if (
        not isinstance(signature, dict)
        or signature.get("algorithm") != "HMAC-SHA256"
        or signature.get("note")
        != "Symmetric local integrity check; not a public-key signature or non-repudiation proof."
    ):
        return False
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_value = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    expected_key_id = hmac.new(
        signing_key, b"ucsniff-manifest-key-id", hashlib.sha256
    ).hexdigest()[:16]
    return hmac.compare_digest(str(signature.get("value", "")), expected_value) and hmac.compare_digest(
        str(signature.get("key_id", "")), expected_key_id
    )


def verify_manifest_captures(
    manifest: Dict[str, object], captures: List[Path]
) -> bool:
    entries = manifest["captures"]
    if len(entries) != len(captures):
        return False
    for index, (entry, path) in enumerate(zip(entries, captures), 1):
        if not isinstance(entry, dict) or entry.get("capture_index") != index:
            return False
        fd = -1
        digest = hashlib.sha256()
        try:
            fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return False
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
        except OSError as exc:
            raise CaptureError("cannot verify capture file: {}".format(exc)) from exc
        finally:
            if fd >= 0:
                os.close(fd)
        if (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or entry.get("size_bytes") != after.st_size
            or entry.get("sha256") != digest.hexdigest()
        ):
            return False
    return True


def _ensure_distinct_paths(
    captures: List[Path],
    report_output: Optional[Path],
    manifest_output: Optional[Path],
    protected_inputs: Optional[List[Path]] = None,
) -> None:
    outputs = [path for path in (report_output, manifest_output) if path is not None]
    protected = captures + (protected_inputs or [])
    try:
        resolved_inputs = {path.resolve(strict=False) for path in protected}
        resolved_outputs = [path.resolve(strict=False) for path in outputs]
    except (OSError, RuntimeError) as exc:
        raise CaptureError("cannot resolve an input or output path: {}".format(exc)) from exc
    if any(path in resolved_inputs for path in resolved_outputs):
        raise CaptureError("refusing to overwrite an input or configuration file")
    for capture in protected:
        for output in outputs:
            try:
                if os.path.samefile(capture, output):
                    raise CaptureError("refusing to overwrite an input or configuration file")
            except OSError:
                pass
    if len(set(resolved_outputs)) != len(resolved_outputs):
        raise CaptureError("report and manifest output paths must be different")
    if len(outputs) == 2:
        try:
            if os.path.samefile(outputs[0], outputs[1]):
                raise CaptureError("report and manifest output paths must be different")
        except OSError:
            pass


def _write_output(
    text: str, destination: Optional[Path], exclusive: bool = False
) -> None:
    if destination is None:
        print(text)
        return
    try:
        flags = os.O_WRONLY | os.O_CREAT
        flags |= os.O_EXCL if exclusive else os.O_TRUNC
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


def write_case_workspace(
    directory: Path, report: Dict[str, object], manifest: Dict[str, object]
) -> None:
    try:
        if directory.exists() or directory.is_symlink():
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise CaptureError("case workspace must be a real directory, not a symlink")
        else:
            directory.mkdir(mode=0o700)
            info = directory.lstat()
        if os.name == "posix" and info.st_mode & 0o077:
            raise CaptureError("case workspace permissions must be owner-only (0700 or stricter)")
        if not directory.parent.is_dir():
            raise CaptureError("case workspace parent directory does not exist")
    except OSError as exc:
        raise CaptureError("cannot prepare case workspace: {}".format(exc)) from exc
    _write_output(
        json.dumps(report, indent=2, sort_keys=True),
        directory / "report.json",
        exclusive=True,
    )
    _write_output(
        json.dumps(manifest, indent=2, sort_keys=True),
        directory / "evidence.json",
        exclusive=True,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Summarize SIP/SDP and transport metadata from one or more PCAP/PCAPNG "
            "files. Analysis is offline; media is never decoded or exported."
        )
    )
    parser.add_argument("capture", type=Path, nargs="*", help="input PCAP or PCAPNG file(s)")
    parser.add_argument(
        "--format",
        choices=("text", "json", "csv", "html"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", type=Path, help="write report to a private file (mode 0600)"
    )
    parser.add_argument("--include-hash", action="store_true", help="include each input file's SHA-256")
    parser.add_argument("--compare", action="store_true", help="compare every capture with the first input")
    parser.add_argument("--manifest-output", type=Path, help="write a redacted evidence manifest with capture hashes")
    parser.add_argument("--signing-key", type=Path, help="owner-only local HMAC key for the evidence manifest")
    parser.add_argument("--verify-manifest", type=Path, help="verify a local HMAC evidence manifest and optional listed captures")
    parser.add_argument("--case-dir", type=Path, help="create an owner-only local case workspace with report and evidence files")
    parser.add_argument("--annotations", type=Path, help="read up to 500 user-authored JSON case bookmarks/notes")
    parser.add_argument("--redaction-profile", choices=("pseudonymous", "strict"), default="pseudonymous", help="control whether ephemeral endpoint/session pseudonyms are included")
    parser.add_argument("--policy", type=Path, help="apply a local JSON policy file")
    parser.add_argument(
        "--fail-on-policy",
        action="store_true",
        help="return status 3 when any policy check fails (requires --policy)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="ucsniff-report {}".format(TOOL_VERSION),
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.verify_manifest is not None:
        if args.signing_key is None:
            parser.error("--verify-manifest requires --signing-key")
        if (
            args.output is not None
            or args.manifest_output is not None
            or args.case_dir is not None
            or args.annotations is not None
            or args.policy is not None
            or args.fail_on_policy
            or args.compare
            or args.include_hash
            or args.format != "text"
            or args.redaction_profile != "pseudonymous"
        ):
            parser.error("--verify-manifest cannot be combined with report-generation options")
        if len(args.capture) > MAX_INPUT_CAPTURES:
            parser.error("at most 100 capture files can be verified at once")
        try:
            key = load_local_signing_key(args.signing_key)
            manifest = load_evidence_manifest(args.verify_manifest)
            if not verify_evidence_manifest(manifest, key):
                print("ucsniff-report: evidence manifest HMAC is invalid", file=sys.stderr)
                return 4
            if args.capture and not verify_manifest_captures(manifest, args.capture):
                print("ucsniff-report: capture hash/size verification failed", file=sys.stderr)
                return 4
            if args.capture:
                print("Evidence manifest HMAC and {} capture hash(es) verified.".format(len(args.capture)))
            else:
                print("Evidence manifest HMAC verified; no capture files were checked.")
            return 0
        except CaptureError as exc:
            print("ucsniff-report: {}".format(exc), file=sys.stderr)
            return 2
    if not args.capture:
        parser.error("provide at least one capture file or use --verify-manifest")
    if len(args.capture) > MAX_INPUT_CAPTURES:
        parser.error("at most 100 capture files can be analyzed at once")
    if args.fail_on_policy and args.policy is None:
        parser.error("--fail-on-policy requires --policy")
    if args.signing_key is not None and args.manifest_output is None and args.case_dir is None:
        parser.error("--signing-key requires --manifest-output or --case-dir")
    if args.case_dir is not None and (args.output is not None or args.manifest_output is not None):
        parser.error("--case-dir cannot be combined with --output or --manifest-output")
    if args.compare and len(args.capture) < 2:
        parser.error("--compare requires at least two capture files")
    try:
        protected_inputs = [
            path for path in (args.policy, args.annotations, args.signing_key) if path is not None
        ]
        _ensure_distinct_paths(
            args.capture, args.output, args.manifest_output, protected_inputs
        )
        policy = load_policy(args.policy) if args.policy is not None else None
        signing_key = (
            load_local_signing_key(args.signing_key)
            if args.signing_key is not None
            else None
        )
        include_hash = (
            args.include_hash
            or args.manifest_output is not None
            or args.case_dir is not None
        )
        reports = []
        for capture_path in args.capture:
            item = analyze_capture(capture_path, include_hash=include_hash)
            if policy is not None:
                item = apply_policy(item, policy)
            reports.append(item)
        if len(reports) == 1:
            report = reports[0]
        else:
            aggregate = {
                "packet_count_sum": sum(item["capture"]["packets"] for item in reports),
                "readable_sip_messages_sum": sum(
                    item["sip"]["readable_messages"] for item in reports
                ),
                "call_dialog_count_sum_not_deduplicated": sum(
                    item["sip"]["dialogs"]["unique_dialogs"] for item in reports
                ),
                "rtp_candidate_packets_sum": sum(
                    item["rtp"]["candidate_packets"] for item in reports
                ),
                "stun_message_count_sum": sum(
                    item["webrtc"]["stun_messages"] for item in reports
                ),
                "deduplication_available": False,
            }
            report = {
                "tool": {"name": "ucsniff-report", "version": TOOL_VERSION},
                "batch": {
                    "capture_count": len(reports),
                    "aggregate": aggregate,
                    "quality_trends": build_quality_trends(reports),
                },
                "captures": [
                    {"index": index, "report": item}
                    for index, item in enumerate(reports, 1)
                ],
            }
            if args.compare:
                report["comparison"] = compare_reports(reports)
        if args.annotations is not None:
            annotations = load_annotations(args.annotations, len(reports))
            report = apply_annotations(report, annotations)
        report = apply_redaction_profile(report, args.redaction_profile)
        if args.format == "json":
            output = json.dumps(report, indent=2, sort_keys=True)
        elif args.format == "csv":
            output = render_csv(report)
        elif args.format == "html":
            output = render_html(report)
        else:
            output = render_text(report)
        _write_output(output, args.output)
        manifest = None
        if args.manifest_output is not None or args.case_dir is not None:
            manifest = build_evidence_manifest(args.capture, reports, signing_key)
        if args.manifest_output is not None:
            _write_output(json.dumps(manifest, indent=2, sort_keys=True), args.manifest_output)
        if args.case_dir is not None:
            write_case_workspace(args.case_dir, report, manifest)
        if args.fail_on_policy and not all(item["policy"]["passed"] for item in reports):
            return 3
    except CaptureError as exc:
        print("ucsniff-report: {}".format(exc), file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
