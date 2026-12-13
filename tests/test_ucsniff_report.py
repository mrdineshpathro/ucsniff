import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

from tools.ucsniff_report import CaptureError, analyze_capture, main


SDP = (
    b"v=0\r\n"
    b"o=- 1 1 IN IP4 192.0.2.10\r\n"
    b"s=UCSniff test\r\n"
    b"c=IN IP4 192.0.2.10\r\n"
    b"t=0 0\r\n"
    b"m=audio 4000 RTP/AVP 0\r\n"
    b"m=video 4002 UDP/TLS/RTP/SAVPF 96\r\n"
)
SIP_INVITE = (
    b"INVITE sip:private@example.invalid SIP/2.0\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"Content-Type: application/sdp\r\n"
    b"Content-Length: " + str(len(SDP)).encode("ascii") + b"\r\n\r\n" + SDP
)


def make_udp_frame(payload, source_port=5060, destination_port=5060):
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0) + payload
    ip_length = 20 + len(udp)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_length,
        1,
        0,
        64,
        17,
        0,
        b"\xc0\x00\x02\x01",
        b"\xc0\x00\x02\x02",
    )
    ethernet = b"\x00" * 12 + struct.pack("!H", 0x0800)
    return ethernet + ipv4 + udp


def pcap_bytes(frames, endian="<", nanoseconds=False):
    if endian == "<":
        magic = b"\x4d\x3c\xb2\xa1" if nanoseconds else b"\xd4\xc3\xb2\xa1"
    else:
        magic = b"\xa1\xb2\x3c\x4d" if nanoseconds else b"\xa1\xb2\xc3\xd4"
    header = struct.pack(endian + "HHiiII", 2, 4, 0, 0, 65535, 1)
    records = []
    denominator = 1_000_000_000 if nanoseconds else 1_000_000
    for index, frame in enumerate(frames):
        seconds = 1_700_000_000 + index
        fraction = denominator // 2
        records.append(
            struct.pack(endian + "IIII", seconds, fraction, len(frame), len(frame)) + frame
        )
    return magic + header + b"".join(records)


def pcapng_block(block_type, body, endian="<"):
    total_length = 12 + len(body)
    if total_length % 4:
        raise ValueError("test block body must be 32-bit aligned")
    return (
        struct.pack(endian + "II", block_type, total_length)
        + body
        + struct.pack(endian + "I", total_length)
    )


def pcapng_bytes(frame, endian="<"):
    section_header = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack(endian + "I", 28)
        + struct.pack(endian + "IHHqI", 0x1A2B3C4D, 1, 0, -1, 28)
    )
    interface = pcapng_block(1, struct.pack(endian + "HHI", 1, 0, 65535), endian)
    padded = frame + b"\x00" * ((-len(frame)) % 4)
    timestamp = 1_700_000_000_000_000
    enhanced_packet = pcapng_block(
        6,
        struct.pack(
            endian + "IIIII",
            0,
            timestamp >> 32,
            timestamp & 0xFFFFFFFF,
            len(frame),
            len(frame),
        )
        + padded,
        endian,
    )
    return section_header + interface + enhanced_packet


class UcsniffReportTests(unittest.TestCase):
    def write_temp(self, data):
        temp = tempfile.NamedTemporaryFile(delete=False)
        try:
            temp.write(data)
            temp.close()
            self.addCleanup(lambda: Path(temp.name).unlink(missing_ok=True))
            return Path(temp.name)
        except Exception:
            temp.close()
            raise

    def test_classic_pcap_reports_sip_sdp_without_identity_or_payload(self):
        path = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        report = analyze_capture(path)

        self.assertEqual(report["capture"]["format"], "pcap")
        self.assertEqual(report["capture"]["packets"], 1)
        self.assertEqual(report["sip"]["methods"], {"INVITE": 1})
        self.assertEqual(report["sdp"]["media_types"]["audio"], 1)
        self.assertEqual(report["sdp"]["media_types"]["video"], 1)
        self.assertEqual(report["sdp"]["standard_rtp_profile_sections"], 1)
        self.assertEqual(report["sdp"]["secure_rtp_profile_sections"], 1)
        serialized = json.dumps(report)
        self.assertNotIn("PRIVATE-CALL-ID", serialized)
        self.assertNotIn("private@example.invalid", serialized)
        self.assertNotIn("192.0.2.10", serialized)
        self.assertTrue(
            any(
                finding["id"] == "standard-rtp-profile"
                for finding in report["findings"]
            )
        )

    def test_big_endian_nanosecond_pcap(self):
        path = self.write_temp(
            pcap_bytes([make_udp_frame(SIP_INVITE)], endian=">", nanoseconds=True)
        )
        report = analyze_capture(path)
        self.assertEqual(report["capture"]["packets"], 1)
        self.assertEqual(report["sip"]["readable_messages"], 1)

    def test_pcapng_enhanced_packet_block(self):
        path = self.write_temp(pcapng_bytes(make_udp_frame(SIP_INVITE)))
        report = analyze_capture(path)
        self.assertEqual(report["capture"]["format"], "pcapng")
        self.assertEqual(report["capture"]["packets"], 1)
        self.assertEqual(report["sip"]["methods"], {"INVITE": 1})

    def test_big_endian_pcapng(self):
        path = self.write_temp(pcapng_bytes(make_udp_frame(SIP_INVITE), endian=">"))
        report = analyze_capture(path)
        self.assertEqual(report["capture"]["format"], "pcapng")
        self.assertEqual(report["sip"]["readable_messages"], 1)

    def test_truncated_pcap_fails_cleanly(self):
        path = self.write_temp(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)
        with self.assertRaisesRegex(CaptureError, "truncated PCAP global header"):
            analyze_capture(path)

    def test_report_output_is_private(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            result = main([str(capture), "--format", "json", "--output", str(output)])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(output.read_text())["capture"]["packets"], 1)
            if os.name == "posix":
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_output_refuses_symlink_targets(self):
        if not hasattr(os, "O_NOFOLLOW"):
            self.skipTest("platform does not support O_NOFOLLOW")
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "keep.txt"
            target.write_text("do not overwrite")
            output = Path(directory) / "report.json"
            output.symlink_to(target)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                result = main([str(capture), "--format", "json", "--output", str(output)])
            self.assertEqual(result, 2)
            self.assertEqual(target.read_text(), "do not overwrite")

    def test_cli_text_mode_is_readable(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main([str(capture)])
        self.assertEqual(result, 0)
        self.assertIn("UCSniff Offline Exposure Report", stdout.getvalue())
        self.assertIn("standard-rtp-profile", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
