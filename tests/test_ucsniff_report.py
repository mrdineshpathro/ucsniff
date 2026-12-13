import contextlib
import hashlib
import hmac
import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.ucsniff_report import (
    MAX_ENDPOINTS_PER_DIALOG,
    Analyzer,
    CaptureError,
    analyze_capture,
    main,
)


SDP = (
    b"v=0\r\n"
    b"o=- 1 1 IN IP4 192.0.2.10\r\n"
    b"s=UCSniff test\r\n"
    b"c=IN IP4 192.0.2.10\r\n"
    b"t=0 0\r\n"
    b"m=audio 4000 RTP/AVP 0\r\n"
    b"m=video 4002 UDP/TLS/RTP/SAVPF 96\r\n"
    b"a=ice-ufrag:private-ufrag\r\n"
    b"a=ice-pwd:private-password\r\n"
    b"a=candidate:1 1 UDP 123 192.0.2.99 5004 typ relay\r\n"
    b"a=fingerprint:sha-256 aa:bb\r\n"
)
SIP_INVITE = (
    b"INVITE sip:private@example.invalid SIP/2.0\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"Content-Type: application/sdp\r\n"
    b"Content-Length: " + str(len(SDP)).encode("ascii") + b"\r\n\r\n" + SDP
)
SIP_BYE = (
    b"BYE sip:private@example.invalid SIP/2.0\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"CSeq: 2 BYE\r\n"
    b"Content-Length: 0\r\n\r\n"
)
SIP_OK = (
    b"SIP/2.0 200 OK\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"Content-Length: 0\r\n\r\n"
)
SIP_OK_WRONG_CSEQ = (
    b"SIP/2.0 200 OK\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"CSeq: 2 INVITE\r\n"
    b"Content-Length: 0\r\n\r\n"
)
SIP_401 = (
    b"SIP/2.0 401 Unauthorized\r\n"
    b"Call-ID: PRIVATE-CALL-ID\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"WWW-Authenticate: Digest realm=\"Private Realm\", nonce=\"SECRET-NONCE\"\r\n"
    b"Content-Length: 0\r\n\r\n"
)
STUN_BINDING = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, b"X" * 12)
DTLS_CLIENT_HELLO = (
    b"\x16\xfe\xfd"
    + b"\x00\x00"
    + b"\x00" * 6
    + struct.pack("!H", 14)
    + b"\x01"
    + b"\x00" * 13
)
RTP_PACKET = b"\x80\x00" + struct.pack("!HII", 1, 160, 0x12345678)


def make_udp_frame(payload, source_port=5060, destination_port=5060, dscp=0, vlan_pcp=None):
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0) + payload
    ip_length = 20 + len(udp)
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        (dscp & 0x3F) << 2,
        ip_length,
        1,
        0,
        64,
        17,
        0,
        b"\xc0\x00\x02\x01",
        b"\xc0\x00\x02\x02",
    )
    if vlan_pcp is None:
        ethernet = b"\x00" * 12 + struct.pack("!H", 0x0800)
    else:
        tci = (vlan_pcp & 0x7) << 13
        ethernet = b"\x00" * 12 + struct.pack("!HHH", 0x8100, tci, 0x0800)
    return ethernet + ipv4 + udp


def make_rtp_packet(sequence, timestamp, ssrc=0x12345678, payload_type=0):
    return b"\x80" + bytes((payload_type & 0x7F,)) + struct.pack(
        "!HII", sequence, timestamp, ssrc
    )


def make_rtcp_receiver_report(fraction_lost=128, cumulative_lost=3, jitter=160):
    report_block = (
        struct.pack("!I", 0x55667788)
        + bytes((fraction_lost,))
        + int(cumulative_lost).to_bytes(3, "big", signed=False)
        + struct.pack("!IIII", 100, jitter, 0, 0)
    )
    return struct.pack("!BBHI", 0x81, 201, 7, 0x11223344) + report_block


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


def pcapng_multi_interface_bytes(frames):
    endian = "<"
    section_header = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack(endian + "I", 28)
        + struct.pack(endian + "IHHqI", 0x1A2B3C4D, 1, 0, -1, 28)
    )
    interfaces = b"".join(
        pcapng_block(1, struct.pack(endian + "HHI", 1, 0, 65535), endian)
        for _ in range(2)
    )
    packets = []
    base_timestamp = 1_700_000_000_000_000
    for index, (interface_id, frame) in enumerate(frames):
        timestamp = base_timestamp + index * 1_000_000
        padded = frame + b"\x00" * ((-len(frame)) % 4)
        packets.append(
            pcapng_block(
                6,
                struct.pack(
                    endian + "IIIII",
                    interface_id,
                    timestamp >> 32,
                    timestamp & 0xFFFFFFFF,
                    len(frame),
                    len(frame),
                )
                + padded,
                endian,
            )
        )
    return section_header + interfaces + b"".join(packets)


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
        frames = [
            make_udp_frame(SIP_INVITE),
            make_udp_frame(SIP_BYE),
            make_udp_frame(STUN_BINDING, source_port=3478, destination_port=3478),
            make_udp_frame(DTLS_CLIENT_HELLO, source_port=5005, destination_port=5006),
            make_udp_frame(RTP_PACKET, source_port=5004, destination_port=4000),
        ]
        path = self.write_temp(pcap_bytes(frames))
        report = analyze_capture(path)

        self.assertEqual(report["capture"]["format"], "pcap")
        self.assertEqual(report["capture"]["packets"], 5)
        self.assertEqual(report["sip"]["methods"], {"BYE": 1, "INVITE": 1})
        self.assertEqual(report["sip"]["dialogs"]["unique_dialogs"], 1)
        self.assertEqual(report["sip"]["dialogs"]["bye_dialogs"], 1)
        repeat_report = analyze_capture(path)
        self.assertNotEqual(
            report["sip"]["dialogs"]["session_index"][0]["id"],
            repeat_report["sip"]["dialogs"]["session_index"][0]["id"],
        )
        self.assertNotEqual(
            report["endpoints"]["entries"][0]["id"],
            repeat_report["endpoints"]["entries"][0]["id"],
        )
        self.assertEqual(report["sdp"]["media_types"]["audio"], 1)
        self.assertEqual(report["sdp"]["media_types"]["video"], 1)
        self.assertEqual(report["sdp"]["standard_rtp_profile_sections"], 1)
        self.assertEqual(report["sdp"]["secure_rtp_profile_sections"], 1)
        self.assertEqual(report["sdp"]["codec_counts"], {"PCMU": 1})
        serialized = json.dumps(report)
        self.assertNotIn("PRIVATE-CALL-ID", serialized)
        self.assertNotIn("192.0.2.1", serialized)
        self.assertNotIn("192.0.2.2", serialized)
        self.assertNotIn("private@example.invalid", serialized)
        self.assertNotIn("private-ufrag", serialized)
        self.assertNotIn("private-password", serialized)
        self.assertNotIn("192.0.2.10", serialized)
        self.assertNotIn("192.0.2.99", serialized)
        self.assertEqual(report["webrtc"]["stun_messages"], 1)
        self.assertEqual(report["webrtc"]["stun_methods"], {"binding": 1})
        self.assertEqual(report["webrtc"]["ice_candidate_types"], {"relay": 1})
        self.assertEqual(report["webrtc"]["dtls_record_types"], {"handshake": 1})
        self.assertEqual(report["webrtc"]["dtls_handshake_types"], {"1": 1})
        self.assertEqual(report["rtp"]["candidate_packets"], 1)
        self.assertEqual(report["rtp"]["payload_types"], {"0": 1})
        self.assertTrue(
            any(
                finding["id"] == "standard-rtp-profile"
                for finding in report["findings"]
            )
        )

    def test_multi_interface_pcapng_and_capture_health(self):
        first = make_udp_frame(SIP_INVITE)
        second = make_udp_frame(SIP_BYE)
        path = self.write_temp(
            pcapng_multi_interface_bytes([(0, first), (1, second)])
        )
        report = analyze_capture(path)
        self.assertEqual(report["capture"]["interfaces_observed"], 2)
        self.assertEqual(report["capture"]["interface_packet_counts"], {"0": 1, "1": 1})
        self.assertEqual(report["capture"]["health"]["timestamp_regressions"], 0)

    def test_rtp_flow_tracking_limit_is_bounded_and_reported(self):
        analyzer = Analyzer()
        with patch("tools.ucsniff_report.MAX_TRACKED_RTP_FLOWS", 1):
            analyzer._inspect_rtp_candidate(
                RTP_PACKET,
                1.0,
                "ipv4",
                b"\xc0\x00\x02\x01",
                4000,
                b"\xc0\x00\x02\x02",
                5000,
            )
            analyzer._inspect_rtp_candidate(
                RTP_PACKET,
                2.0,
                "ipv4",
                b"\xc0\x00\x02\x01",
                4001,
                b"\xc0\x00\x02\x02",
                5001,
            )
            report = analyzer.as_dict("pcap")
        self.assertEqual(report["rtp"]["candidate_flows_tracked"], 1)
        self.assertTrue(report["rtp"]["flow_tracking_limit_reached"])
        self.assertTrue(report["rtp"]["tracking_limit_reached"])

    def test_rtp_sequence_jitter_and_rtcp_summaries_are_qualified(self):
        frames = [
            make_udp_frame(make_rtp_packet(100, 0), 5004, 4000),
            make_udp_frame(make_rtp_packet(102, 8000), 5004, 4000),
            make_udp_frame(make_rtp_packet(101, 16000), 5004, 4000),
            make_udp_frame(make_rtp_packet(101, 24000), 5004, 4000),
            make_udp_frame(make_rtcp_receiver_report(), 5005, 5006),
        ]
        report = analyze_capture(self.write_temp(pcap_bytes(frames)))
        self.assertEqual(report["rtp"]["candidate_packets"], 4)
        self.assertEqual(report["rtp"]["sequence_gaps_estimated"], 1)
        self.assertEqual(report["rtp"]["reordered_packets_estimated"], 1)
        self.assertEqual(report["rtp"]["duplicate_packets_estimated"], 1)
        self.assertEqual(report["rtp"]["jitter_rfc3550_static_clock_only"]["streams_with_estimate"], 1)
        self.assertEqual(report["rtcp"]["packets"], 1)
        self.assertEqual(report["rtcp"]["report_blocks"], 1)
        self.assertEqual(report["rtcp"]["average_fraction_lost_percent"], 50.196)
        self.assertNotIn("11223344", json.dumps(report))
        self.assertNotIn("55667788", json.dumps(report))

    def test_sip_setup_estimate_requires_matching_invite_cseq(self):
        frames = [
            make_udp_frame(SIP_INVITE),
            make_udp_frame(SIP_OK_WRONG_CSEQ),
            make_udp_frame(SIP_OK),
        ]
        report = analyze_capture(self.write_temp(pcap_bytes(frames)))
        dialog = report["sip"]["dialogs"]
        session = dialog["session_index"][0]
        self.assertEqual(session["invite_to_success_seconds"], 2.0)
        self.assertEqual(dialog["dialogs_with_success_response"], 1)

    def test_sip_setup_ignores_success_timestamps_before_matching_invite(self):
        analyzer = Analyzer()
        analyzer._record_dialog(
            b"TIMED-CALL", "method", "INVITE", 10.0, None, None, 1, "INVITE"
        )
        analyzer._record_dialog(
            b"TIMED-CALL", "response", "200", 9.0, None, None, 1, "INVITE"
        )
        analyzer._record_dialog(
            b"TIMED-CALL", "response", "200", 11.0, None, None, 1, "INVITE"
        )
        dialogs = analyzer.as_dict("pcap")["sip"]["dialogs"]
        self.assertEqual(dialogs["invite_to_success_samples"], 1)
        self.assertEqual(
            dialogs["session_index"][0]["invite_to_success_seconds"], 1.0
        )

    def test_sip_session_index_auth_redaction_and_failure_summary(self):
        frames = [
            make_udp_frame(SIP_INVITE),
            make_udp_frame(SIP_401),
            make_udp_frame(SIP_401),
            make_udp_frame(SIP_OK),
            make_udp_frame(SIP_BYE),
        ]
        report = analyze_capture(self.write_temp(pcap_bytes(frames)))
        self.assertEqual(report["sip"]["authentication_challenge_schemes"], {"digest": 2})
        self.assertEqual(report["sip"]["failure_response_codes"], {"401": 2})
        self.assertEqual(report["sip"]["identical_payload_repeats"], 1)
        session = report["sip"]["dialogs"]["session_index"][0]
        self.assertEqual(session["invite_to_success_seconds"], 3.0)
        self.assertEqual(len(session["call_flow"]), 5)
        serialized = json.dumps(report)
        self.assertNotIn("PRIVATE-CALL-ID", serialized)
        self.assertNotIn("Private Realm", serialized)
        self.assertNotIn("SECRET-NONCE", serialized)

    def test_codec_names_are_allowlisted_with_unknowns_grouped(self):
        analyzer = Analyzer()
        for codec in ("DVI4", "LPC", "Private-Custom-Codec"):
            analyzer._count_codec(codec)
        report = analyzer.as_dict("pcap")
        self.assertEqual(
            report["sdp"]["codec_counts"], {"DVI4": 1, "LPC": 1, "OTHER": 1}
        )
        self.assertEqual(
            report["sdp"]["possible_legacy_codec_counts"], {"DVI4": 1, "LPC": 1}
        )

    def test_per_dialog_endpoint_tracking_is_bounded(self):
        analyzer = Analyzer()
        for index in range(MAX_ENDPOINTS_PER_DIALOG + 5):
            analyzer._record_dialog(
                b"ONE-CALL",
                "method",
                "OPTIONS",
                None,
                "endpoint-{}".format(index),
                None,
                index,
                "OPTIONS",
            )
        session = analyzer.as_dict("pcap")["sip"]["dialogs"]["session_index"][0]
        self.assertEqual(len(session["pseudonymous_endpoints"]), MAX_ENDPOINTS_PER_DIALOG)
        self.assertTrue(session["pseudonymous_endpoints_truncated"])

    def test_qos_policy_and_capture_comparison(self):
        default_capture = self.write_temp(
            pcap_bytes([make_udp_frame(SIP_INVITE, dscp=46, vlan_pcp=5)])
        )
        other_capture = self.write_temp(
            pcap_bytes([make_udp_frame(SIP_INVITE), make_udp_frame(SIP_BYE)])
        )
        report = analyze_capture(default_capture)
        self.assertEqual(report["qos"]["dscp_values"], {"46": 1})
        self.assertEqual(report["qos"]["vlan_pcp_values"], {"5": 1})
        policy = self.write_temp(
            json.dumps(
                {"allowed_dscp_values": [46], "max_calls_per_capture": 1}
            ).encode("utf-8")
        )
        policy_output = io.StringIO()
        with contextlib.redirect_stdout(policy_output):
            result = main(
                [
                    str(default_capture),
                    "--policy",
                    str(policy),
                    "--fail-on-policy",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(result, 0)
        self.assertTrue(json.loads(policy_output.getvalue())["policy"]["passed"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(
                [
                    str(default_capture),
                    str(other_capture),
                    "--compare",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(result, 0)
        comparison = json.loads(output.getvalue())["comparison"]["comparisons"][0]
        self.assertEqual(comparison["metrics"]["packets"]["delta"], 1)

    def test_local_hmac_evidence_manifest(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        key = bytes(range(32))
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "local.key"
            key_path.write_bytes(key)
            key_path.chmod(0o600)
            manifest_path = Path(directory) / "manifest.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main(
                    [
                        str(capture),
                        "--manifest-output",
                        str(manifest_path),
                        "--signing-key",
                        str(key_path),
                    ]
                )
            self.assertEqual(result, 0)
            manifest = json.loads(manifest_path.read_text())
            signature = manifest.pop("signature")
            canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(
                signature["value"], hmac.new(key, canonical, hashlib.sha256).hexdigest()
            )
            self.assertEqual(manifest["captures"][0]["sha256"], hashlib.sha256(capture.read_bytes()).hexdigest())
            self.assertNotIn(str(capture), json.dumps(manifest))
            verify_output = io.StringIO()
            with contextlib.redirect_stdout(verify_output):
                result = main(
                    [
                        "--verify-manifest",
                        str(manifest_path),
                        "--signing-key",
                        str(key_path),
                        str(capture),
                    ]
                )
            self.assertEqual(result, 0)
            self.assertIn("capture hash(es) verified", verify_output.getvalue())
            original_capture = capture.read_bytes()
            capture.write_bytes(original_capture + b"tampered")
            verify_error = io.StringIO()
            with contextlib.redirect_stderr(verify_error):
                result = main(
                    [
                        "--verify-manifest",
                        str(manifest_path),
                        "--signing-key",
                        str(key_path),
                        str(capture),
                    ]
                )
            self.assertEqual(result, 4)
            capture.write_bytes(original_capture)
            if os.name == "posix":
                self.assertEqual(manifest_path.stat().st_mode & 0o777, 0o600)

    def test_strict_redaction_annotations_and_private_case_workspace(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        annotations = self.write_temp(
            json.dumps(
                [
                    {
                        "capture_index": 1,
                        "time_offset_seconds": 0.0,
                        "label": "review",
                        "note": "Check this moment <script>alert(1)</script>",
                    }
                ]
            ).encode("utf-8")
        )
        with tempfile.TemporaryDirectory() as parent:
            case_dir = Path(parent) / "private-case"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = main(
                    [
                        str(capture),
                        "--case-dir",
                        str(case_dir),
                        "--annotations",
                        str(annotations),
                        "--redaction-profile",
                        "strict",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(result, 0)
            report = json.loads((case_dir / "report.json").read_text())
            self.assertEqual(report["redaction_profile"], "strict")
            self.assertEqual(report["annotations"][0]["label"], "review")
            self.assertNotIn("PRIVATE-CALL-ID", json.dumps(report))
            self.assertNotIn("endpoint-", json.dumps(report))
            self.assertNotIn("call-", json.dumps(report))
            self.assertTrue((case_dir / "evidence.json").exists())
            if os.name == "posix":
                self.assertEqual(case_dir.stat().st_mode & 0o777, 0o700)
                self.assertEqual((case_dir / "report.json").stat().st_mode & 0o777, 0o600)

    def test_user_annotations_are_safe_in_html_and_spreadsheet_csv(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        annotations = self.write_temp(
            json.dumps(
                [
                    {
                        "capture_index": 1,
                        "time_offset_seconds": 0,
                        "label": "external",
                        "note": "=HYPERLINK(\"https://example.invalid\",\"click\") <script>",
                    }
                ]
            ).encode("utf-8")
        )
        csv_output = io.StringIO()
        with contextlib.redirect_stdout(csv_output):
            result = main(
                [str(capture), "--annotations", str(annotations), "--format", "csv"]
            )
        self.assertEqual(result, 0)
        self.assertIn("'=HYPERLINK", csv_output.getvalue())

        html_output = io.StringIO()
        with contextlib.redirect_stdout(html_output):
            result = main(
                [str(capture), "--annotations", str(annotations), "--format", "html"]
            )
        self.assertEqual(result, 0)
        self.assertIn("&lt;script&gt;", html_output.getvalue())
        self.assertNotIn("<script>", html_output.getvalue())

    def test_report_output_cannot_overwrite_input_capture(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        original = capture.read_bytes()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = main([str(capture), "--output", str(capture)])
        self.assertEqual(result, 2)
        self.assertEqual(capture.read_bytes(), original)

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

    def test_snaplen_truncation_is_reported_as_capture_health(self):
        data = bytearray(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        original_length = struct.unpack_from("<I", data, 36)[0]
        struct.pack_into("<I", data, 36, original_length + 100)
        report = analyze_capture(self.write_temp(bytes(data)))
        self.assertEqual(report["capture"]["health"]["records_truncated_by_capture"], 1)
        self.assertEqual(report["protocols"]["malformed_or_truncated_packets"], 1)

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

    def test_hash_batch_csv_and_html_outputs(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        expected_hash = hashlib.sha256(capture.read_bytes()).hexdigest()
        report = analyze_capture(capture, include_hash=True)
        self.assertEqual(report["capture"]["sha256"], expected_hash)

        batch_stdout = io.StringIO()
        with contextlib.redirect_stdout(batch_stdout):
            result = main([str(capture), str(capture), "--format", "json"])
        self.assertEqual(result, 0)
        batch = json.loads(batch_stdout.getvalue())
        self.assertEqual(batch["batch"]["capture_count"], 2)
        self.assertEqual(len(batch["captures"]), 2)

        csv_stdout = io.StringIO()
        with contextlib.redirect_stdout(csv_stdout):
            result = main([str(capture), "--format", "csv"])
        self.assertEqual(result, 0)
        self.assertIn("capture.packets", csv_stdout.getvalue())

        html_stdout = io.StringIO()
        with contextlib.redirect_stdout(html_stdout):
            result = main([str(capture), "--format", "html"])
        self.assertEqual(result, 0)
        self.assertIn("<!doctype html>", html_stdout.getvalue())
        self.assertIn("</table>", html_stdout.getvalue())
        self.assertNotIn("PRIVATE-CALL-ID", html_stdout.getvalue())

    def test_policy_failure_returns_three_when_requested(self):
        capture = self.write_temp(pcap_bytes([make_udp_frame(SIP_INVITE)]))
        policy = self.write_temp(
            json.dumps({"max_standard_rtp_profile_sections": 0}).encode("utf-8")
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(
                [
                    str(capture),
                    "--policy",
                    str(policy),
                    "--fail-on-policy",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(result, 3)
        self.assertFalse(json.loads(output.getvalue())["policy"]["passed"])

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
