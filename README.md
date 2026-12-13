# 🛡️ UCSniff

**VoIP / Unified Communications (UC) traffic assessment and analysis**

[![Offline report tests](https://github.com/mrdineshpathro/ucsniff/actions/workflows/offline-report-tests.yml/badge.svg)](https://github.com/mrdineshpathro/ucsniff/actions/workflows/offline-report-tests.yml)

UCSniff is a legacy C/C++ VoIP and UC assessment project. This repository update adds a small, offline report helper and a clearer path for modernizing the older application. It does **not** mean that the legacy live-capture application, GUI, or its historical dependencies have been brought up to date or validated on current systems.

> ⚠️ **Status:** The original application dates from the UCSniff 3.20 era (2012). Its old installation guides target obsolete platforms. The new Python report helper is separately testable and requires Python 3.11 or newer.

## ✨ What’s new

### 📄 `ucsniff-report` — offline SIP/SDP exposure summary

The new helper reads **classic PCAP and PCAPNG** files and produces a privacy-conscious summary. It can report:

- 📦 Packet totals and IPv4/IPv6, UDP, and TCP counts
- ☎️ Readable SIP request methods and response codes
- 🎛️ SDP audio/video media sections
- 🔐 Standard RTP (`RTP/AVP`, `RTP/AVPF`) versus secure RTP profile advertisements
- 🧾 Human-readable or JSON findings

It is **offline and read-only**: it does not send packets, decode or save media, or include packet payloads, addresses, phone numbers, or Call-IDs in reports. Reports written with `--output` are created with restrictive `0600` permissions on supported systems.

### 🚀 Quick start

No package installation is needed; the helper uses the Python standard library:

```bash
python3 tools/ucsniff_report.py capture.pcap
python3 tools/ucsniff_report.py --format json --output report.json capture.pcapng
```

See all options with:

```bash
python3 tools/ucsniff_report.py --help
```

## 🧪 Tests

Run the offline helper’s test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

GitHub Actions runs this suite against multiple Python versions. The workflow tests the **report helper only**; it does not currently build or validate the legacy C/C++ application.

## 🧭 Current capabilities and limits

The original UCSniff application historically included SIP/SCCP monitoring, VoIP/IP-video capture and reconstruction, codec support, and network-assessment functions. Some legacy components can alter network traffic, including ARP/VLAN-related and TFTP-related operations. Their presence is not a recommendation to use them, and they are not expanded by the new report helper.

The new helper has important limits:

- It analyzes readable SIP/SDP found in individual captured packets; it does not reassemble TCP streams.
- A secure RTP profile in SDP is an advertisement, not proof that secure media was successfully negotiated.
- Absence of a finding is not proof that traffic is secure or that no VoIP traffic exists.
- It does not decode RTP/RTCP quality metrics, decrypt traffic, or recover media.

## 🗺️ Upgrade roadmap

The following items are **planned**, not features already delivered:

1. 🧱 Establish and test a supported 64-bit Linux build for the legacy application; refresh its build and dependency story.
2. 🧩 Separate capture, protocol parsing, media handling, and UI so the headless core can be tested independently.
3. 📈 Add passive RTP/RTCP quality summaries such as packet loss, jitter, reordering, and codec negotiation.
4. 🌐 Add metadata-only WebRTC visibility for STUN, TURN, and ICE, without attempting to decrypt protected media.
5. 🧪 Grow sanitized regression captures and fuzz coverage for the legacy protocol parsers.
6. 📊 Expand structured, redacted reports and add opt-in integrations for defensive monitoring.
7. 🖥️ Revisit the GUI and other operating systems only after the core and automated tests are stable.

The modernization order is intentional: make the existing code buildable and testable before claiming broader platform or protocol support.

## 🔐 Authorized and privacy-conscious use

Use UCSniff only on networks and captures you own or are explicitly authorized to assess. VoIP captures and recordings can contain sensitive personal and business information; store them securely, minimize retention, and share redacted reports where possible.

The legacy application has active network functions. The new report helper does not: it reads a local capture file and produces a metadata summary. Treat the legacy application as a separate, higher-risk tool and verify its behavior in an isolated, authorized lab before use.

## 📚 Legacy documentation

These files describe the historical application and may contain outdated platform or dependency instructions:

- [`USAGE`](USAGE) — legacy command-line usage
- [`EXAMPLES`](EXAMPLES) — historical examples
- [`LININSTALL`](LININSTALL) — historical Linux build instructions
- [`WININSTALL`](WININSTALL) — Windows support was discontinued for later UCSniff releases
- [`ChangeLog`](ChangeLog) — historical release notes

Do not assume those instructions work on a current operating system without validating them first.

## ⚖️ License notes

Check the bundled `license`, `libltdl/COPYING.LIB`, and individual source-file notices. The repository contains legacy and bundled components with their own licensing history; verify the applicable terms before redistributing a combined build. The new helper is marked **GPL-2.0-or-later** in its source header.

## 🤝 Contributing

Useful next contributions include modern build/CI coverage for the C/C++ core, additional synthetic PCAP/PCAPNG regression cases, and defensive metadata-analysis improvements. Please keep new network behavior passive by default and avoid including real user traffic in tests or examples.
