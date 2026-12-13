# 🛡️ UCSniff

**VoIP / Unified Communications (UC) traffic assessment and analysis**

[![Offline report tests](https://github.com/mrdineshpathro/ucsniff/actions/workflows/offline-report-tests.yml/badge.svg)](https://github.com/mrdineshpathro/ucsniff/actions/workflows/offline-report-tests.yml)

UCSniff is a legacy C/C++ VoIP and UC assessment project. Release **3.22** expands the offline report helper with batch analysis, policy checks, per-run Call-ID grouping, and metadata-only WebRTC indicators. It does **not** mean that the legacy live-capture application, GUI, or its historical dependencies have been brought up to date or validated on current systems.

> ⚠️ **Status:** The original application dates from the UCSniff 3.20 era (2012). Its old installation guides target obsolete platforms. The new Python report helper is separately testable and requires Python 3.11 or newer.

## ✨ What’s new

### 📄 `ucsniff-report` — offline SIP/SDP exposure summary

The helper reads **classic PCAP and PCAPNG** files, including observed PCAPNG interface IDs, and produces a privacy-conscious summary. It can report:

- 📦 Packet totals, capture duration/health indicators, DSCP/VLAN markings, and common SIP, H.323, SCCP, STUN/TURN port hints
- ☎️ Readable SIP methods/responses, repeated-message hints, per-run pseudonymous Call-ID groups, matching-CSeq setup estimates, a bounded session index, and call-flow ladders
- 🎛️ SDP media/profile and codec inventories, ICE candidate-type counts, and authentication challenge-scheme counts without challenge values
- 📈 RTP-shaped UDP sequence-gap, duplicate, reorder, one-direction-flow and limited RFC 3550 jitter estimates; RTCP sender/receiver-report summaries
- 🌐 STUN/TURN method counts and packet-level TLS/DTLS record metadata—without stream reassembly or decryption
- 📑 Text, JSON, CSV, and static HTML output; multi-capture batches/comparisons and per-input SHA-256 evidence manifests
- ✅ Local JSON threshold policies, explanations/remediation, strict or pseudonymous redaction, user-authored bookmarks/notes, and owner-only case directories

It is **offline and read-only**: it does not send packets, decode or save media, and automatically generated fields omit packet payloads, raw addresses, phone numbers, Call-IDs, ICE values, and SSRCs. Codec/authentication labels are limited to recognized categories; unknown values are grouped. Endpoint and call handles use random per-analysis HMAC salts and are not stable across runs. User-authored notes are the exception: they are included verbatim. Reports written with `--output` use restrictive `0600` permissions; local case directories use `0700` where supported.

### 🚀 Quick start

No package installation is needed; the helper uses the Python standard library:

```bash
# One offline capture
python3 tools/ucsniff_report.py capture.pcap

# Compare several inputs in one batch; choose JSON, CSV, or HTML as needed
python3 tools/ucsniff_report.py --compare --format html -o report.html site-a.pcap site-b.pcapng

# Check a local baseline and write a redacted SHA-256 evidence manifest
python3 tools/ucsniff_report.py --policy examples/report-policy.json --fail-on-policy --manifest-output evidence.json --format json -o report.json capture.pcap

# Create an owner-only case folder and remove ephemeral endpoint/session IDs
python3 tools/ucsniff_report.py --case-dir case-001 --redaction-profile strict capture.pcap
```

See all options with:

```bash
python3 tools/ucsniff_report.py --help
```

### 🧾 Evidence and case notes

For a local keyed integrity check, create a protected key on a trusted host and keep it separate from the evidence files:

```bash
python3 -c 'import os,secrets; fd=os.open("local-hmac.key", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600); os.write(fd, secrets.token_bytes(32)); os.close(fd)'
python3 tools/ucsniff_report.py --manifest-output evidence.json --signing-key local-hmac.key capture.pcap
python3 tools/ucsniff_report.py --verify-manifest evidence.json --signing-key local-hmac.key capture.pcap
```

This uses **HMAC-SHA256** (a symmetric integrity check), not a public-key signature. Verification checks the signature and, when capture paths are supplied, each listed file hash and size.

Bookmarks can be supplied as JSON and saved in a private case directory:

```json
[
  {"capture_index": 1, "time_offset_seconds": 12.5,
   "label": "Review", "note": "Check signaling around this point."}
]
```

Pass it with `--annotations notes.json --case-dir case-001`. A case folder is created with owner-only directory/file permissions on supported systems; it is **not encrypted**. Notes are user-authored and included verbatim, so avoid adding unnecessary sensitive information. `--redaction-profile strict` omits pseudonymous endpoint/session handles; the default `pseudonymous` profile keeps ephemeral in-report correlation handles.

## 🧪 Tests

Run the offline helper’s test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

GitHub Actions runs this suite against multiple Python versions. The workflow tests the **report helper only**; it does not currently build or validate the legacy C/C++ application.

## 🧭 Current capabilities and limits

The original UCSniff application historically included SIP/SCCP monitoring, VoIP/IP-video capture and reconstruction, codec support, and network-assessment functions. Some legacy components can alter network traffic, including ARP/VLAN-related and TFTP-related operations. Their presence is not a recommendation to use them, and they are not expanded by the new report helper.

The helper has important limits:

- Key tracking caps are 100 input captures, 10,000 Call-ID groups, 20,000 tracked endpoints, 64 endpoint handles per group, 5,000 RTP streams, 20,000 RTP flows, and 20,000 call-flow events (256 per group). Reports expose limit/truncation indicators when tracking is capped.
- SIP is recognized only when a complete message is visible in one packet. Call-flow grouping uses Call-ID rather than From/To tags, so forked dialogs and full transaction state are not tracked. Setup timing requires a matching INVITE CSeq number/method but is not complete transaction correlation. TCP reassembly, SIP over WebSocket/WSS parsing, TLS session correlation, and encrypted signaling inspection are not implemented.
- RTP stream matching is heuristic. Sequence-gap/duplicate/reorder results are capture estimates; RFC 3550 jitter is emitted only for known static payload clock rates and usable packet timestamps. RTCP summaries expose report-block aggregates, not per-SSRC identities. MOS, capture-drop correction, and offer/answer-to-media correlation are not implemented.
- DTLS/TLS output is record metadata only. STUN/ICE output counts methods and candidate types, not candidate pairs, selected routes, or successful DTLS-SRTP negotiation. Secure SDP profile advertisements do not prove protected media.
- Capture health reports timestamp irregularities and snaplen truncation when present; it cannot read device drop counters. Port hints do not confirm protocol use.
- Local HMAC evidence signatures are symmetric integrity checks, **not** public-key signatures or non-repudiation. Case directories are permission-restricted, not encrypted. User-supplied notes are included verbatim and may contain sensitive information.
- Policy checks evaluate only configured metadata thresholds; they are not a compliance certification. Pseudonyms are per-run, not stable identifiers.
- Absence of a finding is not proof that traffic is secure or that no VoIP traffic exists.
- It does not decrypt traffic, export keys, recover media, inject packets, or bypass network protections.

## 🗺️ Upgrade roadmap

[`ROADMAP.md`](ROADMAP.md) tracks the full **50-feature proposal**, with delivered, partial, and planned status clearly separated. The current report helper implements the offline metadata foundation; RTP quality metrics, TCP reassembly, the modern native build, dashboards, and multi-sensor operation remain future work.

The order is intentional: stabilize and test the existing code before claiming broader platform or protocol support.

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
