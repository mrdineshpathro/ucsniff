# UCSniff 4.x/5.x Feature Roadmap

This is a proposed backlog of 50 improvements for an authorized, passive-first UC analysis tool. Status reflects the current 3.22 offline report helper—not the historical C/C++ application's unverified capabilities.

- ✅ **Implemented** in the current report helper
- 🟡 **Partial**: a limited metadata summary exists; the full capability is not complete
- ⬜ **Planned**

## 📥 Capture and input

1. 🟡 Multi-interface PCAPNG analysis — packets are attributed to observed interfaces; synchronization, duplicate suppression, and cross-interface correlation are not implemented.
2. ⬜ Live-capture filter profiles for SIP, RTP/RTCP, SCCP, and WebRTC.
3. ⬜ Live ring-buffer capture with time/size rotation and storage limits.
4. 🟡 Offline capture health — duration, per-interface timestamp regressions/duplicates, >1 s gaps, malformed packets, and snaplen truncation are summarized; device drop counters are unavailable.
5. ⬜ Passive mirror-port/tap sensor mode; no live capture is added by the report helper.

## ☎️ SIP and call analysis

6. ⬜ SIP-over-TCP stream reassembly; current parsing is packet-local.
7. 🟡 TLS record-version counts and 5061 port hints; no SIP/TLS session correlation or decryption.
8. ⬜ SIP over WebSocket/WSS metadata analysis without bypass.
9. ⬜ SDP offer/answer comparison.
10. 🟡 Per-run pseudonymous Call-ID groups, bounded session index, call-flow event ladders, and setup/teardown estimates; dialog tags, forks, and full state machines are not handled.

## 🌐 WebRTC and UC protocols

11. ✅ STUN method/class counts; transaction IDs and attributes are not emitted.
12. 🟡 TURN method counts are separated from STUN; relay-path accounting is not implemented.
13. 🟡 ICE candidate-type counts; candidate-pair selection is not implemented.
14. 🟡 DTLS record/version/handshake-type metadata; DTLS-SRTP negotiation is not established.
15. 🟡 H.323/SCCP well-known port hints only; protocol message parsing and variant coverage are not implemented.

## 📊 Media quality

16. 🟡 RTP-shaped packet sequence-gap estimates; no capture-drop correction or confirmed stream matching.
17. 🟡 RFC 3550 jitter estimates for known static RTP payload clock rates and timestamped packets only.
18. 🟡 Duplicate/reorder estimates within a bounded recent sequence window.
19. 🟡 Aggregate RTCP SR/RR loss and jitter fields; no RTT, SSRC, or per-stream correlation.
20. ⬜ Qualified approximate MOS; not implemented.

## 🛠️ Call troubleshooting

21. 🟡 First INVITE-to-2xx and INVITE-to-BYE elapsed-time estimates; the setup sample requires a matching CSeq number and INVITE method, but does not correlate full SIP transactions.
22. 🟡 SIP failure-response counts and exact repeated-payload hints; timeouts and protocol-aware retransmission analysis are not implemented.
23. 🟡 Single-direction RTP-shaped flow counts; media is not correlated to a SIP call.
24. 🟡 SDP codec inventory; codec/packetization change diagnosis is not implemented.
25. 🟡 DSCP and VLAN PCP distributions plus allowed-DSCP local policy checks; no call-specific QoS correlation.

## 🔐 Security posture and detections

26. 🟡 Finding for readable SIP at the capture point; no complete cleartext transport classification.
27. 🟡 SDP RTP/SRTP profile counts and consistency caveats; offers, answers, and observed media are not cross-checked.
28. 🟡 TLS record-version warnings; no certificate or negotiated-session analysis.
29. 🟡 Counts authentication challenge scheme names only; never reports challenge or credential values.
30. 🟡 SDP codec inventory and common SIP/H.323/SCCP/STUN/TURN port hints; not a protocol-complete legacy inventory.
31. 🟡 REGISTER counts can be thresholded by local policy; rolling churn alerts are not implemented.
32. 🟡 Per-capture call-count thresholds; statistical anomaly baselines are not implemented.
33. 🟡 Network truncation/malformed counts and SIP-like malformed payload hints; no parser diagnostic offsets.
34. ✅ Per-analysis HMAC-pseudonym endpoint inventory; handles rotate between runs.
35. 🟡 Local JSON thresholds for profiles, volume, failures, malformed input, RTP estimates, DSCP, and RTCP; not compliance certification.

## 🧾 Reporting and investigation

36. ✅ Text, JSON, CSV, and static HTML output; multi-file batch reports and count aggregates.
37. 🟡 Fixed sensitive-field redaction plus strict/pseudonymous profiles; user-provided notes remain verbatim.
38. 🟡 Per-input SHA-256 evidence manifest with optional local HMAC integrity check; no public-key signatures or non-repudiation.
39. ✅ Optional first-capture comparisons for selected aggregate metrics; no cross-capture identity matching.
40. ✅ Findings include explanations and defensive remediation guidance.
41. 🟡 Bounded JSON session index is searchable by consumers; no interactive search UI.
42. 🟡 Bounded per-call event ladder data in JSON/CSV/HTML; no graphical ladder layout.
43. 🟡 JSON bookmarks/annotations can be attached to reports; no in-app annotation editor.
44. 🟡 Per-capture batch quality trend rows; no continuous dashboard or time-series database.
45. 🟡 Local case directory with 0700/0600 permissions; no multi-user roles, remote access control, or encryption.

## 🧩 Scale and extensibility

46. 🟡 Offline batch aggregation is available; explicit sensor identities, deduplication, and live multi-sensor coordination are not.
47. ⬜ Mutually authenticated sensor transport; no sensor network service is implemented.
48. ⬜ Read-only local API for approved integrations; the helper is CLI-only.
49. ⬜ Signed and sandboxed parser plugins; parsing remains built in.
50. ⬜ Encrypted case vault with configurable retention and deletion; case directories are permission-restricted but unencrypted.

## 🚦 Suggested delivery order

1. **Stabilize the core:** supported 64-bit Linux build, CI, regression PCAPs, parser fuzzing, and clear privilege boundaries.
2. **Finish offline protocol analysis:** TCP reassembly, robust SDP offer/answer correlation, and call timelines.
3. **Add quality diagnostics:** RTP/RTCP sequence, jitter, loss, and one-way-media summaries with explicit capture-loss caveats.
4. **Expand security and WebRTC visibility:** transport posture, policy findings, and protocol metadata without decrypting protected content.
5. **Improve analyst workflow:** redaction profiles, comparison, dashboards, evidence manifests, and approved integrations.
6. **Scale last:** multi-sensor operation, API, and extension sandboxing after the single-sensor core is stable.

## 🔒 Safety defaults

- Offline analysis is the default and must work without elevated privileges.
- Live collection, if maintained, must be passive by default and limited to explicitly authorized monitoring interfaces.
- Do not add stealth, credential/key extraction, protected-media decryption, network bypass, or expanded packet-injection features.
- Keep real user traffic out of tests; use synthetic or sanitized fixtures.
