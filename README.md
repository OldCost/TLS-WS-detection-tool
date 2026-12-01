# TLS, WebSocket & IP Audit Inspector

A lightweight CLI tool built in Python that checks TLS certificate/handshake details, WebSocket (`ws://` / `wss://`) handshake connectivity, IP/ASN/GeoIP intelligence, Cloudflare detection, Claude access heuristic evaluation, DNS resolver comparison, and generates an HTML audit report.

## Features
- **TLS Inspection**: Verifies TLS version, cipher suite, certificate issuer, and expiration date.
- **WebSocket Handshake Check**: Tests `ws://` and `wss://` endpoints and reports HTTP status/handshake errors.
- **IP & Network Checks**: Resolves target IP/PTR, queries GeoIP/ASN/ISP info, checks Cloudflare indicators, evaluates Claude access heuristics, compares local DNS vs. public DoH, and provides a browser WebRTC STUN test snippet.
- **HTML Report**: Automatically generates `audit_report.html` after checks.

## Usage
```bash
pip install -r requirements.txt
python checker.py