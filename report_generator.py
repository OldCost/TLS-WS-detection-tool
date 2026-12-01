import html
from datetime import datetime, timezone
from pathlib import Path


def _badge(ok: bool, true_text="PASS / SUCCESS", false_text="FAIL / ERROR") -> str:
    cls = "ok" if ok else "fail"
    label = true_text if ok else false_text
    return f'<span class="badge {cls}">{html.escape(label)}</span>'


def generate_html_report(records: list[dict], output_path: str = "audit_report.html") -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cards_html = []

    for rec in records:
        target = html.escape(rec.get("target", "Unknown"))
        tls = rec.get("tls", {})
        ws = rec.get("ws", {})
        ip_info = rec.get("ip_info", {})

        tls_ok = bool(tls.get("ok"))
        ws_ok = bool(ws.get("ok"))
        ip_ok = ip_info.get("status") == "SUCCESS"

        cf = ip_info.get("cloudflare", {})
        claude = ip_info.get("claude", {})
        dns_leak = ip_info.get("dns_leak", {})
        webrtc = ip_info.get("webrtc", {})

        scenarios = ip_info.get("scenarios", {})
        scenario_items = "".join(
            f'<div class="scene-item"><strong>{html.escape(k)}:</strong> <span>{html.escape(v)}</span></div>'
            for k, v in scenarios.items()
        ) or '<div class="scene-item">No scenario data</div>'

        card = f"""
        <section class="card">
          <div class="card-header">
            <h2>{target}</h2>
            <div class="badges">
              {_badge(tls_ok, "TLS OK", "TLS FAIL")}
              {_badge(ws_ok, "WS OK", "WS FAIL")}
              {_badge(ip_ok, "IP OK", "IP FAIL")}
            </div>
          </div>

          <div class="grid">
            <div class="panel">
              <h3>TLS Certificate &amp; Handshake</h3>
              <table>
                <tr><th>Status</th><td>{html.escape(tls.get("status_text", "N/A"))}</td></tr>
                <tr><th>Version</th><td>{html.escape(tls.get("version", "N/A"))}</td></tr>
                <tr><th>Cipher Suite</th><td>{html.escape(tls.get("cipher", "N/A"))}</td></tr>
                <tr><th>Issuer</th><td>{html.escape(tls.get("issuer", "N/A"))}</td></tr>
                <tr><th>Expires On</th><td>{html.escape(tls.get("expires", "N/A"))}</td></tr>
              </table>
            </div>

            <div class="panel">
              <h3>WebSocket Handshake</h3>
              <table>
                <tr><th>Endpoint</th><td><code>{html.escape(ws.get("url", "N/A"))}</code></td></tr>
                <tr><th>Status</th><td>{html.escape(ws.get("status_text", "N/A"))}</td></tr>
                <tr><th>Subprotocol</th><td>{html.escape(ws.get("subprotocol", "None"))}</td></tr>
              </table>
            </div>
          </div>

          <div class="panel full-width">
            <h3>IP Intelligence, Network &amp; Service Checks</h3>
            <table>
              <tr><th>IP Address &amp; PTR</th><td><code>{html.escape(ip_info.get("ip", "N/A"))}</code> ({html.escape(ip_info.get("ptr", "N/A"))})</td></tr>
              <tr><th>Location</th><td>{html.escape(ip_info.get("location", "N/A"))}</td></tr>
              <tr><th>ASN</th><td>{html.escape(ip_info.get("asn", "N/A"))}</td></tr>
              <tr><th>ASN Owner</th><td>{html.escape(ip_info.get("asn_org", "N/A"))}</td></tr>
              <tr><th>Company / ISP</th><td>{html.escape(ip_info.get("company", "N/A"))}</td></tr>
              <tr><th>Longitude / Latitude</th><td>{html.escape(ip_info.get("longitude", "N/A"))} / {html.escape(ip_info.get("latitude", "N/A"))}</td></tr>
              <tr><th>IP Type</th><td>{html.escape(ip_info.get("ip_type", "N/A"))}</td></tr>
              <tr><th>Risk Estimate</th><td>{html.escape(ip_info.get("risk_estimate", "N/A"))}</td></tr>
              <tr><th>Native IP</th><td>{html.escape(ip_info.get("native_ip", "N/A"))}</td></tr>
              <tr><th>Shared Users</th><td>{html.escape(ip_info.get("shared_users", "N/A"))}</td></tr>
              <tr><th>Cloudflare Check</th><td><strong>{html.escape(cf.get("status_text", "N/A"))}</strong> &mdash; {html.escape(cf.get("detail", ""))}</td></tr>
              <tr><th>Claude Check</th><td><strong>{html.escape(claude.get("status_text", "N/A"))}</strong> &mdash; {html.escape(claude.get("detail", ""))}</td></tr>
              <tr><th>DNS Leak Check</th><td><strong>{html.escape(dns_leak.get("status_text", "N/A"))}</strong> &mdash; {html.escape(dns_leak.get("detail", ""))}</td></tr>
              <tr><th>WebRTC Leak Check</th><td><strong>{html.escape(webrtc.get("status_text", "N/A"))}</strong> &mdash; {html.escape(webrtc.get("detail", ""))}</td></tr>
            </table>
            <div class="scenarios">{scenario_items}</div>
            <p class="note">* Claude check and scenario labels are heuristic estimates based on public IP/ASN/region data. Browser WebRTC ICE candidates cannot be enumerated directly by a CLI script.</p>
          </div>
        </section>
        """
        cards_html.append(card)

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TLS, WebSocket &amp; IP Audit Report</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      margin: 0;
      padding: 24px;
    }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    header {{ margin-bottom: 24px; border-bottom: 1px solid #334155; padding-bottom: 14px; }}
    header h1 {{ margin: 0 0 6px 0; font-size: 24px; color: #f8fafc; }}
    header p {{ margin: 0; color: #94a3b8; font-size: 13px; }}
    .card {{
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 20px;
    }}
    .card-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 16px;
    }}
    .card-header h2 {{ margin: 0; font-size: 18px; color: #38bdf8; }}
    .badges {{ display: flex; gap: 8px; }}
    .badge {{
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }}
    .badge.ok {{ background: #14532d; color: #86efac; border: 1px solid #22c55e; }}
    .badge.fail {{ background: #450a0a; color: #fca5a5; border: 1px solid #ef4444; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }}
    .panel {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 14px;
    }}
    .full-width {{ margin-top: 16px; }}
    .panel h3 {{ margin: 0 0 10px 0; font-size: 14px; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.04em; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #1e293b; vertical-align: top; }}
    th {{ width: 170px; color: #94a3b8; font-weight: 500; }}
    td {{ color: #f1f5f9; word-break: break-word; }}
    code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
    pre {{
      background: #020617;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-size: 12px;
      color: #cbd5e1;
    }}
    .scenarios {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 10px;
      margin-top: 14px;
    }}
    .scene-item {{
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 10px;
      font-size: 12px;
    }}
    .note {{ margin: 12px 0 0 0; font-size: 11px; color: #94a3b8; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>TLS, WebSocket &amp; IP Audit Report</h1>
      <p>Generated at: {html.escape(generated_at)} | Total Targets: {len(records)}</p>
    </header>
    {"".join(cards_html)}
    <section class="card">
      <div class="panel">
        <h3>Optional Browser WebRTC Leak Snippet (Console)</h3>
        <p class="note" style="margin-bottom:8px;">Paste into your browser DevTools Console to inspect STUN ICE candidate IPs:</p>
        <pre>(async () =&gt; {{
  const pc = new RTCPeerConnection({{ iceServers: [{{ urls: "stun:stun.l.google.com:19302" }}] }});
  pc.createDataChannel("probe");
  pc.onicecandidate = e =&gt; {{ if (e.candidate) console.log("ICE:", e.candidate.candidate); }};
  await pc.setLocalDescription(await pc.createOffer());
}})();</pre>
      </div>
    </section>
  </div>
</body>
</html>
"""
    out_file = Path(output_path)
    out_file.write_text(full_html, encoding="utf-8")
    return str(out_file.resolve())