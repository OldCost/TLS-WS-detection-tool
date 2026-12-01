import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import websockets

from ip_checker import check_ip
from report_generator import generate_html_report


def check_tls(hostname: str, port: int = 443) -> dict:
    print(f"\n[*] Checking TLS for {hostname}:{port}...")
    info = {
        "ok": False,
        "status_text": "FAILED",
        "version": "N/A",
        "cipher": "N/A",
        "issuer": "N/A",
        "expires": "N/A",
    }
    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                not_after_str = cert["notAfter"]
                expire_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expire_date - datetime.now(timezone.utc)).days

                issuer = dict(x[0] for x in cert["issuer"])
                issuer_name = issuer.get("organizationName", issuer.get("commonName", "Unknown"))

                info["ok"] = True
                info["status_text"] = "SUCCESS"
                info["version"] = version or "N/A"
                info["cipher"] = cipher[0] if cipher else "N/A"
                info["issuer"] = issuer_name
                info["expires"] = f"{expire_date.strftime('%Y-%m-%d %H:%M:%S UTC')} ({days_left} days left)"

                print("  [+] TLS Status:   SUCCESS")
                print(f"  [+] TLS Version:  {info['version']}")
                print(f"  [+] Cipher Suite: {info['cipher']}")
                print(f"  [+] Issuer:       {info['issuer']}")
                print(f"  [+] Expires On:   {info['expires']}")
                return info

    except ssl.SSLCertVerificationError as e:
        info["status_text"] = f"FAILED (Cert Error: {e.verify_message})"
        print(f"  [-] TLS Status:   {info['status_text']}")
    except socket.timeout:
        info["status_text"] = "FAILED (Connection Timed Out)"
        print(f"  [-] TLS Status:   {info['status_text']}")
    except ConnectionRefusedError:
        info["status_text"] = "FAILED (Connection Refused)"
        print(f"  [-] TLS Status:   {info['status_text']}")
    except Exception as e:
        info["status_text"] = f"FAILED ({e})"
        print(f"  [-] TLS Status:   {info['status_text']}")

    return info


async def check_websocket(ws_url: str) -> dict:
    print(f"\n[*] Checking WebSocket handshake for {ws_url}...")
    info = {
        "ok": False,
        "url": ws_url,
        "status_text": "FAILED",
        "subprotocol": "None",
    }
    try:
        async with websockets.connect(ws_url, open_timeout=10) as ws:
            info["ok"] = True
            info["status_text"] = "SUCCESS (101 Switching Protocols)"
            info["subprotocol"] = ws.subprotocol or "None"
            print(f"  [+] WS Status:    {info['status_text']}")
            print(f"  [+] Subprotocol:  {info['subprotocol']}")
            return info
    except websockets.exceptions.InvalidStatusCode as e:
        info["status_text"] = f"FAILED (HTTP {e.status_code})"
        print(f"  [-] WS Status:    {info['status_text']}")
    except websockets.exceptions.InvalidHandshake as e:
        info["status_text"] = f"FAILED (Invalid Handshake: {e})"
        print(f"  [-] WS Status:    {info['status_text']}")
    except asyncio.TimeoutError:
        info["status_text"] = "FAILED (Handshake Timed Out)"
        print(f"  [-] WS Status:    {info['status_text']}")
    except Exception as e:
        info["status_text"] = f"FAILED ({e})"
        print(f"  [-] WS Status:    {info['status_text']}")

    return info


def parse_target(user_input: str):
    raw = user_input.strip()
    if not raw.startswith(("http://", "https://", "ws://", "wss://")):
        parsed = urlparse(f"wss://{raw}")
    else:
        parsed = urlparse(raw)

    hostname = parsed.hostname
    path = parsed.path if parsed.path else "/"
    is_secure = parsed.scheme in ("https", "wss", "")
    port = parsed.port if parsed.port else (443 if is_secure else 80)
    ws_scheme = "wss" if is_secure else "ws"

    ws_url = f"{ws_scheme}://{hostname}:{port}{path}"
    if parsed.query:
        ws_url += f"?{parsed.query}"

    return hostname, port, is_secure, ws_url


async def main():
    print("==========================================================")
    print("   Domain TLS, WebSocket & IP Inspector + HTML Reporter   ")
    print("==========================================================")

    records = []

    while True:
        target = input("\nEnter domain, IP, or WS URL (or 'q' to quit): ").strip()
        if target.lower() in ("q", "quit", "exit"):
            if records:
                path = generate_html_report(records)
                print(f"[+] Final HTML report saved to: {path}")
            print("Exiting...")
            break
        if not target:
            continue

        hostname, port, is_secure, ws_url = parse_target(target)
        if not hostname:
            print("  [!] Invalid domain or URL format.")
            continue

        print(f"\nTarget Host: {hostname} | Port: {port}")
        print("-" * 58)

        if is_secure:
            tls_res = check_tls(hostname, port)
        else:
            print("\n[*] Skipping TLS check (Insecure ws:// or port 80 specified).")
            tls_res = {
                "ok": False,
                "status_text": "SKIPPED (Non-TLS)",
                "version": "N/A",
                "cipher": "N/A",
                "issuer": "N/A",
                "expires": "N/A",
            }

        ws_res = await check_websocket(ws_url)
        ip_res = check_ip(hostname)

        records.append({
            "target": target,
            "tls": tls_res,
            "ws": ws_res,
            "ip_info": ip_res,
        })

        report_path = generate_html_report(records)
        print("-" * 58)
        print(f"[+] HTML report updated: {report_path}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nProgram interrupted. Goodbye!")