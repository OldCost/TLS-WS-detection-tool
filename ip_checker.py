import ipaddress
import json
import socket
import ssl
import time
import urllib.request
import requests


CLOUDFLARE_CIDRS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]


def resolve_target_ip(target: str) -> str:
    host = target.strip()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    info = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    if not info:
        raise ValueError(f"Could not resolve hostname: {host}")
    return info[0][4][0]


def get_ptr_record(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return "N/A"


def is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for cidr in CLOUDFLARE_CIDRS:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
    except ValueError:
        pass
    return False


def check_cloudflare(hostname: str, ip: str, asn: str, org_text: str) -> dict:
    """Detect if target IP/domain is behind Cloudflare."""
    ip_match = is_cloudflare_ip(ip) if ip != "N/A" else False
    asn_match = "13335" in (asn or "") or "cloudflare" in (org_text or "").lower()
    header_match = False
    cf_ray = None

    try:
        req = urllib.request.Request(
            f"https://{hostname}",
            headers={"User-Agent": "Mozilla/5.0"},
            method="HEAD",
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            server_hdr = (resp.headers.get("Server") or "").lower()
            cf_ray = resp.headers.get("CF-RAY")
            if "cloudflare" in server_hdr or cf_ray:
                header_match = True
    except Exception:
        pass

    detected = ip_match or asn_match or header_match
    reasons = []
    if ip_match:
        reasons.append("IP in CF range")
    if asn_match:
        reasons.append("ASN/Org matches Cloudflare")
    if header_match:
        reasons.append(f"HTTP headers ({cf_ray or 'Server: cloudflare'})")

    return {
        "detected": detected,
        "status_text": "DETECTED (Cloudflare)" if detected else "NOT DETECTED",
        "detail": ", ".join(reasons) if reasons else "No Cloudflare IP, ASN, or header match",
    }


def check_claude_access(country: str, is_hosting: bool, is_proxy: bool, is_cf: bool) -> dict:
    """Heuristic assessment for Claude service compatibility."""
    restricted_countries = {
        "china", "hong kong", "macao", "macau", "russia", "iran", "north korea", "syria", "cuba"
    }
    c_norm = (country or "").strip().lower()

    if c_norm in restricted_countries:
        return {
            "status_text": "LIKELY RESTRICTED (Region)",
            "detail": f"Country '{country}' is commonly restricted for Claude access (Heuristic)",
        }
    if is_hosting or is_proxy:
        return {
            "status_text": "CAUTION (Datacenter / Proxy IP)",
            "detail": "Datacenter/Proxy IPs may trigger extra verification or blocks on Claude (Heuristic)",
        }
    if is_cf:
        return {
            "status_text": "EDGE / PROXY DETECTED",
            "detail": "Traffic routes via Cloudflare; actual exit behavior depends on origin/client (Heuristic)",
        }
    if not country:
        return {
            "status_text": "UNKNOWN (GeoIP Unavailable)",
            "detail": "Could not determine region from GeoIP; verify directly in browser/app",
        }
    return {
        "status_text": "LIKELY COMPATIBLE (Heuristic)",
        "detail": f"Region '{country}' with non-datacenter flag; verify directly in browser/app",
    }


def _query_doh_endpoint(url: str, timeout: int = 6) -> list[str]:
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        ips = [ans["data"] for ans in data.get("Answer", []) if ans.get("type") == 1 and ans.get("data")]
        return sorted(set(ips))


def check_dns_leak(domain: str = "example.com") -> dict:
    """Compare local system DNS resolution against public DoH resolvers (Cloudflare + Google fallback)."""
    local_ips = []
    doh_ips = []
    local_err = None
    doh_err = None
    doh_provider = "Cloudflare DoH"

    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        local_ips = sorted({item[4][0] for item in infos if item and item[4]})
    except Exception as e:
        local_err = str(e)

    doh_endpoints = [
        ("Cloudflare DoH", f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"),
        ("Google DoH", f"https://dns.google/resolve?name={domain}&type=A"),
    ]
    for name, url in doh_endpoints:
        try:
            doh_ips = _query_doh_endpoint(url, timeout=6)
            doh_provider = name
            doh_err = None
            break
        except Exception as e:
            doh_err = f"{name}: {e}"

    if local_err and doh_err:
        status = "CHECK FAILED"
        detail = f"Local DNS error: {local_err}; DoH error: {doh_err}"
    elif local_err:
        status = "WARNING (Local DNS Error)"
        detail = f"Local DNS failed ({local_err}), {doh_provider} resolved: {', '.join(doh_ips) or 'None'}"
    elif doh_err:
        status = "PARTIAL (DoH Unreachable)"
        detail = f"Local DNS resolved: {', '.join(local_ips) or 'None'}; DoH error: {doh_err}"
    else:
        overlap = set(local_ips) & set(doh_ips)
        if overlap:
            status = "NORMAL / MATCHED"
            detail = f"Local DNS ({', '.join(local_ips)}) matches {doh_provider} ({', '.join(doh_ips)})"
        else:
            status = "DIFFERENT RESOLVERS / SPLIT DNS"
            detail = f"Local DNS: {', '.join(local_ips)} vs {doh_provider}: {', '.join(doh_ips)}"

    return {
        "status_text": status,
        "local_ips": local_ips,
        "doh_ips": doh_ips,
        "detail": detail,
    }


def get_webrtc_check_info() -> dict:
    local_hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(local_hostname)
    except Exception:
        local_ip = "N/A"

    return {
        "status_text": "BROWSER CHECK REQUIRED",
        "local_host_ip": local_ip,
        "detail": (
            "WebRTC leaks require a browser STUN test (CLI cannot inspect browser ICE candidates). "
            f"Local adapter IP: {local_ip}"
        ),
    }


def evaluate_ip_profile(data: dict) -> dict:
    org_text = f"{data.get('org', '')} {data.get('isp', '')} {data.get('as', '')}".lower()
    is_hosting = any(
        kw in org_text
        for kw in [
            "interserver", "amazon", "aws", "google", "cloud", "digitalocean",
            "linode", "vultr", "hetzner", "ovh", "choopa", "datacenter",
            "hosting", "server", "vps", "m247", "leaseweb"
        ]
    )
    is_proxy = bool(data.get("proxy") or data.get("hosting"))

    ip_type = "Datacenter / IDC IP" if (is_hosting or is_proxy) else "ISP / Residential / Other"
    risk_score = "Medium / Datacenter (Heuristic)" if is_hosting else "Low / Standard (Heuristic)"
    native_ip = "Likely Native / Direct ASN" if data.get("asn") else "Unknown"

    if is_hosting:
        scenarios = {
            "TikTok": "Caution (Datacenter ASN)",
            "Cross-Border E-Commerce": "Caution (Datacenter ASN)",
            "Social Media Ops": "Caution (Datacenter ASN)",
            "AI Applications": "Suitable (Server / API)",
        }
    else:
        scenarios = {
            "TikTok": "Evaluate per IP",
            "Cross-Border E-Commerce": "Evaluate per IP",
            "Social Media Ops": "Evaluate per IP",
            "AI Applications": "Suitable",
        }

    return {
        "ip_type": ip_type,
        "risk_estimate": risk_score,
        "native_ip": native_ip,
        "shared_users": "Unknown via public API",
        "scenarios": scenarios,
        "_is_hosting": is_hosting,
        "_is_proxy": is_proxy,
    }


def _fetch_geoip_with_fallback(ip: str) -> dict:
    """Try ip-api.com (with retry) first, then fall back to ipwho.is."""
    last_error = None

    # Primary: ip-api.com (2 attempts)
    for attempt in range(2):
        try:
            resp = requests.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,message,country,regionName,city,lat,lon,isp,org,as,hosting,proxy,query"},
                timeout=8,
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("status") == "success":
                as_raw = payload.get("as", "")
                return {
                    "country": payload.get("country", ""),
                    "region": payload.get("regionName", ""),
                    "city": payload.get("city", ""),
                    "lat": str(payload.get("lat", "N/A")),
                    "lon": str(payload.get("lon", "N/A")),
                    "asn": as_raw.split(" ")[0] if as_raw else "N/A",
                    "org": payload.get("org") or payload.get("isp") or "N/A",
                    "isp": payload.get("isp") or payload.get("org") or "N/A",
                    "as_raw": as_raw,
                    "hosting": bool(payload.get("hosting", False)),
                    "proxy": bool(payload.get("proxy", False)),
                }
            last_error = payload.get("message", "ip-api lookup failed")
        except Exception as e:
            last_error = str(e)
            if attempt == 0:
                time.sleep(0.8)

    # Fallback: ipwho.is
    try:
        resp = requests.get(f"https://ipwho.is/{ip}", timeout=8)
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("success"):
            conn = payload.get("connection") or {}
            asn_num = conn.get("asn")
            asn_code = f"AS{asn_num}" if asn_num else "N/A"
            org_name = conn.get("org") or conn.get("isp") or "N/A"
            return {
                "country": payload.get("country", ""),
                "region": payload.get("region", ""),
                "city": payload.get("city", ""),
                "lat": str(payload.get("latitude", "N/A")),
                "lon": str(payload.get("longitude", "N/A")),
                "asn": asn_code,
                "org": org_name,
                "isp": conn.get("isp") or org_name,
                "as_raw": f"{asn_code} {org_name}",
                "hosting": False,
                "proxy": False,
            }
        last_error = payload.get("message", "ipwho.is lookup failed")
    except Exception as e:
        last_error = f"Primary & fallback GeoIP failed ({last_error}; {e})"

    raise RuntimeError(last_error or "GeoIP lookup failed")


def check_ip(target: str) -> dict:
    """Query IP geolocation, ASN, PTR, Cloudflare, Claude heuristic, DNS leak & WebRTC note."""
    print(f"\n[*] Checking IP intelligence for {target}...")
    dns_leak = check_dns_leak("example.com")
    webrtc_info = get_webrtc_check_info()

    result = {
        "input": target,
        "ip": "N/A",
        "ptr": "N/A",
        "location": "N/A",
        "asn": "N/A",
        "asn_org": "N/A",
        "company": "N/A",
        "longitude": "N/A",
        "latitude": "N/A",
        "ip_type": "N/A",
        "risk_estimate": "N/A",
        "native_ip": "N/A",
        "shared_users": "Unknown via public API",
        "scenarios": {},
        "cloudflare": {"detected": False, "status_text": "N/A", "detail": ""},
        "claude": {"status_text": "N/A", "detail": ""},
        "dns_leak": dns_leak,
        "webrtc": webrtc_info,
        "status": "FAILED",
        "error": None,
    }

    ip = "N/A"
    country = ""
    asn_code = "N/A"
    org_name = "N/A"
    as_raw = ""
    is_hosting = False
    is_proxy = False

    try:
        ip = resolve_target_ip(target)
        result["ip"] = ip
        result["ptr"] = get_ptr_record(ip)

        geo = _fetch_geoip_with_fallback(ip)
        country = geo["country"]
        loc_parts = [p for p in [geo["country"], geo["region"], geo["city"]] if p]

        asn_code = geo["asn"]
        org_name = geo["org"]
        as_raw = geo["as_raw"]

        result["location"] = " ".join(loc_parts) if loc_parts else "N/A"
        result["asn"] = asn_code
        result["asn_org"] = org_name
        result["company"] = geo["isp"]
        result["longitude"] = geo["lon"]
        result["latitude"] = geo["lat"]

        profile = evaluate_ip_profile({
            "org": org_name,
            "isp": geo["isp"],
            "as": as_raw,
            "hosting": geo["hosting"],
            "proxy": geo["proxy"],
            "asn": asn_code if asn_code != "N/A" else "",
        })
        result.update(profile)
        is_hosting = profile["_is_hosting"]
        is_proxy = profile["_is_proxy"]
        result["status"] = "SUCCESS"
    except Exception as e:
        result["error"] = str(e)
        print(f"  [-] GeoIP Lookup: FAILED ({e})")

    # Always run Cloudflare & Claude checks even if GeoIP timed out
    cf_res = check_cloudflare(target, ip, asn_code, f"{org_name} {as_raw}")
    claude_res = check_claude_access(
        country=country,
        is_hosting=is_hosting,
        is_proxy=is_proxy,
        is_cf=cf_res["detected"],
    )
    result["cloudflare"] = cf_res
    result["claude"] = claude_res

    print(f"  [+] IP Address:   {result['ip']} ({result['ptr']})")
    print(f"  [+] Location:     {result['location']}")
    print(f"  [+] ASN:          {result['asn']} ({result['asn_org']})")
    print(f"  [+] Cloudflare:   {cf_res['status_text']} ({cf_res['detail']})")
    print(f"  [+] Claude Check: {claude_res['status_text']}")
    print(f"  [+] DNS Leak:     {dns_leak['status_text']} ({dns_leak['detail']})")
    print(f"  [+] WebRTC:       {webrtc_info['status_text']} ({webrtc_info['detail']})")

    return result