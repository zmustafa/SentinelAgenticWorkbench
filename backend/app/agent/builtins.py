"""Built-in utility tools for Sentinel Agentic Workbench (SOC indicator utilities + network diagnostics).

These are first-party, in-process tools — NOT external connectors — exposed to the LLM
through the same ``ConnectorTool`` shape so the orchestrator's existing tool-call loop
dispatches them uniformly. All are READ-ONLY (no approval pause).

Security is the focus: every tool that reaches out to the network goes through
``_resolve_safe_target`` which blocks SSRF to loopback, private/link-local ranges, and
— critically for a service running in Azure — the cloud metadata endpoint
(169.254.169.254). Shell tools (ping/traceroute) never use a shell: arguments are passed
as an argv list and the target is strictly validated, so command injection is impossible.
SOC payload decoding and IOC/CIDR/MITRE tools run strictly in-memory with bounded inputs.

An admin kill-switch (``builtin_tools_enabled``) and optional egress allow/deny lists
live in app_settings; this module reads them at call time.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import html
import ipaddress
import json
import platform
import re
import socket
from typing import Any
from urllib.parse import unquote, urlparse, urlunparse
import zlib

import httpx

from app.connectors.base import ConnectorTool, err, ok

# --- limits (defensive caps; some overridable via settings) ---------------------------
_DEFAULT_TIMEOUT_S = 10
_MAX_TIMEOUT_S = 30
_MAX_BODY_CHARS = 20000
_MAX_PAYLOAD_CHARS = 32768
_MAX_PING_COUNT = 10
_MAX_TRACE_HOPS = 30
_UA = "SentinelAgenticWorkbench/1.0"

# A hostname (RFC-1123 labels) or a bare IP literal. Anything else is rejected so a
# target can never start with "-" (option injection) or contain shell metacharacters.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def _settings() -> dict[str, Any]:
    try:
        from app.core.app_settings import load_settings

        return load_settings()
    except Exception:  # noqa: BLE001 - never let settings break a tool
        return {}


def _timeout(args: dict[str, Any]) -> float:
    raw = args.get("timeout_seconds")
    try:
        t = float(raw) if raw is not None else float(_settings().get("network_tool_timeout_seconds", _DEFAULT_TIMEOUT_S))
    except (TypeError, ValueError):
        t = _DEFAULT_TIMEOUT_S
    return max(1.0, min(_MAX_TIMEOUT_S, t))


def _ip_is_blocked(ip: str) -> bool:
    """True if an IP must never be contacted (SSRF / metadata / private ranges)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable → block
    # Cloud instance-metadata endpoints (Azure/AWS/GCP all use this link-local IP).
    if str(addr) in ("169.254.169.254", "fd00:ec2::254"):
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _egress_check(host: str) -> str | None:
    """Apply admin allow/deny lists. Returns an error string if blocked, else None."""
    s = _settings()
    h = host.lower().strip()
    deny = [str(d).lower().strip() for d in (s.get("network_egress_denylist") or []) if str(d).strip()]
    allow = [str(a).lower().strip() for a in (s.get("network_egress_allowlist") or []) if str(a).strip()]
    for d in deny:
        if h == d or h.endswith("." + d):
            return f"Host '{host}' is blocked by the egress denylist."
    if allow:
        if not any(h == a or h.endswith("." + a) for a in allow):
            return f"Host '{host}' is not on the egress allowlist."
    return None


def _resolve_safe_target(host: str) -> tuple[list[str], str | None]:
    """Validate + DNS-resolve a host, blocking SSRF targets. Returns (ips, error).

    Callers that then make an HTTP request MUST connect to one of the returned IPs via
    ``_pinned_request`` rather than handing the hostname back to httpx — otherwise the name
    is resolved a second time and the validation here can be bypassed by DNS rebinding.
    """
    host = (host or "").strip()
    if not host:
        return [], "No host provided."
    # Accept a bare IP literal directly.
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        if not _HOSTNAME_RE.match(host):
            return [], f"'{host}' is not a valid hostname or IP address."
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as exc:
            return [], f"DNS resolution failed for '{host}': {exc}"
        ips = sorted({i[4][0] for i in infos})
        if not ips:
            return [], f"Could not resolve '{host}'."
    blocked = [ip for ip in ips if _ip_is_blocked(ip)]
    if blocked:
        return [], f"Refusing to contact '{host}' — resolves to a private/blocked address ({blocked[0]})."
    egress = _egress_check(host)
    if egress:
        return [], egress
    return ips, None


def _host_of_url(url: str) -> tuple[str, str | None]:
    try:
        p = urlparse(url)
    except ValueError:
        return "", "Malformed URL."
    if p.scheme not in ("http", "https"):
        return "", "Only http and https URLs are allowed."
    if not p.hostname:
        return "", "URL has no host."
    return p.hostname, None


async def _pinned_request(
    client: httpx.AsyncClient, method: str, url: str, ip: str
) -> httpx.Response:
    """Issue a request to an already-vetted IP instead of re-resolving the hostname.

    SECURITY (DNS-rebind TOCTOU): ``_resolve_safe_target`` checks the addresses a name
    resolves to, but passing the *name* to httpx makes it resolve again at connect time.
    An attacker-controlled resolver can answer with a public address on the first lookup
    and 169.254.169.254 on the second, reaching IMDS and exfiltrating managed-identity
    tokens — and these tools take a model-supplied URL, so the trigger is prompt injection.
    Connecting straight to the vetted IP removes the second lookup entirely.

    The original ``Host`` header preserves virtual hosting, and the ``sni_hostname``
    extension preserves TLS SNI *and* certificate hostname verification (httpcore validates
    the peer certificate against ``sni_hostname``, not against the URL's host).
    """
    p = urlparse(url)
    host = p.hostname or ""
    literal = f"[{ip}]" if ":" in ip else ip
    netloc = f"{literal}:{p.port}" if p.port else literal
    pinned = urlunparse((p.scheme, netloc, p.path, p.params, p.query, p.fragment))
    host_header = f"{host}:{p.port}" if p.port else host
    return await client.request(
        method,
        pinned,
        headers={"Host": host_header, "User-Agent": _UA},
        extensions={"sni_hostname": host},
    )


# --- tool handlers --------------------------------------------------------------------
async def _web_fetch(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    url = str(args.get("url", "")).strip()
    host, herr = _host_of_url(url)
    if herr:
        return err(herr)
    ips, serr = _resolve_safe_target(host)
    if serr:
        return err(serr)
    strip_html = bool(args.get("strip_html", True))
    timeout = _timeout(args)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            cur = url
            resp = await _pinned_request(client, "GET", cur, ips[0])
            hops = 0
            while resp.is_redirect and hops < 5:
                loc = resp.headers.get("location", "")
                # Join against the URL we asked for, NOT resp.url — resp.url carries the
                # pinned IP, so a relative Location would resolve against the IP and skip
                # the hostname-based egress checks below.
                nxt = str(httpx.URL(cur).join(loc))
                nh, nerr = _host_of_url(nxt)
                if nerr:
                    return err(f"Blocked redirect: {nerr}")
                nips, nserr = _resolve_safe_target(nh)
                if nserr:
                    return err(f"Blocked redirect to '{nh}': {nserr}")
                cur = nxt
                resp = await _pinned_request(client, "GET", cur, nips[0])
                hops += 1
    except httpx.HTTPError as exc:
        return err(f"Fetch failed: {exc}")
    text = resp.text
    if strip_html and "html" in resp.headers.get("content-type", "").lower():
        text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", text)
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
    truncated = len(text) > _MAX_BODY_CHARS
    body = text[:_MAX_BODY_CHARS] + ("\n…[truncated]" if truncated else "")
    return ok(
        f"GET {url}\nStatus: {resp.status_code} {resp.reason_phrase}\n"
        f"Content-Type: {resp.headers.get('content-type', '')}\n"
        f"Length: {len(text)} chars{' (truncated)' if truncated else ''}\n\n{body}"
    )


async def _http_request(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    url = str(args.get("url", "")).strip()
    method = str(args.get("method", "GET")).upper()
    if method not in ("GET", "HEAD", "OPTIONS"):
        return err("Only read methods (GET, HEAD, OPTIONS) are allowed.")
    host, herr = _host_of_url(url)
    if herr:
        return err(herr)
    ips, serr = _resolve_safe_target(host)
    if serr:
        return err(serr)
    timeout = _timeout(args)
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await _pinned_request(client, method, url, ips[0])
    except httpx.HTTPError as exc:
        return err(f"Request failed: {exc}")
    headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = "" if method == "HEAD" else resp.text[:4000]
    return ok(
        f"{method} {url}\nStatus: {resp.status_code} {resp.reason_phrase}\n\n"
        f"Headers:\n{headers}\n\nBody (first 4000 chars):\n{body}"
    )


async def _dns_lookup(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host", "")).strip()
    if not host:
        return err("No host provided.")
    if not _HOSTNAME_RE.match(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return err(f"'{host}' is not a valid hostname or IP.")
    # Reverse lookup for an IP, forward lookup for a name.
    try:
        ipaddress.ip_address(host)
        try:
            name, aliases, _ = socket.gethostbyaddr(host)
            return ok(f"Reverse DNS for {host}:\n  {name}" + (f"\n  aliases: {', '.join(aliases)}" if aliases else ""))
        except socket.herror as exc:
            return err(f"No reverse DNS for {host}: {exc}")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return err(f"DNS resolution failed for '{host}': {exc}")
    v4 = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
    v6 = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET6})
    lines = [f"DNS for {host}:"]
    if v4:
        lines.append("  A:    " + ", ".join(v4))
    if v6:
        lines.append("  AAAA: " + ", ".join(v6))
    return ok("\n".join(lines))


async def _port_check(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host", "")).strip()
    try:
        port = int(args.get("port"))
    except (TypeError, ValueError):
        return err("A numeric 'port' is required.")
    if not (1 <= port <= 65535):
        return err("Port must be between 1 and 65535.")
    ips, serr = _resolve_safe_target(host)
    if serr:
        return err(serr)
    target = ips[0]
    timeout = _timeout(args)
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        fut = asyncio.open_connection(target, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        ms = int((loop.time() - started) * 1000)
        return ok(f"TCP {host}:{port} ({target}) is OPEN — connected in {ms} ms.")
    except asyncio.TimeoutError:
        return ok(f"TCP {host}:{port} ({target}) is CLOSED/filtered — connection timed out after {int(timeout)}s.")
    except OSError as exc:
        return ok(f"TCP {host}:{port} ({target}) is CLOSED — {exc.strerror or exc}.")


async def _run_argv(argv: list[str], timeout: float) -> tuple[int | None, str]:
    """Run a command (NO shell) and return (exit_code, combined_output), capped + timed."""
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return None, "(timed out)"
    text = (out or b"").decode("utf-8", errors="replace")
    return proc.returncode, text[:_MAX_BODY_CHARS]


async def _ping(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host", "")).strip()
    _, serr = _resolve_safe_target(host)
    if serr:
        return err(serr)
    try:
        count = int(args.get("count", 4))
    except (TypeError, ValueError):
        count = 4
    count = max(1, min(_MAX_PING_COUNT, count))
    is_win = platform.system().lower().startswith("win")
    timeout = _timeout(args)
    if is_win:
        argv = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host]
    else:
        argv = ["ping", "-c", str(count), "-W", str(int(max(1, timeout))), host]
    code, out = await _run_argv(argv, timeout=timeout * count + 5)
    return ok(f"$ {' '.join(argv)}\n(exit {code})\n\n{out.strip()}")


async def _traceroute(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    host = str(args.get("host", "")).strip()
    _, serr = _resolve_safe_target(host)
    if serr:
        return err(serr)
    try:
        max_hops = int(args.get("max_hops", 30))
    except (TypeError, ValueError):
        max_hops = 30
    max_hops = max(1, min(_MAX_TRACE_HOPS, max_hops))
    is_win = platform.system().lower().startswith("win")
    # Traceroute is slow; give it a generous (but bounded) wall-clock budget.
    budget = min(90.0, max_hops * 3.0)
    if is_win:
        argv = ["tracert", "-h", str(max_hops), "-w", "2000", host]
    else:
        argv = ["traceroute", "-m", str(max_hops), "-w", "2", host]
    code, out = await _run_argv(argv, timeout=budget)
    if code is None and not out.strip():
        return err("traceroute is not available on this host or timed out.")
    return ok(f"$ {' '.join(argv)}\n(exit {code})\n\n{out.strip()}")


# --- SOC analyst & threat-hunting utilities (pure in-memory, read-only) ---------------
_MITRE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactics": ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
        "description": "Adversaries obtain and abuse credentials of existing local, domain, or cloud accounts.",
        "sentinel_tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "IdentityLogonEvents", "AWSCloudTrail"],
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactics": ["Credential Access"],
        "description": "Password guessing, password spraying, and credential stuffing against authentication endpoints.",
        "sentinel_tables": ["SigninLogs", "SecurityEvent", "Syslog", "CommonSecurityLog"],
    },
    {
        "id": "T1566",
        "name": "Phishing",
        "tactics": ["Initial Access"],
        "description": "Spearphishing attachments, links, or OAuth consent lures delivered to users.",
        "sentinel_tables": ["EmailEvents", "EmailUrlInfo", "UrlClickEvents", "OfficeActivity", "AuditLogs"],
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
        "description": "Abuse of PowerShell (T1059.001), Windows Command Shell (T1059.003), Unix Shell (T1059.004), or Python/JS.",
        "sentinel_tables": ["DeviceProcessEvents", "SecurityEvent", "Syslog", "DeviceEvents"],
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactics": ["Execution"],
        "description": "Abuse of PowerShell commands, encoded scripts (-enc), and download cradles.",
        "sentinel_tables": ["DeviceProcessEvents", "SecurityEvent", "DeviceEvents"],
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactics": ["Persistence", "Privilege Escalation"],
        "description": "Adding credentials to service principals/apps, assigning directory/RBAC roles, or registering MFA methods.",
        "sentinel_tables": ["AuditLogs", "AzureActivity", "AWSCloudTrail", "CloudAppEvents"],
    },
    {
        "id": "T1136",
        "name": "Create Account",
        "tactics": ["Persistence"],
        "description": "Creation of rogue local, domain, or cloud accounts to maintain persistence.",
        "sentinel_tables": ["AuditLogs", "SecurityEvent", "AWSCloudTrail", "IdentityDirectoryEvents"],
    },
    {
        "id": "T1556",
        "name": "Modify Authentication Process",
        "tactics": ["Credential Access", "Defense Evasion", "Persistence"],
        "description": "Tampering with federation trusts, MFA settings, Conditional Access, or authentication providers.",
        "sentinel_tables": ["AuditLogs", "SigninLogs", "SecurityEvent"],
    },
    {
        "id": "T1528",
        "name": "Steal Application Access Token",
        "tactics": ["Credential Access"],
        "description": "Illicit consent grants, OAuth token theft, or workload identity token harvesting.",
        "sentinel_tables": ["AuditLogs", "AADNonInteractiveUserSignInLogs", "CloudAppEvents"],
    },
    {
        "id": "T1539",
        "name": "Steal Web Session Cookie",
        "tactics": ["Credential Access"],
        "description": "AiTM session hijacking and replay of authenticated browser cookies to bypass MFA.",
        "sentinel_tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "AADUserRiskEvents"],
    },
    {
        "id": "T1550",
        "name": "Use Alternate Authentication Material",
        "tactics": ["Defense Evasion", "Lateral Movement"],
        "description": "Pass-the-Hash, Pass-the-Ticket, or stolen web/cloud refresh and access token replay.",
        "sentinel_tables": ["SigninLogs", "AADNonInteractiveUserSignInLogs", "IdentityLogonEvents", "SecurityEvent"],
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactics": ["Credential Access"],
        "description": "Dumping LSASS memory, SAM, NTDS.dit, or /etc/shadow for credential extraction.",
        "sentinel_tables": ["DeviceProcessEvents", "DeviceEvents", "SecurityEvent"],
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactics": ["Lateral Movement"],
        "description": "Lateral movement over RDP, SMB/Windows Admin Shares, SSH, WinRM, or cloud consoles.",
        "sentinel_tables": ["DeviceNetworkEvents", "DeviceLogonEvents", "SecurityEvent", "CommonSecurityLog"],
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactics": ["Command and Control"],
        "description": "C2 beaconing over HTTP/HTTPS, DNS, or mail protocols blending with normal egress.",
        "sentinel_tables": ["CommonSecurityLog", "DeviceNetworkEvents", "DnsEvents", "VMConnection"],
    },
    {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactics": ["Defense Evasion"],
        "description": "Disabling EDR sensors, diagnostic settings, audit logging, firewall rules, or Sentinel rules.",
        "sentinel_tables": ["AzureActivity", "AuditLogs", "AWSCloudTrail", "DeviceEvents", "SecurityEvent"],
    },
    {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactics": ["Exfiltration"],
        "description": "Exfiltrating staged data over asymmetric, unencrypted, DNS, or non-standard channels.",
        "sentinel_tables": ["CommonSecurityLog", "DeviceNetworkEvents", "DnsEvents", "AzureDiagnostics"],
    },
    {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "tactics": ["Collection"],
        "description": "Unauthorized enumeration and bulk download from Azure Blob Storage, S3, or SharePoint/OneDrive.",
        "sentinel_tables": ["StorageBlobLogs", "OfficeActivity", "CloudAppEvents", "AWSCloudTrail"],
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactics": ["Impact"],
        "description": "Ransomware file/blob encryption and shadow copy deletion.",
        "sentinel_tables": ["DeviceFileEvents", "DeviceProcessEvents", "StorageBlobLogs", "SecurityAlert"],
    },
)


def _defang_one(val: str) -> str:
    out = val.strip()
    out = re.sub(r"(?i)\bhttps://", "hxxps[:]//", out)
    out = re.sub(r"(?i)\bhttp://", "hxxp[:]//", out)
    out = re.sub(r"(?i)\bftp://", "fxp[:]//", out)
    out = out.replace("@", "[@]")
    out = re.sub(r"\.(?!\])", "[.]", out)
    return out


def _refang_one(val: str) -> str:
    out = val.strip()
    out = re.sub(r"(?i)\bhxxps\[:\]//", "https://", out)
    out = re.sub(r"(?i)\bhxxps://", "https://", out)
    out = re.sub(r"(?i)\bhxxp\[:\]//", "http://", out)
    out = re.sub(r"(?i)\bhxxp://", "http://", out)
    out = re.sub(r"(?i)\bfxp\[:\]//", "ftp://", out)
    out = out.replace("[:]", ":").replace("[.]", ".").replace("(.)", ".").replace("[@]", "@")
    return out


async def _soc_defang_ioc(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    mode = str(args.get("mode") or "defang").strip().lower()
    if mode not in ("defang", "refang"):
        return err("mode must be 'defang' or 'refang'.")
    items: list[str] = []
    if args.get("value"):
        items.append(str(args["value"]))
    for raw in args.get("values") or []:
        if str(raw or "").strip():
            items.append(str(raw))
    if not items:
        return err("Provide 'value' or 'values' containing at least one IOC.")
    fn = _defang_one if mode == "defang" else _refang_one
    results = [{"input": v.strip(), "output": fn(v)} for v in items[:200]]
    return ok(json.dumps({"mode": mode, "count": len(results), "results": results}, indent=2))


def _classify_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if str(addr) in ("169.254.169.254", "fd00:ec2::254"):
        return "cloud_imds"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return "cgnat"
    if addr.is_private:
        return "private"
    if addr.is_global:
        return "public"
    return "reserved"


async def _soc_cidr_check(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    ip_raw = str(args.get("ip") or "").strip()
    cidr_list: list[str] = []
    if args.get("cidr"):
        cidr_list.append(str(args["cidr"]).strip())
    for c in args.get("cidrs") or []:
        if str(c or "").strip():
            cidr_list.append(str(c).strip())
    if not ip_raw and not cidr_list:
        return err("Provide 'ip', 'cidr', or 'cidrs'.")

    payload: dict[str, Any] = {}
    addr_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if ip_raw:
        try:
            addr_obj = ipaddress.ip_address(_refang_one(ip_raw))
        except ValueError:
            return err(f"Invalid IP address: '{ip_raw}'.")
        payload["ip"] = {
            "address": str(addr_obj),
            "version": addr_obj.version,
            "classification": _classify_ip(addr_obj),
            "reverse_pointer": addr_obj.reverse_pointer,
        }

    networks_out: list[dict[str, Any]] = []
    matches: list[str] = []
    for raw_net in cidr_list[:100]:
        try:
            net = ipaddress.ip_network(_refang_one(raw_net), strict=False)
        except ValueError:
            return err(f"Invalid CIDR network: '{raw_net}'.")
        contained = bool(addr_obj is not None and addr_obj.version == net.version and addr_obj in net)
        if contained:
            matches.append(str(net))
        networks_out.append({
            "cidr": str(net),
            "version": net.version,
            "network_address": str(net.network_address),
            "broadcast_address": str(net.broadcast_address),
            "netmask": str(net.netmask),
            "prefixlen": net.prefixlen,
            "num_addresses": net.num_addresses,
            **({"contains_ip": contained} if addr_obj is not None else {}),
        })
    if networks_out:
        payload["networks"] = networks_out
    if addr_obj is not None and networks_out:
        payload["matched_cidrs"] = matches
        payload["is_match"] = bool(matches)
    return ok(json.dumps(payload, indent=2))


def _try_b64_bytes(s: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", s)
    if not cleaned:
        return None
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        # Handle URL-safe base64 variants as well as standard base64
        if "-" in cleaned or "_" in cleaned:
            return base64.urlsafe_b64decode(cleaned)
        return base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError):
        return None


_EMBEDDED_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{20,})(?![A-Za-z0-9+/=_-])")
_EXTRACT_URL_RE = re.compile(r"https?://[^\s\"'<>`|;)]+", re.IGNORECASE)
_EXTRACT_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EXTRACT_STAGING_PATH_RE = re.compile(
    r"(?:/dev/shm/[^\s\"';|)&]+|/tmp/[^\s\"';|)&]+|/var/tmp/[^\s\"';|)&]+|/proc/self/[^\s\"';|)&]+"
    r"|[A-Za-z]:\\(?:Users\\Public|Windows\\Temp|Temp|ProgramData)\\[^\s\"';|)&]+)",
    re.IGNORECASE,
)
_EXTRACT_PORT_RE = re.compile(
    r"(?::(\d{2,5})\b|--port[=\s]+(\d{2,5})\b|-p\s+(\d{2,5})\b)"
)


def _decode_bytes_to_printable(raw: bytes) -> tuple[str, str] | None:
    """Decode raw bytes (trying gzip/zlib decompression first, then UTF-8 / UTF-16LE)."""
    if not raw:
        return None
    # 1. Check GZIP magic header (1f 8b)
    if len(raw) >= 10 and raw[:2] == b"\x1f\x8b":
        try:
            decomp = gzip.decompress(raw[: 512 * 1024])
            sub = _decode_bytes_to_printable(decomp)
            if sub:
                return f"gzip+{sub[0]}", sub[1]
        except Exception:  # noqa: BLE001
            pass
    # 2. Try raw/zlib inflate (e.g. PowerShell DeflateStream or python zlib.decompress)
    for wbits, label in ((zlib.MAX_WBITS, "zlib"), (-zlib.MAX_WBITS, "deflate")):
        try:
            decomp_z = zlib.decompress(raw[: 512 * 1024], wbits)
            if decomp_z and len(decomp_z) <= 512 * 1024:
                sub_z = _decode_bytes_to_printable(decomp_z)
                if sub_z:
                    return f"{label}+{sub_z[0]}", sub_z[1]
        except Exception:  # noqa: BLE001
            pass
    # 3. UTF-16LE (PowerShell -EncodedCommand) when null bytes interleave ASCII
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) >= max(1, len(raw) // 6):
        try:
            txt16 = raw.decode("utf-16le")
            ratio16 = sum(ch.isprintable() or ch in "\r\n\t" for ch in txt16) / max(1, len(txt16))
            if ratio16 >= 0.85:
                return "utf16le", txt16[:_MAX_BODY_CHARS]
        except UnicodeDecodeError:
            pass
    # 4. UTF-8 printable text
    try:
        txt8 = raw.decode("utf-8")
        ratio8 = sum(ch.isprintable() or ch in "\r\n\t" for ch in txt8) / max(1, len(txt8))
        if ratio8 >= 0.85:
            return "utf8", txt8[:_MAX_BODY_CHARS]
    except UnicodeDecodeError:
        pass
    return None


def _extract_payload_indicators(texts: list[str]) -> dict[str, list[Any]]:
    urls: list[str] = []
    ipv4s: list[str] = []
    staging_paths: list[str] = []
    ports: list[int] = []
    for txt in texts:
        for u in _EXTRACT_URL_RE.findall(txt):
            if u not in urls:
                urls.append(u)
        for ip_cand in _EXTRACT_IPV4_RE.findall(txt):
            try:
                ip_obj = ipaddress.ip_address(ip_cand)
                s_ip = str(ip_obj)
                if s_ip not in ipv4s:
                    ipv4s.append(s_ip)
            except ValueError:
                pass
        for sp in _EXTRACT_STAGING_PATH_RE.findall(txt):
            if sp not in staging_paths:
                staging_paths.append(sp)
        for g1, g2, g3 in _EXTRACT_PORT_RE.findall(txt):
            p_str = g1 or g2 or g3
            try:
                p_num = int(p_str)
                if 1 <= p_num <= 65535 and p_num not in ports:
                    ports.append(p_num)
            except ValueError:
                pass
    return {
        "urls": urls[:25],
        "ipv4s": ipv4s[:25],
        "staging_paths": staging_paths[:25],
        "ports": ports[:20],
    }


def decode_payload_multilayer(payload: str, *, max_layers: int = 5) -> dict[str, Any]:
    """Safely peel nested Base64, Gzip/Zlib, PowerShell UTF-16LE, Hex, and URL layers in memory."""
    text = (payload or "").strip()
    if not text:
        return {"layers": [], "final_decoded": "", "extracted_indicators": {}}

    layers: list[dict[str, Any]] = []
    seen: set[str] = {text}
    current = text

    for depth in range(1, max(1, min(max_layers, 8)) + 1):
        next_step: tuple[str, str] | None = None

        # Check PowerShell -enc / FromBase64String(...) or Bash `echo <B64> | base64 -d`
        ps_match = re.search(
            r"(?i)(?:-(?:e|ec|enc|encodedcommand)\s+|FromBase64String\(\s*['\"]|b64decode\(\s*['\"])([A-Za-z0-9+/=_-]{12,})",
            current,
        )
        if ps_match:
            raw_ps = _try_b64_bytes(ps_match.group(1))
            dec_ps = _decode_bytes_to_printable(raw_ps) if raw_ps else None
            if dec_ps and dec_ps[1].strip() and dec_ps[1].strip() not in seen:
                next_step = (f"base64+{dec_ps[0]}", dec_ps[1].strip())

        # Check whole-string Base64
        if next_step is None and re.fullmatch(r"[A-Za-z0-9+/=\s_-]{12,}", current):
            raw_whole = _try_b64_bytes(current)
            dec_whole = _decode_bytes_to_printable(raw_whole) if raw_whole else None
            if dec_whole and dec_whole[1].strip() and dec_whole[1].strip() not in seen:
                next_step = (f"base64+{dec_whole[0]}", dec_whole[1].strip())

        # Check embedded Base64 blobs inside CLI pipelines (e.g. `echo H4sIA... | base64 -d | gzip -d | sh`)
        if next_step is None:
            best_embedded: tuple[int, str, str] | None = None
            for tok in _EMBEDDED_B64_TOKEN_RE.findall(current):
                # Skip plain hex/hashes or filesystem paths without base64 entropy
                if re.fullmatch(r"[0-9a-fA-F]{32,64}", tok):
                    continue
                raw_tok = _try_b64_bytes(tok)
                if not raw_tok or len(raw_tok) < 8:
                    continue
                dec_tok = _decode_bytes_to_printable(raw_tok)
                if not dec_tok:
                    continue
                candidate_txt = dec_tok[1].strip()
                if len(candidate_txt) < 4 or candidate_txt in seen:
                    continue
                # Require meaningful command/script/URL structure or gzip header so random IDs aren't misdecoded
                looks_meaningful = (
                    "gzip" in dec_tok[0]
                    or "zlib" in dec_tok[0]
                    or "utf16le" in dec_tok[0]
                    or " " in candidate_txt
                    or "/" in candidate_txt
                    or ";" in candidate_txt
                )
                if looks_meaningful and (best_embedded is None or len(candidate_txt) > best_embedded[0]):
                    best_embedded = (len(candidate_txt), f"embedded_base64+{dec_tok[0]}", candidate_txt)
            if best_embedded is not None:
                next_step = (best_embedded[1], best_embedded[2])

        # Check hex sequences (`\x41\x42...` or pure hex)
        if next_step is None:
            hex_escapes = re.findall(r"(?:\\x[0-9a-fA-F]{2}){4,}", current)
            if hex_escapes:
                longest_hex = max(hex_escapes, key=len)
                raw_hx = bytes.fromhex(longest_hex.replace("\\x", ""))
                dec_hx = _decode_bytes_to_printable(raw_hx)
                if dec_hx and dec_hx[1].strip() not in seen:
                    next_step = (f"hex_escape+{dec_hx[0]}", dec_hx[1].strip())

        if next_step is None:
            break

        method_name, decoded_text = next_step
        layers.append({
            "layer": depth,
            "encoding": method_name,
            "decoded": decoded_text[:_MAX_BODY_CHARS],
        })
        seen.add(decoded_text)
        current = decoded_text

    all_texts = [text, *(ly["decoded"] for ly in layers)]
    return {
        "layers": layers,
        "final_decoded": layers[-1]["decoded"] if layers else "",
        "extracted_indicators": _extract_payload_indicators(all_texts),
    }


async def _soc_decode_payload(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    payload = str(args.get("payload") or "").strip()
    if not payload:
        return err("Provide a non-empty 'payload' string to decode.")
    if len(payload) > _MAX_PAYLOAD_CHARS:
        return err(f"Payload exceeds maximum length ({_MAX_PAYLOAD_CHARS} characters).")
    encoding = str(args.get("encoding") or "auto").strip().lower()
    allowed = {"auto", "base64", "powershell_b64", "url", "hex", "html"}
    if encoding not in allowed:
        return err(f"encoding must be one of {sorted(allowed)}.")

    candidates: list[dict[str, str]] = []
    multilayer = decode_payload_multilayer(payload) if encoding in ("auto", "base64", "powershell_b64") else {"layers": [], "final_decoded": "", "extracted_indicators": {}}

    if encoding in ("powershell_b64", "auto"):
        # Extract -EncodedCommand / -enc token if full CLI line was pasted.
        m = re.search(r"(?i)-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=_-]{8,})", payload)
        token = m.group(1) if m else payload
        raw = _try_b64_bytes(token)
        if raw and len(raw) >= 2 and len(raw) % 2 == 0:
            try:
                decoded_ps = raw.decode("utf-16le")
                if sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded_ps) / max(1, len(decoded_ps)) >= 0.85:
                    candidates.append({"encoding": "powershell_utf16le_base64", "decoded": decoded_ps[:_MAX_BODY_CHARS]})
            except UnicodeDecodeError:
                pass

    if encoding in ("base64", "auto"):
        raw = _try_b64_bytes(payload)
        if raw:
            dec_b = _decode_bytes_to_printable(raw)
            if dec_b:
                enc_label = "base64_utf8" if dec_b[0] == "utf8" else f"base64_{dec_b[0]}"
                candidates.append({"encoding": enc_label, "decoded": dec_b[1][:_MAX_BODY_CHARS]})
            else:
                try:
                    decoded_utf8 = raw.decode("utf-8")
                    if sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded_utf8) / max(1, len(decoded_utf8)) >= 0.85:
                        candidates.append({"encoding": "base64_utf8", "decoded": decoded_utf8[:_MAX_BODY_CHARS]})
                except UnicodeDecodeError:
                    if encoding == "base64":
                        candidates.append({"encoding": "base64_hex", "decoded": raw.hex()[:_MAX_BODY_CHARS]})

    for ly in multilayer.get("layers") or []:
        if not any(c["decoded"] == ly["decoded"] for c in candidates):
            candidates.append({"encoding": str(ly["encoding"]), "decoded": str(ly["decoded"])})

    if encoding in ("hex", "auto"):
        hex_clean = re.sub(r"^(?:0x|\\x)", "", payload.strip(), flags=re.IGNORECASE)
        hex_clean = re.sub(r"(\\x|\s+)", "", hex_clean)
        if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
            try:
                raw_hex = bytes.fromhex(hex_clean)
                text_hex = raw_hex.decode("utf-8", errors="replace")
                candidates.append({"encoding": "hex", "decoded": text_hex[:_MAX_BODY_CHARS]})
            except ValueError:
                pass

    if encoding in ("url", "auto"):
        unq = unquote(payload)
        if unq != payload or encoding == "url":
            candidates.append({"encoding": "url", "decoded": unq[:_MAX_BODY_CHARS]})

    if encoding in ("html", "auto"):
        unh = html.unescape(payload)
        if unh != payload or encoding == "html":
            candidates.append({"encoding": "html", "decoded": unh[:_MAX_BODY_CHARS]})

    if not candidates:
        return err("Could not decode payload with the requested encoding.")
    out_obj: dict[str, Any] = {
        "requested_encoding": encoding,
        "candidates": candidates,
    }
    if multilayer.get("layers"):
        out_obj["layers"] = multilayer["layers"]
        out_obj["final_decoded"] = multilayer["final_decoded"]
    if any((multilayer.get("extracted_indicators") or {}).values()):
        out_obj["extracted_indicators"] = multilayer["extracted_indicators"]
    return ok(json.dumps(out_obj, indent=2))


async def _soc_mitre_lookup(_config: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query") or args.get("technique_id") or "").strip()
    if not query:
        return err("Provide 'query' (MITRE technique ID such as 'T1059.001' or keyword such as 'powershell' / 'token').")
    q_low = query.lower()
    ranked: list[tuple[int, dict[str, Any]]] = []
    for entry in _MITRE_CATALOG:
        tid = entry["id"].lower()
        haystack = " ".join([
            tid,
            entry["name"].lower(),
            entry["description"].lower(),
            " ".join(t.lower() for t in entry["tactics"]),
            " ".join(tb.lower() for tb in entry["sentinel_tables"]),
        ])
        if q_low == tid:
            ranked.append((0, entry))
        elif tid.startswith(q_low):
            ranked.append((1, entry))
        elif q_low in haystack:
            ranked.append((2, entry))
    ranked.sort(key=lambda pair: pair[0])
    matches = [entry for _, entry in ranked]
    return ok(json.dumps({"query": query, "count": len(matches), "techniques": matches[:25]}, indent=2))


# --- tool registry --------------------------------------------------------------------
def _tools() -> list[ConnectorTool]:
    return [
        ConnectorTool(
            name="soc_defang_ioc",
            description="Defang or refang security IOCs (URLs, domains, IP addresses, email addresses) "
            "so malicious indicators are safe to paste into reports, tickets, and notifications.",
            parameters={
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "Single IOC string to defang or refang."},
                    "values": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Batch of IOC strings to defang or refang.",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["defang", "refang"],
                        "description": "Transform direction (default 'defang').",
                    },
                },
            },
            kind="read",
            handler=_soc_defang_ioc,
        ),
        ConnectorTool(
            name="soc_cidr_check",
            description="Check IPv4/IPv6 classification (public, RFC1918 private, CGNAT, loopback, cloud IMDS) "
            "and test whether an IP belongs to one or more CIDR subnets.",
            parameters={
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 or IPv6 address to inspect."},
                    "cidr": {"type": "string", "description": "CIDR block, e.g. '10.24.0.0/16'."},
                    "cidrs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of CIDR blocks to test against.",
                    },
                },
            },
            kind="read",
            handler=_soc_cidr_check,
        ),
        ConnectorTool(
            name="soc_decode_payload",
            description="Safely decode obfuscated attacker command lines or indicators in-memory "
            "(PowerShell -EncodedCommand UTF-16LE Base64, standard Base64, URL encoding, hex, HTML entities).",
            parameters={
                "type": "object",
                "properties": {
                    "payload": {"type": "string", "description": "Encoded string or PowerShell -enc command line."},
                    "encoding": {
                        "type": "string",
                        "enum": ["auto", "powershell_b64", "base64", "url", "hex", "html"],
                        "description": "Encoding format (default 'auto').",
                    },
                },
                "required": ["payload"],
            },
            kind="read",
            handler=_soc_decode_payload,
        ),
        ConnectorTool(
            name="soc_mitre_lookup",
            description="Look up MITRE ATT&CK Enterprise techniques, tactics, descriptions, and recommended "
            "Microsoft Sentinel hunting tables by technique ID (e.g. 'T1078', 'T1059.001') or keyword.",
            parameters={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Technique ID (e.g. T1528) or keyword (e.g. 'token', 'powershell', 'SigninLogs').",
                    },
                },
                "required": ["query"],
            },
            kind="read",
            handler=_soc_mitre_lookup,
        ),
        ConnectorTool(
            name="net_web_fetch",
            description="Download a web page or URL over http/https and return its text "
            "(HTML stripped to readable text by default). Use for docs, status pages, APIs.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "The http(s) URL to fetch."},
                    "strip_html": {"type": "boolean", "description": "Strip HTML to plain text (default true)."},
                    "timeout_seconds": {"type": "number", "description": "Request timeout (max 30)."},
                },
                "required": ["url"],
            },
            kind="read",
            handler=_web_fetch,
        ),
        ConnectorTool(
            name="net_http_request",
            description="Make a read-only HTTP request (GET/HEAD/OPTIONS) and return the "
            "status, response headers, and a body snippet. Use to probe an endpoint.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS"]},
                    "timeout_seconds": {"type": "number"},
                },
                "required": ["url"],
            },
            kind="read",
            handler=_http_request,
        ),
        ConnectorTool(
            name="net_dns_lookup",
            description="Resolve a hostname to its IP addresses (A/AAAA), or reverse-resolve "
            "an IP to a hostname.",
            parameters={
                "type": "object",
                "properties": {"host": {"type": "string", "description": "Hostname or IP."}},
                "required": ["host"],
            },
            kind="read",
            handler=_dns_lookup,
        ),
        ConnectorTool(
            name="net_port_check",
            description="Check whether a TCP port is open/reachable on a host (connect test).",
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "port": {"type": "integer", "description": "TCP port (1-65535)."},
                    "timeout_seconds": {"type": "number"},
                },
                "required": ["host", "port"],
            },
            kind="read",
            handler=_port_check,
        ),
        ConnectorTool(
            name="net_ping",
            description="Ping a host to test reachability and round-trip latency.",
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "count": {"type": "integer", "description": "Echo requests (1-10, default 4)."},
                    "timeout_seconds": {"type": "number"},
                },
                "required": ["host"],
            },
            kind="read",
            handler=_ping,
        ),
        ConnectorTool(
            name="net_traceroute",
            description="Trace the network route (hops) to a host to locate where traffic "
            "slows or stops.",
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "max_hops": {"type": "integer", "description": "Max hops (1-30, default 30)."},
                },
                "required": ["host"],
            },
            kind="read",
            handler=_traceroute,
        ),
    ]


def builtin_tools(allowed_tool_names: list[str] | None = None) -> list[ConnectorTool]:
    """The enabled built-in tools (empty when the admin kill-switch is off).

    Respects ``builtin_tools_enabled`` and an optional per-tool disable list, and applies
    the same name allow-list filter used to scope custom agents.
    """
    s = _settings()
    if not bool(s.get("builtin_tools_enabled", True)):
        return []
    disabled = {str(n) for n in (s.get("builtin_tools_disabled") or [])}
    allow = set(allowed_tool_names) if allowed_tool_names is not None else None
    out = []
    for t in _tools():
        if t.name in disabled:
            continue
        if allow is not None and t.name not in allow:
            continue
        out.append(t)
    return out


def builtin_tool_catalog() -> list[dict[str, str]]:
    """All built-in tools (ignoring the enable flag) for the admin Tools page."""
    return [{"name": t.name, "description": t.description, "kind": t.kind} for t in _tools()]
