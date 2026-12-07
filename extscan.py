#!/usr/bin/env python3
"""ExtScan 2.0 - conservative external attack-surface inventory for authorized assets.

Only scan assets explicitly listed in config.json. HTTP checks use GET only,
TLS certificate verification is enabled, redirects are not followed, and API
specification URLs are independently scope-checked.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = "2.1.0"
USER_AGENT = f"ExtScan/{VERSION} (authorized defensive assessment)"
RISKY_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
FALLBACK_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433,
                  1521, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000,
                  8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_RATE = 100
MAX_WORKERS = 32
MAX_RESPONSE_BYTES = 1_000_000

TLS_CONTEXT = ssl.create_default_context()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow redirects; a redirect target may be outside approved scope."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(
    NoRedirect,
    urllib.request.HTTPSHandler(context=TLS_CONTEXT),
)


def log(message: str) -> None:
    print(f"[{datetime.now().astimezone().strftime('%H:%M:%S')}] {message}", flush=True)


def http_get(url: str, headers: dict | None = None, timeout: int = 8,
             limit: int = MAX_RESPONSE_BYTES) -> tuple[int | None, dict, bytes]:
    """Perform a bounded GET. Redirects are returned as HTTP errors, never followed."""
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}, method="GET"
    )
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read(limit)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(limit)
        except OSError:
            body = b""
        return exc.code, dict(exc.headers or {}), body
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError, ValueError):
        return None, {}, b""


def finding(kind: str, severity: str, target: str, detail: str) -> dict:
    return {"id": f"{kind}|{target}", "kind": kind, "sev": severity,
            "target": target, "detail": detail}


def normalize_domain(value: str) -> str:
    value = str(value).strip().lower().rstrip(".")
    if not value or "/" in value or ":" in value or " " in value:
        raise ValueError(f"Invalid domain: {value!r}")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
        raise ValueError(f"Invalid domain: {value!r}")
    return value


def validate_config(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("Configuration root must be a JSON object")
    domains = raw.get("domains")
    if not isinstance(domains, list) or not domains:
        raise ValueError("domains must be a non-empty list of approved root domains")
    raw["domains"] = sorted({normalize_domain(d) for d in domains})

    cidrs = raw.get("cidrs", [])
    if not isinstance(cidrs, list):
        raise ValueError("cidrs must be a list")
    try:
        raw["cidrs"] = [str(ipaddress.ip_network(c, strict=False)) for c in cidrs]
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR in config: {exc}") from exc

    rate = raw.get("rate", 10)
    if not isinstance(rate, int) or isinstance(rate, bool) or not 1 <= rate <= MAX_RATE:
        raise ValueError(f"rate must be an integer from 1 to {MAX_RATE}")
    raw["rate"] = rate
    delay = raw.get("delay_seconds", 0.5)
    if not isinstance(delay, (int, float)) or isinstance(delay, bool) or not 0 <= delay <= 30:
        raise ValueError("delay_seconds must be between 0 and 30")
    raw["delay_seconds"] = float(delay)

    ports = raw.get("allowed_ports", [80, 443])
    if not isinstance(ports, list) or any(not isinstance(p, int) or not 1 <= p <= 65535 for p in ports):
        raise ValueError("allowed_ports must contain TCP port numbers from 1 to 65535")
    raw["allowed_ports"] = sorted(set(ports))

    apis = raw.get("apis", [])
    if not isinstance(apis, list):
        raise ValueError("apis must be a list")
    for api in apis:
        if not isinstance(api, dict):
            raise ValueError("Each API entry must be an object")
        base = urlparse(api.get("base_url", ""))
        if base.scheme != "https" or not base.hostname or base.username or base.password:
            raise ValueError("API base_url must be an HTTPS URL without embedded credentials")
        api["base_url"] = api["base_url"].rstrip("/")
        spec = api.get("spec", "")
        parsed_spec = urlparse(spec)
        if parsed_spec.scheme:
            if parsed_spec.scheme != "https" or not parsed_spec.hostname:
                raise ValueError("Remote API specs must use HTTPS")
        elif not Path(spec).is_file():
            raise ValueError(f"Local API spec does not exist: {spec}")
        bola = api.get("bola")
        if bola:
            for key in ("token_a_env", "token_b_env", "paths", "a_owned_ids"):
                if key not in bola:
                    raise ValueError(f"BOLA configuration missing {key}")
            if not isinstance(bola["paths"], list) or not isinstance(bola["a_owned_ids"], list):
                raise ValueError("BOLA paths and a_owned_ids must be lists")
            if any("{id}" not in p or not p.startswith("/") for p in bola["paths"]):
                raise ValueError("Each BOLA path must start with / and contain {id}")
    return raw


def in_scope_host(host: str | None, cfg: dict) -> bool:
    if not host:
        return False
    try:
        host = normalize_domain(host)
    except ValueError:
        return False
    return any(host == domain or host.endswith("." + domain) for domain in cfg["domains"])


def in_scope_url(url: str, cfg: dict) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        return (parsed.scheme in ("http", "https") and in_scope_host(parsed.hostname, cfg)
                and not parsed.username and not parsed.password)
    except ValueError:
        return False


def ip_in_cidrs(ip: str, cfg: dict) -> bool:
    try:
        address = ipaddress.ip_address(ip)
        return any(address in ipaddress.ip_network(c) for c in cfg.get("cidrs", []))
    except ValueError:
        return False


def url_in_scope(url: str, cfg: dict) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and in_scope_host(parsed.hostname, cfg)


def discover(cfg: dict) -> set[str]:
    hosts = set(cfg["domains"])
    if shutil.which("subfinder"):
        for domain in cfg["domains"]:
            try:
                result = subprocess.run(["subfinder", "-d", domain, "-silent"],
                                        capture_output=True, text=True, timeout=180, check=False)
                if result.returncode == 0:
                    hosts.update(result.stdout.split())
            except (OSError, subprocess.TimeoutExpired):
                log(f"subfinder timed out or failed for {domain}")
    for domain in cfg["domains"]:
        status, _, body = http_get(f"https://crt.sh/?q=%25.{domain}&output=json",
                                   timeout=20, limit=5_000_000)
        if status == 200:
            try:
                for row in json.loads(body):
                    for name in row.get("name_value", "").splitlines():
                        candidate = name.strip().lstrip("*.").lower()
                        if candidate:
                            hosts.add(candidate)
            except (json.JSONDecodeError, AttributeError, TypeError):
                log(f"Could not parse certificate-transparency results for {domain}")
    scoped = {host for host in hosts if in_scope_host(host, cfg)}
    log(f"Discovered {len(scoped)} in-scope hostnames")
    return scoped


def resolve(hosts: set[str]) -> dict[str, list[str]]:
    def one(host: str):
        try:
            addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, socket.AF_INET)})
            return host, addresses
        except socket.gaierror:
            return host, []
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(1, len(hosts)))) as pool:
        return {host: ips for host, ips in pool.map(one, sorted(hosts)) if ips}


def tcp_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def port_scan(ips: set[str], cfg: dict) -> set[str]:
    scoped_ips = sorted(ip for ip in ips if ip_in_cidrs(ip, cfg))
    if not scoped_ips:
        log("No resolved IPs fall inside configured CIDRs; port scan skipped")
        return set()
    rate = cfg["rate"]
    found: set[str] = set()
    if shutil.which("naabu"):
        target_file = Path("scan_output") / "targets_ips.txt"
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text("\n".join(scoped_ips) + "\n", encoding="utf-8")
        try:
            result = subprocess.run(["naabu", "-list", str(target_file), "-top-ports", "100",
                                     "-rate", str(rate), "-json", "-silent"],
                                    capture_output=True, text=True, timeout=600, check=False)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    try:
                        item = json.loads(line)
                        ip, port = item.get("ip"), int(item.get("port"))
                        if ip in scoped_ips and ip_in_cidrs(ip, cfg) and 1 <= port <= 65535:
                            found.add(f"{ip}:{port}")
                    except (ValueError, TypeError, json.JSONDecodeError):
                        continue
            else:
                log("naabu returned an error; using conservative Python fallback")
        except (OSError, subprocess.TimeoutExpired):
            log("naabu failed or timed out; using Python fallback")
    if not found:
        pairs = [(ip, port) for ip in scoped_ips for port in FALLBACK_PORTS]
        with ThreadPoolExecutor(max_workers=min(rate, MAX_WORKERS)) as pool:
            for (ip, port), is_open in zip(pairs, pool.map(lambda pair: tcp_open(*pair), pairs)):
                if is_open:
                    found.add(f"{ip}:{port}")
    return found


def port_findings(open_ports: set[str], cfg: dict) -> list[dict]:
    allowed = set(cfg["allowed_ports"])
    results = []
    for host_port in sorted(open_ports):
        ip, port_text = host_port.rsplit(":", 1)
        port = int(port_text)
        if ip_in_cidrs(ip, cfg) and port not in allowed:
            severity = "high" if port in RISKY_PORTS else "medium"
            results.append(finding("port", severity, host_port,
                                   "Open TCP port is not in the configured allowed_ports baseline"))
    return results


def probe(host: str, cfg: dict) -> dict | None:
    if not in_scope_host(host, cfg):
        return None
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        status, headers, body = http_get(url + "/")
        if status is not None:
            match = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            title = match.group(1).strip().decode(errors="replace")[:80] if match else ""
            return {"host": host, "url": url, "status": status,
                    "server": headers.get("Server", ""), "title": title}
    return None


def json_has(body: bytes, *keys: str) -> bool:
    try:
        data = json.loads(body)
        return isinstance(data, dict) and any(key in data for key in keys)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False


def is_api_spec(body: bytes) -> bool:
    try:
        data = json.loads(body)
        return isinstance(data, dict) and ("swagger" in data or "openapi" in data)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False


PATH_CHECKS = [
    ("/.git/HEAD", lambda body: body.strip().startswith(b"ref:"), "high", "Exposed .git metadata"),
    ("/.env", lambda body: b"=" in body and b"<html" not in body.lower()[:300], "high", "Potentially exposed environment file; verify content safely"),
    ("/swagger.json", is_api_spec, "medium", "Public API specification"),
    ("/openapi.json", is_api_spec, "medium", "Public API specification"),
    ("/v2/api-docs", is_api_spec, "medium", "Public API specification"),
    ("/actuator/env", lambda body: json_has(body, "propertySources", "activeProfiles"), "high", "Spring Actuator environment endpoint exposed"),
    ("/graphql?query={__typename}", lambda body: b"__typename" in body, "low", "GraphQL endpoint responds to an introspection-type query"),
    ("/server-status", lambda body: b"Apache Server Status" in body, "medium", "Apache server-status exposed"),
    ("/phpinfo.php", lambda body: b"phpinfo()" in body, "high", "phpinfo page exposed"),
]


def path_checks(live: list[dict], delay: float, cfg: dict) -> list[dict]:
    results = []
    for site in live:
        if not in_scope_host(site.get("host"), cfg):
            continue
        for path, matcher, severity, description in PATH_CHECKS:
            status, _, body = http_get(site["url"] + path)
            if status == 200 and matcher(body):
                results.append(finding("exposed-path", severity, site["url"] + path, description))
            time.sleep(delay)
    return results


def run_nuclei(live: list[dict], cfg: dict) -> list[dict]:
    if not shutil.which("nuclei"):
        log("nuclei not installed; skipping optional template checks")
        return []
    scoped_urls = [site["url"] for site in live if url_in_scope(site["url"], cfg)]
    if not scoped_urls:
        return []
    target_file = Path("scan_output") / "targets_urls.txt"
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text("\n".join(scoped_urls) + "\n", encoding="utf-8")
    try:
        result = subprocess.run(["nuclei", "-l", str(target_file), "-severity", "medium,high,critical",
                                 "-rl", str(max(1, cfg["rate"] // 5)), "-jsonl", "-silent", "-duc"],
                                capture_output=True, text=True, timeout=900, check=False)
    except (OSError, subprocess.TimeoutExpired):
        log("nuclei failed or timed out")
        return []
    findings = []
    if result.returncode != 0:
        log("nuclei returned a non-zero exit status")
    for line in result.stdout.splitlines():
        try:
            item = json.loads(line)
            target = item.get("matched-at", item.get("host", ""))
            if not url_in_scope(target, cfg):
                continue
            severity = str(item["info"].get("severity", "info")).lower()
            if severity not in SEV_ORDER:
                severity = "info"
            findings.append(finding("nuclei:" + item.get("template-id", "unknown"), severity,
                                    target, item["info"].get("name", "Template match; manually validate")))
        except (KeyError, TypeError, json.JSONDecodeError):
            continue
    return findings


def load_spec(source: str, cfg: dict) -> dict:
    parsed = urlparse(source)
    if parsed.scheme:
        if not url_in_scope(source, cfg):
            raise ValueError(f"Remote API spec is outside approved HTTPS scope: {source}")
        status, _, body = http_get(source, limit=2_000_000)
        if status != 200:
            raise ValueError(f"Could not retrieve API spec (HTTP {status})")
        data = json.loads(body)
    else:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("paths", {}), dict):
        raise ValueError("API spec must be a JSON object containing a paths object")
    return data


def api_checks(cfg: dict, delay: float) -> list[dict]:
    results = []
    for api in cfg.get("apis", []):
        base = api["base_url"].rstrip("/")
        if not url_in_scope(base, cfg):
            log(f"API base URL outside approved HTTPS scope; skipped: {base}")
            continue
        try:
            spec = load_spec(api["spec"], cfg)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            log(f"API spec skipped for {base}: {exc}")
            continue
        for path, operations in spec.get("paths", {}).items():
            if not isinstance(operations, dict) or "{" in path or "get" not in operations:
                continue
            target = base + path
            if not url_in_scope(target, cfg):
                continue
            status, _, _ = http_get(target)
            time.sleep(delay)
            if status is not None and 200 <= status < 300:
                operation = operations["get"] if isinstance(operations["get"], dict) else {}
                requires_auth = bool(operation.get("security") or spec.get("security"))
                results.append(finding("api-unauth-review", "low", target,
                    "GET returned 2xx without credentials. This alone does NOT prove sensitive data exposure; manually verify intended access." +
                    (" The specification declares an auth requirement." if requires_auth else " The specification does not declare an auth requirement.")))
        bola = api.get("bola")
        if bola:
            token_a = os.environ.get(bola["token_a_env"])
            token_b = os.environ.get(bola["token_b_env"])
            if not token_a or not token_b:
                log("BOLA check skipped: one or both configured test-token environment variables are missing")
                continue
            for template in bola["paths"]:
                for object_id in bola["a_owned_ids"]:
                    target = base + template.replace("{id}", str(object_id))
                    if not url_in_scope(target, cfg):
                        continue
                    status_a, _, body_a = http_get(target, {"Authorization": f"Bearer {token_a}"})
                    status_b, _, body_b = http_get(target, {"Authorization": f"Bearer {token_b}"})
                    time.sleep(delay)
                    if status_a is not None and 200 <= status_a < 300 and status_b is not None and 200 <= status_b < 300:
                        same_body = bool(body_a and body_b and hashlib.sha256(body_a).digest() == hashlib.sha256(body_b).digest())
                        results.append(finding("api-bola-review", "medium" if same_body else "low", target,
                            "Both test accounts received 2xx for an object assigned to User A" +
                            (" with identical response bodies." if same_body else ".") +
                            " Candidate only: verify object ownership and authorization manually; HTTP status/body equality is not proof of BOLA."))
    return results


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"hosts": [], "ports": [], "findings": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"hosts": data.get("hosts", []), "ports": data.get("ports", []),
                "findings": data.get("findings", [])}
    except (OSError, json.JSONDecodeError, AttributeError):
        log("Previous state file is invalid; starting a fresh comparison baseline")
        return {"hosts": [], "ports": [], "findings": []}


def write_reports(out_dir: Path, hosts: dict, open_ports: set[str], findings: list[dict], previous: dict) -> tuple[Path, Path]:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    previous_findings = set(previous["findings"])
    new_hosts = sorted(set(hosts) - set(previous["hosts"])) if previous["hosts"] else []
    new_ports = sorted(open_ports - set(previous["ports"])) if previous["ports"] else []
    new_findings = [item for item in findings if item["id"] not in previous_findings]
    lines = [f"# ExtScan {VERSION} report {stamp}", "",
             f"- Resolved hosts: {len(hosts)} | open TCP ports: {len(open_ports)}",
             f"- New hosts: {len(new_hosts)} | new open ports: {len(new_ports)}",
             f"- Findings: {len(findings)} | new findings: {len(new_findings)}", "",
             "> Automated results are leads, not proof. Validate findings before remediation decisions.", ""]
    if new_hosts:
        lines += ["## New hosts", *[f"- {host}" for host in new_hosts], ""]
    if new_ports:
        lines += ["## New open ports", *[f"- {port}" for port in new_ports], ""]
    lines.append("## Findings")
    for item in findings:
        tag = "NEW " if item["id"] not in previous_findings else ""
        lines.append(f"- **[{item['sev'].upper()}]** {tag}{item['kind']} — {item['target']} — {item['detail']}")
    report_path = out_dir / f"report-{stamp}.md"
    json_path = out_dir / f"findings-{stamp}.json"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (out_dir / "state.json").write_text(json.dumps({
        "hosts": sorted(hosts), "ports": sorted(open_ports),
        "findings": [item["id"] for item in findings]
    }, indent=2), encoding="utf-8")
    return report_path, json_path


def notify(cfg: dict, message: str) -> None:
    webhook = os.environ.get("SLACK_WEBHOOK")
    if not webhook:
        log("Slack notification skipped; set SLACK_WEBHOOK to enable it")
        return
    parsed = urlparse(webhook)
    if parsed.scheme != "https" or parsed.hostname not in {"hooks.slack.com", "hooks.slack-gov.com"}:
        log("Slack notification skipped: webhook host is not an approved Slack HTTPS host")
        return
    request = urllib.request.Request(webhook, json.dumps({"text": message}).encode(),
                                     {"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10, context=TLS_CONTEXT) as response:
            response.read(1024)
    except (OSError, urllib.error.URLError) as exc:
        log(f"Slack notification failed: {exc}")



def validate_local_test_url(url: str) -> str:
    """Accept only literal loopback IP URLs for the isolated local test mode."""
    try:
        parsed = urlparse(url)
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError as exc:
        raise ValueError("Local test URL must use a literal loopback IP, e.g. http://127.0.0.1:8000") from exc
    if parsed.scheme not in ("http", "https") or not address.is_loopback:
        raise ValueError("Local test mode only permits HTTP(S) URLs on a loopback IP (127.0.0.1 or ::1)")
    if parsed.username or parsed.password or not parsed.port and parsed.port is not None:
        raise ValueError("Invalid local test URL")
    if parsed.query or parsed.fragment:
        raise ValueError("Local test URL must not contain a query or fragment")
    return url.rstrip("/")


def run_local_test(url: str, out_dir: Path) -> tuple[Path, Path, int]:
    """Make one bounded GET to a literal loopback URL and write normal reports."""
    safe_url = validate_local_test_url(url)
    status, headers, body = http_get(safe_url, timeout=3, limit=MAX_RESPONSE_BYTES)
    findings = []
    if status is None:
        findings.append(finding("local-http-check", "info", safe_url,
                                "No HTTP response received from the local test service."))
    else:
        findings.append(finding("local-http-check", "info", safe_url,
                                f"Local service responded with HTTP {status}; response bytes read: {len(body)}."))
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    report = out_dir / f"report-{stamp}.md"
    json_report = out_dir / f"findings-{stamp}.json"
    title = headers.get("Server", "Not disclosed") if headers else "Not available"
    report.write_text(
        f"# ExtScan {VERSION} local test {stamp}\n\n"
        f"- Target: {safe_url}\n- HTTP status: {status if status is not None else 'No response'}\n"
        f"- Server header: {title}\n- Response bytes read: {len(body)}\n\n"
        "> Local-only connectivity check. This is not a vulnerability assessment.\n",
        encoding="utf-8")
    json_report.write_text(json.dumps({
        "mode": "local-only", "target": safe_url, "status": status,
        "response_bytes": len(body), "findings": findings
    }, indent=2), encoding="utf-8")
    return report, json_report, 0 if status is not None else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ExtScan: authorized external attack-surface inventory")
    parser.add_argument("--version", action="version", version=f"ExtScan {VERSION}")
    parser.add_argument("--config", default="config.json", help="path to scan configuration")
    parser.add_argument("--out", default="scan_output", help="directory for reports and state")
    parser.add_argument("--i-have-authorization", action="store_true",
                        help="confirm written authorization for every configured asset")
    parser.add_argument("--no-nuclei", action="store_true", help="skip optional Nuclei checks")
    parser.add_argument("--validate-config", action="store_true", help="validate config and exit without scanning")
    parser.add_argument("--local-test-url", help="perform one HTTP check against a literal loopback IP only (e.g. http://127.0.0.1:8000)")
    args = parser.parse_args()
    if not args.i_have_authorization and not args.validate_config and not args.local_test_url:
        parser.error("refusing to scan without --i-have-authorization")
    try:
        raw = json.loads(Path(args.config).read_text(encoding="utf-8"))
        cfg = validate_config(raw)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        log(f"Configuration error: {exc}")
        return 2
    if args.validate_config:
        log("Configuration is valid. No network scans were performed.")
        return 0

    out_dir = Path(args.out)
    if args.local_test_url:
        try:
            report, json_report, result = run_local_test(args.local_test_url, out_dir)
        except ValueError as exc:
            log(f"Local test URL rejected: {exc}")
            return 2
        log(f"Local-only check complete. Markdown: {report} | JSON: {json_report}")
        return result

    out_dir.mkdir(parents=True, exist_ok=True)
    previous = load_state(out_dir / "state.json")
    log(f"Starting ExtScan {VERSION}; approved domains: {', '.join(cfg['domains'])}")
    discovered = discover(cfg)
    resolved = resolve(discovered)
    all_ips = {ip for addresses in resolved.values() for ip in addresses}
    open_ports = port_scan(all_ips, cfg)
    log(f"Probing {len(resolved)} resolved in-scope hosts")
    with ThreadPoolExecutor(max_workers=min(20, max(1, len(resolved)))) as pool:
        live = [item for item in pool.map(lambda host: probe(host, cfg), sorted(resolved)) if item]
    findings = port_findings(open_ports, cfg)
    findings.extend(path_checks(live, cfg["delay_seconds"], cfg))
    if not args.no_nuclei:
        findings.extend(run_nuclei(live, cfg))
    findings.extend(api_checks(cfg, cfg["delay_seconds"]))
    findings.sort(key=lambda item: (SEV_ORDER.get(item["sev"], 9), item["id"]))
    report, json_report = write_reports(out_dir, resolved, open_ports, findings, previous)
    log(f"Completed. Markdown: {report} | JSON: {json_report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
