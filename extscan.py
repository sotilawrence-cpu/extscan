#!/usr/bin/env python3
"""
extscan.py - external attack surface checker for AUTHORIZED red team use.

Pipeline: discovery -> port exposure -> web probe -> exposed-path checks
          -> nuclei (optional) -> API checks (unauth + BOLA) -> diff vs last run -> report/Slack

Everything is gated by the scope in config.json. Only GET requests are sent.
Optional external tools (used if installed): subfinder, naabu, nuclei.
"""
import argparse, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

UA = "RedTeam-ExtScan/1.0 (authorized security testing)"
RISKY_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
FALLBACK_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 2375, 3000,
                  3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9200,
                  9090, 11211, 27017]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # never follow redirects out of scope
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=CTX))


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def http_get(url, headers=None, timeout=8, limit=200_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(limit)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None, {}, b""


def finding(kind, sev, target, detail):
    return {"id": f"{kind}|{target}", "kind": kind, "sev": sev, "target": target, "detail": detail}


def in_scope_host(host, cfg):
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in cfg["domains"])


def ip_in_cidrs(ip, cfg):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cfg.get("cidrs", []))


# ---------------------------------------------------------------- discovery
def discover(cfg):
    hosts = set(cfg["domains"])
    if shutil.which("subfinder"):
        for d in cfg["domains"]:
            log(f"subfinder {d}")
            out = subprocess.run(["subfinder", "-d", d, "-silent"], capture_output=True, text=True)
            hosts |= set(out.stdout.split())
    for d in cfg["domains"]:  # certificate transparency (no extra tooling needed)
        s, _, b = http_get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=30, limit=20_000_000)
        if s == 200:
            try:
                for row in json.loads(b):
                    for n in row.get("name_value", "").split("\n"):
                        hosts.add(n.strip().lstrip("*.").lower())
            except Exception:
                pass
    hosts = {h for h in hosts if in_scope_host(h, cfg)}
    log(f"{len(hosts)} in-scope hostnames")
    return hosts


def resolve(hosts):
    def one(h):
        try:
            return h, sorted({a[4][0] for a in socket.getaddrinfo(h, None, socket.AF_INET)})
        except Exception:
            return h, []
    with ThreadPoolExecutor(30) as ex:
        return {h: ips for h, ips in ex.map(one, hosts) if ips}


# ---------------------------------------------------------------- ports
def tcp_open(ip, port, t=1.5):
    s = socket.socket()
    s.settimeout(t)
    try:
        s.connect((ip, port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def port_scan(ips, cfg):
    ips = sorted(ip for ip in ips if ip_in_cidrs(ip, cfg))  # only IPs you own
    if not ips:
        log("no resolved IPs inside configured cidrs; skipping port scan")
        return set()
    rate = cfg.get("rate", 300)
    open_ports = set()
    if shutil.which("naabu"):
        log(f"naabu on {len(ips)} IPs")
        Path("targets_ips.txt").write_text("\n".join(ips))
        out = subprocess.run(["naabu", "-list", "targets_ips.txt", "-top-ports", "1000",
                              "-rate", str(rate), "-json", "-silent"], capture_output=True, text=True)
        for line in out.stdout.splitlines():
            try:
                j = json.loads(line)
                open_ports.add(f"{j['ip']}:{j['port']}")
            except Exception:
                pass
    else:
        log(f"python fallback port scan on {len(ips)} IPs ({len(FALLBACK_PORTS)} ports)")
        pairs = [(ip, p) for ip in ips for p in FALLBACK_PORTS]
        with ThreadPoolExecutor(min(rate, 200)) as ex:
            for (ip, p), ok in zip(pairs, ex.map(lambda x: tcp_open(*x), pairs)):
                if ok:
                    open_ports.add(f"{ip}:{p}")
    return open_ports


def port_findings(open_ports, cfg):
    allowed = set(cfg.get("allowed_ports", [80, 443]))
    out = []
    for hp in sorted(open_ports):
        ip, port = hp.rsplit(":", 1)
        if int(port) not in allowed:
            sev = "high" if int(port) in RISKY_PORTS else "medium"
            out.append(finding("port", sev, hp, "Open port not in allowed_ports baseline"))
    return out


# ---------------------------------------------------------------- web
def probe(host):
    for scheme in ("https", "http"):
        s, h, b = http_get(f"{scheme}://{host}/")
        if s is not None:
            m = re.search(rb"<title[^>]*>(.*?)</title>", b, re.I | re.S)
            return {"host": host, "url": f"{scheme}://{host}", "status": s,
                    "server": h.get("Server", ""), "title": (m.group(1).strip().decode(errors="ignore")[:80] if m else "")}
    return None


def _json_has(b, *keys):
    try:
        d = json.loads(b)
        return any(k in d for k in keys)
    except Exception:
        return False


def _spec(b):
    return _json_has(b, "swagger", "openapi")


PATH_CHECKS = [
    ("/.git/HEAD", lambda b: b.strip().startswith(b"ref:"), "high", "Exposed .git directory"),
    ("/.env", lambda b: b"=" in b and b"<html" not in b.lower()[:300], "high", "Exposed .env file"),
    ("/swagger.json", _spec, "medium", "Public API spec"),
    ("/openapi.json", _spec, "medium", "Public API spec"),
    ("/v2/api-docs", _spec, "medium", "Public API spec"),
    ("/actuator/env", lambda b: _json_has(b, "propertySources", "activeProfiles"), "high", "Spring Actuator env exposed"),
    ("/graphql?query={__typename}", lambda b: b"__typename" in b, "low", "GraphQL endpoint reachable"),
    ("/server-status", lambda b: b"Apache Server Status" in b, "medium", "Apache server-status exposed"),
    ("/phpinfo.php", lambda b: b"phpinfo()" in b, "high", "phpinfo exposed"),
]


def path_checks(live, delay):
    out = []
    for site in live:
        for path, ok, sev, desc in PATH_CHECKS:
            s, _, b = http_get(site["url"] + path)
            if s == 200 and ok(b):
                out.append(finding("exposed-path", sev, site["url"] + path, desc))
            time.sleep(delay)
    return out


def run_nuclei(live, cfg):
    if not shutil.which("nuclei"):
        log("nuclei not installed; skipping template scan")
        return []
    Path("targets_urls.txt").write_text("\n".join(s["url"] for s in live))
    log(f"nuclei on {len(live)} URLs")
    out = subprocess.run(["nuclei", "-l", "targets_urls.txt", "-severity", "medium,high,critical",
                          "-rl", str(cfg.get("rate", 50) // 5 or 10), "-jsonl", "-silent", "-duc"],
                         capture_output=True, text=True)
    res = []
    for line in out.stdout.splitlines():
        try:
            j = json.loads(line)
            res.append(finding("nuclei:" + j.get("template-id", "?"), j["info"]["severity"],
                               j.get("matched-at", j.get("host", "")), j["info"].get("name", "")))
        except Exception:
            pass
    return res


# ---------------------------------------------------------------- API checks
def load_spec(src):
    if src.startswith("http"):
        s, _, b = http_get(src, limit=5_000_000)
        return json.loads(b) if s == 200 else {}
    return json.loads(Path(src).read_text())


def api_checks(cfg, delay):
    out = []
    for api in cfg.get("apis", []):
        base = api["base_url"].rstrip("/")
        if not in_scope_host(urlparse(base).hostname, cfg):
            log(f"API {base} out of scope; skipped")
            continue
        spec = load_spec(api["spec"])
        for path, ops in spec.get("paths", {}).items():
            if "{" in path or "get" not in ops:
                continue
            s, _, _ = http_get(base + path)
            time.sleep(delay)
            if s and 200 <= s < 300:
                secured = bool(ops["get"].get("security") or spec.get("security"))
                out.append(finding("api-unauth", "high" if secured else "low", base + path,
                                   "Responds 2xx without credentials" +
                                   (" but spec declares auth" if secured else " (spec declares no auth; confirm intended)")))
        b = api.get("bola")  # broken object-level authorization: user B reads user A's objects
        if b:
            ta, tb = os.environ.get(b["token_a_env"]), os.environ.get(b["token_b_env"])
            if ta and tb:
                for tmpl in b["paths"]:
                    for oid in b["a_owned_ids"]:
                        url = base + tmpl.replace("{id}", str(oid))
                        sa, _, _ = http_get(url, {"Authorization": "Bearer " + ta})
                        sb, _, bb = http_get(url, {"Authorization": "Bearer " + tb})
                        time.sleep(delay)
                        if sa and sb and 200 <= sa < 300 and 200 <= sb < 300 and bb:
                            out.append(finding("api-bola", "critical", url,
                                               "User B can read an object owned by user A"))
            else:
                log("BOLA tokens not found in environment; skipped")
    return out


# ---------------------------------------------------------------- reporting
def notify(cfg, text):
    url = cfg.get("slack_webhook") or os.environ.get("SLACK_WEBHOOK")
    if url:
        req = urllib.request.Request(url, json.dumps({"text": text}).encode(),
                                     {"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
        except Exception as e:
            log(f"slack failed: {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--out", default="scan_output")
    ap.add_argument("--i-have-authorization", action="store_true",
                    help="confirm you are authorized to test everything in the config scope")
    ap.add_argument("--no-nuclei", action="store_true")
    a = ap.parse_args()
    if not a.i_have_authorization:
        sys.exit("Refusing to run: pass --i-have-authorization to confirm written authorization.")

    cfg = json.loads(Path(a.config).read_text())
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    delay = cfg.get("delay_seconds", 0.2)
    state_file = out / "state.json"
    prev = json.loads(state_file.read_text()) if state_file.exists() else {"hosts": [], "ports": [], "findings": []}

    hosts = discover(cfg)
    resolved = resolve(hosts)
    all_ips = {ip for ips in resolved.values() for ip in ips}
    open_ports = port_scan(all_ips, cfg)

    log(f"probing {len(resolved)} live-DNS hosts")
    with ThreadPoolExecutor(20) as ex:
        live = [r for r in ex.map(probe, sorted(resolved)) if r]

    findings = port_findings(open_ports, cfg)
    findings += path_checks(live, delay)
    if not a.no_nuclei:
        findings += run_nuclei(live, cfg)
    findings += api_checks(cfg, delay)
    findings.sort(key=lambda f: (SEV_ORDER.get(f["sev"], 9), f["id"]))

    seen = set(prev["findings"])
    new_hosts = sorted(set(resolved) - set(prev["hosts"])) if prev["hosts"] else []
    new_ports = sorted(open_ports - set(prev["ports"])) if prev["ports"] else []
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")

    lines = [f"# External scan report {stamp}", "",
             f"- Hostnames resolved: {len(resolved)} | live web: {len(live)} | open ports: {len(open_ports)}",
             f"- New hosts since last run: {len(new_hosts)} | new open ports: {len(new_ports)}",
             f"- Findings: {len(findings)} ({sum(f['id'] not in seen for f in findings)} new)", ""]
    if new_hosts:
        lines += ["## New hosts"] + [f"- {h}" for h in new_hosts] + [""]
    if new_ports:
        lines += ["## New open ports"] + [f"- {p}" for p in new_ports] + [""]
    lines.append("## Findings")
    for f in findings:
        tag = "NEW " if f["id"] not in seen else ""
        lines.append(f"- **[{f['sev'].upper()}]** {tag}{f['kind']} - {f['target']} - {f['detail']}")
    (out / f"report-{stamp}.md").write_text("\n".join(lines))
    (out / f"findings-{stamp}.json").write_text(json.dumps(findings, indent=2))
    state_file.write_text(json.dumps({"hosts": sorted(resolved), "ports": sorted(open_ports),
                                      "findings": [f["id"] for f in findings]}))

    urgent = [f for f in findings if f["id"] not in seen and f["sev"] in ("critical", "high")]
    log(f"done. report: {out / f'report-{stamp}.md'} | new high/critical: {len(urgent)}")
    if urgent or new_ports or new_hosts:
        top = "\n".join(f"[{f['sev']}] {f['kind']} {f['target']}" for f in urgent[:10])
        notify(cfg, f"Ext scan: {len(urgent)} new high/critical, {len(new_hosts)} new hosts, "
                    f"{len(new_ports)} new open ports\n{top}")


if __name__ == "__main__":
    main()
