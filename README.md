# ExtScan 2.1

ExtScan is a Python-based **authorized external attack-surface inventory and review tool**. It inventories in-scope hostnames, checks approved IP ranges for selected TCP ports, probes web services, checks a small set of common exposure paths, optionally consumes Nuclei results, and reviews selected API endpoints. It writes Markdown and JSON reports and keeps a local comparison baseline.

> **Authorized use only.** Run scans only against assets you own or have explicit written permission to assess. Define a narrow scope, coordinate with the system owner/SOC, use test accounts, and treat reports as confidential. Do not use this tool against arbitrary public targets.

## What's improved in 2.0

- TLS certificate and hostname verification are enabled by default.
- HTTP redirects are not followed, avoiding accidental requests to a different host.
- Remote API specifications must use HTTPS and belong to a configured in-scope domain.
- Port scan results are checked against the configured CIDRs before reporting.
- Configuration values are validated before any scan begins; the default rate is conservative and capped.
- External tools have timeouts and their output is validated before use.
- HTTP response reads are size-limited.
- API unauthenticated-access and BOLA checks are reported as **review candidates**, not confirmed vulnerabilities. A 2xx response alone is not proof of unauthorized data access.
- Reports explicitly remind reviewers to validate automated results.
- `--validate-config` checks configuration without making network requests.

## Requirements

- Python 3.10 or newer
- No third-party Python packages required
- Optional external tools: [Subfinder](https://github.com/projectdiscovery/subfinder), [Naabu](https://github.com/projectdiscovery/naabu), and [Nuclei](https://github.com/projectdiscovery/nuclei)

The Python fallback checks a small predefined TCP port list. Optional tools are not required for basic operation.

## Setup

```bash
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS**
```bash
source .venv/bin/activate
```

Copy the example configuration:

**Windows PowerShell**
```powershell
Copy-Item config.example.json config.json
```

**Linux/macOS**
```bash
cp config.example.json config.json
```

Edit `config.json` and replace every example value with assets covered by your written authorization. Do not use the documentation IP range `203.0.113.0/24` as a real target; it is reserved for examples.

| Setting | Purpose |
|---|---|
| `domains` | Approved root domains; discovered subdomains are filtered to these roots. |
| `cidrs` | Approved IP ranges for TCP port checks. Leave empty to skip port scanning. |
| `allowed_ports` | Expected open TCP ports; other discovered ports are flagged for review. |
| `rate` | Conservative concurrency/rate setting, integer 1–100. |
| `delay_seconds` | Pause between sequential web/API checks, 0–30 seconds. |
| `apis` | Optional API base URL and local or in-scope HTTPS JSON specification. |
| `bola` | Optional two-test-account review. Use only synthetic test data and IDs owned by test User A. |

For the optional API authorization review, provide short-lived test tokens through environment variables rather than putting secrets in JSON:

**Windows PowerShell**
```powershell
$env:TOKEN_USER_A = "<test-user-a-token>"
$env:TOKEN_USER_B = "<test-user-b-token>"
```

**Linux/macOS**
```bash
export TOKEN_USER_A="<test-user-a-token>"
export TOKEN_USER_B="<test-user-b-token>"
```

## Run

Validate configuration first. This command does not perform network scans:

```bash
python extscan.py --config config.json --validate-config
```

After confirming written authorization for every configured asset:

```bash
python extscan.py --config config.json --i-have-authorization --no-nuclei
```

Include Nuclei if it is installed and approved for the engagement:

```bash
python extscan.py --config config.json --i-have-authorization
```

Check the version:

```bash
python extscan.py --version
```

## Output

Reports are written to `scan_output/`:

- `report-<timestamp>.md` — human-readable findings and changes since the previous run.
- `findings-<timestamp>.json` — machine-readable findings.
- `state.json` — local comparison baseline.

Keep this directory private. Do not commit reports, real configuration, credentials, or customer data.

## Interpreting API review candidates

A successful unauthenticated GET may be intentional for a public endpoint. Likewise, two test accounts receiving HTTP 2xx for the same object does not, by itself, prove BOLA. Confirm the object belongs to User A, determine whether User B is permitted to read it, and inspect the returned data using approved test records. ExtScan deliberately labels these as review candidates rather than confirmed vulnerabilities.

## Current limitations

- OpenAPI/Swagger documents must be JSON; YAML is not supported.
- Only configured, parameter-free GET operations are checked automatically; parameterized paths require the optional test-account review.
- DNS resolution currently collects IPv4 addresses only.
- A port outside `allowed_ports` is an inventory observation, not automatically a vulnerability.
- Automated signatures can produce false positives and false negatives; manual validation is required.
- The tool does not exploit vulnerabilities, change target data, or attempt authentication bypass.

## Git hygiene

`config.json`, secrets, scan output, and local state are ignored by Git. Commit only `config.example.json` with placeholder values. Review `git status` before every push.

## License

Choose and add a license before distributing this project. Do not imply that this tool is certified or suitable for unsupervised production scanning.


## Local-only connectivity test (2.1)

Start a local server bound to loopback, for example:

```powershell
python -m http.server 8000 --bind 127.0.0.1
```

In another terminal, run one bounded HTTP GET against that local service:

```powershell
python extscan.py --config config.json --local-test-url http://127.0.0.1:8000
```

This mode accepts only literal loopback IP addresses (`127.0.0.1` or `::1`), makes one request, does not follow redirects, and writes a Markdown and JSON connectivity report. It does not perform discovery, port scanning, path checks, API checks, or vulnerability testing. The configuration file is still loaded and validated.

## Desktop GUI

ExtScan includes a lightweight desktop interface built with Python's standard-library Tkinter (no extra pip packages required on most Python installations).

```bash
python gui.py
```

The GUI can validate the configuration, run the loopback-only connectivity check, open the reports folder, and start a full assessment after an explicit authorization confirmation. The full assessment still uses only the assets defined in `config.json`; review that scope before running it. On some Linux installations, Tkinter may need to be installed separately (for Debian/Kali: `sudo apt install python3-tk`).

## ExtScan 2.3 Dashboard GUI

Launch the desktop dashboard with:

```bash
python gui.py
```

The dashboard provides summary cards, a severity overview based on parseable JSON reports, recent report listing, report preview/open actions, configuration validation, localhost-only checks, and an explicitly confirmed authorized-assessment action. It uses Python's standard-library Tkinter module.

On Debian/Kali systems where Tkinter is not installed:

```bash
sudo apt install python3-tk
```

The dashboard reads report files from the selected output directory. Severity totals are derived from JSON report entries containing a `findings` list; Markdown-only reports are listed but are not counted in the severity chart.
