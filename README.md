# extscan: External Attack Surface Scanner

Internal red team tool that finds what an external attacker could find: exposed hosts and ports, leaked files, exposed API specs, unauthenticated API endpoints, and broken object-level authorization.

## Authorized use only

**Run this tool only against assets listed in your approved scope.**

- Obtain written authorization from Security leadership before running it.
- Tell the SOC / infrastructure team the scan source IP and time window beforehand.
- Use test accounts for API authorization tests, never real customer accounts.
- Never commit `config.json`, scan output, tokens, or reports. The `.gitignore` blocks these; do not bypass it.
- Findings are confidential. Share them only through the approved remediation channel.

## Requirements

- Python 3.8+ (no pip packages needed)
- Optional, for deeper coverage: `subfinder`, `naabu`, `nuclei` (ProjectDiscovery)

Run from a host **outside** the company network so results reflect what the internet sees.

## Setup

```
cp config.example.json config.json
```

Edit `config.json`:

| Key | Meaning |
|---|---|
| `domains` | Root domains in scope. Subdomains are discovered automatically. |
| `cidrs` | IP ranges the company owns. Port scanning is limited to these. |
| `allowed_ports` | Ports that are expected to be open (e.g. 80, 443). Others are flagged. |
| `rate` / `delay_seconds` | Throttling. Lower these for fragile production systems. |
| `slack_webhook` | Optional. Can also be set via the `SLACK_WEBHOOK` env var. |
| `apis` | API base URL and OpenAPI/Swagger JSON spec, plus optional `bola` test. |

For the BOLA test, set two test-user tokens as environment variables (names set in the config):

```
export TOKEN_USER_A="..."
export TOKEN_USER_B="..."
```

## Usage

First run (quick sanity check):

```
python3 extscan.py --config config.json --i-have-authorization --no-nuclei
```

Full run:

```
python3 extscan.py --config config.json --i-have-authorization
```

Scheduled (daily 2am):

```
0 2 * * * cd /opt/extscan && python3 extscan.py --config config.json --i-have-authorization
```

## Output

Written to `scan_output/`:

- `report-<time>.md` readable report, sorted by severity, with NEW items marked
- `findings-<time>.json` machine-readable findings
- `state.json` baseline used to diff the next run

The first run has no baseline, so everything counts as new. Later runs highlight only changes (new hosts, new open ports, new findings).

## What it checks

1. Subdomain discovery (certificate transparency, plus `subfinder` if installed)
2. Open ports on owned IPs outside `allowed_ports`
3. Live web hosts, and exposed `.git`, `.env`, API specs, Spring Actuator, phpinfo, GraphQL
4. Nuclei templates (medium to critical), if installed
5. Unauthenticated access to API GET endpoints from your OpenAPI spec
6. Broken object-level authorization (user B reading user A's objects)

## Triage

1. Start with critical and high severity.
2. Confirm each finding manually. Automated tools produce false positives.
3. Send confirmed findings to the owning team.
4. Re-run after the fix to verify it is closed.

## Limitations

- Only GET requests are sent. This is not an exploitation tool.
- OpenAPI specs must be JSON (no YAML yet).
- Endpoints with path parameters (e.g. `/users/{id}`) are covered only by the BOLA test.

## Contributing

Open a pull request. Changes to `main` require review. Do not include real company data, tokens, or scan results in commits or PR descriptions.
