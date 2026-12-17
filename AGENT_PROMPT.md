# Daily security check

Read this file and set up a scheduled, read-only daily security check for the user's own servers, using the `secops-audit` CLI in this repository. Ask for the server inventory before writing config. Do not commit local config, state, threat intel, or reports.

Copy-paste task, if you need one line to start:

```text
Read AGENT_PROMPT.md in this repository and set up the two-stage daily security check for my servers. Ask for my inventory before writing config. Keep config, state, threat intel, and reports out of git.
```

## Mission

Produce a repeatable two-stage day:

1. Earlier: refresh a local threat-intel JSON file from public vulnerability and vendor advisories.
2. Later: run this CLI read-only, with a state directory so today can be compared with yesterday, and deliver a morning report.

The CLI does not download advisories. You do. You write indicators into the JSON file. The CLI only matches that file.

## Hard rules

- Read-only on every audited machine. Do not install packages, change sshd, change firewall rules, restart services, kill containers, or delete files to "fix" a finding.
- The only writes this CLI makes are the baseline under an explicit `--state-dir` and the report under `--output`. Never pass `/`, `/tmp`, `/var/tmp`, `/dev`, `/proc`, `/sys`, or `/run` as `--state-dir`. A dedicated subdirectory is required.
- Do not invent hostnames, IP addresses, log paths, or credentials. If the inventory, log paths, origin names, or report destination are unknown, ask once and wait.
- Do not put real hostnames, addresses, keys, tokens, or the live threat-intel file in git. This repository's examples use `example.com`, `example-org`, and the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`.
- Never write `GITHUB_TOKEN` into a config file, a report, a commit, or a prompt. The CLI reads it from the environment or from `gh auth`. Reports show at most four characters of a matched secret plus `...[REDACTED]`.
- Detection signatures only. Do not put exploit procedures, payloads, proof-of-concept commands, or credentials in the threat-intel file, the config, or the morning report.
- Do not vendor Lynis, LSMS, or Docker Bench into this repo. Do not patch this repo unless the user asks for a product change.
- On a remote host, `--sudo` may create a short-lived temp script because `sudo` consumes stdin. That is the only remote file besides `--state-dir`. Do not use sudo to mutate the host.

## 1. Inventory and local config

Ask for, or read from a file the user already pointed at:

- SSH targets as `user@host`, ports, keys, and jump hosts.
- Whether each host should use `quick`, `standard`, or `deep`.
- Web log paths (Caddy JSON, Nginx/Apache combined, or JSONL) and field names for JSONL.
- Origin IPs and hostnames that should be tested for direct exposure, plus TLS names and ports that should stay closed. Leave this empty when the user has no origin to test. An empty origin list does not open network connections.
- Reverse tunnels that must be listening on `127.0.0.1`.
- Where the morning report should go (file path, and then mail or chat if the user wants delivery).

Write config outside the clone when you can:

- Config: `~/.config/secops-audit/config.json`
- Inventory, if separate: `~/.config/secops-audit/inventory.json`
- State: `~/.local/state/secops-audit`
- Threat intel: `~/.local/state/secops-audit/threat-intel.json`
- Morning report: `~/.local/state/secops-audit/morning.md`

If a file must live in the clone, use `config.local.json`, `inventory.local.json`, or `threat-intel.local.json`. Those names are gitignored. Do not `git add -f` them.

Start from `examples/config.example.json` and `examples/inventory.example.json`. Replace every placeholder. `targets` inside the config and `--inventory` are both supported. A local run with `"targets": []` audits the machine you are on.

Choose flags and record them next to the schedule:

| Flag | Use |
| --- | --- |
| `--profile standard` | Morning default. `quick` skips log and walk checks. `deep` adds `debsums`. |
| `--state-dir` | Required for day-over-day drift. Path on the machine being audited. |
| `--threat-intel` | The JSON file you refresh in stage 1. |
| `--format markdown` | Morning report. Use `json` when another tool will parse it. |
| `--output` | Report path. The parent directory must already exist. |
| `--only` / `--skip` | Module names, not check ids. `--skip` wins. |
| `--target user@host` | One remote host. Add `--ssh-key`, `--ssh-port`, `--ssh-jump` as needed. |
| `--inventory` | Several hosts. One SSH failure makes the whole run exit 3. |
| `--sudo` | Remote only, passwordless `sudo -n`. |

`python3 -m secops_audit --list-checks` prints every module and check. `--help` and `--version` exit 0. A bad flag or unknown module exits 3.

## 2. Two-stage schedule

Use the user's timezone. Example hours, not a requirement: stage 1 at 05:00, stage 2 at 07:30, so the report is waiting in the morning and the intel file is already written.

Stage 1 is your refresh of the threat-intel JSON. It is not a subcommand of this CLI. Stage 2 is the audit. A starting point is `examples/schedule.cron`:

```cron
30 7 * * * audit python3 /opt/secops-audit/secops-audit --config /etc/secops-audit/config.json --profile standard --state-dir /var/lib/secops-audit --threat-intel /var/lib/secops-audit/threat-intel.json --format markdown --output /var/lib/secops-audit/morning.md
```

Adapt paths to the ones you actually created. Prefer a user crontab or a user systemd timer. Show the user the exact lines before installing them. Install only if the user asked you to set the schedule up. Do not install system cron in `/etc` unless they asked for a system-wide timer.

The first audit with `--state-dir` initializes baselines and reports those checks as info. Drift appears on the next run. That is not a failure.

## 3. Threat intel for stage 1

Each day, before the audit, update the JSON file passed to `--threat-intel`. Check what is current; do not reuse yesterday's file unchanged when a new advisory exists.

Look at:

- CISA Known Exploited Vulnerabilities catalog.
- Distribution and NVD advisories for packages that are actually installed. Read the package list with `dpkg-query` or from a previous audit report. Do not run `apt-get update` or `apt-get install`.
- Security advisories from major labs and vendors, including OpenAI, Anthropic, Google, and Microsoft, covering web attacks, Linux and server attacks, and agentic-AI attacks (prompt injection, tool abuse, secret scraping, metadata SSRF).

Turn what you find into indicators. Omit anything you cannot express as a matcher.

```json
{
  "schema_version": "1.0.0",
  "generated": "2026-01-01T00:00:00Z",
  "source": "daily-advisories",
  "indicators": {
    "ips": [{"id": "KEV-EXAMPLE", "value": "203.0.113.66", "severity": "high", "description": "why it is listed"}],
    "user_agents": [{"id": "UA-1", "value": "ExampleBadScanner/1.0", "severity": "medium", "description": "substring match"}],
    "url_regexes": [{"id": "URL-1", "pattern": "(?i)/example-threat-probe(?:$|[/?])", "severity": "high", "description": "path or query"}],
    "process_regexes": [{"id": "PROC-1", "pattern": "(?i)\\bxmrig\\b", "severity": "critical", "description": "process name"}],
    "packages": [{"id": "PKG-1", "name": "openssl", "version_below": "0.0.0", "severity": "high", "description": "exclusive upper bound"}],
    "ports": [{"id": "PORT-1", "port": 65535, "proto": "tcp", "severity": "high", "description": "listening port"}],
    "web_signatures": [{"id": "AI-1", "pattern": "(?i)example-prompt-injection-marker", "severity": "high", "description": "agentic or web marker"}]
  }
}
```

Rules the matcher enforces:

- A string, or an object, is accepted in each list. Strings become high-severity rules.
- `version_below` matches only versions strictly older than the bound. `version_eq` matches one version. A package rule with neither matches any installed version of that name.
- Regular expressions are capped at 500 characters. A bad pattern warns on `intel.feed` and is skipped; it does not crash the run.
- IP values may be a single address or a CIDR.
- Severity is `info`, `low`, `medium`, `high`, or `critical`. High and critical fail the check (exit 2). Medium warns (exit 1).
- Store short match snippets only. Do not copy full log lines, query strings, or key material into the report yourself.

`examples/threat-intel.example.json` is a shape sample. Its package rule uses `version_below` `0.0.0` so it does not match real OpenSSL. Replace it. Do not commit the file you generate.

## 4. GitHub repositories, public and private

Ask whether the user wants GitHub included. If they do not, leave `github_repos.owners` empty and `scan_authenticated_user` false. The checks then skip.

If they do:

- Record the GitHub owner or organization logins they name. Use `scan_authenticated_user: true` to include the account that `gh` or `GITHUB_TOKEN` belongs to, which covers that account's private repositories.
- Tell them to authenticate `gh` or to export `GITHUB_TOKEN` with repository read access. Do not ask them to paste the token into chat if `gh auth status` already works. Do not put the token in the config.
- Set `lookback_hours` to 48 unless they want a shorter day, such as 24. The CLI stores each repository's visibility and the newest scanned commit SHA under `--state-dir`.
- The morning audit then flags a private or internal repository that becomes public as a critical or high failure, warns on a brand-new public repository, and scans commit diffs and added filenames for private keys, cloud and API tokens, JWTs, assigned secrets, and `.env` / key files. Optional `extra_patterns` are detection regexes only.

This module only sends GET requests. It does not change repository settings, open pull requests, or delete history. If a secret is reported, the operator revokes and rotates it. You do not print the secret, and you do not use it.

## 5. Cross-check other audit tools

After `--list-checks`, compare this CLI with the current check lists of:

- Lynis (`https://github.com/CISOfy/lynis`)
- Docker Bench for Security (`https://github.com/docker/docker-bench-security`)
- LSMS, as a complementary Linux security audit tool. Confirm the upstream the user means before treating a repository as authoritative.

Do not clone those projects into this repo. If a binary is already installed, you may run the mode its own docs describe as non-mutating, and only on a host the user told you to audit. Record gaps in the morning report: checks they raise that this CLI does not, and checks this CLI raises that they do not. Do not treat a gap as a reason to change system state.

## 6. Run the audit

From the clone, with the local files you wrote:

```bash
python3 -m secops_audit \
  --config "$HOME/.config/secops-audit/config.json" \
  --profile standard \
  --state-dir "$HOME/.local/state/secops-audit" \
  --threat-intel "$HOME/.local/state/secops-audit/threat-intel.json" \
  --format markdown \
  --output "$HOME/.local/state/secops-audit/morning.md"
```

Add `--inventory` or repeat `--target` for other machines. The controller renders `--output` locally. `--state-dir` is a path on the target. Remote execution streams one Python script over SSH and reads JSON back. It does not copy this repo onto the host.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Pass, info, or skipped only. Info findings (X11 forwarding, TCP forwarding, containers running as root) do not fail the run. |
| 1 | At least one warn or medium finding. The audit finished. |
| 2 | At least one fail, high, or critical finding. |
| 3 | Usage error, a crashed run, unreadable threat-intel file, or any host in an inventory that did not return a report. This outranks findings. |

A skipped check is not a pass. The report says why (tool missing, log path unset, no feed).

## 7. Morning report

Lead with the answer. Use the CLI's own summary and remediation text. Do not invent fixes that require exploit steps.

1. Overall status, exit code, profile, and timestamp.
2. Hosts that did not complete (exit 3), separately from hosts that completed with findings.
3. Prioritized findings: fail, then warn. For each: check id, host, summary, and the remediation string from the tool.
4. Drift since the previous baseline: accounts, groups, authorized keys, hosts, cron, systemd, kernel modules, SUID, login accounting, and GitHub repository visibility. Call out any private repository that is now public before other drift.
5. GitHub secret indicators, if that module ran. Quote the check id, repository, commit SHA, path, pattern name, and the redacted prefix from the report. Do not reconstruct or repeat the secret.
6. Threat-intel hits, with the indicator id and which advisory it came from.
7. Cross-check notes from Lynis, LSMS, and Docker Bench, only when you actually compared them. Gaps, not a second full report.
8. What the operator should do today. Leave changes for the operator. Do not apply them yourself. A leaked credential means revoke and rotate, not reuse.

If the user asked for delivery, send that summary to the destination they named. Do not attach raw auth logs, full web logs, or private keys.
