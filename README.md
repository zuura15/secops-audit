# secops-audit

Read-only daily Linux and server security audit. Python 3.9+, standard library only, MIT licensed. It checks one machine or an SSH inventory, compares today with a baseline you name, and writes a JSON, Markdown, or text report.

The tool does not download threat intelligence and does not change the host. You, or an agent following [`AGENT_PROMPT.md`](AGENT_PROMPT.md), put indicators in a JSON file. The audit matches that file and reports.

## Quick Start: Point Your AI Agent Here

Point Grok Bot, Claude, Cursor, or another agent at **[`AGENT_PROMPT.md`](AGENT_PROMPT.md)** in this repository. That file is the whole setup: inventory, a gitignored config, a two-stage daily schedule, advisory collection into `--threat-intel`, optional Lynis / LSMS / Docker Bench cross-checks, and the morning report.

Paste this:

```text
Read AGENT_PROMPT.md in this repository and set up the two-stage daily security check for my servers. Ask for my inventory before writing config. Keep config, state, threat intel, and reports out of git.
```

The agent should ask for hosts before it writes anything. Real hostnames and the generated intel file stay out of git. Examples in this repo use `example.com` and documentation IP ranges only.

## Workflow

```text
public advisories                         your config
CISA KEV, distro/NVD,                     profile, log paths,
OpenAI, Anthropic, Google, Microsoft      origins, inventory
        |                                         |
        v                                         v
 threat-intel JSON  --threat-intel-->  secops-audit  --state-dir-->  baseline
        |                                         |
        |                          optional read-only cross-check
        |                          Lynis, LSMS, Docker Bench
        v                                         v
                         morning report (markdown, json, or text)
```

1. **Earlier job.** An agent reads current vulnerabilities, CISA KEV, and lab advisories, then writes indicators to the threat-intel JSON. This CLI has no network fetch for that.
2. **`--threat-intel`.** The later job passes that file in. Missing file is exit 3. No file at all skips the intel checks and exits 0 for those checks.
3. **Audit.** `secops-audit` runs the modules below, read-only. `--state-dir` stores a per-host baseline so the next day can show drift. The first run initializes that baseline and says so.
4. **Cross-check.** Lynis, LSMS, and Docker Bench are not dependencies and are not vendored. An agent may compare their check lists, and may run them only in a mode their own docs call non-mutating. Names, licenses, and what each project informed are in [References & Prior Art](#references--prior-art).
5. **Morning report.** Overall status first, then fail and warn findings with the remediation already on each check.

A local dry run, with no config and no network:

```bash
python3 -m secops_audit --list-checks
python3 -m secops_audit --profile quick
python3 -m secops_audit --profile standard --format markdown
```

## Install

Python 3.9 or newer. No third-party packages.

```bash
python3 -m secops_audit --help
```

Optional, so `secops-audit` is on `PATH`:

```bash
pip install --user .
```

The `secops-audit` file at the repo root is a wrapper around `python3 -m secops_audit`.

## Check modules

`--profile quick` runs checks marked quick. `standard` adds standard. `deep` adds deep. `--only` and `--skip` take module names. `--skip` wins. `--only` runs a module even when config sets `modules.<name>.enabled` to false.

| Module | What it looks at |
| --- | --- |
| `ssh_auth` | Effective sshd settings (`sshd -T`, else the config file), authorized_keys drift, auth logs, sudoers |
| `persistence` | passwd, group, hosts, `ld.so.preload`, kernel modules, cron, systemd |
| `intrusion_indicators` | Deleted or memfd executables, suspicious command lines, temp ELF files, login accounting, debsums |
| `network_firewall` | Listeners, unexpected ports, ufw/nft/iptables default-deny, fail2ban, reverse tunnels |
| `docker` | Privileged, root user, host namespaces, docker.sock, published ports |
| `web_logs_abuse` | Caddy JSON, Nginx/Apache combined, JSONL: error spikes, probes, top clients |
| `origin_exposure` | Direct origin HTTP/TLS, certificate lifetime, expected-closed ports |
| `system_hygiene` | Pending updates, reboot flag, disk, inodes, memory, SUID/SGID drift |
| `github_repos` | Visibility drift and redacted secret checks for public and private GitHub repositories |
| `threat_intel` | The JSON feed against packages, processes, listeners, addresses, and logs |

### `ssh_auth`

| Check | Profile | Notes |
| --- | --- | --- |
| `ssh.permit_root_login` | quick | `yes` fails. `prohibit-password` warns. `no` passes. |
| `ssh.password_authentication` | quick | Enabled warns. |
| `ssh.pubkey_authentication` | quick | Disabled fails. |
| `ssh.permit_empty_passwords` | quick | Enabled is critical. |
| `ssh.max_auth_tries` | quick | Above the limit (default 4) warns. Far above fails. |
| `ssh.x11_forwarding` | quick | Enabled is info and does not change the exit code. |
| `ssh.keyboard_interactive` | quick | Warns when it can bypass `PasswordAuthentication no`. |
| `ssh.protocol` | quick | Protocol 1 fails. |
| `ssh.failed_logins` | quick | Warns at the threshold, fails at five times the threshold. |
| `ssh.authorized_keys` | quick | Permissions and new keys. Needs `--state-dir` for drift. |
| `ssh.config_permissions` | standard | World-writable or a symlink fails. |
| `ssh.allow_tcp_forwarding` | standard | Enabled is info. |
| `ssh.successful_logins` | standard | Info only. |
| `ssh.root_logins` | standard | Remote root password fails. Remote root key warns. |
| `ssh.sudoers` | standard | `NOPASSWD: ALL` warns. `ALL` plus that rule is critical. |
| `ssh.sudo_activity` | standard | Suspicious sudo commands fail. |

The file parser uses the first value, applies `Match All` in order, and ignores other `Match` blocks. Defaults apply only to that fallback, not to `sshd -T`.

### `persistence`

| Check | Profile | Drift without a baseline |
| --- | --- | --- |
| `persist.passwd` | quick | New uid 0 is critical. A new account warns. |
| `persist.group` | quick | New `docker`, `disk`, or `shadow` member fails. `sudo` / `wheel` / `admin` warns. |
| `persist.hosts` | quick | Any line change warns. |
| `persist.ld_preload` | quick | A non-empty file is critical even on the first run. |
| `persist.kernel_modules` | quick | A known rootkit name is critical. A new module warns. |
| `persist.crontab` | standard | A download piped into a shell fails even with no baseline. |
| `persist.systemd` | standard | Same content check, plus unit-file drift. |

`--only persistence` updates only the sections that run. It does not erase other baseline sections.

### `intrusion_indicators`

| Check | Profile |
| --- | --- |
| `intrusion.deleted_exe` | quick |
| `intrusion.process_patterns` | quick |
| `intrusion.tmp_elf` | standard |
| `intrusion.login_accounting` | standard |
| `intrusion.debsums` | deep, or `intrusion.run_debsums: true` |

The audit's own process is ignored. `debsums` is invoked as `debsums -c` only. Temp and SUID walks do not follow symlinks.

### `network_firewall`

| Check | Profile |
| --- | --- |
| `net.listeners` | quick |
| `net.unexpected_ports` | quick |
| `net.firewall` | quick |
| `net.fail2ban` | quick |
| `net.reverse_tunnels` | quick |

UFW active with default deny incoming passes. UFW active with incoming allow warns. An nft drop/reject policy passes. iptables `INPUT DROP` or `REJECT` passes, and warns when IPv6 does not match. Missing firewall tools are skipped, not a fake pass. A reverse tunnel on `127.0.0.1` passes. The same port on a public address is critical. No tunnels configured is a pass.

### `docker`

| Check | Profile | Result when found |
| --- | --- | --- |
| `docker.daemon` | quick | Pass when the daemon answers. |
| `docker.privileged` | quick | Fail. |
| `docker.root_user` | quick | Info. Does not change the exit code. |
| `docker.host_namespaces` | quick | Host PID fails. Host network warns. |
| `docker.socket_mount` | quick | Critical. |
| `docker.published_ports` | quick | Warns only when the host firewall verdict is pass. Otherwise info. |

Docker missing, or disabled with `modules.docker.enabled: false`, skips these checks.

### `web_logs_abuse`

All four checks are standard: `weblog.sources`, `weblog.error_spike`, `weblog.probes`, `weblog.clients`.

No `web_logs.sources` skips the module. The default window is 24 hours. Lines without a timestamp stay in the window. A 5xx rate at or above 5% fails when there are at least `min_requests` (default 40). A 4xx rate at or above 50% warns. Critical probe signatures (cloud metadata SSRF) fail. High signatures fail only once they reach `probe_high_count` (default 50); fewer than that warn. Samples drop the query string except the matched snippet.

Built-in probe ids: `sensitive-file`, `git-metadata`, `wordpress`, `phpunit`, `path-traversal`, `ssrf-metadata`, `sql-union`, `cgi-bin`, `solr-admin`, `actuator`, `prompt-inject`. Add more with `web_logs.extra_probe_regexes`. Ignore ids with `web_logs.ignore_probe_ids`.

### `origin_exposure`

All three checks are standard: `origin.direct_http`, `origin.tls_expiry`, `origin.port_probes`.

Nothing here runs unless the config lists origins, TLS hosts, or port probes. A dry run with an empty list does not open sockets. Only ports present on the origin object are probed. There is no implied 80 or 443.

`expect_blocked` defaults to true: connection refused or timeout passes; HTTP below 400 or a validated certificate on the origin IP fails; TLS that answers but does not validate warns. Certificate expiry: expired is critical, under `tls_crit_days` (default 3) fails, under `tls_min_days` (default 14) warns.

### `system_hygiene`

| Check | Profile |
| --- | --- |
| `hygiene.updates` | quick |
| `hygiene.reboot` | quick |
| `hygiene.disk` | quick |
| `hygiene.inodes` | quick |
| `hygiene.memory` | quick |
| `hygiene.suid` | standard |

Security updates pending warn. Other pending updates are info. Reboot-required warns. Disk, inode, and memory warn at 90% and fail at 97%. The only apt invocation is `apt-get -s -o Debug::NoLocking=true upgrade`, and only when the update-notifier file is absent. SUID/SGID files under `/tmp`, `/var/tmp`, or `/dev/shm`, and world-writable SUID files, fail.

### `threat_intel`

| Check | Profile |
| --- | --- |
| `intel.feed` | quick |
| `intel.packages` | quick |
| `intel.processes` | quick |
| `intel.listeners` | quick |
| `intel.ips` | quick |
| `intel.user_agents` | standard |
| `intel.urls` | standard |
| `intel.web_signatures` | standard |

No feed skips every intel check (exit 0). A feed that fails to parse is exit 3 from the CLI. Package or listener tools missing skip that one check rather than passing it. `version_below` is exclusive. See `examples/threat-intel.example.json`.

### `github_repos`

| Check | Profile | Notes |
| --- | --- | --- |
| `github.visibility` | standard | A private or internal repository that becomes public fails (critical when it was private). A new public repository warns. The first `--state-dir` run only records the baseline. |
| `github.secrets` | standard | Recent commit diffs and added `.env`, `.pem`, `.key`, `id_rsa`, and `id_ed25519` files. Matches are redacted to four characters plus `...[REDACTED]`. |

Both checks skip when `github_repos.owners` is empty and `scan_authenticated_user` is false, and when neither `gh` nor `GITHUB_TOKEN` is available. That skip does not change the exit code. The token is read from the environment or from `gh`'s own login. It is not a config field, it is not written into reports, and it is not copied into the SSH bundle.

The client is read-only: `gh api` GET requests, or `urllib.request` GET requests with `Authorization: Bearer`. `gh` is used when it is installed and logged in. Otherwise `GITHUB_TOKEN` is used against `github_repos.api_url` (https only). The default lookback is 48 hours. When `--state-dir` already has a head SHA for a repository, later runs inspect commits after that SHA instead of repeating the whole window. `github_repos.extra_patterns` adds regular expressions, capped at 500 characters.

Replace `example-org` in the example config before use. `.env.example` and `*.pub` filenames are ignored.

## Flags

```text
secops-audit
  [--config PATH] [--profile quick|standard|deep]
  [--only LIST] [--skip LIST]
  [--state-dir DIR] [--threat-intel FILE]
  [--format json|markdown|text] [--output PATH]
  [--target user@host] [--ssh-key PATH] [--ssh-port N] [--ssh-jump user@host]
  [--ssh-timeout 20] [--ssh-strict-host-key accept-new|yes|no]
  [--sudo] [--inventory FILE] [--timeout 300]
  [--list-checks] [--verbose] [--version]
```

Exit codes: `0` pass, info, or skipped; `1` warn or medium; `2` fail, high, or critical; `3` usage or runtime error. A runtime error outranks findings. `--help` and `--version` exit 0.

For an inventory, the report `kind` is `inventory`. If any host fails to return a report, the exit code is 3. Otherwise it is the worst of 0, 1, and 2.

CLI `--profile`, `--format`, `--state-dir`, and `--threat-intel` override the config file. An explicit `--config` overrides a config embedded in a remote bundle.

## Config

JSON, or TOML. On Python 3.11+ TOML uses `tomllib`. On 3.9 and 3.10 a small fallback parser is used: no multiline strings, no `[[array of tables]]`. Put arrays of tables inline, as in `examples/config.example.toml`.

Top-level keys:

| Key | Role |
| --- | --- |
| `profile` | `quick`, `standard`, or `deep` |
| `format` | `json`, `markdown`, or `text` |
| `state_dir` | Baseline directory. Still refused if it is exactly `/tmp` or another forbidden path. |
| `threat_intel` | Path to the JSON feed. |
| `targets` | SSH hosts. Use `[]` for a local-only file. |
| `thresholds` | Numeric limits listed below. |
| `ssh_auth` | `auth_log_paths`, `use_journal`, `authorized_keys_limit` |
| `persistence` | Cron paths, `systemd_path`, `user_crontab_dir`, `max_files` |
| `intrusion` | `tmp_paths`, `run_debsums`, extra and ignored process patterns, login-accounting paths |
| `network_firewall` | `expected_public_ports`, `flag_unlisted_public`, `unexpected_ports`, `reverse_tunnels` |
| `docker` | Reserved for docker-specific options. Disable the module under `modules`. |
| `web_logs` | `sources`, `window_hours`, `min_probe_count`, `extra_probe_regexes`, `ignore_probe_ids` |
| `origin_exposure` | `timeout`, `origins`, `tls_hosts`, `port_probes` |
| `system_hygiene` | `disk_paths`, `suid_paths` |
| `github_repos` | `owners`, `scan_authenticated_user`, `lookback_hours`, `max_repos`, `max_commits_per_repo`, `ignore_repos`, `extra_patterns`, `api_url`, `timeout` |
| `modules` | `modules.<name>.enabled: false` turns a module off unless `--only` names it |

Threshold defaults: failed logins 20 per 24 hours, max auth tries 4, disk/inode/memory warn 90 fail 97, log window 24 hours, 4xx 50%, 5xx 5%, min requests 40, probe high count 50, TLS warn 14 days, TLS fail 3 days.

Copy `examples/config.example.json`. Keep the live file at `~/.config/secops-audit/config.json`, or as `config.local.json` in the clone (gitignored).

Inventory objects accept `name`, `target`, `port`, `key`, `jump`, `sudo`, and `profile`. See `examples/inventory.example.json`.

## Threat-intel file

```json
{
  "schema_version": "1.0.0",
  "generated": "2026-01-01T00:00:00Z",
  "source": "example-feed",
  "indicators": {
    "ips": [],
    "user_agents": [],
    "url_regexes": [],
    "process_regexes": [],
    "packages": [],
    "ports": [],
    "web_signatures": []
  }
}
```

Each list holds strings or objects. Objects use `id`, `value` or `pattern` or `name`, `severity`, `description`, and for packages `version_below` or `version_eq`. For ports, `port` and `proto`. Patterns longer than 500 characters are rejected and reported on `intel.feed`. The CLI never fetches this file. [`AGENT_PROMPT.md`](AGENT_PROMPT.md) is the procedure for filling it from KEV and vendor advisories.

## State and reports

`--state-dir /var/lib/secops-audit` writes `baseline.json` under a directory named for the host, mode `0700` on the directory and `0600` on the file. Exact `/`, `/tmp`, `/var/tmp`, `/dev`, `/dev/shm`, `/proc`, `/sys`, `/run`, and `/var/run` are refused. A subdirectory you create under `/tmp` is allowed but a poor place for a baseline that must survive tomorrow.

JSON reports include `schema_version`, `kind` (`host` or `inventory`), tool name and version, timestamp, host metadata, summary counts, and one object per check: `id`, `module`, `status`, `severity`, `summary`, `details`, `remediation`. Markdown leads with the overall status, then a summary, then prioritized warn/fail findings, then every check. Status is `pass`, `info`, `warn`, `fail`, or `skipped`. Severity is `info`, `low`, `medium`, `high`, or `critical`.

## Remote hosts

```bash
python3 -m secops_audit \
  --inventory examples/inventory.example.json \
  --config ~/.config/secops-audit/config.json \
  --state-dir /var/lib/secops-audit \
  --threat-intel ~/.local/state/secops-audit/threat-intel.json \
  --format markdown \
  --output ~/.local/state/secops-audit/morning.md
```

The controller embeds the merged config and the threat-intel document in one Python script, pipes it to `ssh ... python3 -`, and re-renders the JSON that comes back. `--output` is local. `--state-dir` is on the target. `GITHUB_TOKEN` is not embedded. A remote GitHub scan uses `gh` or `GITHUB_TOKEN` on the target; running that module on the operator's machine is the usual setup. `--sudo` uses `mktemp` and `sudo -n` because sudo would consume the script on stdin. `StrictHostKeyChecking` defaults to `accept-new`. The remote timeout defaults to 300 seconds. A bundled run refuses another `--target`, so a config `targets` list cannot recurse.

## Read-only, zero-dependency design

- Runtime dependencies: none. Packaging metadata does not install anything.
- Commands are argument lists. Local subprocess calls do not set `shell=True`. `LC_ALL=C` is set for host commands.
- Checks never write system files. They do not run `apt-get install`, `systemctl restart`, `ufw` changes, iptables or nft changes, or `docker rm` / `docker kill`.
- Origin probes open sockets only when `origin_exposure` lists targets. The GitHub module sends HTTPS GET requests only when an owner or `scan_authenticated_user` is configured. SSH to a `--target` is how the controller reaches another machine.
- Private keys are not read. `authorized_keys` is. `/etc/shadow` is not read.
- Reports store fingerprints, paths, and short snippets. Not key blobs, not full query strings, not log bodies.
- Missing tools (`ss`, `ufw`, `fail2ban-client`, `docker`, `journalctl`, `dpkg-query`, `apt-get`, `debsums`, `sshd`, `lsmod`) mark the related check `skipped`.

`examples/schedule.cron` is a stage-2 line. Stage 1 stays in [`AGENT_PROMPT.md`](AGENT_PROMPT.md) because the intel refresh is whatever agent you pointed at that file.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`.github/workflows/ci.yml` runs that, plus `--list-checks`, on Python 3.9 through 3.13. No `pip install` step.

## References & Prior Art

`secops-audit` is an original zero-dependency Python 3 implementation. It is not a fork or a copy of Lynis, LSMS, Docker Bench for Security, or the other audit scripts listed in [`REFERENCES.md`](REFERENCES.md). Those projects were read for check categories: hardening, stateful drift, intrusion indicators, and container benchmarks. Their code stays in their own repositories. Lynis is GPL-3.0 and is not included here.

[`REFERENCES.md`](REFERENCES.md) has the overview table, what each project covers, which ideas informed a module, and when to run one as an optional companion. GoAccess and Logwatch are log summaries. CrowdSec, osquery, and Wazuh/OSSEC are heavier continuous monitors. This CLI is the single read-only command that also covers reverse-SSH tunnels, reverse-proxy abuse, origin bypass, GitHub visibility and redacted secret checks, and a pluggable threat-intel file.

## License

MIT. See [LICENSE](LICENSE).
