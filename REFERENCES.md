# References and prior art

`secops-audit` is an original MIT-licensed program. It is Python 3.9+ and the standard library only. The repositories below were read while choosing check categories. None of their source is copied into this tree, and this project is not a fork of any of them. GPL projects in particular (Lynis) were used only as a map of what a hardening audit covers.

The gap that motivated a separate tool was not another SSH or firewall check. It was the lack of one configurable, read-only, agent-friendly CLI that combines all of the following:

- host hardening (SSH, firewall, updates, SUID)
- stateful persistence and intrusion diffs against a baseline you name
- reverse-SSH tunnel checks
- web and reverse-proxy abuse logs
- CDN origin-bypass checks
- GitHub repository visibility and redacted secret-leak checks
- a pluggable daily threat-intel file, which this CLI never downloads itself

Each project below remains useful on its own. Run one when you want the depth it was built for. Do not vendor it into this repository.

## Overview

| Project | Language | License | Role relative to secops-audit |
| --- | --- | --- | --- |
| [Lynis](https://github.com/CISOfy/lynis) | Shell | GPL-3.0 | Hardening and compliance companion |
| [LSMS](https://github.com/sqall01/LSMS) | Python 3 | MIT | Closest prior art for daily drift and compromise hunts |
| [Docker Bench for Security](https://github.com/docker/docker-bench-security) | Shell | Apache-2.0 | Optional CIS Docker benchmark |
| [vps-hardening-audit](https://github.com/abdullahguch/vps-hardening-audit) | POSIX sh | MIT | Read-only JSON audit; Docker ports that skip UFW |
| [vps-audit](https://github.com/nuver-labs/vps-audit) | Bash | MIT | Single-file quick VPS snapshot |
| [driftkey](https://github.com/BenedettoLabs/driftkey) | Go | Apache-2.0 | Agentless SSH baseline and ATT&CK drift |
| [persisthunt](https://github.com/raj3shp/persisthunt) | Bash | MIT | Persistence and backdoor hunt patterns |
| [GoAccess](https://github.com/allinurl/goaccess) | C | MIT | Optional log summary, different job |
| [Logwatch](https://sourceforge.net/projects/logwatch/) | Perl | MIT | Optional log summary, different job |

## Lynis

[CISOfy/lynis](https://github.com/CISOfy/lynis) is a mature Linux hardening and compliance auditor, on the order of 500 tests, with a `--cronjob` mode and a diffable `lynis-report.dat`. Its coverage of hardening, SSH, firewalls, cron, systemd, and system hygiene informed the matching modules here.

Pair it when you want a deeper hardening score than a daily drift report. Run only a mode Lynis documents as non-mutating. It is GPL-3.0. This repository does not include Lynis tests or scripts.

## LSMS

[sqall01/LSMS](https://github.com/sqall01/LSMS) (Linux Security and Monitoring Scripts) is a Python 3, MIT-licensed set of stateful daily monitors and compromise-indicator hunts.

`monitor_*` scripts watch cron, `/etc/hosts`, `/etc/ld.so.preload`, `/etc/passwd`, kernel modules, SSH `authorized_keys`, and systemd units. `search_*` scripts look for deleted or memfd fileless executables, hidden ELFs in `/dev/shm`, utmp and lastlog tampering, and `debsums` mismatches. Those two families directly informed the `persistence` baseline diff and the `intrusion_indicators` module.

`secops-audit` keeps that state only under an explicit `--state-dir`. Exact `/tmp` is refused so a baseline cannot be dropped on a world-writable temporary directory by default.

## Docker Bench for Security

[docker/docker-bench-security](https://github.com/docker/docker-bench-security) is the CIS Docker Benchmark audit suite (Shell, Apache-2.0). Its checks for container privilege, host namespaces, and the Docker socket informed the `docker` module.

Use it as an optional weekly deep check on a host that actually runs Docker. It is not required for the daily CLI run.

## vps-hardening-audit

[abdullahguch/vps-hardening-audit](https://github.com/abdullahguch/vps-hardening-audit) is a read-only POSIX sh audit with JSON output (MIT). Its strong points are Docker-published ports that bypass UFW, and Docker socket permissions. Both informed the Docker and firewall checks here, along with the choice to emit a structured JSON report from a read-only run.

## vps-audit

[nuver-labs/vps-audit](https://github.com/nuver-labs/vps-audit) is a single-file Bash script (MIT) for a quick VPS snapshot: SSH settings, firewall, fail2ban or CrowdSec, updates, open ports, and SUID files. It is a useful reference for that one-shot hardening pass. It is not built as a stateful daily intrusion or drift monitor, which is the job `--state-dir` does here.

## driftkey

[BenedettoLabs/driftkey](https://github.com/BenedettoLabs/driftkey) is an early agentless SSH baseline and ATT&CK drift tool (Go, Apache-2.0). It watches new ports, cron jobs, systemd units, SSH keys, accounts, and sudo rules. It shares the same shape as this CLI: SSH to a host you name, keep a per-host baseline, and report what changed. The implementations are separate.

## persisthunt

[raj3shp/persisthunt](https://github.com/raj3shp/persisthunt) is a lightweight Bash hunter (MIT) for persistence and backdoors: reverse or bind shells, and suspicious cron or systemd entries. Those patterns informed the suspicious-process and persistence heuristics. Findings here are reports for an operator to review. The tool does not change the host.

## Optional log and platform complements

These solve a different problem. They are not dependencies and they are not wrapped by this CLI.

- [GoAccess](https://github.com/allinurl/goaccess) and [Logwatch](https://sourceforge.net/projects/logwatch/) summarize logs. Use either when you want an interactive or mailed log digest. `web_logs_abuse` only flags error spikes, probe paths, and top clients inside the audit report.
- CrowdSec, osquery, and Wazuh/OSSEC are continuous daemons or SIEM-style platforms. Use one when you need always-on collection, a central store, or fleet queries. A morning CLI report does not replace that.
- Older rootkit scanners such as `chkrootkit`, `rkhunter`, and `otseca` answer a narrower "is a known rootkit present" question. The copies most often found on GitHub are archived or no longer actively developed. They are not part of this design.

## What this CLI adds

Taken together, the projects above cover hardening, drift, or a single snapshot. `secops-audit` is the one read-only command that also includes reverse-SSH tunnels, reverse-proxy abuse, origin exposure, GitHub visibility and redacted secret checks, and a threat-intel file the operator or an agent fills in. Point an agent at [`AGENT_PROMPT.md`](AGENT_PROMPT.md) for the daily schedule. Compare Lynis, LSMS, or Docker Bench when you want a second opinion, and leave their code in their own repositories.
