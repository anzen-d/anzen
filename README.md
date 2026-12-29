<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.png">
    <img src="docs/img/logo-light.png" alt="anzen — Linux, Windows & macOS security audit" width="520">
  </picture>
</p>

<p align="center">
  <b>One self-hosted tool to audit your Linux, Windows and macOS machines:</b><br>
  hardening, containers, known CVEs and exposed services. It tells you what is wrong, how to fix it, and what changed since last week.
</p>

<p align="center">
  <a href="https://github.com/anzen-d/anzen/actions/workflows/ci.yml"><img src="https://github.com/anzen-d/anzen/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="AGPL-3.0 license"></a>
  <img src="https://img.shields.io/badge/bash-4.2%2B-4EAA25?logo=gnubash&logoColor=white" alt="Bash 4.2+">
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white" alt="PowerShell 5.1+">
  <img src="https://img.shields.io/badge/macOS-Bash%203.2-000000?logo=apple&logoColor=white" alt="macOS">
  <img src="https://img.shields.io/badge/tested%20on-Debian%20%7C%20Ubuntu%20%7C%20Fedora%20%7C%20Rocky%20%7C%20Alpine%20%7C%20Arch%20%7C%20openSUSE-informational" alt="Tested distros">
</p>

<p align="center">
  <img src="docs/img/demo.gif" alt="anzen finding a world-readable /etc/shadow, a world-writable cron file and an exposed SSH key" width="800">
</p>

---

## Why anzen?

Homelabs and small fleets drift: a container mounts the Docker socket, a key
ends up world-readable, a new CVE lands in an image you pulled months ago.
Anzen checks all of that in one run and keeps a history, so the weekly report
answers **"what got worse?"** instead of listing the same 300 lines again.

The name comes from Japanese: **安全 (anzen)** means *safety* or *security*.
安 (*an*) stands for peace and ease, 全 (*zen*) for whole or complete, so together
the characters suggest *complete peace of mind*. That is the goal of the
tool: know the whole state of your machines and stop worrying about them.

- **25 Linux check modules:** SSH, sudo and users, kernel sysctls, file permissions, secrets, systemd sandboxing, TLS, firewall, Docker/Podman/LXD/k8s, image freshness, local and external pentest.
- **"Am I already compromised?"**: what changed since the last run (new SSH keys, cron jobs, services, SUID binaries, accounts, listening ports) and indicators of compromise (preloaded libraries, processes running from `/tmp` or memory, cryptominers).
- **Distrusted CA certificates** in system, Java, Python and container trust stores, from a curated list, starting with the [eMudhra intermediates compromised in October 2026](docs/modules.md#trust-stores).
- **Known CVEs** in host packages and in **every running container image**, via [Trivy](https://trivy.dev), with **actively exploited** ones from the [CISA KEV catalog](docs/modules.md#actively-exploited-cves-cisa-kev) flagged first.
- **Windows and macOS editions:** Defender, firewall, BitLocker, SMB, RDP/NLA, LSA and Credential Guard, LAPS, ASR rules, LLMNR/NetBIOS, privilege-escalation paths and audit policy on Windows, with HTML/SARIF reports, ntfy alerts and `-Remote` over WinRM; FileVault, SIP, Gatekeeper, firewall, sharing services, XProtect age, launch daemons and kernel extensions on macOS. The Linux fleet audits both over SSH, and all three use the same report format.
- **History and dashboard:** per-host score trends, new and fixed problems, findings across hosts, tag filter, all in one static HTML page.
- **Alerts only when something new breaks**, via ntfy or any command, plus a dead-man switch.
- **Lessons, not only commands:** under the most common findings the HTML report explains [why it matters, what the fix can break and how to check it worked](docs/reports.md#lessons). The dashboard picks a next fix per host, and `anzen --explain=ID` gives the same lesson in the terminal.
- **Accepted risks with expiry dates**, so known exceptions stay quiet but never forever.
- **Fleet mode:** `--remote=host1,host2` audits Linux, macOS and Windows hosts over SSH without installing anything there.
- **Push agents:** hosts behind NAT enrol with one `curl` line, you approve the code they print, and they upload their own signed reports. The controller never logs in to them. A web controller shows every host and has the approve, revoke and "Scan now" buttons.
- **HTML, TXT, JSON, SARIF and CSV reports** with NIST SP 800-53 / CIS Controls references, a per-host inventory, plus a generated `remediate.sh` with the fix commands.
- **No dependencies:** plain Bash and standard tools; Trivy, curl and Docker only unlock extra checks.

<p align="center">
  <img src="docs/img/dashboard.png" alt="anzen dashboard with Linux and Windows hosts" width="800">
  <br>
  <a href="https://anzen-d.github.io/anzen/"><b>Live demo dashboard</b></a> · <a href="https://anzen-d.github.io/anzen/report.html"><b>Sample HTML report</b></a>
</p>

## Quick start

### Linux

```bash
git clone https://github.com/anzen-d/anzen.git
cd anzen
sudo ./anzen.sh            # audit this host, results in the terminal
sudo ./anzen.sh --html     # ...and write reports/anzen_<timestamp>.html
./anzen-tui.sh             # menu-driven interface
```

Root (or passwordless sudo) gives complete results. Without it anzen still
runs and tells you which checks were limited.

Install it system-wide with shell completions (`/usr/local/bin/anzen`):

```bash
sudo ./install.sh
anzen --help
```

Optional extras: install [Trivy](https://trivy.dev/latest/getting-started/installation/)
for CVE scanning, and `curl` for notifications and image update checks.

### Windows

From an elevated PowerShell in the cloned folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\anzen.ps1 -Json
```

### macOS

Runs with the built-in Bash 3.2, nothing to install:

```bash
sudo ./macos/anzen-macos.sh --json
```

### Packages

`.deb` and `.rpm` on every [release](https://github.com/anzen-d/anzen/releases),
`brew tap anzen-d/anzen https://github.com/anzen-d/anzen && brew install anzen`
on macOS, and `scoop bucket add anzen https://github.com/anzen-d/anzen && scoop install anzen/anzen`
on Windows. See [installation](docs/installation.md#packages).

### Audit other machines

```bash
./anzen.sh --remote=root@server1,root@server2 --html    # needs SSH keys, nothing installed remotely
```

## Common workflows

**Look at one area only**

```bash
sudo ./anzen.sh --check=ssh --check=kernel
sudo ./anzen.sh --check=cve                  # host + all running container images (needs trivy)
```

**Accept a known risk** (with an expiry date). Each finding has a stable ID,
shown in the reports:

```bash
echo "container-security-9bdb5279  2027-01-31  Portainer needs the Docker socket" >> anzen.accept
```

**Weekly audit, alert only on new problems, dashboard for all hosts.** Put this
in `/etc/anzen/anzen.conf` (see [`anzen.conf.example`](anzen.conf.example)):

```bash
HISTORY_DIR="/var/lib/anzen/history"
DASHBOARD_FILE="/var/lib/anzen/www/index.html"
NOTIFY_NTFY_URL="https://ntfy.sh/your-topic"
NOTIFY_ON=regression
```

```bash
sudo ./anzen.sh --config=/etc/anzen/anzen.conf --parallel --schedule=weekly:04:30
```

**Use it in CI**

```bash
./anzen.sh --quiet --sarif --output=anzen.sarif.json    # exit 1 on FAIL; SARIF for code scanning
```

## What it checks

| Area | Modules |
|------|---------|
| System and accounts | `system`, `inventory`, `users`, `logins`, `packages`, `services`, `auditd` |
| Access and network | `ssh`, `network`, `network2`, `tls` |
| Kernel and filesystem | `kernel`, `modules`, `files`, `path_check`, `compiler`, `systemd_hardening` |
| Secrets and certificates | `secrets`, `truststore` |
| Containers | `docker_security`, `images` |
| Vulnerabilities | `cve` (Trivy, CISA KEV) |
| Compromise detection | `drift`, `compromise` |
| Active testing | `pentest`, `pentest_external` |
| Windows | `system`, `inventory`, `updates`, `defender`, `firewall`, `accounts`, `passwords`, `uac`, `bitlocker`, `smb`, `rdp`, `credentials`, `laps`, `asr`, `nameres`, `privesc`, `auditpol`, `appcontrol`, `powershell`, `secureboot`, `network`, `truststore`, `compromise` |
| macOS | `system`, `inventory`, `updates`, `xprotect`, `filevault`, `sip`, `gatekeeper`, `firewall`, `sharing`, `accounts`, `ssh`, `launchd`, `extensions`, `profiles`, `truststore`, `compromise` |

Every finding is **FAIL** (fix it), **WARN** (review it), **OK** or **INFO**,
mostly with a copy-paste fix. Full list in [docs/modules.md](docs/modules.md).

> ⚠️ `pentest` and `pentest_external` actively probe ports and URLs. Only point them at
> systems you own or are explicitly authorised to test.

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | Requirements, installer, optional tools |
| [Usage](docs/usage.md) | All flags, examples, the TUI, exit codes |
| [Modules](docs/modules.md) | Every check, pentest modules, CVE scanning, custom checks |
| [Plugins](plugins/README.md) | Optional modules: backup age, remote certificate expiry, Nginx Proxy Manager |
| [Reports & history](docs/reports.md) | Report formats, finding IDs, baselines, accepted risks, dashboard, remediation |
| [Kubernetes](docs/kubernetes.md) | Cluster checks and the read-only role they need |
| [Finding format v2](docs/finding-v2.md) | `--json-v2`: severity, evidence, remediation steps |
| [ISO 27001 & NIS2 references](docs/compliance.md) | What the references show, and what they do not |
| [Configuration](docs/configuration.md) | Every `anzen.conf` setting |
| [Fleet, scheduling & CI](docs/fleet.md) | `--remote`, cron schedules, CI pipelines |
| [Windows](docs/windows.md) | The PowerShell edition |
| [macOS](docs/macos.md) | The macOS edition |

## How anzen compares

| Tool | What it is | Where anzen differs |
|------|------------|---------------------|
| [Lynis](https://github.com/CISOfy/lynis) | Mature host hardening audit | Lynis has far more checks and platforms. Anzen adds container image CVEs and freshness, history and a dashboard, alerts on new findings, expiring accepted risks, fleet over SSH and Windows |
| [docker-bench-security](https://github.com/docker/docker-bench-security) | CIS Docker benchmark | Anzen treats Docker as one part of a host audit |
| [Trivy](https://github.com/aquasecurity/trivy) / Grype | Vulnerability scanners | Anzen runs Trivy and adds the hardening context |
| OpenSCAP, CIS-CAT | Formal compliance profiles | Anzen is lighter and opinionated, not a compliance attestation |

## Contributing

Anzen is built in the open and contributions are very welcome: bug and
false-positive reports, new checks, distro and Windows coverage, docs. The
[roadmap](ROADMAP.md) lists good first contributions and bigger features;
[CONTRIBUTING.md](CONTRIBUTING.md) explains how to get started (`make ci` runs
the tests). Please report security issues privately, as described in
[SECURITY.md](SECURITY.md). Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

Anzen is free software: you can use, study, share and modify it under the
[GNU Affero General Public License v3.0 or later](LICENSE). Running it on
your own machines, at home or at work, carries no obligations. If you
distribute a modified version or offer it as a network service, you must
make your changes available under the same license, so improvements stay open
for everyone.

The name and logo are not covered by the license. See [TRADEMARKS.md](TRADEMARKS.md).
