# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Service state on OpenRC, distributions known by their `ID_LIKE`, and the kernel
  comparison on RHEL, SUSE, Arch and Alpine.
- `--json-v2`: the optional `coverage` line says which modules ran, were not
  selected or failed, which lists were cut, and if the run had root rights.
- `--json-v2` works with `--remote`: one checked v2 report per Linux, macOS or
  Windows host, mode 600.
- `FLEET_HOST_TIMEOUT` (default 7200 seconds): a host that hangs no longer stops
  the fleet run.
- 26 lessons in the HTML report: Kubernetes, Proxmox VE and the docker group.
- macOS (`--json-v2`) and Windows (`-JsonV2`) write the finding v2 report too;
  checks that could not run have the status `error`.
- `--json-v2`: a JSON report with severity, evidence, remediation steps and
  indicative ISO 27001:2022 / NIS2 references per finding. The
  v1 report and the finding IDs do not change. Format: `docs/finding-v2.md`.
- `lib/data/checks.tsv`: ID, severity, title and CIS section of every check.
- `controls.tsv` also has ISO/IEC 27001:2022 Annex A and NIS2 Article 21(2)
  references. `docs/compliance.md` explains what they show and what they do not.
- `--ansible` writes the fixes as an Ansible playbook, with the same steps held
  back as MANUAL and the same backups as `remediate.sh`. Text from the audited
  host is never evaluated as a template.
- Kubernetes: RBAC, pod security, network exposure and kubeadm control plane
  checks (CIS Kubernetes Benchmark 2.0), with a read-only role in
  `docs/kubernetes.md`.
- `proxmox` plugin for Proxmox VE nodes. It reads the local API with
  `pvesh` (no token, no network connection) and warns about: pam/pve users
  without a second factor (OpenID users are skipped; recovery keys alone do
  not count), API tokens with privilege separation off, the datacenter
  firewall off, the web interface open to every address (no `ALLOW_FROM` and
  the firewall off), guests in no backup job, privileged LXC containers, APT
  repository warnings for enabled entries, and an enterprise repository
  without an active subscription. Three lessons and control mappings.
  Expired users and users without a password are skipped, a firewall that is
  off only on the node is found, `ALLOW_FROM` without `DENY_FROM="all"` does
  not count as a limit, and an API path without an answer is INFO.

### Fixed
- Secrets in files with settings are searched in all files (up to 5000), not in
  the first 50, which `/etc` alone used up. No `OK` when only a part was read.
- An unknown SUID or SGID program in `/usr/local/bin` is a finding.
- Alpine with BusyBox `find`: private keys that others can read were missed, with an `OK`.
- SSH: when `sshd -T` does not work, `sshd_config` is read the way sshd reads it
  (Include, Match, first value, current defaults).
- Users: passwordless sudo rules of every user are found, also from cron. An empty
  root password is found, and a locked password is not reported as empty.
- Files: `/home`, `/var` and other system directories on their own file system are
  searched too, a shell or interpreter with the SUID bit is always reported, and a
  wrong owner of a system file is a FAIL. Other disks are named as not searched.
- Packages: a missing package index or repository is no longer "up to date", held
  back kernels count, and `Unattended-Upgrade "0"` is not active.
- Kernel: ICMP redirects that are on for single interfaces, and AppArmor without an
  enforced profile, are no longer OK. Modules blocked with `install` lines count.
- Secrets in YAML files, values with the letter "s" near the start, and readable SSH
  host keys were missed.
- PostgreSQL: `trust` lines with a comment and in a second cluster are found. A Samba
  path with "public" in its name is not a guest share.
- CVE scan: no OK on Fedora, Arch, CentOS Stream and RHEL 10, for which trivy has no
  data about system packages.
- Crontabs, logins and expiry dates that cannot be read are not called clean, and a
  full `/tmp` no longer wipes the drift baseline.
- Fix commands: no SUID bit is removed from a packaged program, and packages that do
  not exist are not named.
- History: hosts with the same short name are compared only with their own runs,
  and `HISTORY_KEEP` counts per host. No migration is needed.
- Findings that could not be written (full `/tmp`) stop the run without a score.
  Before, they were missing from the report and the score was too good.
- A report, baseline or fix script that cannot be written is an error, no longer
  listed as written. `remediate.sh` stops when it cannot copy a file aside.
- `--baseline --diff` compares before it saves, and `--check` with `--diff` no
  longer lists findings of modules that did not run as fixed.
- `--schedule web1` removed the entry of `web1,web2`, and `--offline` was lost.
- Fleet: a Linux host stops its audit at `FLEET_HOST_TIMEOUT`. On macOS and
  Windows it may still run.
- SARIF with control characters was not valid JSON. A push report dated in the
  future is refused. A failed ntfy message is shown.
- Web checks: a small `.env` beside a page that answers for every path, PKCS#8
  private keys, `max-age=0` and report-only policies were read as OK. A site
  behind one login no longer gives a finding per path.
- External checks: unanswered paths, TRACE, zone transfers, Redis and Memcached
  ports and TLS with `--resolve-to` could be read as OK. False warnings for
  redirects, SPF and DMARC of a parent domain are gone. IPv6 targets resolve.
- TLS: a silent port no longer holds the audit for ever, TLS 1.0 is found with
  OpenSSL 3, and old certificates in the certbot archive are not counted.
- Network: rules that accept everything are no firewall. `tcp_syncookies=2` is
  not a FAIL. Redirects and `rp_filter` are read for each interface, and `[::]`
  listeners are found.
- Containers: `daemon.json` is read by key, user `0:0` is root, a mount of the
  host root, `/boot`, `/dev`, `/lib`, `/usr` or `/run` is a FAIL, a failed
  `inspect` is no longer OK, and LXD settings from a profile count.
- Trust stores: the advice was run as a command by `remediate.sh`.
- Plugins: a backup folder that is a link is followed, `deny all` in one location
  no longer protects a whole proxy host, and an endpoint without an answer has the
  status `error` in the v2 report.
- macOS: System Integrity Protection with a custom configuration, a disk that
  FileVault still encrypts, and SSH passwords through keyboard-interactive were
  read as OK. sshd settings in `Match` blocks and included files, and update
  settings of a management profile are read. The Gatekeeper fix works on macOS 15.
- Windows: a firewall or Remote Desktop setting of Group Policy counts. The fixes
  no longer empty an existing registry key or disable the only administrator, and
  the BitLocker fix makes a recovery password first. Windows in other languages,
  Windows LAPS from Intune and Defender in passive mode are read correctly.
- Text found early in a large answer was lost (`echo "$x" | grep -q` with
  `pipefail`). A web page of about 60 KB or more could hide a stack trace, which
  then showed as OK, and the name of the app behind a port. A port that was
  labelled wrongly gets the right name, so the ID of that finding changes.
- Fix commands that could do harm: `--anonymous-auth=false` without its probes,
  deleting a cluster-admin binding without a copy, and others. They now say what
  breaks and give a safe order, and `remediate.sh` and the playbook hold more
  steps back as MANUAL.
- Fix commands that were wrong: AppArmor, SELinux, cron, `minlen`, chrony,
  certbot, DOCKER-USER ports, and systems without apt.
- Kubernetes 1.36 and newer: no false warning about audit log limits.
- Fleet: two hosts with the same short name no longer overwrite each other's
  report, and downloads have a size limit (20 MB).
- macOS: paths and names from launchd files are quoted in the fix commands, a
  drop-in file decides `PermitRootLogin` as it does for sshd, and the second SSH
  fix no longer overwrites the first.
- Kubernetes capability and memory findings no longer show the Docker lesson.
- Checks that could not run (packages, debsecan, nmap, `ss`, `ip`, sudo, Samba,
  containers, unreachable targets) no longer read as OK.
- An inactive UFW was reported as active.
- v2 report: an accepted finding always shows its reason and end date.
- The hardcoded-secret check skipped every file without the `file` command.
- Kubernetes: a check whose `kubectl` call fails (RBAC, timeout) is now a WARN
  "Could not check ...". Before, every check read the empty answer as OK, so
  an audit without rights showed a clean cluster. A login that could not run
  `kubectl cluster-info` had the whole cluster skipped without a message.
- Kubernetes: etcd encryption was always OK. It is now OK only when every API
  server pod has `--encryption-provider-config`, or OpenShift reports an
  encryption type other than `identity`.
- Kubernetes: anonymous access is tested with a request without credentials
  (needs `curl`). Before, `kubectl` sent the ones from kubeconfig, so every
  cluster got the WARN.
- Kubernetes: the default service account check used a query that `kubectl`
  refuses, so it was always OK. A namespace that does not set the field now
  counts as enabled.
- Kubernetes: a pod with plain environment variables is no longer reported as
  having secrets in them.
- SSH: `remediate.sh` no longer pins `Ciphers`, `MACs` and `KexAlgorithms`
  when they are not set. The pinned list removed the post-quantum key
  exchange that newer OpenSSH versions use by default. The finding is now
  INFO without a remedy. The weak cipher remedy removes only the weak ciphers
  from the OpenSSH default list.
- SSH: the `MaxAuthTries` remedy sets 4 instead of 3 and is a MANUAL step in
  `remediate.sh`: every key an ssh-agent offers counts as one try.
- Network: the rpcbind remedy also disables `rpcbind.socket`, which kept port
  111 open, and is a MANUAL step. On a host with an NFS mount it is advice only.
- Files: the remedy for an unexpected SUID binary is advice only. It took the
  bit from programs that need it, such as a browser sandbox.
- Tests: 18 `! command` assertions in the middle of bats tests never failed
  a test (SC2314); they now end in `|| false` or count matches.

### Security
- `--remote-pentest` sent `anzen.conf`, with its tokens, and `reports/` to the
  other host. They now stay, and the reports made there are fetched.
- Text from an audited host can no longer stop the dashboard script or send
  terminal control codes. Temporary files are in a private directory.
- `pentest_external`: reports and the terminal no longer show the passwords and
  tokens found on the target, only their type, nor a login in `--target`. The
  finding IDs stay the same, except for a login in a target without `http://`,
  where the ID itself held the password. Old reports still hold the values.
- `anzen.conf`, the accept file, plugins and custom checks are refused when a
  shared group can write to them, or when another user could replace them
  through their directory. Before, only world-writable files were refused.
  The owner's private group, root's group and sticky directories are fine.

### Changed
- `--diff` exits 2 on a regression, also when other FAIL findings exist. It
  always exited 1 there.
- A report or baseline that cannot be written exits 1.
- `--config=FILE` replaces `anzen.conf` beside `anzen.sh`. Move settings that are
  only there, such as `PLUGINS`, to FILE.
- `--schedule` refuses a time that is not valid, instead of using 06:00.

## [0.34.0] - 2026-12-14

### Added
- Two more lessons (57 in all): a well-known port where another program
  answers (open ports and the local pentest), and the world-writable scan
  that stopped at WW_FILE_CAP.
- Nine more lessons (32 in all): distrusted certificate authority in a trust
  store, vulnerable package or program on the host (Go programs and old kernel
  packages included), service without systemd sandboxing, container image
  built long ago, loose SSH server settings (forwarding, MaxAuthTries,
  LoginGraceTime, ClientAliveInterval, AllowUsers), kernel module the host may
  not need, kernel settings weaker than recommended (sysctl, kexec, IP
  forwarding), container with extra kernel capabilities and changes since the
  last run. Each was checked against the software's own documentation.
- 23 more lessons (55 in all): kernel update waiting for a reboot, system
  file with a loose mode, sudo log settings, password expiry, minimum
  password length, account lockout, SSH on port 22, SSH MAC algorithms,
  version numbers in banners and Server headers, compilers and capture tools,
  normal-user programs in the system PATH, userns-remap, live-restore,
  containers without seccomp or AppArmor, Samba, root cron jobs, auditd, TCP
  wrappers, rootkit scanners, Nginx Proxy Manager hosts without an access
  list, many services and open ports, full disks, and `.rhosts`/`.netrc`/
  `.forward` files. The host network lesson now also covers the "Docker &
  Containers" finding.

### Changed
- "DOCKER_CONTENT_TRUST not set" is INFO without a remedy (was a WARN that
  suggested `DOCKER_CONTENT_TRUST=1`). Docker is retiring Content Trust: the
  Notary v1 service at notary.docker.io shuts down on 2026-12-08, and with
  the variable set, pulls of tags without trust data fail. The finding ID is
  unchanged.
- `remediate.sh` writes the `ALL: ALL` → `/etc/hosts.deny` step as a MANUAL
  comment: Debian and Ubuntu build sshd with TCP wrappers, so the step can
  lock you out of SSH.
- The account lockout remedy points to the `pam_faillock(8)` examples: Ubuntu
  24.04 ships no `pam-auth-update` profile for faillock, so
  `pam-auth-update --enable faillock` had nothing to enable.

### Fixed
- "Interpreter in unusual location" listed any file in /tmp, /var/tmp or
  /dev/shm whose name starts with python, perl, ruby or php, such as
  node_modules/.../ruby.js. It now lists executable files only.
- "Potentially weak MACs" fired on the stock sshd of Debian and Ubuntu,
  because the OpenSSH default list holds hmac-sha1 and umac-64. It now fires
  only for MACs outside that list (MD5-based, truncated -96, hmac-ripemd160).
- "adds powerful capabilities: NET_RAW" is no longer reported for Docker
  containers: Docker keeps NET_RAW in its default capability set, so
  `cap_add: NET_RAW` adds nothing. Under Podman, whose default set leaves
  NET_RAW out, it is still reported.
- The systemd sandboxing check counts `PrivateTmp=disconnected` as set
  (systemd.exec(5): a boolean or "disconnected", which `DynamicUser=`
  implies).
- The `usb-storage` remedy overwrote `/etc/modprobe.d/anzen-blacklist.conf`
  (`>`), dropping the module lines that earlier remedies of the same run had
  added. It now appends, like the others.

## [0.33.1] - 2026-12-07

### Fixed
- "Running kernel differs from latest installed — reboot needed" was shown on
  every Debian and Ubuntu host, even right after a reboot: the check compared
  the package version (`6.8.0-155.155`) with the kernel release
  (`6.8.0-155-generic`). It now compares the running kernel with the newest
  `/boot/vmlinuz-*`, which also covers Proxmox kernels (`proxmox-kernel-*`),
  where the check found nothing before. The finding ID is unchanged.

## [0.33.0] - 2026-11-23

### Added
- Ten more lessons: container without a memory limit, no-new-privileges,
  host network, outdated image, vulnerable package in an image, world-writable
  file, unexpected SUID/SGID program, service on every network address,
  missing HTTP security headers and systemd service that runs as root.

### Fixed
- The file scan no longer walks the image layers of containerd
  (`/var/lib/containerd`, also the k3s one). With Docker's containerd image
  store, every SUID program and world-writable file inside an image was a
  finding on the host.

## [0.32.0] - 2026-11-23

### Added
- Dashboard: each host opens with a **Next fix** card (one finding to start
  with, its lesson and its fix command), and every finding in the table opens
  its lesson. The lessons come from the anzen that builds the dashboard, so
  reports from fleet hosts and push agents get them too.
- `--explain=ID` prints one finding of the last run in the terminal: fix,
  control references, why it matters, what the fix can break and how to
  check it.

## [0.31.0] - 2026-11-19

### Added
- Push agents: a host enrols with `anzen --enrol=URL` (or
  `curl -fsSL URL/enrol | sudo sh`), prints a code, and after
  `--agent-approve=CODE` on the controller uploads the signed JSON report of
  every full run. The controller side is `anzen --receiver` (needs `python3`);
  reports land in `HISTORY_DIR/<name>/` with alerts and dashboard like
  `--remote` hosts. Outbound HTTPS only; the controller cannot run anything
  on a host. `--agent-list`, `--agent-revoke=NAME`. Linux hosts.
- Web controller for push agents, served by `--receiver` on its own port
  (`AGENT_ADMIN_LISTEN`): approve or reject pending hosts, rename, revoke,
  status of every host, activity log. Token sign-in, CSRF value on every
  change, `audit.log`.
- "Scan now": `--agent-scan=NAME` or the button sets a flag that the host
  fetches with a signed `--agent-poll` and answers with a normal full audit.

## [0.30.0] - 2026-11-19

### Added
- Lessons in the HTML report: under a `FAIL` or `WARN` finding that has one,
  "Why it matters" opens three short parts — why the finding matters, what
  the fix can break and how to undo it, and one command that shows the fix
  worked. The first 13 cover root and password logins over SSH, pending and
  automatic updates, actively exploited CVEs, a missing firewall, exposed
  databases, privileged containers, the Docker socket, containers running as
  root, readable secrets, expiring certificates and sudo without a password.
  They live in `lib/data/lessons.tsv`, matched by section and message like
  `controls.tsv`; `ANZEN_LESSONS_FILE` points to another file. A test fails
  when a lesson no longer matches any check.

### Security
- `--remediate`: fixes that can lock you out or restart the machine are no
  longer run by the generated script. A reboot, a firewall switched on, an
  SSH change that decides who can log in (`Port`, `PasswordAuthentication no`,
  `PermitRootLogin no`, `AllowUsers`) and a `kill` are written as comments
  marked `MANUAL` with the reason, and counted at the end.
- `--remediate`: a file under `/etc` is copied to
  `/var/backups/anzen-remediate-<timestamp>/` before a command edits it; after
  an `sshd_config` change the script runs `sshd -t` and puts the copy back
  when sshd rejects the file. The script is now mode 700.
- Firewall remedies allow the port sshd really listens on before the firewall
  starts (`ufw enable` alone, and an iptables drop policy set before its
  allow rules, could cut an SSH session). SSH remedies run `sshd -t` before
  the reload.

- A remedy is now always one line: a newline inside a value (a file name can
  hold one) can no longer end the note it sits in and run the rest as root.
  More values taken from the system are shell-quoted in remedies: network
  interface, systemd unit, `/etc/ld.so.preload` entries, kernel module, LXD
  container, Kubernetes binding and namespace, image reference.

### Changed
- SSH remedies put the setting on line 1 of `sshd_config`
  (`sed -i '1i PermitRootLogin no'`). sshd uses the first value it reads, so
  the fix now also works when the option was not in the file, when a drop-in
  in `sshd_config.d` sets it, and it can no longer land inside a `Match`
  block as an appended line could.

### Fixed
- Image remedies ran `recreate <names>` after the pull, which is not a
  command, so the step always reported a failure. It is a note now.
- `--remediate`: the remedy for a cryptominer process was not valid shell
  (`kill PID; then ...`), so the whole generated script failed to parse when
  that finding was present.
- Docs said `--remediate` covers `FAIL` findings only; it covers `WARN` too.

## [0.29.0] - 2026-11-14

### Added
- macOS and Windows `compromise` (new module): the supply-chain indicators
  of the Linux edition, from the same `lib/data/ioc.tsv` — an established
  connection to a known malware server (FAIL), a `setup.mjs` loader with a
  known hash in a `.claude` or `.vscode` project folder (FAIL), and editor
  settings that start an unknown `setup.mjs` (WARN). Searched: `/Users` on
  macOS, the profiles folder on Windows (`node_modules`, `.git`, `Library`
  and `AppData` are not entered). Fleet runs ship the indicator list to
  Windows hosts (SSH and WinRM).
- `docker_security`: SSHole (CVE-2026-123158) inside running containers.
  Every container with a running `sshd` gets the check of the `ssh` module
  (musl, no PAM, package version, password logins, accounts), reported as
  "Container NAME: ...". Alpine images are where this bug lives, and a
  patched host does not fix them. Turn off with `SSHOLE_SCAN_CONTAINERS=false`.

## [0.28.0] - 2026-11-13

Checks for the security events of 2026, on the Linux edition.

### Added
- `ssh`: SSHole (CVE-2026-123158, November 2026) — sshd on musl libc that
  checks passwords without PAM (Alpine and others) accepts an over-long
  password for accounts whose password field is `*`. FAIL when the installed
  OpenSSH lacks the fix (10.6p2, or the fixed Alpine package of each branch)
  and the accounts make it exploitable, WARN or INFO when it is not reachable
  today. Also a FAIL when the auth log shows a password login for an account
  that has no password — a sign of past exploitation, reported even after
  the update.
- `modules`: kernel modules behind the 2026 page-cache root exploits — Copy
  Fail (`algif_aead`), Dirty Frag and Fragnesia (`esp4`, `esp6`, `rxrpc`) —
  that any user can still load on demand. Loaded modules, built-in ones and
  hosts with IPsec tools are left out; only an `install` override counts as
  blocked (a `blacklist` line does not stop on-demand loading).
- `compromise`: supply-chain indicators from the new `lib/data/ioc.tsv` —
  established connections to known malware servers (wfx-loot exfiltration
  servers), and the `setup.mjs` loader the ChainDrop npm worm plants next to
  `.claude/settings.json` and `.vscode/tasks.json` in project folders (FAIL
  on a known hash, WARN when the settings start an unknown `setup.mjs`).
  Folders: `IOC_SCAN_DIRS` (default `/home /root /srv /opt /var/www`).
- `docker_security`: Docker Engine older than 29.3.1 with an authorization
  plugin (CVE-2026-34040: an oversized API request skips the plugin).

## [0.27.0] - 2026-11-10

### Added
- macOS `screenlock` (new module): for every local account (as root) or
  yourself — screen lock off or a password delay above 5 minutes
  (`sysadminctl -screenLock status`, macOS 13+), and no screen saver or
  display sleep within 30 minutes (managed profile, per-host `idleTime`,
  `pmset` `displaysleep`).
- Windows `screenlock` (new module): machine inactivity limit
  (`InactivityTimeoutSecs`) above 15 minutes or missing without a
  password-protected screen saver within 15 minutes.
- Windows `smb`: folders behind shares whose NTFS ACL lets Everyone, Users
  or Authenticated Users write — share rights alone do not protect them.

## [0.26.0] - 2026-11-06

### Added
- Windows `smb`: shares (admin shares excluded) that give Everyone,
  anonymous users or Authenticated Users change or full access, with a
  `Revoke-SmbShareAccess` remedy. Localised account names are recognised
  by SID.
- Windows `defender`: exclusions that blind Defender — a whole drive or a
  user-writable folder (Temp, Downloads, AppData, Public, ProgramData),
  executable file types (`.exe`, `.ps1`, `.dll`...) and script hosts or
  interpreters (`powershell.exe`, `mshta.exe`, `python.exe`...). Each is a
  WARN with a `Remove-MpPreference` remedy; other exclusions are counted.
- Windows `bitlocker`: an encrypted system drive without a recovery password
  protector (a TPM reset or board swap would lock the data out).

## [0.25.0] - 2026-11-06

### Added
- Fleet: `--remote` audits Windows hosts with the OpenSSH server. anzen
  detects them (no `uname`, PowerShell answers) and runs the Windows edition
  in a single SSH session; files and reports travel as base64 over
  stdin/stdout, so `cmd.exe` and PowerShell both work as the SSH shell.
  `--check` and `--strict` are passed on.
- Dashboard: "Findings across hosts" — every FAIL/WARN of the latest runs
  with the hosts that have it and since when, filterable by text or host and
  limited to findings on 2+ hosts on request. Follows the tag filter.
- Dashboard: "since" and "flapping" now use the FAIL/WARN IDs of every stored
  run, not only the last two (new `ids` per run; only plain anzen IDs pass).
- `services`: Kafka (9092) answering a Metadata request without
  authentication — FAIL when public, WARN when local only.
- Windows `defender`: cloud-delivered protection (MAPS) and potentially
  unwanted app blocking, while Defender is the active antivirus.
- Windows `passwords`: Windows Hello PIN minimum length below 6 (when the
  policy is set) and the convenience PIN for domain users.

### Fixed
- `install.sh` and the `.deb`/`.rpm` packages now ship `macos/anzen-macos.sh`
  and `windows/anzen.ps1`: an installed `anzen --remote` failed on Macs.
  A missing edition script now gives a clear error.

## [0.24.0] - 2026-11-06

### Added
- Dashboard: `HOST_TAGS="web-01=prod,web media-01=lab"` adds a tag menu; a
  tag limits the hosts, the new/fixed lists and the CSV export. Tags show on
  the host cards. Names and tags are validated before they reach the page.
- `services`: ZooKeeper (2181) answering the `srvr` command — FAIL when the
  port is public, WARN when local only.
- Windows: new `appcontrol` module — App Control for Business (WDAC) or
  AppLocker enforced (OK), AppLocker rules without the Application Identity
  service running (WARN), audit mode only or no policy (INFO).

### Fixed
- Dashboard CSV export: the `os` column was always empty, because the
  dashboard dropped the `os` field of every run.

## [0.23.0] - 2026-11-06

### Added
- `ssh`: `HostbasedAuthentication yes` and `IgnoreRhosts no` are WARNs.
- `services`: Solr (8983) answering without authentication, and the RabbitMQ
  management API (15672) accepting the default `guest` login — FAIL when the
  port is public, WARN when local only. `_svc_http` takes an optional
  `USER:PASS`.
- Windows `firewall`: enabled inbound allow rules with no protocol, program
  or remote-address limit (WARN per rule).
- Windows `privesc`: Print Spooler running on a domain controller (FAIL) or a
  server (WARN), and Point and Print settings that let non-admins install
  printer drivers (PrintNightmare, FAIL).

## [0.22.0] - 2026-11-05

### Added
- `ssh`: `GatewayPorts yes|clientspecified` and `PermitUserEnvironment` other
  than `no` are WARNs; `AllowAgentForwarding` is reported as INFO.
- `kernel`: `dev.tty.ldisc_autoload=1` is a WARN; `kernel.kexec_load_disabled`
  is reported as INFO (disabling breaks kdump).
- `services`: Elasticsearch (9200), CouchDB (5984) and etcd (2379) answering
  over plain HTTP without authentication — local probe, FAIL when the port is
  public, WARN when local only. New helper `_svc_http`.
- `tls`: CA-issued server certificates without a Subject Alternative Name.
- Windows: WSUS over plain HTTP (FAIL); SMB null sessions
  (`RestrictNullSessAccess`, `RestrictAnonymous`, `RestrictAnonymousSAM`,
  `EveryoneIncludesAnonymous`, null-session shares); scripts run by SYSTEM or
  elevated scheduled tasks writable by users; command line in process
  creation events.
- Dashboard: each finding of the latest run shows since when it has been
  present without a break, and "flapping ×N" when it was fixed and came back.

## [0.21.0] - 2026-11-05

### Added
- **Packages:** every release now has `anzen_X.Y.Z_all.deb` and
  `anzen-X.Y.Z-1.noarch.rpm` (Linux edition in `/usr/lib/anzen`, `anzen` in
  `/usr/bin`, completions, reports in `/var/lib/anzen/reports`), with
  `SHA256SUMS` and build provenance attestations. Built by
  `packaging/build.sh`; CI installs them on Debian and Fedora.
- **Homebrew formula** (`brew tap anzen-d/anzen https://github.com/anzen-d/anzen`)
  that runs the macOS edition on a Mac and the Linux edition under Homebrew on
  Linux, and a **Scoop manifest** (`scoop bucket add anzen …`) for the Windows
  edition. The release workflow regenerates both for each release
  (`packaging/manifests.sh`); CI installs them on macOS and Windows.

## [0.20.0] - 2026-11-05

### Added
- **Compliance references:** FAIL and WARN findings in the HTML, TXT, SARIF
  (`properties.controls`) and CSV reports name the NIST SP 800-53 Rev. 5
  controls and CIS Controls v8 safeguards they relate to. One mapping file,
  `lib/data/controls.tsv`, serves all three editions; a test fails when a
  check section has no mapping. JSON and finding IDs are unchanged.
- **CSV report** (`--csv`, Windows `-Csv`): one row per finding with the
  control references; quoted, with spreadsheet formulas defused. Fleet runs
  return it too.
- **Dashboard: Export CSV** of every host's latest findings.
- **`inventory` module** in all three editions (INFO only): hardware, serial
  number, CPU, memory, and per platform the package database age and count,
  administrators, disk encryption and firmware (Linux), domain, build,
  installed programs and TPM (Windows), applications (macOS).

## [0.19.0] - 2026-11-05

### Added
- **macOS: HTML, TXT and SARIF reports** (`--html`, `--txt`, `--sarif`) from
  the Linux edition's generators. With several formats `--output` swaps the
  extension, as in `anzen.sh`; `--output` alone still means JSON.
- **Fleet: macOS hosts.** `--remote` detects macOS (`uname -s`) and runs
  `macos/anzen-macos.sh` there, with passwordless `sudo` when the login is not
  root. Macs and Linux hosts share one run, history, alerts and dashboard.
- **macOS checks:** `xprotect` (definitions older than 60 days), `launchd`
  (launch daemon/agent plists or programs writable by non-root users,
  unsigned programs), `extensions` (third-party kernel extensions, active
  system extensions), `profiles` (MDM enrollment, configuration profiles,
  Find My, Lockdown Mode — inventory only).

### Changed
- `lib/report_html.sh`, `lib/report_txt.sh` and `lib/report_sarif.sh` run
  under Bash 3.2 (no associative arrays) and take the edition name from
  `ANZEN_EDITION`.

## [0.18.0] - 2026-11-05

### Added
- **Windows: HTML, TXT and SARIF reports** (`-Html`, `-Txt`, `-Sarif`), with
  the same layout, rule IDs and fingerprints as the Linux edition. With
  several formats `-Output` swaps the extension, as in `anzen.sh`.
- **Windows: `-Remote`** audits other Windows hosts over PowerShell remoting
  (WinRM, optional `-Credential`). Reports, `-History`, notifications and the
  heartbeat stay on the machine running it; the exit code is the worst host.
- **Windows: ntfy notifications and heartbeat** (`-NtfyUrl`, `-NotifyOn
  always|fail|regression`, `-HeartbeatUrl`, `-Offline`), defaulting to the
  Linux variable names in the environment. The token is read only from
  `NOTIFY_NTFY_TOKEN`.
- **Windows checks:** `laps` (Windows or legacy LAPS on joined machines),
  `asr` (seven recommended Attack Surface Reduction rules in block mode),
  `nameres` (LLMNR, NetBIOS over TCP/IP), `privesc` (service and SYSTEM or
  elevated scheduled-task binaries and folders writable by users, unquoted
  service paths, AlwaysInstallElevated), `auditpol` (advanced audit policy by
  subcategory GUID, Security log size); Credential Guard in `credentials`;
  SMB client signing in `smb`.

### Changed
- Windows: `-Check` runs send no notification and no heartbeat (as `anzen.sh`).

## [0.17.1] - 2026-11-05

### Fixed
- `nginx_proxy_manager` plugin: the admin port 81 warning ("listens on all
  interfaces") also fired for a single LAN address, which its own remedy
  recommends. It now fires only for wildcard binds (`0.0.0.0`, `::`, `*`).

## [0.17.0] - 2026-11-05

### Added
- **`PLUGINS=`**: enable catalogue plugins by name
  (`PLUGINS="backup_age nginx_proxy_manager"`). They load from `plugins/`
  next to `anzen.sh`, so updates need no copying into `CUSTOM_CHECKS_DIR`

### Security
- **Dashboard: a fleet host could inject script.** Remote reports were pasted
  into the dashboard unchecked, and some fields were shown without escaping.
  The dashboard now accepts only lines in the exact format anzen writes and
  skips any other file with a warning
- **`remediate.sh`: a mount point name could run a command as root.** The
  disk-usage fix used the mount path unquoted; a USB stick labelled
  `x$(reboot)` that is almost full got its command run. Now quoted
- **ntfy token and heartbeat URL were visible in `ps`.** curl now reads them
  from stdin instead of its command line

### Fixed
- **Redis and PostgreSQL bound to localhost were reported as exposed** (and
  MySQL and rpcbind): the check missed the IPv6 loopback `[::1]`, which
  Debian and Ubuntu listen on by default
- **`remediate.sh` stopped at the first failing command.** Each command now
  runs on its own; failures are listed and the script exits 1 at the end
- The host CVE fix used `apt-get` on every distribution; it now uses the
  host's package manager (dnf, yum, zypper, apk, pacman)
- A custom check named like a loaded module (`ssh.sh`) replaced it and ran
  twice; it is now skipped with a warning
- TLS: one connection less per local HTTPS port

### Changed
- SSH tests run the real module instead of re-implementing its logic

## [0.16.0] - 2026-11-04

### Added
- **Plugin catalogue (`plugins/`)**: ready-made `CUSTOM_CHECKS_DIR` modules,
  installed to `/usr/local/lib/anzen/plugins`. Copy the ones you want into
  your checks directory:
  - `backup_age` — the newest backup file per location must be younger than a
    limit (`BACKUP_AGE_PATHS="/srv/restic/snapshots:2"`)
  - `cert_expiry` — expiry of certificates served by other hosts, with SNI
    (`CERT_EXPIRY_HOSTS`); skipped with `--offline`
  - `nginx_proxy_manager` — proxy hosts without an access list or
    authentication, without HTTPS or Force SSL, and the admin port 81 open on
    all interfaces; reads NPM's generated nginx files, no API token
- **ssh**: `AllowTcpForwarding` and `PermitTunnel` (WARN when enabled)
- **kernel**: unprivileged eBPF (`kernel.unprivileged_bpf_disabled`) and Yama
  `kernel.yama.ptrace_scope=0`
- **services**: Redis that answers without a password (local probe; FAIL when
  exposed), Memcached on a public interface (TCP, and UDP as a DDoS
  amplifier), MongoDB on a public interface (FAIL unless `authorization:
  enabled` is set)
- **tls**: RSA keys shorter than 2048 bits (FAIL) and SHA-1/MD5 signatures
  (WARN) on certificate files and live ports

### Fixed
- `NO_COLOR` set in the environment was ignored: `anzen.sh` reset it before
  the colour setup. Any non-empty value other than `false` now disables colour,
  as <https://no-color.org> asks

## [0.15.0] - 2026-10-29

### Added
- **`drift` module: what changed since the last run.** New accounts, UID 0
  accounts, SSH keys (root's are a FAIL), cron files, sudoers files, systemd
  units, SUID binaries (a FAIL in temp dirs), listening ports and
  `/etc/ld.so.preload`. The state lives in `DRIFT_STATE_DIR` (root, mode
  600); partial runs compare without updating it
- **`compromise` module: indicators of compromise.** `/etc/ld.so.preload`,
  processes running from `/tmp`, `/var/tmp`, `/dev/shm` or from memory,
  cryptominer processes and mining-pool connections, kernel modules without a
  file on disk; processes still running a binary an update replaced (INFO)
- **Containers:** added capabilities (SYS_ADMIN and similar are a FAIL), host
  PID/IPC namespaces, seccomp/AppArmor disabled, **secrets in environment
  variables** (names only, never values), and **ports published past ufw or
  firewalld**: Docker's iptables rules bypass them unless DOCKER-USER filters
- **`--offline`**: no network connections at all. Every connection anzen makes
  is now listed in `docs/installation.md`
- **Signed releases**: a Sigstore build provenance attestation for every
  release tarball (`gh attestation verify`)

## [0.14.0] - 2026-10-28

### Added
- **"Exploited CVEs — fix first"**: the KEV findings as an action list. A
  reboot hint when an installed kernel is newer than the running one and fixes
  its exploited CVEs; targets ranked by exploited CVEs (ransomware-linked
  first); CVEs that affect several targets, with how many have a fix

### Fixed
- **A `--check` run was saved to history.** The next full run then reported
  every other FAIL as new (a burst of regression alerts) and the dashboard
  showed a partial host. Partial runs now skip history, notifications and the
  heartbeat, locally and in fleet mode, unless `--history=` is given

## [0.13.0] - 2026-10-28

### Added
- **Actively exploited CVEs (CISA KEV).** The `cve` module downloads the CISA
  Known Exploited Vulnerabilities catalog (cached for a day, kept when a refresh
  fails) and matches it against every trivy result. A match is a FAIL at any
  severity, with or without a fix, named first with CISA's due date and
  whether ransomware uses it. Settings: `KEV_CHECK`, `KEV_URL`, `KEV_CACHE_DIR`
- **New CVEs at a glance**: CVEs published in the last `CVE_NEW_DAYS` (7) days
  are listed in one INFO line per host or image

### Fixed
- Container images no longer report kernel packages (`linux-libc-dev`,
  `linux-headers`, …): containers run on the host kernel, so those CVEs do not
  apply there

## [0.12.0] - 2026-10-28

### Added
- **`--debug`**: traces every command with file and line to
  `reports/anzen_debug_<timestamp>.log` (mode 600; `/tmp` when `reports/` is
  not writable). Checks hide expected errors, which also hid real ones such as
  the Alpine `find` bug fixed in 0.11.5; the trace shows them
- **Run time per module**: the summary lists the slowest modules, and the JSON
  report has a `durations` object (seconds per module), so a slow run points
  at what to exclude

### Fixed
- **`pentest_external`: TLS 1.0/1.1 reported as accepted on every server.**
  The check looked for `CONNECTED`, which `openssl s_client` prints as soon as
  TCP connects. It now requires a completed handshake, and offers TLS 1.0/1.1
  with `SECLEVEL=0` so a modern OpenSSL can test them at all
- **`pentest_external`: strong TLS 1.3 suites reported as weak ciphers.**
  `-cipher` does not apply to TLS 1.3; the test now runs without it. OpenSSL 3
  cannot offer RC4/DES/3DES/EXPORT, so those are reported as not tested
  instead of passing
- `pentest_external`: TLS checks ignored the port in the target URL
  (`https://host:8443` tested 443)
- `pentest_external`: certificate expiry used `date -d`, which BusyBox cannot
  parse, so every certificate was reported EXPIRED there; it now uses
  `openssl x509 -checkend` and the `TLS_FAIL_DAYS`/`TLS_WARN_DAYS` settings
- `pentest_external`: port probes without nmap had no timeout (a filtered port
  waited ~2 minutes); `--wan` did nothing when the target resolved to a public
  IP, and an HTML error page from the IP lookup could become the scan target
- `pentest_external`: HTTP TRACE was reported enabled when a 405 page named
  the method; DMARC `sp=` was read as the policy
- **SSH: the cipher remedy broke `remediate.sh`.** Its literal `\n` heredoc
  never ended, so every later command was appended to `sshd_config`. All
  remedies are now one line, and a test enforces it
- TUI: the run log cleanup trap outlived its function (`tmp: unbound
  variable` after the first audit); "View Reports" showed nothing unless
  formats had been selected in the same session
- Baseline diff output ignored `--no-color`

## [0.11.5] - 2026-10-28

### Security
- **`remediate.sh` command injection through file names.** Remedies quoted
  file names with `'…'`, so a local user could create a world-writable file
  named `x'; cmd #` and have `cmd` run as root when the admin ran the generated
  script. Every name taken from the system now goes through `printf %q`
- World-writable cron entries were joined into one remedy; in `remediate.sh`
  the second path ran as a command. Each entry is now its own finding

### Fixed
- **Alpine: world-writable and SUID/SGID scans always reported nothing.**
  BusyBox `find` rejects `-false`, and the error was hidden. The distro matrix
  now plants a world-writable canary file and fails when a distro does not
  report it
- **SSH: the `AllowUsers` remedy suggested `AllowUsers root` under sudo.**
  Together with `PermitRootLogin no` that locks everyone out. The sudo rules,
  docker group and `AllowUsers` checks now look at the user who ran sudo
  (`SUDO_USER`); for a plain root run the remedy is a commented placeholder
- `HISTORY_KEEP=0` deleted all history, including the run just saved; it now
  keeps every run
- `--remote-pentest`: arguments were not quoted for the remote shell (a URL
  with `&` broke the command) and the exit code was that of the cleanup step
- JSON reports stay valid when a message contains control characters (ANSI
  escapes from service banners); same fix in the macOS edition
- `--no-color` / `NO_COLOR` were ignored by the banner, report paths and fleet
  output; any non-empty `NO_COLOR` now disables colour, as the standard says,
  and so does output that is not a terminal (cron, `| logger`)

### Changed
- **File permission scan walks the filesystem once instead of twice**
  (world-writable and SUID/SGID together). On a host with large app-data
  trees this halves the longest part of a run. Collected world-writable paths
  are capped at `WW_FILE_CAP`

## [0.11.4] - 2026-10-28

### Fixed
- **macOS: false FAIL for the emSign root in `SystemRootCertificates.keychain`.**
  On macOS 26.6.2 a TLS connection through the compromised chain fails
  (`nscurl`: error -1202, certificate invalid), so Apple's block works, but
  `security verify-cert` still reports the root as trusted. That check is
  removed: a match in the System Roots keychain is now INFO. A listed
  certificate added to the System or login keychain is a FAIL, with the
  `security delete-certificate -Z <SHA-1>` command to remove it

## [0.11.3] - 2026-10-28

### Fixed
- macOS trust stores: "No certificate stores found to check" was printed after
  scanning, because the certificate counter was updated in a subshell
- Shorter name for the AAA Certificate Services entry in the distrusted list;
  the explanation lives in `docs/modules.md`

### Notes
- On a real Mac (macOS 26.6.2), `security verify-cert -p basic -l` still
  reports the emSign root as trusted. An earlier note here claimed `nscurl`
  agreed, but `nscurl` exits 0 even when a connection fails, so that test was
  invalid. Its output shows that Apple blocks the chain (see 0.11.4)

## [0.11.2] - 2026-10-28

### Fixed
- macOS tests were not hermetic on a real Mac: the trust-store check also read
  the machine's Homebrew bundles, Python certifi and Java. Tests now switch these
  off (`ANZEN_HOMEBREW_BUNDLES`, `ANZEN_CHECK_RUNTIMES`); the full run on a Mac
  in CI still checks them

## [0.11.1] - 2026-10-28

Fixes from the first run on a real Mac (macOS 26.6).

### Fixed
- **macOS trust stores: false FAIL for certificates Apple already blocks.** Apple
  distrusts CAs through automatic certificate configuration data updates while
  the certificate stays in `SystemRootCertificates.keychain`. Keychain matches
  are now checked with macOS's own trust evaluation (`security verify-cert`):
  blocked is OK, still trusted is FAIL. AAA Certificate Services in a keychain
  is INFO (Apple blocks the cross-signed intermediates instead)
- **macOS uptime showed ~20,000 days**: `kern.boottime` was parsed from the
  `usec` field instead of `sec`
- macOS disk check no longer reports the sealed, read-only system volume `/`
  next to the Data volume that actually fills up

### Added
- **macOS: `/etc/ssl/cert.pem` and Homebrew CA bundles** are checked. `curl`,
  `git` and `openssl` use them without Apple's block, which made this the real
  remaining exposure on up-to-date Macs. A listed root there is a FAIL, with
  Apple's interim remedy

## [0.11.0] - 2026-10-28

### Added
- **macOS edition** — `macos/anzen-macos.sh`, runs with the Bash 3.2 that ships
  with macOS. 10 modules: system, updates, FileVault, SIP, Gatekeeper,
  application firewall and stealth mode, sharing services, accounts
  (auto-login, guest, admins), SSH and trust stores (keychains, certifi, Java;
  the shared distrusted-certificate list). Same finding IDs, scores, accept
  file, JSON and history layout as the other editions
- CI: macOS tests under a real Bash 3.2 with stub macOS commands, plus a
  `macos-latest` job that checks finding-ID parity with the Linux edition
  (BSD sed) on a 141-message corpus and does a full run as root

## [0.10.0] - 2026-10-28

### Added
- **`truststore` module (Linux and Windows): distrusted CA certificates.**
  Checks system CA bundles, local anchors, Java `cacerts`, Python `certifi` and
  the CA bundle of every running container against
  `lib/data/distrusted-certs.tsv`, matching by SHA-256 certificate fingerprint
  (no OpenSSL needed; identical bundles are fingerprinted once). The Windows
  edition checks the machine/user stores and treats certificates in the
  Disallowed store as blocked
- First entries: the eMudhra incident of October 2026. FAIL for the 16
  compromised intermediate certificates (8 keys, eMudhra- and Sectigo-issued)
  and the three emSign G3 roots, WARN for Sectigo *AAA Certificate Services*,
  through which the cross-signed intermediates chain. Fingerprints were computed
  from the certificates in the researcher's disclosure, and the roots were
  cross-checked against an independent source
- `DISTRUSTED_CERTS_FILE` for site-specific entries, `TRUSTSTORE_SCAN_CONTAINERS`

## [0.9.1] - 2026-10-28

### Changed
- **License: MIT → GNU AGPL-3.0-or-later.** Using Anzen stays free with no
  obligations; distributing a modified version or offering it as a network
  service requires sharing the changes under the same license. Version 0.9.0
  remains available under MIT
- Contributions use the Developer Certificate of Origin (`git commit -s`)
  instead of a CLA; CI checks the sign-off on pull requests
- SPDX license headers in all source files
- The name and logo are covered by a trademark note ([TRADEMARKS.md](TRADEMARKS.md))
- Dashboard: "New FAILs", "Fixed" and "Accepted risks expiring" now cover the whole fleet, each entry tagged with its host; the view opens on the lowest-scoring host
- Live demo data tells a story (a new FAIL, a fix, an expiring accepted risk) and accepted-risk dates move with the demo dates

### Added
- [ROADMAP.md](ROADMAP.md) with good first contributions and bigger features


## [0.9.0] - 2026-10-27

First public release.

### Linux edition (`anzen.sh`)
- 22 check modules: system, users and sudo, SSH, network and firewall, kernel
  sysctls, kernel modules, file permissions, SUID/SGID, world-writable files,
  secrets, systemd sandboxing, TLS certificates, compilers, PATH safety,
  services, logins and cron, auditd and time sync, container runtimes
  (Docker, Podman, nerdctl, LXD, LXC, Kubernetes), container image freshness,
  CVEs in host packages and running images (via Trivy), and local/external pentest
- Runs on Debian, Ubuntu, Fedora, Rocky/RHEL, Alpine, Arch and openSUSE;
  no runtime dependencies beyond Bash 4.2+ and standard tools
- Stable finding IDs, per-section scores, accepted risks with expiry dates,
  baseline diffs, a generated remediation script
- HTML, TXT, JSON and SARIF reports
- Run history with a static multi-host dashboard, alerts only on new FAILs
  (ntfy or any command) and a heartbeat URL for dead-man monitoring
- Fleet mode: `--remote=host1,host2` audits hosts over SSH without installing anything
- Interactive TUI, cron scheduling, custom check modules, bash/zsh completions

### Windows edition (`windows/anzen.ps1`)
- 14 modules for Windows PowerShell 5.1+ / PowerShell 7: Defender, firewall,
  updates, accounts, password policy, UAC, BitLocker, SMB, RDP, credential
  protection, PowerShell logging, Secure Boot, listening ports and system state
- Same finding IDs, scores, accept file and JSON layout as the Linux edition,
  so both appear in one dashboard

### Project
- MIT license, contributing guide, security policy, issue and PR templates
- CI on every push: shellcheck, 129 bats tests, the distro matrix, and
  PSScriptAnalyzer, Pester and a real run on Windows

<details>
<summary>Pre-release development history (0.1.0 – 0.8.1)</summary>

### [0.8.1] - 2026-10-27

#### Fixed
- **World-readable `/etc/shadow` was only a WARN**: file permission checks now FAIL when a file grants access to everyone or extra write access, WARN for extra group read/execute, and accept stricter-than-expected modes (RHEL's `/etc/shadow` is `000`)
- Kernel checks read `/proc/sys` when the `sysctl` binary is missing (minimal images reported every parameter as "not available"); an unreadable `fs.suid_dumpable` is INFO, not a WARN with an empty value
- Summary table column widened so long section names stay aligned
- `install.sh` is executable in the repository, so `sudo ./install.sh` works as documented
- Dockerfile no longer suggests auditing the host by mounting `/` — anzen audits the system it runs on; the image is a runner for `--remote`

#### Changed
- README rewritten for first-time users: logo, demo animation, quick start for Linux/Windows/remote, common workflows; the full reference moved to `docs/` (installation, usage, modules, reports, configuration, fleet, windows)
- GitHub CI: `actions/checkout@v5`; the Windows job accepts exit 1 (findings) from the real run; distro-matrix failures appear as annotations

### [0.8.0] - 2026-10-27

#### Added
- MIT license, `CONTRIBUTING.md`, `SECURITY.md`, GitHub issue/PR templates and a GitHub Actions workflow (Linux lint+tests, distro matrix, Windows PSScriptAnalyzer + Pester + a real run on Windows PowerShell 5.1)
- README: overview with dashboard screenshot, responsible-use note, comparison with Lynis/docker-bench/Trivy/OpenSCAP/linPEAS
- **Windows edition** — `windows/anzen.ps1` (Windows PowerShell 5.1+ / PowerShell 7): 14 modules (system, updates, defender, firewall, accounts, passwords, uac, bitlocker, smb, rdp, credentials, powershell, secureboot, network). Same finding-ID algorithm (IDs match the Linux edition byte for byte), scores, accept file and JSON layout, so `-History` runs appear in the same dashboard and regression logic as Linux hosts
- Pester tests (`windows/tests`) and PSScriptAnalyzer in CI via the `mcr.microsoft.com/powershell` image

### [0.7.3] - 2026-10-27

#### Added
- **Distro matrix** (`tests/distro-matrix.sh`, `make matrix`, CI): runs every passive module in Debian 12, Ubuntu 24.04, Fedora 41, Rocky 9, Alpine 3.20, Arch and openSUSE Leap 15.6 containers and fails on shell errors (missing commands, bad arithmetic, unbound variables). Images come from quay.io / AWS / openSUSE mirrors, not Docker Hub

#### Fixed
- `grep -c … || echo 0` printed "0" twice when nothing matched (grep -c already prints 0), breaking arithmetic in network, logins, packages, auditd and system checks
- Remaining bare `sudo` calls (nft, iptables, apk, lastb, auditctl) go through `_priv`
- No `hostname`/`uptime` binaries in minimal images (Fedora, Arch, Debian containers): `_hostname` falls back to `uname -n`; uptime and load come from `/proc`

### [0.7.2] - 2026-10-27

#### Fixed
- **cve: host findings did not say which binary ships a vulnerable library** ("stdlib v1.13.3 in host"): non-OS targets are named — `stdlib v1.23.4 in host /usr/local/bin/terraform`, `undici 6.28.0 in <image> Node.js`
- **Repeated-findings summary split on any `:`**, so versions (`1:2.66`) and ports (`:8080 — …`) produced junk groups; it now groups on `": "` and ignores messages without one
- **`make lint` could never fail** (output piped through `grep … || true`) and skipped `anzen-tui.sh`/`install.sh`; it now lints the same files as CI and fails on warnings
- Docker image lacked `curl` (notifications, heartbeat, `images` upstream check)
- README: requirements (curl, trivy, docker/podman, ssh), exit code 255 and `--strict`, `images`/notify config keys, scheduling with tagged entries, SARIF fingerprints, CI workflow; TUI banner version

### [0.7.1] - 2026-10-27

#### Changed
- **images: upstream check no longer spends Docker Hub pulls**: `docker buildx imagetools inspect` issues manifest GETs, which Docker Hub counts as pulls (77 per run exhausted the anonymous limit and broke an unrelated CI job). It now sends registry HEAD requests with anonymous bearer tokens via curl — free on Docker Hub, works for ghcr.io/lscr.io/private registries, and no longer needs buildx

### [0.7.0] - 2026-10-27

#### Added
- **Fleet mode — `--remote=host1,host2,...`**: audits each host over SSH (anzen copies itself, runs, removes itself) and stores every host's JSON report in the local `HISTORY_DIR/<host>/`, so regression alerts are per host and the dashboard shows the fleet. Only scan settings and the accept file are shipped; history, notify and dashboard config stay local. Requested report formats are fetched back. Exit code is the worst across hosts (255 = unreachable). `ANZEN_SSH` overrides the ssh binary
- `--schedule` tags each cron entry (`# anzen:local`, `# anzen:<hosts>`), so a fleet schedule no longer replaces the local one
- **`images` module — container image freshness**: per running image, WARN when it is older than `IMAGE_MAX_AGE_DAYS` (180), uses `:latest` or no tag (`IMAGE_WARN_LATEST`), its containers still run an older image after a newer one was pulled, or the registry has a newer digest (`IMAGE_CHECK_UPDATES`: registry HEAD requests with anonymous tokens via curl, so Docker Hub does not count them as pulls)
- **CI**: `.gitea/workflows/ci.yml` runs shellcheck and the bats suite on every push and pull request; portable (git + tar + docker on the runner, no host paths)
- **`cve` module — known vulnerabilities via trivy**: scans the host root filesystem (OS packages plus installed language packages: jars, node_modules, wheels, Go binaries…) and every running Docker/Podman image, one scan per image. One finding per vulnerable package version: CRITICAL → FAIL, HIGH → WARN, with counts, up to three CVE IDs, the fixed version and the containers using the image. Stable IDs, so `NOTIFY_ON=regression` alerts on newly published CVEs and accepted risks can expire
- Config: `CVE_SEVERITY` (default `CRITICAL,HIGH`), `CVE_IGNORE_UNFIXED` (default `true`: only CVEs with a fix), `CVE_SCAN_IMAGES` (default `true`), `CVE_TIMEOUT` (default `60m`), `CVE_SKIP_DIRS`
- A failed trivy run is reported as WARN instead of looking like a clean result

#### Changed
- `--remote` replaces the single-host remote mode: arguments are no longer passed through blindly (a local `--config=`/`--history=` path made no sense remotely); local-only settings stay local
- Notification policy (`NOTIFY_ON`) and the heartbeat moved into `notify.sh` (`notify_run`, `heartbeat`) and are shared by local and fleet runs
- `history_save` no longer mangles history paths containing `-` when two runs land in the same second
- The packages module no longer runs trivy (moved to `cve`); debsecan stays its fallback when trivy is absent

### [0.6.3] - 2026-10-27

#### Fixed
- **Files check walked excluded trees**: `/var/lib/docker`, `/proc`, `EXCLUDE_PATHS` etc. were filtered with `! -path`, so `find` still descended into them (100k+ Docker layer files). `dir/*` excludes are now pruned; the SUID scan uses the same pruned walk. ~7 min → ~2.5 min on a busy Docker host

### [0.6.2] - 2026-10-22

#### Fixed
- **Secrets scan took 10+ minutes** on a host with 247k locked certbot keys and large dependency trees: key files are now filtered by permission first (only group-writable or world-accessible ones are read), found in a single `find` walk with batched `grep`, and `node_modules`, `vendor`, `testdata`, `fixtures`, `site-packages`, `.cache` and Go module caches are pruned. `-xdev` keeps the scans off NFS/media mounts below `/home`. ~10 min → ~90 s
- **Test-fixture keys reported as exposed** (Go module cache, `node_modules`, vendored test suites)

#### Changed
- A private key is "loose" when group-writable or accessible by others; group read (e.g. Debian's `ssl-cert` group on `/etc/ssl/private`) is accepted

### [0.6.1] - 2026-10-22

False positives found by the first real fleet run (134 FAIL → mostly noise):

#### Fixed
- **Local pentest flagged every path of single-page apps** (`/.env`, `/db.sql`, `/wp-admin`… all "exposed" because the app answers 200 for any URL): it now uses the same canary baseline and secret scan as `pentest_external`. A 200 is FAIL only when the body contains secrets, WARN when it differs from the catch-all, skipped otherwise. Shared helpers moved to `lib/http_probe.sh`
- **Certificates reported as private keys**: `*.pem`/`*.key` count as keys only when they contain a `PRIVATE KEY` block
- **`/bin` and `/sbin` reported as world-writable PATH dirs** on usr-merged systems: permissions are read from the symlink target
- **One NAS volume reported once per NFS export / bind mount**: disk usage is listed once per volume
- **Any app on 9200/5984 reported as Elasticsearch/CouchDB**: the port is FAIL only when the HTTP(S) response looks like that datastore (or nothing answers), otherwise WARN
- **HTTP status lines reported as version disclosure** (`HTTP/1.1 400 Bad Request`)
- Two history runs in the same second no longer overwrite each other

#### Changed
- Local pentest: an open, non-high-risk port is INFO instead of WARN (95 WARNs on a busy Docker host); the probes that follow report actual weaknesses

### [0.6.0] - 2026-10-21

#### Added
- **Run history** (`--history=DIR` or `HISTORY_DIR`): every run is saved as a JSON report to `DIR/<host>/<UTC timestamp>.json`; the newest `HISTORY_KEEP` (default 52) are kept. Several hosts can share one dir
- **Static dashboard** (`--dashboard=FILE`, or `DASHBOARD_FILE` to rebuild after every saved run): one self-contained HTML file, no network access — per-host score cards with change and stale warning, score trend, new/fixed FAILs since the previous run, accepted risks expiring within 30 days, section table, filterable findings; light/dark
- **`NOTIFY_ON=always|fail|regression`**: `regression` notifies only when a FAIL ID was not a FAIL in the previous history run (never on a host's first run); ntfy messages list the new FAILs. `NOTIFY_CMD` gets `ANZEN_NEW_FAILS` and `ANZEN_NEW_FAIL_LIST`. `NOTIFY_ON_FAIL_ONLY=true` still works (= `fail`)
- **`NOTIFY_NTFY_TOKEN`**: bearer token for access-controlled ntfy topics
- **`HEARTBEAT_URL`**: fetched after every run, a dead-man switch for Uptime Kuma push monitors, healthchecks.io and similar
- **`CUSTOM_CHECKS_DIR`**: site-specific modules outside the anzen tree (`<name>.sh` defining `run_<name>_check`), usable with `--check=<name>`; each file must pass the `anzen.conf` ownership/world-writable check
- JSON reports carry `version`

#### Changed
- `--schedule` keeps `--config=`, `--history=` and `--parallel` in the installed cron command
- Unknown `--check=` names are validated after custom checks load
- Reports, Dockerfile and README no longer reference a private repository URL; report footers show the anzen version

### [0.5.0] - 2026-10-21

#### Added
- **Stable finding IDs** (`<section-slug>-<8 hex>`): hash of section + message with volatile parts (percentages, sizes, durations, counts) normalised, so `Disk / at 81%` and `Disk / at 93%` keep one ID. Shown in TXT (`ID:` line), HTML (under each finding), JSON (`id`) and SARIF (`partialFingerprints.anzenFindingId/v1`)
- **Accepted risks** (`ACCEPT_FILE`, default `anzen.accept`; see `anzen.accept.example`): `ID YYYY-MM-DD reason` per line. Matching WARN/FAIL findings are reported as INFO with the reason until the date passes, then return at their real level marked "acceptance expired". The file gets the same ownership/world-writable check as `anzen.conf`
- **Per-section scores** in the terminal summary, TXT, HTML section badges and JSON `sections[]`
- **Repeated findings** in the terminal summary: WARN/FAIL messages sharing a prefix (text before `:`) 3+ times are listed once with a count

#### Changed
- **Overall score is the mean of section scores** instead of `100 - FAIL*10 - WARN*3` across the host, so one noisy section (e.g. 150 container warnings) no longer pins the whole host at 0%
- **`--diff` compares finding IDs**, not message text: a FAIL whose numbers change is no longer reported as one regression plus one fix. Baselines saved by older versions are compared by message with a notice to re-run `--baseline`
- Baseline file stores `{"id", "message"}` objects; parsing no longer uses python3
- Findings TSV gained an ID field: `LEVEL SECTION MESSAGE ID REMEDY`
- `anzen.conf` and `anzen.accept` are gitignored

#### Fixed
- **JSON report took ~45 s for 400 findings** (five `sed` forks per finding); now one `awk` pass, 0.25 s
- **Backslashes in remedies were mangled**: `remedy()` passed the command through `awk -v`, which expands escapes (`\t` became a tab, `\ ` lost its backslash); now passed via `ENVIRON`
- **HTML report expanded backslashes** in messages and remedies (`printf '%b'`)

### [0.4.2] - 2026-10-21

#### Fixed
- **`docker_security` module never ran**: it was missing from `ALL_MODULES`, so `--check=docker_security` (and the TUI entry) silently did nothing; the container runtime checks in `lib/checks/runtimes/` now run
- **Stale version string**: `ANZEN_VERSION` reported 0.3.0 since 0.4.0
- **`--output=` with several formats**: only the first format honoured it; now each format gets the path with its own extension (`out.html`, `out.txt`, `out.json`, `out.sarif.json`)
- **Baseline diff without python3**: the grep fallback parsed the `date` value as a FAIL (always shown as "resolved") and broke on messages containing quotes
- `--help` said `--diff` exits 1 on regression; it exits 2
- **Privileged checks could hang or silently return nothing**: `sudo` calls in checks prompted for a password (blocking cron and `--parallel` runs) and failed outright as root without sudo (e.g. the Docker image). New `_priv` helper in `lib/utils.sh` runs directly as root, via `sudo -n` when passwordless sudo works, unprivileged otherwise; `sudo -l` is now `sudo -n -l`
- `_ssh_val` moved to file scope so it can be unit-tested

#### Changed
- Unknown `--check=` modules are rejected with exit 1 instead of running nothing
- Shell completions list `docker_security`, `pentest`, `pentest_external` and the 0.4.x flags

### [0.4.1] - 2026-05-03

#### Fixed
- **TLS false positive on systems with TLSv1.0 disabled**: `tls.sh` now excludes `(NONE)` cipher from TLSv1.0 detection — client-side OpenSSL refusal was matching the grep and raising false FAILs
- **Secrets scanner false positives**: `secrets.sh` now skips CA bundle paths (`ca-trust`, `ca-certificates`, `cacert*`) and container overlay paths (`docker/overlay2`, `containers/storage/overlay`) in both the loose-permissions and world-readable checks
- **Disk reporting false positives**: `system.sh` now excludes `overlay` filesystem type from disk usage reporting, preventing Docker container layers from appearing as separate disk entries

### [0.4.0] - 2026-05-03

#### Added
- **SARIF 2.1.0 output** (`--sarif`): machine-readable report compatible with GitHub/GitLab code scanning
- **`--strict` flag**: exits non-zero on WARN in addition to FAIL — useful for CI gates
- **Cron time customization**: `--schedule=daily:HH:MM` (e.g. `--schedule=daily:02:30`); defaults to 06:00 if no time given
- **`FAIL_AS_WARN` config option**: space-separated substrings — matching FAIL findings are downgraded to WARN for accepted-risk items
- **Notification hook**: post-audit push notification via `NOTIFY_NTFY_URL` (ntfy) or generic `NOTIFY_CMD`; `NOTIFY_ON_FAIL_ONLY=true` to suppress clean-run noise
- **CVE scanning in packages module**: uses `trivy` if present (CRITICAL→FAIL, HIGH→WARN); falls back to `debsecan` on Debian; info message if neither available
- **`make ci` target**: runs lint then test in sequence for use in CI pipelines
- **`lib/utils.sh`**: shared utility module; `_safe_source_config` extracted here for independent testability
- **3 new BATS tests** for `_safe_source_config`: valid config, world-writable rejection, non-existent file

#### Fixed
- **Shell injection in remote mode**: all variables embedded in remote SSH commands now go through `printf '%q'`; each arg in `REMOTE_ARGS` is shell-quoted at rebuild time
- **Unsafe config sourcing**: `_safe_source_config()` validates file ownership (must be current user or root) and rejects world-writable configs before sourcing
- **World-readable temp files**: both `mktemp` calls now run inside `(umask 077; mktemp ...)` ensuring 0600 permissions regardless of process umask
- **Unvalidated `--remote=` input**: host string validated against `^([a-zA-Z0-9._-]+@)?[a-zA-Z0-9._-]+$`; returned tmpdir path validated before use in any remote command
- **Silent check module load failures**: each `lib/checks/*.sh` is syntax-checked with `bash -n` before sourcing; missing `run_*_check` functions are reported after load
- **Baseline symlink attack**: `save_baseline()` rejects symlinks in both the output path and its parent directory
- **TSV field corruption**: `_record()` strips embedded tabs and newlines from finding messages before writing

### [0.3.0] - 2026-03-27

#### Added
- **7 new check modules**:
  - `secrets` — private key permissions, .env files, AWS credentials, .netrc, hardcoded secrets in configs
  - `network2` — promiscuous NICs, IPv6 privacy, IP forwarding, source routing, SYN cookies, rp_filter
  - `systemd_hardening` — per-service NoNewPrivileges/PrivateTmp/ProtectSystem/ProtectHome scoring
  - `tls` — TLS certificate expiry from files and live ports, TLSv1.0 detection
  - `compiler` — compiler/build tool detection, offensive tools (nmap, metasploit, hydra), packet capture
  - `path_check` — world-writable PATH dirs, LD_PRELOAD/LD_LIBRARY_PATH, /etc/ld.so.preload
  - `modules` — risky kernel module detection, blacklist checking, kexec_load_disabled
- **Remediation system**: `remedy()` function appends fix commands to findings; `--remediate` generates `remediate_TIMESTAMP.sh`
- **Baseline & diff mode**: `--baseline` saves JSON snapshot; `--diff` compares and exits 1 on regressions
- **Configurable thresholds**: `lib/config.sh` with `anzen.conf` override support
- **Weighted scoring**: penalty-based (100 - FAILs×10 - WARNs×3), clamped to 0
- **Parallel execution**: `--parallel` / `-p` runs all modules concurrently, merges output in order
- **Remote mode**: `--remote=user@host` tarballs anzen to remote, runs, cleans up
- **Scheduling**: `--schedule=daily|weekly|monthly` installs crontab entry
- **HTML improvements**: dark/light theme toggle, filter by severity, print stylesheet, inline remedy copy-to-clipboard
- **DX files**: `anzen.conf.example`, `install.sh`, `completions/anzen.bash`, `completions/anzen.zsh`, `Dockerfile`
- Flags: `--version`, `--no-color`, `--config=FILE`, `--output=FILE`

#### Changed
- Findings file format changed to tab-separated (`LEVEL\tSECTION\tMESSAGE\tREMEDY`) for reliable field splitting
- All existing modules updated with `remedy()` calls
- HTML report fully rewritten with CSS variable theming and JS filtering
- JSON and TXT reports include remedy field per finding
- Exit codes: 0=clean, 1=FAILs found, 2=diff regressions

### [0.2.0] - 2026-03-26

#### Added
- HTML report generation (`--html`)
- JSON report generation (`--json`)
- Plain-text report generation (`--txt`)
- OS family detection (debian/rhel/arch/alpine/suse)
- 10 check modules: system, users, ssh, network, packages, files, services, logins, kernel, auditd
- Weighted security score summary

### [0.1.0] - 2026-03-25

#### Added
- Initial project scaffolding
- Basic security checks: SSH, users, system resources, packages, network
- Terminal output with colored FAIL/WARN/OK/INFO levels

</details>
