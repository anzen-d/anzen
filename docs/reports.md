# Reports, history and risk tracking


## Report Formats

### Terminal
Colour-coded live output with section headers and a summary score card.

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SSH Configuration             80%   FAIL 1   WARN 3
  Container Security             0%   FAIL 2   WARN 40

  Repeated:
    18× WARN No memory limit
    12× WARN Running as root
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  FAIL: 3   WARN: 43   OK: 52   Score: 88%
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

Each section scores `100 - (FAILs × 10) - (WARNs × 3)`, minimum 0; the overall
score is the mean of the section scores, so one noisy section cannot pin the
whole host at 0%. Penalties are configurable via `anzen.conf`. Messages that
share a prefix (text before `:`) three or more times are grouped under
*Repeated*.

Every WARN/FAIL has a stable **finding ID** such as `container-security-9bdb5279`:
the section plus a hash of the message with volatile parts (percentages, sizes,
durations, counts) normalised. IDs are what `--diff` and the
[accept file](#accepted-risks) match on, and they appear in every report.

### HTML
Self-contained dark-theme report with collapsible sections, colour-coded findings, and a score card. No external dependencies — single file.

![Sample HTML report](img/report.png)

[Open the sample report](https://anzen-d.github.io/anzen/report.html) (a demo host with three planted mistakes).

### Plain Text
Structured audit trail with section headers and tab-delimited findings. Suitable for archiving, email, or diffing.

### JSON
Machine-readable output:

```json
{
  "hostname": "server1", "os": "...", "kernel": "...", "date": "...",
  "summary": { "fail": 3, "warn": 43, "ok": 52, "info": 12, "score": 88 },
  "durations": { "ssh": 1, "files": 312, "cve": 95 },
  "sections": [
    { "name": "SSH Configuration", "fail": 1, "warn": 3, "ok": 9, "score": 80 }
  ],
  "findings": [
    { "id": "ssh-configuration-1c0e5a7d", "level": "FAIL", "section": "SSH Configuration",
      "message": "PermitRootLogin: yes", "remedy": "..." }
  ]
}
```

`durations` (seconds per module) is written by the Linux edition only.

### SARIF
SARIF 2.1.0 for GitHub/GitLab code scanning. Each result carries the finding ID
in `partialFingerprints.anzenFindingId/v1`, so alerts track across runs, and
its control references in `properties.controls`.

### CSV
`--csv` (Windows: `-Csv`) writes one row per finding for spreadsheets and
ticket imports: `host,date,level,section,id,message,remedy,controls`. Fields
are quoted (RFC 4180), and a value starting with `=`, `+`, `-` or `@` gets a
leading `'` so a spreadsheet does not run it as a formula.

## Compliance references

FAIL and WARN findings in the HTML, TXT, SARIF and CSV reports carry the
NIST SP 800-53 Rev. 5 controls and CIS Controls v8 safeguards they relate to,
for example `NIST AC-6(2), IA-2; CIS 5.4` for `PermitRootLogin yes`. The
mapping lives in [`lib/data/controls.tsv`](../lib/data/controls.tsv), shared
by all three editions: a section pattern, a message pattern and the controls,
first match wins. It is an indicative mapping to help answer "which control is
this?" in an audit, not a compliance assessment. The JSON report and the
finding IDs do not change.

## Baseline & Diff

Save a snapshot of the current findings, then detect regressions on future runs:

```bash
# Save baseline
sudo ./anzen.sh --baseline

# Later — diff against it (exits 2 if anything regressed)
sudo ./anzen.sh --diff

# Combine with JSON for machine-readable diff output
sudo ./anzen.sh --diff --json
```

The baseline is saved to `reports/.baseline.json`. A `FAIL` whose finding ID is
not in the baseline counts as a regression; a FAIL whose numbers changed (e.g.
disk 91% → 95%) keeps its ID and is not. Baselines from versions before 0.5.0
hold messages only — they are compared by message until you re-run `--baseline`.

## Accepted Risks

Some findings are intentional — Portainer needs the Docker socket. List them in
`anzen.accept` (or the file named by `ACCEPT_FILE`), one per line:

```
# ID                         expires     reason
container-security-9bdb5279  2027-01-31  Portainer needs the Docker socket to manage stacks
```

Take the ID from any report. Until the date passes, the finding is reported as
`INFO` with the reason and does not affect the score or exit code. Afterwards it
returns at its real level, marked "acceptance expired". The date is mandatory,
so nothing stays accepted forever. The file must be owned by you or root, and
neither the file nor its directory may be writable by a shared group or by
everyone — the same rule as `anzen.conf`.

## History & Dashboard

Keep every run and get a trend view across one or many hosts:

```bash
# Save runs to a history dir (or set HISTORY_DIR in anzen.conf)
sudo ./anzen.sh --history=/var/lib/anzen/history

# Build a static dashboard from it — one HTML file, no network access
./anzen.sh --history=/var/lib/anzen/history --dashboard=/var/lib/anzen/www/index.html
```

Runs land in `HISTORY_DIR/<host>/<timestamp>.json`; the newest `HISTORY_KEEP`
(default 52) are kept. Point several hosts at a shared directory for a fleet view.
Set `DASHBOARD_FILE` to rebuild the dashboard after every run. Each finding
of the latest run shows **since** when it has been there without a break, and
**flapping ×N** when it was fixed and came back N times. **Export CSV**
in the dashboard downloads the findings of every host's latest run as one CSV.

Group hosts with `HOST_TAGS="web-01=prod,web media-01=lab"` (full or short host
name). A tag menu then appears above the hosts; picking a tag limits the hosts,
the new/fixed lists, the cross-host view and the CSV export to the hosts with
that tag.

**Findings across hosts** lists each FAIL and WARN of the latest runs once,
with every host that has it and since when (from all stored runs). Filter it
by text or host name, or show only findings on two or more hosts.

The dashboard shows each host's score and change, a stale marker when the last
run is older than 8 days, the score trend, FAILs that are new or fixed since the
previous run, accepted risks expiring within 30 days, section scores and a
filterable findings table. It contains your findings, including file paths of
exposed secrets, so serve it read-only and behind authentication.

A typical unattended setup in `anzen.conf`:

```bash
HISTORY_DIR="/var/lib/anzen/history"
DASHBOARD_FILE="/var/lib/anzen/www/index.html"
NOTIFY_NTFY_URL="https://ntfy.example.com/alerts"
NOTIFY_ON=regression                       # only when a new FAIL appears
HEARTBEAT_URL="https://kuma.example.com/api/push/XXXX?status=up"
```

```bash
sudo ./anzen.sh --config=/etc/anzen/anzen.conf --parallel --schedule=weekly:04:30
```

## Lessons

For the most common findings the HTML report explains more than the fix
command. Under the finding, **Why it matters** opens three short parts:

1. **Why it matters** — what an attacker does with this weakness.
2. **Before you change it** — what the fix can break, what to check first,
   and how to undo it.
3. **Check that it worked** — one command and the result to expect. Click
   it to copy. The next anzen run confirms it: the finding is gone from the
   report and shows as fixed in the dashboard.

The text of a lesson is in the page once. When more findings share a topic
(ten containers that run as root), the later ones link to it.

The same lessons are in two more places:

- **Dashboard** — each host opens with a **Next fix** card: one finding to
  start with, its lesson and its fix command. A FAIL comes before a WARN, a
  finding with a lesson before one without, then the section with the lowest
  score. Every finding in the table below it opens its lesson too. The
  dashboard uses the lessons of the anzen that builds it, so reports from
  fleet hosts and push agents get them as well. It only shows the command:
  you run it on the host yourself.
- **Terminal** — `anzen --explain=ID` prints one finding of the last run
  with its fix, its control references and its lesson. It reads the newest
  JSON report: this host's history (`HISTORY_DIR`), else `reports/` from a
  `--json` run. The ID is in the txt and HTML reports and in the dashboard.

Lessons are plain text in `lib/data/lessons.tsv`, one line per topic:

```
SECTION_REGEX<TAB>MESSAGE_REGEX<TAB>TITLE<TAB>WHY<TAB>BEFORE_YOU_CHANGE<TAB>VERIFY
```

The regexes work as in `controls.tsv`: the section regex matches the whole
section name, the message regex any part of the message, and the first
matching line wins. A lesson covers a topic, not one message, so it keeps
working for every container, port or file the finding names. Set
`ANZEN_LESSONS_FILE` to use your own file, for example with lessons for your
custom checks.

Lessons are written and checked by people and shipped with the release.
anzen never fetches them and never generates them at run time.

## Remediation

`--remediate` generates a shell script with fix commands for each `FAIL` and `WARN` finding that has a known remedy:

```bash
sudo ./anzen.sh --remediate
# Writes: reports/remediate_TIMESTAMP.sh

# Review before running
less reports/remediate_*.sh

# Apply
sudo bash reports/remediate_*.sh
```

Each command runs on its own: one that fails prints `FAILED: <finding>` and
the rest still run; the script exits 1 at the end if any failed. Lines that
are advice only (starting with `#`) are kept as comments.

Some fixes are never run by the script. They are written as comments marked
`MANUAL`, with the reason, and the script tells you at the end how many it
left for you:

- a reboot or shutdown;
- switching on a firewall or a default-drop policy (it can cut the session
  you are working in);
- SSH changes that decide who can log in (`Port`, `PasswordAuthentication no`,
  `PermitRootLogin no`, `AllowUsers`);
- killing a process;
- `kubectl` commands that change the cluster, and `lxc config set`;
- closing a port with `ufw deny`, or turning off routing;
- kernel settings that can stop programs or hardware (SELinux enforcing, strict
  reverse path filter, `rmmod`, blocked USB disks, no kexec);
- taking a user out of a group;
- commands that open an editor (`visudo`, `systemctl edit`).

Run those yourself, one at a time. For SSH and firewall changes keep a second
session open and test a new login before you close it.

Before a command edits a file under `/etc` (`sed -i` or `>>`), the script
copies that file to `/var/backups/anzen-remediate-<timestamp>/` with the same
path below it. After each `sshd_config` change it runs `sshd -t`; when sshd
rejects the file, the copy is put back. The script file itself is readable
by its owner only.

## Ansible playbook

`--ansible` writes the same fixes as an Ansible playbook, for the audited host
only. Review it first, then try a dry run:

```bash
sudo ./anzen.sh --ansible
# Writes: reports/remediate_TIMESTAMP.yml

ansible-playbook -i 'web-01,' -u admin -b --check --diff remediate_TIMESTAMP.yml
ansible-playbook -i 'web-01,' -u admin -b remediate_TIMESTAMP.yml
```

`web-01` is the name of the audited host, as in the `hosts:` line of the
playbook. On the host itself use `-c local` in place of `-u admin`.

- There is one task or block per finding, named after it, with the section and
  the finding ID as tags: `--tags ssh` runs one section. `--list-tags` shows them.
- Simple file mode, kernel setting, service and `apt-get install` fixes use
  native modules. All other fixes run the original command with bash. **A dry
  run (`--check`) skips those shell steps**, so it does not show what they
  would do. A service step can fail in a dry run when an earlier step would
  have installed its package.
- The steps held back as `MANUAL` are the same as in the script. The playbook
  prints them and never runs them (tag `manual`); advice has the tag `advice`.
- The protections are the same: files under `/etc` are copied to
  `/var/backups/anzen-remediate-<timestamp>/` before an edit, and an
  `sshd_config` that sshd rejects is put back.
- A step that fails does not stop the others, and the play fails at the end.
  Commands get no input: one that asks a question, such as
  `apt-get remove`, fails and has to be run by hand.
- Text from the audited system (file names, users) is marked `!unsafe`:
  Ansible never evaluates it as a template.

It needs only the modules that come with ansible-core.

---

[← Back to README](../README.md)
