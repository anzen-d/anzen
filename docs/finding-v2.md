# Finding v2

A second JSON output (`--json-v2`; on Windows `-JsonV2`) with one object per finding
in the format of [`schema/finding-v2.schema.json`](../schema/finding-v2.schema.json).
The v1 JSON report, the findings TSV and the finding IDs do not change:
`anzen.accept`, the history, the dashboard and the push agents rely on them.

## In a check

The calls are optional and come **before** `ok`, `warn`, `fail` or `info`.
They describe the next finding only and are cleared when it is recorded.

```bash
f_check k8s.rbac.cluster_admin_binding
f_resource k8s.clusterrolebinding "$binding"
f_evidence api "kubectl get clusterrolebindings" "$subjects"
fail "[k8s] cluster-admin binding: $binding ($subjects)"
remedy "kubectl delete clusterrolebinding $(_q "$binding")  # review first"
```

| Call | Meaning |
|------|---------|
| `f_check CHECK_ID` | Name of the check, a line in `lib/data/checks.tsv` |
| `f_resource TYPE NAME` | What the finding is about; default: the host |
| `f_asset ASSET_ID` | The asset that carries the risk, such as `cluster/prod`; default `host/<hostname>` |
| `f_evidence TYPE SOURCE VALUE` | What was seen (`command`, `file`, `api`, `network`); repeatable |
| `f_evidence_redacted TYPE SOURCE` | Same for a secret: the value is never passed |
| `f_status STATUS` | `error`, `manual` or `not_applicable` instead of the status that follows from the level |
| `f_cvss VERSION SCORE VECTOR` | Published score of a known vulnerability |
| `f_cut CHECK_ID...` | The list of these checks stopped at its limit, so there can be more findings |

Make the calls in the same subshell as the finding: set outside a `cmd | while`
loop, they stay pending and end up on the next finding. Without `f_evidence`,
the message itself is the evidence.

`f_cut` is not about the next finding. Call it when the list reached its limit
(`head -10`, `break`), also when nothing was found among the first ones:
`[ "$n" -lt 10 ] || f_cut secrets.files.env`.

A check that could not run uses `f_status error` with `warn`: it is never a pass.

## Metadata file

`$FINDINGS_FILE.meta` has exactly one line per line of `$FINDINGS_FILE`, in the
same order; `_record_as` writes both. Tab-separated:

    MODULE  CHECK_ID  STATUS  ASSET_ID  RESOURCE_TYPE  RESOURCE_NAME  CVSS  EVIDENCE

Fields may be empty. CVSS is `version|score|vector`. EVIDENCE items are
separated by byte 0x1e, their fields (type, source, value, redacted) by 0x1f.
When the line counts differ, the writer ignores the metadata and says so.

`$FINDINGS_FILE.run` has the lines of `coverage` as `KIND  NAME`: `run`, `not_selected` or
`failed` with a module, `cut` with a check.

## Data files

`lib/data/checks.tsv`, first matching line wins, same matching as `controls.tsv`:

    SECTION_REGEX  MESSAGE_REGEX  CHECK_ID  SEVERITY  TITLE  CIS_BENCHMARK

A finding with an `f_check` name is looked up by CHECK_ID, all others by
section and message. CIS_BENCHMARK is `name|version|section` or `-`.
`CIS Ubuntu Linux 24.04 LTS Benchmark` is written only for an Ubuntu 24.04 host,
because the numbers differ elsewhere. Docker and Kubernetes ones are always written.
Without a line, the check is `<section>.other`, with severity `high` for FAIL,
`medium` for WARN and `info` for OK.

`lib/data/controls.tsv` has two more columns: ISO/IEC 27001:2022 Annex A
controls and NIS2 Article 21(2) points, comma-separated, `-` for none.

## Levels and status

| v1 level | v2 status |
|----------|-----------|
| OK | `pass` |
| WARN, FAIL | `fail`, or the `f_status` value |
| INFO of an accepted finding | `accepted` |
| other INFO | not written, unless `f_status` is set |

## Report file

```json
{
  "schema_version": "2.0",
  "tool": {"name": "anzen", "version": "0.34.0"},
  "asset": {"asset_id": "host/web-01", "hostname": "web-01", "os": "Debian 13", "kernel": "6.12.0", "arch": "x86_64"},
  "generated_at": "2026-12-29T14:00:00Z",
  "coverage": {"privileged": true, "modules_run": ["ssh", "secrets"], "modules_not_selected": ["tls"], "modules_failed": [], "checks_cut": ["secrets.files.env"]},
  "findings": []
}
```

`coverage` says what the run covered, one line in the file:

| Field | Meaning |
|-------|---------|
| `privileged` | The audit ran as root or Administrator. If not, a check can miss what it may not read |
| `modules_run` | Modules that ran to their end |
| `modules_not_selected` | Left out with `--check`, `-Check` or `EXCLUDE_CHECKS` |
| `modules_failed` | Selected, but not loaded or stopped before the end |
| `checks_cut` | Checks whose list stopped at a limit (`f_cut`): there can be more findings |

It is optional. Without it, a program must not conclude anything from a finding that is
not there. With it, a module in `modules_run` can still have skipped a check, for example
because the software is not installed: only a result with that `check_id` shows that it ran.
The macOS and Windows editions have no check with a limit, so their `checks_cut` is empty.

The file is meant for other programs to read: anzen itself only writes it.
