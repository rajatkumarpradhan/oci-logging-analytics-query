# oci-logging-analytics-query

Lints the Log Analytics queries your dashboards depend on, and says what each one reads.

A saved search that filters on nothing and covers "all time" still returns, and it is the one that costs the most and answers the least. This tool parses a catalogue of queries, applies nine rules to each, and estimates the log volume every query scans against a per-source ingest rate.

## What it reports

```
$ python -m lqa.cli samples/queries.json --ingest samples/ingest.json --budget-gb 250
queries 10  budget 250.0 GB  default ingest 4.0 GB/day

NAME                             WINDOW     EST GB  FINDINGS
------------------------------------------------------------
flowlog-top-talkers              24h          12.5  ok
flowlog-rejected-destinations    7d           87.5  ok
audit-signin-failures            7d            2.8  ok
object-writes-by-bucket          30d          60.0  ok
everything-last-month            all             -  LQA001 LQA002 LQA003
object-head-without-sort         30d          60.0  LQA004 LQA006
flowlog-command-typo             24h          12.5  LQA005
flowlog-grouped-by-message       7d           87.5  LQA007
flowlog-top-talkers-copy         24h          12.5  LQA009
flowlog-quarter-of-rejects       90d        1125.0  LQA008

9 finding(s): 4 high, 2 medium, 3 low
  high   LQA002  everything-last-month           time range 'all' is unbounded, so the scan has no ceiling
  high   LQA003  everything-last-month           the query selects everything and does nothing with it
  high   LQA005  flowlog-command-typo            unknown command 'sorrt'
  high   LQA008  flowlog-quarter-of-rejects      the window reads about 1125.0 GB against a 250.0 GB budget
  medium LQA001  everything-last-month           the query does not filter on 'Log Source'
  medium LQA004  object-head-without-sort        head runs before any sort, so the rows kept are arbitrary
  low    LQA007  flowlog-grouped-by-message      stats groups by 'message', which is free text
  low    LQA009  flowlog-top-talkers-copy        same query text as 'flowlog-top-talkers'
  low    LQA006  object-head-without-sort        30d of raw rows with no aggregation: add a stats or timestats
```

Exit codes: `0` nothing at or above `--fail-on`, `2` something is, `1` the catalogue or a query could not be read.

## Rules

| Code | Severity | What it catches |
| --- | --- | --- |
| LQA001 | medium | The query never filters on `'Log Source'`, so it reads every source in the namespace |
| LQA002 | high | The time range is `all` or missing, so the scan has no ceiling |
| LQA003 | high | A bare `*` with no command: the whole namespace, returned |
| LQA004 | medium | `head` before any `sort`, which keeps arbitrary rows |
| LQA005 | high | A command name the linter does not know, usually a typo like `sorrt` |
| LQA006 | low | More than a day of raw rows with no `stats`, `timestats`, `top`, `bottom` or `distinct` |
| LQA007 | low | `stats ... by 'Message'` or another free-text field, which builds one row per message |
| LQA008 | high | The estimate for the window is over `--budget-gb` |
| LQA009 | low | Two entries carry the same query text, so one of them is dead weight |

The command list the linter knows is in `lqa/rules.py`; a name outside it is reported rather than guessed at.

## How the estimate works

Each source in `--ingest` carries a gigabytes-per-day figure. The estimate is the sum of the rates for every source the query names, multiplied by the window in days; a query that names no source uses the default rate. An unbounded window gets no estimate, which is why LQA002 exists.

```
{"default_gb_per_day": 4.0, "sources": {"OCI VCN Flow Logs": 12.5, "OCI Object Storage Logs": 2.0}}
```

The rates are yours to measure. They are not in the repository, because only your tenancy knows them.

## Run it

```
python -m lqa.cli samples/queries.json --ingest samples/ingest.json --budget-gb 250
python -m lqa.cli samples/queries.json --json
make check
```

The catalogue is a JSON list of entries:

```json
{"name": "audit-signin-failures", "time_range": "7d",
 "query": "'Log Source' = 'OCI Audit Logs' and 'Response Status' = '401' | stats count() as attempts by 'Principal Name' | sort -attempts | head 10"}
```

A query that cannot be split safely stops the run with the character position: an unclosed quote, an unclosed parenthesis, a leading pipe or an empty command.

## Terraform

`terraform/` puts the logs and the saved search behind those queries in place:

- `oci_logging_log_group` for every service log this stack collects
- `oci_logging_log` for VCN flow logs and for audit logs, both with the retention you set
- `oci_log_analytics_namespace` and `oci_log_analytics_log_analytics_log_group`
- `oci_logging_log_saved_search` for the rejected-destination query

```
cd terraform
terraform init -backend=false
terraform validate
terraform test
```

`terraform test` runs eleven cases against a mocked provider: the two-log plan, retention carried to both logs, the saved search keeping its query, skipping onboarding, and seven refusals (short retention, retention past a year, capitalised log group name, empty saved search, namespace with a dash, compartment that is not an OCID, VCN that is not an OCID).

## Deployment status

**Not deployed.** Nothing in `terraform/` has been applied to a tenancy: no log group, no log, no Log Analytics namespace and no saved search exists because of this repository. CI plans against a mocked provider only, so there are no credentials and no OCI account involved. The catalogue in `samples/` is written for the demo and the ingest rates are illustrative.

## Limits

- The linter reads query text. It does not check that a field or a log source exists in your namespace, and it cannot see the time range a dashboard passes at run time.
- The estimate is ingest multiplied by window. It ignores filters that would cut the scan down, compression, and how the engine actually prunes partitions, so treat it as an upper bound.
- The rules encode one team's preferences (bounded windows, explicit sources, aggregation before wide reads). A catalogue with different habits will need its own severity map.
- Log Analytics also supports commands and operators added after this was written; those show up as LQA005 until the list in `lqa/rules.py` learns them.
