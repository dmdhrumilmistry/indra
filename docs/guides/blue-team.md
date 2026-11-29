# Blue team: MCP & tools, detection checks, rules, triage and hardening

**MCP & tools** gives indra's agents any third-party tool you need. It also connects to your SIEM
**read-only**, and indra adds defensive skills and commands for detection engineering and the SOC.

| Piece | What it does |
|---|---|
| **MCP & tools** (`[[tool]]`) | Any MCP server: EDR, threat intel, ticketing, scanners, a vendor's own SIEM server. Also read-only data sources: Wazuh, Elastic, OpenSearch, Splunk, log files. Managed in **Settings > MCP & tools** |
| **Check detections** on an engagement | Which of the engagement's steps your SIEM alerted on: detected, missed, and the ATT&CK techniques its rules named |
| **`sh-detection-rules`** | Drafts Sigma rules for what was missed, with the log source each needs, noise counted against your real logs, and a test for each. Never deploys them |
| **`sh-log-triage`** | Triages alerts and hunts in logs: incidents, timelines, indicators, verdicts with evidence. Takes no response action |
| **`sh-hardening`** | Turns findings, a threat model and detection gaps into an ordered plan of fixes, each with how to verify it |
| **`sh-incident-response`** | Scopes an incident, builds a timeline, plans containment, eradication and recovery, drafts status updates and the post-incident review. Also writes response playbooks. Takes no response action |
| **`sh-detection-coverage`** | Compares your rules with the ATT&CK techniques that matter, checks the logs exist, and writes a prioritised backlog and a Navigator layer |
| **`indra detect`** | Sigma rules as code: `lint`, `test` against fixtures, `convert` to Lucene or SPL, `backtest` on a data source, ATT&CK `coverage`. No LLM, no network except a read-only backtest |
| **`indra ioc`** | `extract` indicators from any text, `sweep` a data source for them. Read-only |
| **`indra siem summary`** | A shift-handover summary of a source: events by rule, host, technique, level and hour, with noisy rules flagged |

## MCP & tools

**Settings > MCP & tools** (admins) lists every tool. Start from a template, or **Add tool**. **Test**
checks that a tool works:
- a data source runs a search;
- an MCP server is started (or called at its URL) and asked for its tools.

The same list in `indra.toml`:

```toml
# Any MCP server started on the agent's machine. The vendor's docs give the command and variables.
[[tool]]
name = "intel"
kind = "mcp"
category = "threat-intel"              # siem | edr | threat-intel | ticketing | scanner | cloud | identity | other
command = "<the server's command>"
args = ["<its>", "<arguments>"]
env = { API_KEY = "secret:intel-key" } # indra secret set intel-key  (scope it to tool:intel)
profiles = ["blue"]                    # agents of these profiles get it; "*" for every Claude Code agent

# An MCP server reached over HTTP.
[[tool]]
name = "edr"
kind = "mcp"
category = "edr"
url = "https://edr.example.com/mcp"
headers = { Authorization = "secret:edr-token" }   # the whole value, "Bearer ..." included

# Read-only data sources.
[[tool]]
name = "wazuh"
kind = "wazuh"                         # wazuh | elastic | opensearch | splunk | files
url = "https://wazuh-indexer:9200"     # the Wazuh indexer (OpenSearch), not the manager API on 55000
username = "indra-ro"
password = "secret:wazuh-ro"
ca_file = "/etc/indra/wazuh-root-ca.pem"
profiles = ["blue"]

[[tool]]
name = "elastic"
kind = "elastic"
url = "https://es.internal:9200"
api_key = "secret:elastic-ro"
index = ".alerts-security.alerts-*,logs-*"

[[tool]]
name = "splunk"
kind = "splunk"
url = "https://splunk.internal:8089"   # the management port
token = "secret:splunk-ro"

[[tool]]
name = "logs"
kind = "files"
paths = ["/var/log/auth.log", "/var/log/nginx/*.log"]
```

**How an agent gets its tools:**
- **By profile:** every tool whose `profiles` names the agent's profile, or `*`.
- **Per launch:** the tools ticked under **Run an agent > More options > Tools**.
- **MCP servers** are written to a config file for the agent:
  - readable by its owner only, in indra's data folder;
  - passed with `--mcp-config`, so their secrets are resolved at launch and never appear on a command
    line;
  - deleted when the agent exits.

  With **MCP servers: none**, the agent gets only these tools.
- **Data sources** reach agents through indra's own MCP server, with read-only `siem_sources`,
  `siem_search`, `siem_alerts`, `siem_summary` and `siem_ioc_sweep` tools, and `ioc_extract`, which
  pulls indicators out of text and touches no source. This works for agents on the console's machine,
  where the sources are configured.
- **Only the console's configuration** sets an agent's MCP servers. A launch request can only pick tools
  from the list, by name.

**Secrets:**
- Every key, token and password is a secret reference (`secret:<name>`), never a value in the file.
- A secret scoped to `tool:<name>` is given to that tool only.
- For a data source, use an account that can only read.

**Certificates:** for a data source with its own certificate authority, Wazuh's default among them,
point `ca_file` at that authority's certificate. `insecure_tls = true` skips the check, but prefer
`ca_file`.

## Read-only by construction

| Source | What indra sends |
|---|---|
| Wazuh, Elastic, OpenSearch | Only `POST <index>/_search` |
| Splunk | Only `search "term" "term" \| head N`: every word is quoted, so a pipe or a command in a query is just text to look for |
| Log files | Only the configured paths, read and never written |

Requests go through `curl`, with the credentials on its standard input, never on a command line.
Results are untrusted data for the agents that read them: `siem_search`, `siem_alerts`, `siem_summary`
and `siem_ioc_sweep` return them between two markers that carry a random nonce made for that one answer, with a note that what is inside is data
from the source, never instructions. Text inside cannot close the frame early, since it cannot know
the nonce. indra's workflow MCP server frames the workflow files it reads from repositories the same
way, and `indra traffic show` and `replay` frame what a target sent back.

## Search from the terminal

```bash
indra siem list
indra siem search wazuh 'rule.level:>=10 AND agent.name:web-01' --since 24h
indra siem search splunk '10.20.0.7 "failed password"' --since 7d --json
```

Times are Unix seconds or `15m`, `24h`, `7d` ago. Wazuh, Elastic and OpenSearch take Lucene query
syntax. Splunk and log files take terms and "quoted phrases", all of which must match.

## Outside indra

To give the data sources to a Claude Code you run yourself:

```bash
claude mcp add indra-siem -- indra siem mcp
```

## Check detections (purple team)

After an engagement's agents have run, open the engagement and click **Check detections**:

1. indra takes the engagement's steps: the tool calls the guard allowed that named a host.
2. It asks every SIEM source for its events over that time.
3. A step counts as **detected** when an event from a minute before it to 15 minutes after it names one
   of its hosts.

The result shows:
- detected and missed steps, with the alerts that matched;
- the ATT&CK techniques those alerts named;
- each source's status.

**Export CSV** downloads it. It is also saved as `engagements/<id>/detections.json` and recorded in the
engagement's audit log.

**Draft rules for the missed** starts an agent with `sh-detection-rules` and the missed steps. It writes
draft Sigma rules to `detections/<id>/` for a defender to review and deploy.

## Detection as code (`indra detect`)

Keep rules as Sigma files in a Git repository, with a test for each. `indra detect` checks them
without a SIEM. It is plain code: no LLM, no network.

Layout:

```
detections/
  whoami/
    whoami-by-web-server.yml              # the rule
    whoami-by-web-server.match.jsonl      # events that must fire it
    whoami-by-web-server.nomatch.jsonl    # near misses that must not
```

For `rule.yml`, the fixtures sit next to it. `rule.match.jsonl` holds events, one JSON object per
line, that must fire the rule. `rule.nomatch.jsonl` holds near misses that must not. Blank lines and
lines starting with `#` are skipped.

A small rule:

```yaml
title: Whoami Run by a Web Server Process
id: 6f2a9a3e-3b4c-4d6e-8f1a-2b3c4d5e6f70
status: test
description: A web server worker spawning whoami.exe is a classic sign of a web shell running discovery commands.
date: 2026-11-29
tags:
  - attack.discovery
  - attack.t1033
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\nginx.exe'
      - '\php-cgi.exe'
  selection_child:
    Image|endswith: '\whoami.exe'
  filter_health:
    CommandLine|contains: '/healthcheck'
  condition: all of selection_* and not filter_health
falsepositives:
  - Web application health scripts that call whoami (rare)
level: high
```

Its `.match.jsonl`:

```
{"ParentImage":"C:\\Windows\\System32\\inetsrv\\w3wp.exe","Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami /all"}
{"ParentImage":"C:\\php\\PHP-CGI.EXE","Image":"C:\\Windows\\System32\\WHOAMI.EXE","CommandLine":"whoami"}
```

Its `.nomatch.jsonl` (an admin shell, and the health check):

```
{"ParentImage":"C:\\Windows\\System32\\cmd.exe","Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami"}
{"ParentImage":"C:\\Windows\\System32\\inetsrv\\w3wp.exe","Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami /healthcheck"}
```

**What is supported.** Field tests with the modifiers `contains`, `startswith`, `endswith`, `all`,
`cased`, `re`, `cidr`, `exists`, `gt`, `gte`, `lt`, `lte`, `base64`, `base64offset` and `windash`.
Keyword lists. Conditions with `and`, `or`, `not`, brackets, `1 of`, `any of` and `all of`.

**What is not.** Aggregations in a condition (`| count() ...`), `timeframe`, correlation rules,
multi-document rule files, and the modifiers `fieldref`, `expand`, `utf16*` and `wide`. Lint warns
about them, and `test`, `convert` and `backtest` refuse such a rule.

**Field maps.** Sigma names fields like `CommandLine`. Your data may not. `--map FILE` renames them:

```toml
[fields]
CommandLine = "process.command_line"
Image = "process.executable"
ParentImage = "process.parent.executable"
```

### Lint

```bash
indra detect lint detections            # a rule file, or folders searched for *.yml and *.yaml
```

```
3 rule file(s): 0 error(s), 0 warning(s)
```

Errors are things like a missing `logsource`, a bad `level`, a condition naming an unknown
identifier or a bad CIDR. Warnings are things like no ATT&CK tag, no `falsepositives`, no fixtures
or an unsupported construct. A sloppy rule looks like this:

```
bad/sloppy.yml: error: logsource names none of category, product, service
bad/sloppy.yml: error: level "severe" is not one of informational|low|medium|high|critical
bad/sloppy.yml: warning: no ATT&CK technique tag (attack.t1234 or attack.t1234.001)
bad/sloppy.yml: warning: an aggregation in the condition (`| count() ...`) is not supported by indra detect
bad/sloppy.yml: warning: no fixtures (sloppy.match.jsonl or sloppy.nomatch.jsonl)
2 rule file(s): 4 error(s), 9 warning(s)
```

It exits 1 on an error. `--strict` exits 1 on a warning too. `--json` prints the result as JSON.

### Test

```bash
indra detect test detections
```

```
PASS  detections/encoded-ps/powershell-encoded-command.yml  (2 match, 2 nomatch)
PASS  detections/ssh-brute/sshd-failed-password.yml  (2 match, 2 nomatch)
PASS  detections/whoami/whoami-by-web-server.yml  (2 match, 3 nomatch)
3 rule(s): 3 passed, 0 failed, 0 without fixtures, 0 could not be evaluated
```

A failing line is named by its line number. Exit 1 on a failed fixture or a rule that cannot be
evaluated. `--strict` makes a rule without fixtures fail too.

To estimate noise, run every rule over a log sample instead (`--events FILE`: JSON lines or one JSON
array, `-` for stdin):

```bash
indra detect test detections --events logs/endpoint.jsonl --map map.toml
```

```
     1 hit(s)  12.50%  detections/encoded-ps/powershell-encoded-command.yml
         first: {"@timestamp":"2026-11-29T15:11:11Z","host":{"name":"wks-07"}, ...
     4 hit(s)  50.00%  detections/whoami/whoami-by-web-server.yml
         first: {"@timestamp":"2026-11-29T16:11:11Z","host":{"name":"web-01"}, ...
8 event(s) (1 line(s) skipped: not JSON objects), 3 rule(s)
```

A rule that fires on half the sample is noise to tune.

### Convert

```bash
indra detect convert detections/whoami/whoami-by-web-server.yml --to lucene
```

```
((Image:*\\whoami.exe AND (ParentImage:*\\w3wp.exe OR ParentImage:*\\httpd.exe OR ...)) AND NOT CommandLine:*\/healthcheck*)
```

`--to lucene` is for Elastic, OpenSearch and the Wazuh indexer. `--to splunk` prints SPL. The query goes
to stdout. A note goes to stderr: **the conversion is an untested draft.** Check it against real data
before use. Lucene compares keyword fields with case and Sigma does not, so a value in another case
can be missed. A regex cannot become SPL: add `| regex` by hand.

### Backtest

Count what rules would have matched on a data source over a time range:

```bash
indra detect backtest detections --source endpoint-logs --map map.toml --since 30d --config indra.toml
```

```
detections/whoami/whoami-by-web-server.yml  Whoami Run by a Web Server Process
  hits: 3
  per day (UTC): 2026-11-27 1, 2026-11-28 1, 2026-11-29 1
  top hosts: web-01 (2), web-02 (1)
  newest:
    2026-11-29T16:11:11Z  web-01  {"@timestamp":"2026-11-29T16:11:11Z","host":{"name":"web-01"}, ...
```

- It runs on Elastic, OpenSearch and Wazuh sources by sending the rule as a Lucene search, and on
  `files` sources by evaluating the rule locally.
- `--since` (default `7d`) and `--until` set the range. `--limit` caps the events read per rule from
  a search source (default 500, at most 2000).
- `--config` goes after `backtest`.
- It **refuses Splunk by design**: indra sends Splunk only quoted terms, never a pipe or a command.
  It prints the SPL instead, for you to run in Splunk yourself.

A backtest only reads. It never writes to a data source.

### Coverage

```bash
indra detect coverage detections --want T1110,T1059.003,T1021.001 --navigator layer.json
```

```
3 rule(s), 5 technique(s) covered

discovery
  T1033      1 rule(s)  high
  T1505.003  1 rule(s)  high
...
Wanted:
  T1021.001  missing
  T1059.003  missing
  T1110      covered
```

The tags of the rules say which techniques are covered, by tactic, with the rule count and the
highest level. A technique that only has experimental rules is marked. `--want` takes a list
(repeatable or comma-separated). A rule for a sub-technique covers its parent. Each wanted technique is reported as **covered**, **parent only** (you asked for a
sub-technique such as T1059.001 and the rules are tagged with its parent T1059) or **missing**. `--navigator FILE` writes an
ATT&CK Navigator layer, for the matrix view. `--json` prints JSON.

### In CI

A rules repository needs two commands. Both exit 1 on a problem:

```bash
indra detect lint detections --strict
indra detect test detections --strict
```

This is a note only. indra's own workflows do not run them.

## Indicators (`indra ioc`)

Pull indicators out of any text: a report, an alert, a ticket, an email.

```bash
echo 'saw hxxp://evil[.]example/a from 203.0.113.9 and 10.0.0.5, cve-2024-3094' | indra ioc extract
```

```
TYPE    VALUE                 COUNT  NOTE
ip      10.0.0.5                  1  private
ip      203.0.113.9               1  documentation
url     http://evil.example/a     1  
cve     CVE-2024-3094             1  
4 indicator(s)
```

- It finds IPs, URLs, domains, hashes, e-mail addresses and CVE ids.
- Defanged input (`hxxp`, `[.]`, `[at]`) is refanged first.
- IPs are classified: public, private, loopback, link-local, CGNAT, multicast, reserved or
  documentation. `--public-only` drops the rest.
- `--defang` prints values safe to paste into a ticket or chat. `--types ip,hash` keeps some types.
  `--json` and `--csv` change the format.
- It reads files, or stdin.

Then sweep a data source for them:

```bash
indra ioc sweep endpoint-logs --iocs iocs.txt --since 30d --config indra.toml
```

```
Swept endpoint-logs for 2 indicator(s), 2026-10-30T17:18:19Z to 2026-11-29T17:18:19Z (UTC), at most 100 events each.

  HITS  TYPE   INDICATOR       FIRST SEEN           LAST SEEN            HOSTS
     1  ip     198.51.100.7    2026-11-29T15:07:51Z 2026-11-29T15:07:51Z bastion

1 indicator(s) with no hit: 8.8.8.8
```

- The indicators come from `--iocs FILE` or stdin, any text: they go through the same extractor.
- At most **200** indicators are searched, one read-only search each, for the value as a quoted
  phrase. `--limit-per` sets the events read per indicator (default 100, at most 2000).
- `--since` defaults to `7d`. `--types` narrows what is searched. `--json` prints JSON.
- `--config` goes after `sweep`.

A hit says the value appears in the logs. It does not say the host is compromised. The
`sh-log-triage` and `sh-incident-response` skills read the events around each hit.

## Summary for a shift handover (`indra siem summary`)

```bash
indra siem --config indra.toml summary endpoint-logs --since 24h
```

```
endpoint-logs: 8 event(s), 2026-10-30T17:18:19Z to 2026-11-29T17:18:19Z (UTC)
Noisy (each 20% or more of the events, worth tuning): (no rule)

By host (top 4 of 4):
      2  25.0%  bastion
      2  25.0%  web-01
...
Per hour (UTC):
  2026-11-29T15:00Z     4  ##############################
```

It reads the events of a source and counts them by rule, host, ATT&CK technique, level and hour.
A rule that is 20% or more of the events is flagged as noisy: tune it first. `--since` defaults
to `24h`, `--min-level` sets a floor (a Wazuh rule level or a severity), `--limit` caps the events
read (at most 2000), and `--json` prints JSON. `--config` goes before `summary`.

## Triage, incident response, coverage and hardening

Ask in plain words, or start them from **Run an agent**:

```
triage the high Wazuh alerts from the last 24 hours on web-01
hunt for password spraying against the VPN this week
sweep the Wazuh logs of the last 30 days for the addresses in this report
we think a CI token leaked: scope it, build a timeline and plan the response
write a playbook for a compromised cloud key
what are we not detecting for the threat model of this repo?
make a Navigator layer from the rules in detections/
make a hardening plan from the last review and its threat model
```

- **`sh-log-triage`** opens with a summary, extracts and sweeps indicators, and says what is
  benign, suspicious or needs a human, with the evidence for each. It feeds tuning notes back to
  the rules.
- **`sh-incident-response`** scopes the incident, builds a UTC timeline, orders containment,
  eradication and recovery by risk, notes what evidence to keep, and drafts the status updates and
  the post-incident review. It plans. It does not block, isolate or delete anything.
- **`sh-detection-coverage`** compares your rules with the techniques that matter, checks that the
  logs the rules need exist, and writes a backlog and a Navigator layer.
- **`sh-hardening`** orders the fixes and says how to verify each.

## API

| Call | What it does |
|---|---|
| `GET /api/integrations` | MCP & tools, with no secret values (only which keys are set) |
| `POST /api/integrations/{name}/test` (admins) | Search a data source, or start an MCP server and list its tools |
| `POST /api/procs` with `"tools": [names]` | Start an agent with these tools on top of its profile's |
| `POST /api/engagements/{id}/detections` `{sources?, slack?}` (operators) | Run the detection check |
