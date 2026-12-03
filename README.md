# Salt Security Agent

An LLM-powered security scanning agent for Saltstack-managed environments. The agent
periodically selects Salt minions, fetches their running process list via the Salt CLI,
and runs an LLM-driven investigation that can inspect filesystem paths on the minion and
compare them against the Salt repository.

## Architecture

```
Celery Beat ──► dispatch_scans (task)
                    │
                    ▼
              pick_next_minion (Redis sorted set)
                    │
                    ▼
              scan_minion (task, runs on worker)
                    │
                    ├─ get_processes  ──► salt <minion> cmd.run 'ps aux' (container PIDs filtered)
                    │
                    └─ run_agent (LLM tool-calling loop)
                            │
                            ├─ ls_minion(path)       → salt <minion> cmd.run 'ls -la <path>'
                            ├─ list_repo_files(path) → os.scandir(repo_path / path)
                            ├─ read_repo_file(path, offset, limit) → a page of repo_path / path
                            ├─ read/grep/stat_file_minion(path) (optional; salt.scan_file_reads)
                            └─ spawn_subagent(task)  → run_subagent (optional; own tool loop,
                                                       same read-only tools, returns a summary)
```

- **Broker & state**: Redis
- **Scheduling**: Celery Beat ticks `dispatch_scans` once a minute; each tick scans the
  oldest minion whose last scan is older than the configured `scan_period`. Worker
  concurrency limits parallel scans.
- **Minion selection**: Redis sorted set (`salt:scanned`) tracks last-scan timestamps.
  The oldest-scanned minion whose timestamp is older than the scan period is selected;
  never-scanned minions are always eligible.
- **LLM communication**: Raw HTTP via `httpx` to any OpenAI-compatible chat completions
  endpoint.
- **Conversation history**: every scan, sub-agent and chat is logged to a SQLite
  database; see [Conversation history](#conversation-history).

## Requirements

- Python 3.11+
- Redis
- Salt master (with `salt` and `salt-key` CLI available)
- An OpenAI-compatible LLM API endpoint

## Installation

```bash
pip install -e .
```

## Configuration

Copy and edit `config.toml`:

```toml
[scanning]
parallel_hosts = 3            # Celery worker concurrency
scan_period = "daily"         # how often each minion is scanned: hourly, daily, weekly, monthly
# report_directory = "/var/lib/salt-security-agent/reports"  # Optional; see Reports section

[llm]
url = "https://api.openai.com/v1"
access_token = "sk-..."
model = "gpt-4o"
threat_model_path = "threat_models/default_threat_model.md"
task_path = "tasks/default_task.md"

# Optional. Sub-agent delegation; omit the section to keep it disabled.
[subagents]
enabled = false
max_spawns = 5         # sub-agents per scan
max_iterations = 25    # tool-calling rounds per sub-agent

[salt]
repo_path = "/srv/salt"   # Absolute path to the Salt state repository on the master
# Optional; see "File-read consent". Default: no minion file is read without asking.
# preapproved_file_reads = ["/etc/os-release", "/etc/passwd", "root-crontab"]
# Optional; lets scans and sub-agents read any minion file without asking. Default: false.
# scan_file_reads = false

[celery]
broker_url = "redis://localhost:6379/0"
result_backend = "redis://localhost:6379/0"

# Optional. If present, alerts emitted by the agent's send_alert tool are also
# delivered by e-mail using authenticated SMTP. Omit the entire section to disable.
[smtp]
host = "smtp.example.com"
port = 587
username = "alerts@example.com"
password = "changeme"
from_address = "alerts@example.com"
to_address = "soc@example.com"
use_starttls = true  # STARTTLS; set false for implicit TLS / SMTPS (typically port 465)

# Optional. Every conversation with the model is logged here; see "Conversation history".
[history]
enabled = true
database_path = "/var/lib/salt-security-agent/history.db"
# retention_days = 90   # delete older conversations; default: keep forever

# Optional. DNS and whois lookups in the interactive chat; see "Lookups".
[lookups]
# nameservers = ["10.0.0.53"]  # default: the master's system resolver
timeout_seconds = 10

# Optional. Interactive chat limits; see "Interactive chat".
[chat]
max_tool_rounds = 30     # tool-calling rounds per operator message
auto_continue = true     # ask the model whether it is done when it stops without a tool call
max_auto_continues = 3   # auto-continuations per operator message
```

### File-read consent

No model reads the content of a file on a minion unless the operator consented, either
to that specific file or, with `salt.scan_file_reads`, to unattended file reads as a
whole.

- **Unattended scans and sub-agents** cannot ask anyone, so by default they have no tool
  that takes a file to read. Three inspection tools read one fixed file each; they do so
  only if that file is listed in `salt.preapproved_file_reads`:

  | Entry | Tool | Without the entry |
  | --- | --- | --- |
  | `"/etc/os-release"` | `get_os_info` | tool is not offered |
  | `"/etc/passwd"` | `get_users` | tool is not offered |
  | `"root-crontab"` | `get_cron_jobs` | lists the cron directories, omits `crontab -l` |

- **`salt.scan_file_reads = true`** also gives unattended scans and sub-agents the chat's
  file tools: `read_file_minion`, `grep_file_minion` and `stat_file_minion`. They run
  without asking, on any file the Salt minion process can read, and the model decides
  which files to read. The content goes to the LLM endpoint and into the conversation
  history. Symlinks are resolved first, and each read is logged at INFO level with the
  minion and the resolved path. The setting does not imply `preapproved_file_reads`, and
  it does not change the chat.

- **The interactive chat** asks the operator before every call that reads file content;
  see [Interactive chat](#interactive-chat).

Paths passed to `ls_minion`, `file_minion` and the file tools must be absolute, printable and free of
`..`, and are passed after `--`, so they cannot be turned into command-line options.
Process lists (`ps aux`) and Salt grains are not files and are sent without asking; they
can still contain secrets such as passwords in command-line arguments.

### Threat model and task

- **`threat_model_path`** — Markdown file describing what to look for. A default is
  provided at `threat_models/default_threat_model.md`.
- **`task_path`** — Markdown file with the step-by-step instructions given to the agent.
  A default is provided at `tasks/default_task.md`.

Both paths are resolved relative to the current working directory if not absolute.

#### Per-minion overrides

Before each scan, the agent looks for a minion-specific file inside the configured
directory and uses it if present. Resolution order:

1. **Exact match** — `<dir>/<minion>.md`.
2. **Glob match** — any `<dir>/<pattern>.md` where `_` in the filename stem acts as
   a `*` wildcard. For example, `keycloak_.md` matches minion `keycloak01.example.com`
   (pattern `keycloak*`). If multiple glob files match, the one with the longest
   stem wins (most specific).
3. **Default** — `<dir>/default.md`.

With the config above, a minion named `web-01.example.com` would pick up, in order,
`threat_models/web-01.example.com.md`, then any glob like `threat_models/web_.md`
(`web*`), then `threat_models/default.md`. Same resolution applies to `tasks/`.

### Sub-agents

With `subagents.enabled = true`, the main agent gains a `spawn_subagent` tool that
delegates one focused investigation to a short-lived sub-agent — for example, auditing
every cron entry against the Salt repo, or triaging a long list of SUID binaries. The
point is to keep bulk tool output out of the main agent's context: only the sub-agent's
summary comes back.

A sub-agent:

- starts with an **empty context** — it only knows the `task` and `context` strings the
  main agent writes, plus the threat model and target minion;
- has the **same read-only inspection tools**, and nothing else: it cannot spawn further
  sub-agents, cannot call `create_report`, and cannot call `send_alert`;
- ends by calling `submit_findings`, whose text is the only thing the main agent receives;
- runs **synchronously** — the main agent blocks until it returns.

Its answer reaches the main agent wrapped in the usual untrusted-data markers, because it
is derived from minion data that an attacker may control. The main agent is instructed to
treat sub-agent output as a lead and to re-verify anything that would drive a
high-severity finding or an alert. Each sub-agent uses its own nonce, so injected data
cannot forge markers for the parent's session.

Cost scales accordingly: enabling this allows up to `max_spawns * max_iterations`
additional LLM round trips per scan on top of the main agent's own budget. Sub-agents that
hit `max_iterations` are forced to submit what they have; a sub-agent that fails entirely
reports that failure to the main agent rather than aborting the scan.

### Interactive chat

`salt-security-agent chat <minion>` opens a terminal chat (built on
[Textual](https://textual.textualize.io/)) for investigating one host by hand. It is a
separate loop from the scan: no report is produced, no alert can be sent, and no
sub-agents are spawned — you ask, the model investigates, you read the answer.

Three file tools exist **only** in this mode and are absent from the scan and sub-agent
toolsets:

- `read_file_minion(path, offset, limit)` — a page of a text file from the minion, with
  absolute line numbers (300 lines per call by default, 2000 at most, and never more than
  30,000 characters; a clipped page says which `offset` to continue at). Binary files are
  refused rather than dumped.
- `grep_file_minion(pattern, path, max_matches)` — `grep -E` over **one regular file** on
  the minion (never a directory), capped at 100 matches by default.
- `stat_file_minion(path)` — `stat` metadata (owner, mode, modify/change/birth times)
  and the SHA-256 of one regular file, for timelines and comparing against known-good
  copies.

So are the [lookups](#lookups) (`dns_lookup`, `reverse_dns`, `whois_lookup`), which run
on the master.

Every call to any of these tools is gated, and so is every call to `get_os_info`,
`get_users` or `get_cron_jobs` whose file is not in `salt.preapproved_file_reads`. One
approval of a file tool covers exactly one file:

- The path is resolved on the minion (`realpath`) **before** you are asked. The prompt
  names the real file, plus the path the model asked for if that was a symlink, and the
  call then runs against exactly that file; if it has turned into a symlink in the
  meantime, the read is refused.
- The whole call is shown in a dialog, untruncated, with every value quoted and
  non-printable characters escaped. The decision is then kept in the transcript.
- `y` approves it, **anything else denies it**, and a denial is fed back to the model as a
  refusal it is told not to retry. Keys pressed in the first 0.6 s after the dialog
  appears are ignored, and pasted text and mouse clicks never answer it, so a stray
  keystroke cannot approve a call you have not read.

All other inspection tools run without asking. Their output is wrapped in the usual
untrusted-data markers with a per-session nonce before it reaches the model. Minion
output is always drawn as literal text, never interpreted as markup.

Three of those inspection tools are aimed at incident response and are also available
to scans and sub-agents:

- `get_network_connections` — established TCP connections and connected UDP sockets
  (`ss -tunpe state established`) with the same host/container SCOPE column as
  `get_listening_ports`, for spotting command-and-control and exfiltration traffic.
- `get_process_details(pid)` — from `/proc`: executable path (a `(deleted)` suffix means
  the binary was removed after starting), its SHA-256, command line, working and root
  directory, cgroup, parent chain, open file descriptors and sockets. The process
  environment is never read.
- `verify_packages(path)` — with a path, the package owning that file (merged-`/usr`
  aware) and a `dpkg --verify` / `rpm -V` of that package; an unowned file is reported
  as `NOT OWNED`. Without a path, verifies every installed package; this takes minutes,
  so it gets a 4-minute limit and may return partial results.

```
› is root login enabled over ssh?
▶ read_file_minion path=/etc/ssh/sshd_config  · 142 lines
APPROVED: read_file_minion
  file = "/etc/ssh/sshd_config"
Root login is disabled: PermitRootLogin no (line 32).
```

Responses stream as they are generated and are rendered as Markdown; if the endpoint
rejects `stream: true`, the session falls back to buffered responses and says so. Tool
calls appear as one folded line each; click one (or use `/verbose` / `ctrl+o`) to see
the output.

One message from you can take up to `chat.max_tool_rounds` tool-calling rounds (default
30). Models sometimes stop after announcing a next step without taking it, so a reply
without a tool call does not end the turn right away. Unless the reply ends in a question
to you, the model is asked whether it is finished. A bare `DONE` ends the turn without a
trace; anything else is shown after an "Auto-continuing (n/3)" notice and the
investigation goes on. A reply cut off by the output limit is continued the same way.
Both count towards `chat.max_auto_continues` (default 3) per message. The check costs one
extra LLM call per answer; set `chat.auto_continue = false` to turn it off.

The input field is a multi-line editor:

| Key | Action |
| --- | --- |
| `enter` | send |
| `ctrl+j`, `alt+enter` | new line (`shift+enter` too, where the terminal reports it) |
| `up` / `down` | move between lines; on the first / last line, recall earlier messages |
| `ctrl+w`, `ctrl+u`, `ctrl+k` | delete word / to line start / to line end |
| `ctrl+z`, `ctrl+y` | undo / redo |
| `ctrl+g` | edit the message in `$VISUAL` / `$EDITOR` |
| `tab` | complete a `/command` |
| `pgup` / `pgdn`, mouse wheel | scroll the transcript |
| `ctrl+c` | cancel the running turn, clear the input, or quit when it is empty |

Pasting multi-line text inserts it without sending. In-session commands: `/help`,
`/history` (see below), `/new` (chat with another minion; closes this chat), `/scan`
(queue a scan, see [Starting chats and scans](#starting-chats-and-scans)), `/verbose`,
`/reset` (start a new conversation), `/context`, `/quit`. You can type the next message while the model is still working. When the
conversation approaches the configured context budget it is compacted automatically,
exactly as in a scan.

The minion is fixed when the session starts and is checked against `salt-key -L`
(`--skip-key-check` bypasses that). Since the TUI owns the terminal, logs are discarded
unless you pass `--log-file`.

#### Lookups

For following up on addresses and domains found on a minion, the chat can run three
lookups. They run **on the Salt master**, never on the minion: a compromised host could
fake its own resolver, and minions often lack the tools.

- `dns_lookup(name, record_type)` — A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, SRV or CAA,
  via [dnspython](https://www.dnspython.org/). Search domains are never appended.
- `reverse_dns(ip)` — the PTR names of an address, each checked for resolving back to
  it. A name that is not forward-confirmed was chosen by whoever runs the reverse zone
  and proves nothing.
- `whois_lookup(target)` — registration data for a public IP (range, organisation,
  country, abuse contact), an AS number (`AS3320`) or a domain (registrar, creation and
  expiry dates, nameservers). Uses [RDAP](https://about.rdap.org/) over HTTPS; the
  responsible registry is picked from IANA's bootstrap files, which are downloaded whole
  and cached for a day. A subdomain that is not registered itself is retried as its
  parent (`cdn.evil.example` → `evil.example`). Private and reserved addresses are
  refused, and registries without an RDAP service (some ccTLDs) are reported as such.

**Lookups leak.** The resolver, the authoritative nameservers of the queried zone and the
RDAP registry all learn which indicator you are investigating, and an attacker who runs
the domain or the reverse zone of their IP sees the query arrive. Every lookup is
therefore approved per call, and the prompt names the server that will be contacted:

```
whois_lookup
  runs_on = "salt master"
  query = "RDAP ip 198.51.100.23"
  contacts = "rdap.db.ripe.net over HTTPS; redirects are followed only over HTTPS to other RDAP servers listed by IANA"
```

Nothing is sent before you approve. If the IANA bootstrap file is not cached yet, the
prompt says so (`data.iana.org ... then the RDAP server it lists for the target`) and the
download happens after approval. Otherwise the named registry is pinned: the lookup goes
there even if the cache expires while the prompt is open. Every redirect is checked
before it is followed; a redirect to plain HTTP or to a host outside IANA's list of RDAP
servers is refused without contacting it.

Set `lookups.nameservers` to send DNS queries through an internal resolver instead of the
master's `/etc/resolv.conf`. Lookup results (PTR names, TXT records, registration
contacts) are attacker-controllable text and are wrapped as untrusted data like any
minion output.

### Conversation history

Every conversation with the model is written to the SQLite database at
`history.database_path`: scheduled and manual scans, each sub-agent a scan spawns, and
interactive chats. You can review exactly what the agent saw and did in runs nobody was
watching.

What is stored, append-only, per conversation:

- every message exactly as it was sent to or received from the model, including the
  system prompt, tool calls and tool results (still wrapped in their untrusted-data
  markers);
- compaction events with the condensed history that replaced the old one, so the
  transcript stays complete even after compaction;
- approvals and denials in chats, with the exact file that was shown;
- notices, the final report or sub-agent findings, the overall risk, and the outcome
  (`done`, `failed`, `no_report`, or for chats `open` / `closed`).

Browse it with

```bash
salt-security-agent history                          # everything
salt-security-agent history --minion web --since 7d  # pre-filled search
salt-security-agent chat                             # same dialog, no minion given
```

or `/history` inside a chat. `salt-security-agent chat` is the entry point to everything:
from this list you can also start new chats and scans (see
[Starting chats and scans](#starting-chats-and-scans)). The dialog has one search field that matches parts of the
minion ID and understands time filters (`today`, `yesterday`, `30m`, `24h`, `7d`, `2w`,
`2026-11-30`, `2026-11-01..2026-11-15`, `kind:chat`). `tab` cycles the kind shown.
`enter` opens the selected conversation:

- **chats resume**: the model gets the conversation's context back (rebuilt from the
  last compaction onwards, with the session's original nonce) and new messages are added
  to the same record. `salt-security-agent chat --resume <id>` does the same directly.
- **scans and sub-agents open read-only**, with the system prompt, every tool call
  and its output, links to the scan's sub-agents, and the report.
- **running scans and sub-agents are followed live**: the title shows `● live`, every
  tool call appears as the worker records it (its output fills in when it returns), and
  the report is appended when the scan ends. The view sticks to the bottom; scroll up to
  read in peace, press `end` to follow again. A sub-agent link opens that sub-agent live
  too.

The list refreshes itself every few seconds, so new scans and status changes show up
while it is open.

A worker that was killed or restarted mid-scan leaves its scan `running` forever. Select
it and press `ctrl+r` to resume it. The list first asks the workers whether the scan's
task is still running and refuses if one says yes, or if no worker answers within two
seconds; the machine running the list therefore needs access to the broker, just like
`salt-security-agent scan`. Otherwise a `resume_scan` task is queued, and the worker
that picks it up continues the same record:

- the model gets the scan's context back exactly as recorded (from the last compaction
  on, with the original nonce); the system prompt and process list are not refreshed;
- tool calls that never returned are answered as interrupted, and the model may call
  them again. An interrupted `send_alert` is reported as possibly sent, to avoid a
  duplicate mail;
- sub-agents that were cut off are marked `failed`. The scan keeps whatever is left of
  its iteration and sub-agent budgets;
- if the model had already called `create_report`, the report is rebuilt from that call
  without asking the model again.

The report is delivered as for any scan. Two resume requests for the same scan cannot
both run: the first worker to pick one up takes the scan over, and the other does
nothing. A resumed scan that fails is marked `failed` and is not retried.

`ctrl+d` deletes the selected conversation after a confirmation (`y` deletes, any other
key keeps it). The transcript and all of its sub-agents are removed from the database for
good. A scan that is still `running` or a chat that is still `open` can be deleted too,
for example one a killed worker left behind; if it is in fact still in use, its later
steps are not recorded. The chat you opened the list from cannot be deleted.

#### Starting chats and scans

In the list, `ctrl+n` starts a new chat and `ctrl+s` queues a new scan (`/new` and
`/scan` do the same inside a chat). A dialog lists the accepted minions from `salt-key`,
pre-filtered by the minion part of your search; type to narrow it, `↑↓` to select,
`enter` to start. For scans, the last entry, **all accepted minions**, queues one scan per
minion; it is never preselected. With `--skip-key-check` or when `salt-key` fails, type
the minion ID instead.

A new chat replaces the one you came from (it is closed, not lost). A scan is queued for
the workers exactly like `salt-security-agent scan`, so this machine needs access to the
broker; the scan appears in the list once a worker starts it. A minion that already has a
scan queued or running is refused (with "all", it is skipped). This uses the scheduler's
in-progress lock, which also stops Beat from dispatching a second scan of it. After a
scan fails for good, the lock stays until it expires (4 hours);
`salt-security-agent scan <minion> --force` queues one anyway.

The database contains whatever the agent read from your minions — process lists, file
contents you approved in chats, sub-agent findings — so treat it as sensitive. It is
created with mode `0600`; run the worker and chats as the same user (or give that file's
group read/write access deliberately), otherwise a chat user cannot open it. A new chat
that cannot open the database warns and runs unrecorded; `history` and `--resume`
refuse to start. Recording errors are logged and never abort a scan. Set
`history.retention_days` to delete old conversations (checked whenever a process opens
the database), or `history.enabled = false` to turn recording off.

### Reports

By default, scan reports are written to the worker's stdout. Set `scanning.report_directory`
to persist them on disk instead. Each report is written to
`{report_directory}/{isodate}/{minion_id}` (e.g. `/var/lib/salt-security-agent/reports/2026-06-07/web-01`).
Parent directories are created automatically; re-running a scan on the same day overwrites the
previous report for that minion.

## Usage

Start the Celery worker (handles actual scans):

```bash
salt-security-agent worker
```

Start the Celery Beat scheduler (dispatches scans at the configured rate):

```bash
salt-security-agent beat
```

Run both in separate terminals (or use a process supervisor like systemd or supervisord).
Example systemd units are provided under `examples/systemd/`.

Open the conversation list, from which you start chats and scans and review past ones
(see [Conversation history](#conversation-history)):

```bash
salt-security-agent chat
```

Investigate a single minion interactively (see [Interactive chat](#interactive-chat)):

```bash
salt-security-agent chat web-01.example.com
```

Review past scans and chats (see [Conversation history](#conversation-history)):

```bash
salt-security-agent history --since 24h
```

Optional flags:

```bash
salt-security-agent worker --config /etc/salt-security-agent/config.toml --loglevel DEBUG
salt-security-agent beat   --config /etc/salt-security-agent/config.toml --loglevel INFO
salt-security-agent chat   web-01.example.com --log-file /tmp/chat.log
salt-security-agent chat   --resume 42
```

## File layout

```
salt-security-agent/
├── config.toml                        # Main configuration
├── pyproject.toml
├── tests/                             # pytest suite (pip install -e '.[test]')
├── tasks/
│   └── default_task.md                # Default agent task instructions
├── threat_models/
│   └── default_threat_model.md        # Default threat model
└── agent/
    ├── cli.py                         # Entry point (click)
    ├── config.py                      # Config loading (tomllib + dataclasses)
    ├── celery_app.py                  # Celery app + Beat schedule
    ├── tasks.py                       # Celery tasks
    ├── scheduler.py                   # Minion picker (Redis)
    ├── llm_agent.py                   # Main LLM tool-calling loop
    ├── llm_client.py                  # Shared LLM transport (httpx, retries, streaming, compaction)
    ├── subagent.py                    # Delegated sub-agent loop
    ├── chat.py                        # Interactive chat session (approval-gated tools)
    ├── history.py                     # SQLite conversation log, search queries
    ├── tui/                           # Textual front end
    │   ├── app.py                     # Chat screen and app navigation
    │   ├── input.py                   # Multi-line message editor
    │   ├── screens.py                 # Approval dialog, history search, read-only viewer
    │   └── widgets.py                 # Transcript widgets
    └── tools/
        ├── registry.py                # Tool schemas + inspection-tool dispatch
        ├── minion_tools.py            # ls_minion, get_processes, get_cron_jobs, ...
        │                              # plus chat-only read/grep/stat_file_minion
        ├── lookup_tools.py            # chat-only DNS / RDAP lookups (run on the master)
        ├── repo_tools.py              # list_repo_files, read_repo_file, grep_repo
        ├── report_tool.py             # create_report (Markdown rendering)
        └── alert_tool.py              # send_alert (log + optional SMTP)
```

## How minion selection works

All accepted minions are discovered via `salt-key -L --out=json`. Redis stores each
minion's last-scan Unix timestamp in a sorted set. `dispatch_scans` runs once a minute
and:

1. Excludes minions currently being scanned (`salt:in_progress`).
2. Filters to minions that are *overdue* — last scan older than `scan_period`, or never
   scanned at all.
3. Picks the one with the oldest timestamp from the overdue set; if none are overdue,
   the tick is a no-op.
4. Adds the chosen minion to `salt:in_progress` with a 1-hour TTL (auto-released if the
   worker dies).
5. After a successful scan, the timestamp is updated and the lock is released.

With N minions, this naturally yields ~N scans per scan period, spread across the
period. Burst capacity is bounded by `parallel_hosts` (worker concurrency).
