# GhostTrace

**An intelligent digital forensics and security event correlation platform.**

GhostTrace ingests logs from Linux sources, identifies suspicious behavior, correlates related events, and reconstructs an investigation timeline. It assigns a severity score, explains why the activity is suspicious, and generates an investigation report that cites the raw log lines behind every conclusion.

---

## Table of Contents

- [Overview](#overview)
- [Example Scenario](#example-scenario)
- [Architecture](#architecture)
- [Layer Reference](#layer-reference)
- [Event Model](#event-model)
- [Detection Rules](#detection-rules)
- [Severity Scoring](#severity-scoring)
- [Investigation Reports](#investigation-reports)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Project Status](#project-status)
- [Limitations](#limitations)
- [Responsible Use](#responsible-use)
- [License](#license)

---

## Overview

Security logs are large, fragmented, and written in inconsistent formats. A single failed login means little on its own. Five failed logins from one address, followed by a successful login and a read of `/etc/shadow`, is a serious incident. GhostTrace automates the work of connecting those dots:

- **Collects** events from system log sources, reading new lines as they arrive and resuming correctly after restarts or log rotation.
- **Normalizes** every event into one schema, whether it came from SSH, sudo, syslog, or an application.
- **Correlates** events that share an IP address, user, or host, and tracks them over sliding time windows.
- **Scores** severity using weighted, explainable rules.
- **Explains** each finding in plain language, linked to the raw events that caused it.
- **Reports** the full sequence of events as an investigation timeline.

## Example Scenario

A server records the following sequence:

| Time | Event | Source |
|---|---|---|
| 10:02:11 to 10:02:24 | Five `Failed password` attempts from `10.255.201.36` | `sshd` |
| 10:02:31 | `Accepted password` for `ankan` from the same address | `sshd` |
| 10:03:05 | `sudo` runs `cat /etc/shadow` as `ankan` | `sudo` |

GhostTrace produces a finding for each step, links them through shared identity and time, and assigns an overall severity. The investigation report states what happened, the evidence for each step, and the recommended response.

---

## Architecture

GhostTrace is organized as six layers. Data moves through them in one direction, and each layer has a single responsibility.

```
   Log Sources
   Linux auth.log  •  Syslog  •  Application logs  •  systemd journal
        │
        ▼
   Layer 2: Ingestion (Go)
   Collectors  •  Parsers  •  Normalization  •  Checkpoints
        │
        ▼
   Layer 3: Event Processing
   Worker pools  •  Channels  •  Deduplication  •  Enrichment  •  Time ordering
        │
        ▼
   Layer 4: Correlation and Detection
   Rule engine  •  Entity correlation  •  Sliding windows  •  Severity scoring
        │
        ▼
   Layer 5: Persistence (PostgreSQL)
   Events  •  Incidents  •  Findings  •  Evidence
        │
        ▼
   Layer 6: REST API and WebSocket
   Investigation dashboard  •  Reports  •  Live alerts
```

Layer 1 is the log sources themselves: the services and the operating system that write the evidence. GhostTrace reads these sources but does not write to them.

---

## Layer Reference

| Layer | Name | Responsibility | Status |
|---|---|---|---|
| 1 | Log sources | Services write events to `/var/log` and the systemd journal | Verified in the lab |
| 2 | Ingestion | Collect lines, parse them, normalize them, save checkpoints | In progress |
| 3 | Event processing | Deduplicate, enrich, order by time, fan out to detection and storage | Designed |
| 4 | Correlation and detection | Apply rules over sliding windows, score severity, explain findings | Designed, under debugging |
| 5 | Persistence | Store events, findings, incidents, and evidence in PostgreSQL | Planned |
| 6 | API and WebSocket | Serve the dashboard, reports, and live alerts | Planned |

### Layer 1: Log Sources

Operating-system and service components write security-relevant events:

- **Auth logs** (`/var/log/auth.log`) record SSH logins, failed passwords, sudo use, and PAM sessions. This is the primary source for the reference scenario.
- **Syslog** (`/var/log/syslog`) records system-wide events such as service starts and stops, cron jobs, and kernel messages.
- **Application logs** (`/var/log/<app>/`) come from individual programs, each with its own format.
- **systemd journal** stores the same events in a binary format. `journalctl` reads it, and it can output JSON, which is easier to parse.

### Layer 2: Ingestion

The ingestion layer turns raw lines into structured events.

- **Collectors** follow each source, like `tail -f`, and save a checkpoint (byte offset and file inode). After a restart, they resume without duplicating or skipping events.
- **Rotation handling** detects when `logrotate` renames a file, finishes reading the old file, and reopens the path.
- **Parsers** match known line formats with regular expressions and extract fields such as timestamp, PID, user, source IP, and port.
- **The normalizer** converts each parsed line into the common `Event` schema and keeps the original line as `Raw`.
- **Quarantine** stores any line that cannot be parsed, with its source, offset, and error. Lines are never silently dropped.

### Layer 3: Event Processing

This layer prepares events for detection.

- **Deduplication** removes events that arrive from more than one source, such as the same SSH failure in both `auth.log` and the journal. Each event gets a deterministic ID based on its content.
- **Enrichment** adds context: whether an IP is private or external, whether the user is root, whether the account exists, and the host's role.
- **Time ordering** uses a min-heap and a watermark, so detection receives events in time order. Events that arrive after their watermark are marked `Late`, not discarded.
- **Fan-out** sends each event to detection and persistence on separate channels, so a slow consumer does not block the other.

### Layer 4: Correlation and Detection

This layer decides whether events form a pattern.

- **Entity state** is tracked per IP address, user, and host. Each entity keeps recent event times in a sliding window.
- **Rules** observe events one at a time and return findings. Each finding records the rule, severity weight, entities involved, causing event IDs, and a plain-language reason.
- **Sharding** routes each event to a worker chosen by its entity key, so the events for one entity are always processed in order.
- **Severity** is the sum of the weights of an entity's findings, capped at 10.

### Layer 5: Persistence

PostgreSQL stores events, findings, incidents, and evidence. Storage makes it possible to query history and build baselines, which anomaly detection needs. Layer 5 is also where the sequence of events is kept for reconstruction.

### Layer 6: REST API and WebSocket

The REST API serves stored events, findings, incidents, and reports to the dashboard. The WebSocket pushes new findings to the browser as they are detected.

---

## Event Model

Every event, regardless of source, uses the same schema:

```go
type Event struct {
    ID        string    // deterministic hash of the event content
    Timestamp time.Time // time recorded in the log line (UTC)
    IngestAt  time.Time // time GhostTrace received the line
    Host      string    // machine that produced the event
    Source    string    // "auth", "syslog", "journal", "app"
    Process   string    // e.g. "sshd", "sudo"
    PID       int
    EventType string    // "auth_failure", "auth_success", "session_open", "privileged_command"
    User      string
    SrcIP     net.IP
    SrcPort   int
    Outcome   string    // "success", "failure", or empty
    Command   string    // for privileged commands
    Late      bool      // arrived after the watermark
    Tags      []string  // enrichment results, e.g. "internal", "root"
    Raw       string    // original log line, kept for evidence
}
```

Keeping `Raw` on every event lets each conclusion in a report point to the exact line it came from.

---

## Detection Rules

| Rule | Trigger | Window | Weight |
|---|---|---|---|
| Brute force burst | 5 or more `auth_failure` events from one IP | 5 minutes | 3 |
| Success after failures | `auth_success` from an IP with recent failures | 10 minutes | 4 |
| Privileged command after login | `privileged_command` by a user who logged in recently | 30 minutes | 3 |
| Invalid user | Login attempt for an account that does not exist | Per event | 1 |
| External source | Event from a public IP address | Per event | 1 |
| Root targeted | Attempt against the `root` account | Per event | 2 |

Each rule has a cooldown, so a sustained attack produces one finding per burst rather than a flood of identical findings. Thresholds, windows, and cooldowns are configurable.

---

## Severity Scoring

Each finding contributes its weight to the entity it concerns. An entity's score is the sum of its finding weights, capped at 10. Because each weight comes with a written reason, the score is always explainable: the report lists the findings that produced it.

Example for the reference scenario:

| Finding | Weight | Running total |
|---|---|---|
| Brute force burst from `10.255.201.36` | 3 | 3 |
| Success after failures | 4 | 7 |
| Privileged command after login | 3 | 10 |

---

## Investigation Reports

Each report contains:

1. **Executive summary:** severity, score, and root cause.
2. **Reconstructed timeline:** events in chronological order.
3. **Correlated events:** every event linked to the findings, with its raw line.
4. **Suspicion explanation:** why each finding matters, in plain language.
5. **Recommended actions:** responses matched to the severity level.
6. **Affected indicators:** IP addresses and user accounts involved.

A sample finding, shown for illustration:

```json
{
  "rule": "success_after_failures",
  "severity_weight": 4,
  "entities": ["ip:10.255.201.36", "user:ankan"],
  "reason": "5 failed logins from 10.255.201.36 in 13 seconds, then a successful login as ankan",
  "event_ids": ["a91f...", "c03e...", "e7b2..."],
  "first_seen": "2026-12-21T10:02:11Z",
  "last_seen": "2026-12-21T10:02:31Z"
}
```

---

## Getting Started

### Prerequisites

- Go 1.22 or later
- A Linux system to monitor (Ubuntu or Kali is recommended)
- PostgreSQL, from Layer 5 onward
- For the lab: an OpenSSH server and an SSH client

### Lab Setup

A two-machine lab reproduces the reference scenario safely.

**Target (Linux VM):** install and start the SSH server.

```bash
sudo apt update
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
hostname -I              # note the IP address
```

Set the VM's network adapter to **Bridged** so the other machine can reach it.

**Client (WSL or a second VM):** test the connection and generate events.

```bash
ping -c 3 <target-ip>
ssh wronguser@<target-ip>    # a few failed attempts
ssh <user>@<target-ip>       # one successful login
```

**Target:** confirm the events were logged.

```bash
sudo tail -f /var/log/auth.log
sudo journalctl _COMM=sshd -f
```

### Build and Run

```bash
git clone https://github.com/<your-username>/ghosttrace.git
cd ghosttrace
go build ./...
go test ./...
go run ./cmd/ghosttrace --source /var/log/auth.log
```

### Exporting Test Data

Export a fixed sample for repeatable testing:

```bash
sudo journalctl _COMM=sshd -o short-iso --since "30 min ago" > sshd_sample.log
sudo journalctl _COMM=sudo -o short-iso --since "30 min ago" >> sshd_sample.log
```

---

## Configuration

The planned configuration format is shown below. Field names may change during development.

```yaml
sources:
  - name: auth
    type: file
    path: /var/log/auth.log
  - name: journal
    type: journal
    match: _COMM=sshd

detection:
  brute_force:
    threshold: 5
    window: 5m
    cooldown: 10m
  success_after_failures:
    window: 10m
  privileged_after_login:
    window: 30m

storage:
  postgres_url: postgres://ghosttrace@localhost/ghosttrace

api:
  listen: 127.0.0.1:8080
```

---

## Project Structure

The planned layout is shown below.

```
ghosttrace/
├── cmd/ghosttrace/          # main entry point
├── internal/
│   ├── collector/           # file and journal readers, checkpoints
│   ├── parser/              # per-source line parsers
│   ├── normalize/           # conversion to the Event schema
│   ├── processing/          # deduplication, enrichment, ordering
│   ├── detect/              # rules, entity state, severity
│   ├── store/               # PostgreSQL access
│   └── api/                 # REST and WebSocket handlers
├── configs/                 # example configuration files
├── testdata/                # sample logs used by tests
└── docs/                    # design notes and command reference
```

---

## Testing

Tests use fixed log samples, so results are repeatable.

- **Parser tests** check that each line type produces the expected fields. Include lines with multi-digit counts and lines that should not match.
- **Pipeline tests** feed the same sample file twice and confirm that duplicates are removed and the counts are correct.
- **Detection tests** confirm the brute-force rule fires at the threshold and not before, and that cooldowns suppress repeats.
- **Boundary tests** remove one event from a sample and confirm the finding no longer fires.

```bash
go test -v ./...
go test -run TestBruteForce ./internal/detect/
```

---

## Project Status

- [x] Lab environment for SSH-based log generation
- [x] Verification of auth log and journal output
- [ ] Ingestion layer: collectors, parsers, normalizer, checkpoints
- [ ] Event processing: deduplication, enrichment, ordering
- [ ] Correlation and detection: rules, sliding windows, severity scoring
- [ ] Persistence in PostgreSQL
- [ ] REST API and WebSocket
- [ ] Investigation report generation
- [ ] Dashboard

---

## Limitations

- Supports Linux log sources only at this stage.
- The SSH parser covers password and public-key messages. Other SSH message types are not yet recognized.
- Sudo events do not include a source IP. Links to SSH logins rely on the user and time window.
- Enrichment uses only local data. Public threat-intelligence lookups are excluded by design, so the pipeline does not depend on network calls.
- Detection rules are threshold-based and do not yet use learned baselines. Baselines depend on the Layer 5 history.

---

## Responsible Use

GhostTrace is built for defensive security, learning, and forensic analysis. Use it only on systems you own or have explicit permission to monitor. Lab examples in this document are meant for an isolated environment you control.

---

## License

Choose a license before publishing. Common choices for this kind of project are MIT (permissive) and Apache 2.0 (permissive with a patent grant). Add the chosen license text as `LICENSE` in the repository root.
