# Session Log Schema (`data/logs/sessions.jsonl`)

One JSON object per line = one attacker **session** (connect → disconnect).
This file is the contract between the honeypot services, the ML pipeline, and
the dashboard / response engine. It is also the project's **audit trail**
(Lecture 1 — accountability). Defined in [`honeypot/schema.py`](honeypot/schema.py);
validated by `Session.validate()`.

## Top-level fields

| Field | Type | Meaning |
|---|---|---|
| `session_id` | string | 12-hex-char unique id (uuid4 prefix) |
| `src_ip` | string | Attacker source IP |
| `src_port` | int | Attacker source port |
| `service` | string | `ssh` \| `ftp` \| `http` |
| `dst_port` | int | Honeypot port hit (22 / 21 / 80 in the lab) |
| `start_ts` | string | UTC ISO-8601 `YYYY-MM-DDTHH:MM:SS` |
| `end_ts` | string | UTC ISO-8601, set on close |
| `duration_s` | float | Session length in seconds |
| `credentials` | list | `{user, pass, ts}` per login attempt |
| `commands` | list | `{cmd, ts, flight_ms_mean, paste}` per shell command |
| `http_requests` | list | `{method, path, ua, ts, status}` per HTTP request |
| `uploads` | list | `{filename, sha256, size}` per captured payload |
| `keystroke` | object | `{n_events, flight_ms_mean, flight_ms_std, paste_ratio}` |
| `banner_grabbed` | bool | Service banner was read (recon signal) |
| `connections_count` | int | Connections grouped from this source (>1 for floods) |
| `label` | string\|null | Ground-truth intent (see below); null for live/unlabeled |
| `meta` | object | Free-form extras, e.g. `{"dos_kind": "slowloris"}` |

### Nested record shapes

```jsonc
// credentials[i]
{"user": "admin", "pass": "123456", "ts": "2026-12-06T10:00:01"}

// commands[i]  — flight_ms_mean = mean inter-keystroke flight time for the command
{"cmd": "cat /etc/passwd", "ts": "2026-12-06T10:00:05", "flight_ms_mean": 312.4, "paste": false}

// http_requests[i]
{"method": "POST", "path": "/login", "ua": "Hydra", "ts": "2026-12-06T10:00:02", "status": 200}

// uploads[i]  — payload is quarantined, never executed
{"filename": "bot.elf", "sha256": "9cf98782a6…", "size": 45012}
```

## Labels (`LABELS` in schema.py)

`recon`, `brute_force_ssh`, `brute_force_http`, `web_recon`, `malware_delivery`,
`dos_attempt`, `human_intruder`, `benign`, `wild`.

The first eight are the supervised training classes. `wild` marks the
**simulated internet-style** held-out set (`data/wild/sessions.jsonl`) used only
for the lab→wild generalization study — it is never used to train the classifier.

> Honesty note: the `wild` set is *synthetic traffic modeled on real internet
> attack mixes*, not a capture from a live public VPS. See the report's
> Limitations section.

## Example session

```json
{
  "session_id": "a1b2c3d4e5f6",
  "src_ip": "185.220.101.4", "src_port": 51234,
  "service": "ssh", "dst_port": 22,
  "start_ts": "2026-12-06T10:00:00", "end_ts": "2026-12-06T10:00:42",
  "duration_s": 42.0,
  "credentials": [{"user": "root", "pass": "123456", "ts": "2026-12-06T10:00:01"}],
  "commands": [{"cmd": "whoami", "ts": "2026-12-06T10:00:05", "flight_ms_mean": 280.1, "paste": false}],
  "http_requests": [], "uploads": [],
  "keystroke": {"n_events": 1, "flight_ms_mean": 280.1, "flight_ms_std": 140.0, "paste_ratio": 0.0},
  "banner_grabbed": true, "connections_count": 1,
  "label": "human_intruder", "meta": {}
}
```

## Derived ML features

[`ml/features.py`](ml/features.py) `extract(session)` maps a record to ~36 numeric
features (`FEATURE_COLS`) in six groups: **timing**, **credentials**,
**commands**, **behavioral/keystroke**, **engagement**, **network/content**.
`load_jsonl(path)` returns a pandas DataFrame; `label` is passed through when present.

## Validation

```python
from honeypot.schema import Session
errs = Session.validate(record)   # [] means valid
```

Checks required fields (`session_id`, `src_ip`, `service`, `start_ts`), a legal
`service`, and a legal `label` (when set).