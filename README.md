# Redis RESP-Protocol Deception Honeypot

[![CI](https://github.com/GenoJ83/redis-tcp-honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/redis-tcp-honeypot/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/redis-tcp-honeypot/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency Redis RESP2 TCP deception honeypot** that safely emulates core Redis commands (`PING`, `INFO`, `AUTH`, `CONFIG`, `SLAVEOF`, `EVAL`, `FLUSHALL`) on `127.0.0.1` without touching host files, trapping unauthorized Redis takeover campaigns (SSH-key/cron writes, rogue replication, Lua probes) in structured JSONL telemetry.

---

## Architecture

```mermaid
flowchart LR
    Client["Unauthorized Redis Client / Scanner"] -->|"RESP2 Multibulk or Inline"| Decoy["AsyncRedisDecoyServer (127.0.0.1:6380)"]
    Decoy -->|"+PONG / Fake INFO / +OK (No Disk Mutation)"| Client
    Decoy --> Classifier["classify_redis_command() (T1105, T1053.003, T1059)"]
    Classifier --> JSONL["JSONL Session Log"]
    JSONL --> Analyzer["RedisTelemetryAnalyzer"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/redis-tcp-honeypot.git
cd redis-tcp-honeypot
pip install -e ".[dev]"

# Analyze sample takeover telemetry
python -m src.cli analyze --input examples/sample_redis_sessions.jsonl

# Run self-contained localhost RESP2 attack simulation
python -m src.cli simulate

# Start localhost-safe decoy server for 60s
python -m src.cli serve --host 127.0.0.1 --port 6380 --log redis_captures.jsonl --duration 60
```

## Captured Threat Report (`examples/sample_redis_sessions.jsonl`)

```text
Redis Decoy Threat Report (examples/sample_redis_sessions.jsonl — 4 commands, 2 IPs)
  [CRITICAL] 198.51.100.55   max_risk= 95 cmds= 3 -> FILE_WRITE_PERSISTENCE, RECONNAISSANCE, ROGUE_REPLICATION_TAKEOVER
  [LOW     ] 203.0.113.40    max_risk= 10 cmds= 1 -> BENIGN_COMMAND
```

## Redis Takeover Detection Catalog

| Category | MITRE ATT&CK | Risk | Triggered Commands |
|---|---|---:|---|
| `ROGUE_REPLICATION_TAKEOVER` | `T1105` | 95 | `SLAVEOF`, `REPLICAOF` |
| `MALICIOUS_MODULE_LOAD` | `T1059` | 95 | `MODULE LOAD` |
| `FILE_WRITE_PERSISTENCE` | `T1053.003` | 90 | `CONFIG SET dir` / `dbfilename` / `cron` / `ssh` |
| `LUA_SANDBOX_PROBE` | `T1059` | 80 | `EVAL`, `EVALSHA` |
| `DATA_DESTRUCTION_ATTEMPT` | `T1485` | 75 | `FLUSHALL`, `FLUSHDB` |
| `CREDENTIAL_PROBE` | `T1110` | 45 | `AUTH` |
| `RECONNAISSANCE` | `T1082` | 30 | `INFO`, `CONFIG GET`, `KEYS`, `CLIENT` |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `redis-tcp-honeypot` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
