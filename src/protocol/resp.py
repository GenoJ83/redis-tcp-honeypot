"""Safe RESP2 wire-protocol parser, encoder, and Redis takeover command classifier."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any


def encode_simple_string(text: str) -> bytes:
    return f"+{text}\r\n".encode("utf-8")


def encode_error(text: str) -> bytes:
    return f"-ERR {text}\r\n".encode("utf-8")


def encode_bulk_string(text: str | None) -> bytes:
    if text is None:
        return b"$-1\r\n"
    raw = text.encode("utf-8")
    return f"${len(raw)}\r\n".encode("utf-8") + raw + b"\r\n"


def parse_inline_command(line: str) -> list[str]:
    return [tok for tok in line.strip().split() if tok]


def classify_redis_command(args: list[str]) -> tuple[str, str, int]:
    """Classifies a Redis command into threat category, MITRE ATT&CK tag, and risk points."""
    if not args:
        return "EMPTY", "NONE", 0
    cmd = args[0].upper()
    rest = " ".join(args[1:]).lower()

    if cmd in ("SLAVEOF", "REPLICAOF"):
        return "ROGUE_REPLICATION_TAKEOVER", "T1105", 95
    if cmd == "MODULE" and "load" in rest:
        return "MALICIOUS_MODULE_LOAD", "T1059", 95
    if cmd == "CONFIG" and "set" in rest and any(k in rest for k in ("dir", "dbfilename", "cron", "ssh")):
        return "FILE_WRITE_PERSISTENCE", "T1053.003", 90
    if cmd in ("EVAL", "EVALSHA"):
        return "LUA_SANDBOX_PROBE", "T1059", 80
    if cmd in ("FLUSHALL", "FLUSHDB"):
        return "DATA_DESTRUCTION_ATTEMPT", "T1485", 75
    if cmd == "AUTH":
        return "CREDENTIAL_PROBE", "T1110", 45
    if cmd in ("INFO", "CONFIG", "KEYS", "CLIENT"):
        return "RECONNAISSANCE", "T1082", 30
    return "BENIGN_COMMAND", "T1595", 10


@dataclass(frozen=True)
class RedisTrapEvent:
    timestamp: str
    source_ip: str
    command: str
    args_preview: str
    category: str
    mitre_technique: str
    risk_score: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RedisTrapEvent:
        return cls(
            timestamp=str(d["timestamp"]),
            source_ip=str(d["source_ip"]),
            command=str(d["command"]),
            args_preview=str(d.get("args_preview", "")),
            category=str(d["category"]),
            mitre_technique=str(d["mitre_technique"]),
            risk_score=int(d["risk_score"]),
        )
