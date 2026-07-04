"""Redis honeypot session analyzer ranking takeover campaigns by IP and category."""
from __future__ import annotations

import json
import pathlib
from collections import Counter, defaultdict
from typing import Any

from src.protocol.resp import RedisTrapEvent


class RedisTelemetryAnalyzer:
    @staticmethod
    def load_jsonl(path: str | pathlib.Path) -> list[RedisTrapEvent]:
        return [
            RedisTrapEvent.from_dict(json.loads(line))
            for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    @staticmethod
    def analyze(events: list[RedisTrapEvent]) -> dict[str, Any]:
        by_ip: dict[str, list[RedisTrapEvent]] = defaultdict(list)
        cat_counts: Counter[str] = Counter()
        for ev in events:
            by_ip[ev.source_ip].append(ev)
            cat_counts[ev.category] += 1

        sessions: list[dict[str, Any]] = []
        for ip, evs in sorted(by_ip.items(), key=lambda kv: max(e.risk_score for e in kv[1]), reverse=True):
            max_risk = max(e.risk_score for e in evs)
            sev = "CRITICAL" if max_risk >= 85 else ("HIGH" if max_risk >= 65 else ("MEDIUM" if max_risk >= 30 else "LOW"))
            sessions.append({
                "source_ip": ip,
                "command_count": len(evs),
                "max_risk_score": max_risk,
                "severity": sev,
                "categories": sorted({e.category for e in evs}),
                "commands": [e.command for e in evs],
            })
        return {
            "total_commands": len(events),
            "unique_ips": len(by_ip),
            "category_counts": dict(cat_counts.most_common()),
            "sessions": sessions,
        }
