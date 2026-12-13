"""Throughput and latency micro-benchmark for redis-tcp-honeypot."""
from __future__ import annotations

import time

from src.engine.analyzer import RedisTelemetryAnalyzer


def run_benchmark(iterations: int = 50) -> dict[str, float]:
    t0 = time.perf_counter()
    for _ in range(iterations):
        RedisTelemetryAnalyzer.analyze(RedisTelemetryAnalyzer.load_jsonl("examples/sample_redis_sessions.jsonl"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    ops_per_sec = iterations / max(elapsed_ms / 1000.0, 1e-9)
    return {
        "iterations": float(iterations),
        "total_ms": round(elapsed_ms, 2),
        "avg_ms": round(elapsed_ms / max(1, iterations), 4),
        "ops_per_sec": round(ops_per_sec, 1),
    }


if __name__ == "__main__":
    print(run_benchmark(100))
