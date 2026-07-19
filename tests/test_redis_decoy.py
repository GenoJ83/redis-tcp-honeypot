"""Comprehensive RESP2 protocol, live asyncio decoy, and CLI tests for redis-tcp-honeypot."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys

from src.decoy.server import AsyncRedisDecoyServer
from src.engine.analyzer import RedisTelemetryAnalyzer
from src.protocol.resp import (
    classify_redis_command,
    encode_bulk_string,
    encode_error,
    encode_simple_string,
)


def test_resp_encoders_and_command_classifier():
    assert encode_simple_string("PONG") == b"+PONG\r\n"
    assert encode_error("bad").startswith(b"-ERR ")
    assert encode_bulk_string(None) == b"$-1\r\n"
    assert classify_redis_command(["SLAVEOF", "1.2.3.4", "6379"])[0] == "ROGUE_REPLICATION_TAKEOVER"
    assert classify_redis_command(["CONFIG", "SET", "dir", "/root/.ssh"])[0] == "FILE_WRITE_PERSISTENCE"
    assert classify_redis_command(["EVAL", "return 1", "0"])[0] == "LUA_SANDBOX_PROBE"
    assert classify_redis_command(["FLUSHALL"])[0] == "DATA_DESTRUCTION_ATTEMPT"
    assert classify_redis_command(["AUTH", "pass"])[0] == "CREDENTIAL_PROBE"


def test_live_localhost_redis_decoy_captures_resp2_and_inline(tmp_path):
    log_path = tmp_path / "redis.jsonl"

    async def _run() -> int:
        srv = AsyncRedisDecoyServer(host="127.0.0.1", port=0, log_path=log_path)
        port = await srv.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"*1\r\n$4\r\nPING\r\n")
            await w.drain()
            assert await r.readline() == b"+PONG\r\n"
            w.write(b"INFO\r\n")
            await w.drain()
            hdr = await r.readline()
            assert hdr.startswith(b"$")
            nbytes = int(hdr[1:].strip())
            body = await r.readexactly(nbytes + 2)
            assert b"redis_version" in body
            w.write(b"CONFIG SET dir /root/.ssh\r\nQUIT\r\n")
            await w.drain()
            assert await r.readline() == b"+OK\r\n"
            assert await r.readline() == b"+OK\r\n"
            w.close()
            await w.wait_closed()
            await asyncio.sleep(0.05)
        finally:
            await srv.stop()
        return len(srv.captured_events)

    assert asyncio.run(_run()) == 4
    rep = RedisTelemetryAnalyzer.analyze(RedisTelemetryAnalyzer.load_jsonl(log_path))
    assert rep["category_counts"]["FILE_WRITE_PERSISTENCE"] == 1


def test_redis_cli_analyze_and_simulate():
    p_an = subprocess.run(
        [sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_redis_sessions.jsonl", "--json"],
        capture_output=True, text=True, check=True,
    )
    data = json.loads(p_an.stdout)
    assert data["total_commands"] == 4
    assert data["sessions"][0]["severity"] == "CRITICAL"

    p_sim = subprocess.run(
        [sys.executable, "-m", "src.cli", "simulate", "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p_sim.stdout)["captured_count"] == 4


def test_redis_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["analyze", "--input", "examples/sample_redis_sessions.jsonl"]) == 0
    assert cli_main(["analyze", "--input", "examples/sample_redis_sessions.jsonl", "--json"]) == 0
    assert cli_main(["simulate"]) == 0
    assert cli_main(["simulate", "--json"]) == 0
    assert cli_main(["serve", "--host", "127.0.0.1", "--port", "0", "--log", str(tmp_path / "r.jsonl"), "--duration", "0.05"]) == 0
