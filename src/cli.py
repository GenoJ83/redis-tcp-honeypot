"""CLI entrypoint (`redis-decoy`) for the Redis RESP2 deception honeypot."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from src import __version__
from src.decoy.server import AsyncRedisDecoyServer
from src.engine.analyzer import RedisTelemetryAnalyzer


async def _run_simulation() -> list[dict[str, object]]:
    srv = AsyncRedisDecoyServer(host="127.0.0.1", port=0)
    port = await srv.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        # Send RESP2 multibulk PING, CONFIG SET dir /var/spool/cron, SLAVEOF, QUIT
        commands = [
            b"*1\r\n$4\r\nPING\r\n",
            b"*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$15\r\n/var/spool/cron\r\n",
            b"SLAVEOF 198.51.100.9 6379\r\n",
            b"QUIT\r\n",
        ]
        for raw in commands:
            writer.write(raw)
            await writer.drain()
            await reader.readline()
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.05)
    finally:
        await srv.stop()
    return [e.to_dict() for e in srv.captured_events]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redis-decoy", description="Defensive Redis RESP2 TCP Deception Honeypot")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze captured Redis honeypot JSONL telemetry")
    p_an.add_argument("--input", "-i", required=True)
    p_an.add_argument("--json", action="store_true")

    p_sim = sub.add_parser("simulate", help="Run self-contained localhost RESP2 attack simulation")
    p_sim.add_argument("--json", action="store_true")

    p_srv = sub.add_parser("serve", help="Start localhost-safe Redis decoy listener")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=6380)
    p_srv.add_argument("--log", default="redis_honeypot.jsonl")
    p_srv.add_argument("--duration", type=float, default=0.0)

    args = parser.parse_args(argv)
    if args.command == "analyze":
        events = RedisTelemetryAnalyzer.load_jsonl(args.input)
        rep = RedisTelemetryAnalyzer.analyze(events)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"Redis Decoy Threat Report ({args.input} — {rep['total_commands']} commands, {rep['unique_ips']} IPs)")
            for s in rep["sessions"]:
                print(f"  [{s['severity']:8s}] {s['source_ip']:15s} max_risk={s['max_risk_score']:3d} cmds={s['command_count']:2d} -> {', '.join(s['categories'])}")
        return 0

    if args.command == "simulate":
        evs = asyncio.run(_run_simulation())
        if args.json:
            print(json.dumps({"captured_count": len(evs), "events": evs}, indent=2))
        else:
            print(f"Simulated {len(evs)} localhost Redis RESP2 commands:")
            for ev in evs:
                print(f"  [{ev['category']}] {ev['command']} {ev['args_preview']} (risk={ev['risk_score']})")
        return 0

    async def _serve() -> None:
        srv = AsyncRedisDecoyServer(host=args.host, port=args.port, log_path=args.log)
        port = await srv.start()
        print(f"Redis decoy listening safely on {args.host}:{port} (logging -> {args.log})")
        try:
            await asyncio.sleep(args.duration if args.duration > 0 else 3600)
        finally:
            await srv.stop()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
