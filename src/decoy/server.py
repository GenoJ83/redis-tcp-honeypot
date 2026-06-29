"""Localhost-safe asyncio Redis RESP2 deception honeypot."""
from __future__ import annotations

import asyncio
import datetime
import pathlib

from src.protocol.resp import (
    RedisTrapEvent,
    classify_redis_command,
    encode_bulk_string,
    encode_simple_string,
    parse_inline_command,
)

FAKE_INFO = "# Server\r\nredis_version:7.2.4\r\nos:Linux 6.1.0 x86_64\r\ntcp_port:6379\r\n# Keyspace\r\ndb0:keys=12,expires=0\r\n"


class AsyncRedisDecoyServer:
    """In-memory Redis RESP2 deception server capturing unauthorized takeover commands safely."""

    def __init__(self, host: str = "127.0.0.1", port: int = 6380, log_path: str | pathlib.Path | None = None) -> None:
        self.host = host
        self.port = port
        self.log_path = pathlib.Path(log_path) if log_path else None
        self.captured_events: list[RedisTrapEvent] = []
        self._server: asyncio.AbstractServer | None = None

    def _record(self, ev: RedisTrapEvent) -> None:
        self.captured_events.append(ev)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(ev.to_jsonl() + "\n")

    async def _read_command(self, reader: asyncio.StreamReader) -> list[str] | None:
        line_bytes = await asyncio.wait_for(reader.readline(), timeout=2.0)
        if not line_bytes:
            return None
        line = line_bytes.decode("utf-8", errors="replace").strip()
        if not line:
            return []
        if line.startswith("*"):
            count = int(line[1:])
            args: list[str] = []
            for _ in range(min(count, 16)):
                hdr = (await asyncio.wait_for(reader.readline(), timeout=2.0)).decode("utf-8", errors="replace").strip()
                if hdr.startswith("$"):
                    nbytes = int(hdr[1:])
                    val = (await asyncio.wait_for(reader.readexactly(nbytes + 2), timeout=2.0))[:-2].decode("utf-8", errors="replace")
                    args.append(val)
            return args
        return parse_inline_command(line)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip = str(peer[0])
        try:
            for _ in range(20):
                args = await self._read_command(reader)
                if args is None:
                    break
                if not args:
                    continue
                cmd = args[0].upper()
                cat, mitre, score = classify_redis_command(args)
                self._record(
                    RedisTrapEvent(
                        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        source_ip=src_ip,
                        command=cmd,
                        args_preview=" ".join(args[1:])[:120],
                        category=cat,
                        mitre_technique=mitre,
                        risk_score=score,
                    )
                )
                if cmd == "PING":
                    writer.write(encode_simple_string("PONG"))
                elif cmd == "INFO":
                    writer.write(encode_bulk_string(FAKE_INFO))
                elif cmd == "QUIT":
                    writer.write(encode_simple_string("OK"))
                    await writer.drain()
                    break
                else:
                    # Convincingly acknowledge decoy commands without mutating any host state
                    writer.write(encode_simple_string("OK"))
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        if self._server.sockets:
            self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
