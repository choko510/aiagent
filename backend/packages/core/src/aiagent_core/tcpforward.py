"""Credential-free TCP forwarder for the published ingress port (`python -m aiagent_core.tcpforward 0.0.0.0:8080 app:8080`).

Docker cannot publish a port from an `internal: true` network, and a container on a normal bridge has an outbound
route. So the `app` container stays on internal networks only and either `sentinel` (via `start_forwarder`) or a
standalone edge forwarder bridges the published port. In the Trusted Control VM the host reverse proxy / nftables
replace it.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import sys


def _split_host_port(addr: str) -> tuple[str, int]:
    """Parse `host:port` or `[ipv6]:port` into `(host, port)`."""
    s = addr.strip()
    if s.startswith("["):
        host, sep, rest = s[1:].partition("]:")
        if not sep:
            raise ValueError(f"invalid bracketed address: {addr!r}")
        return host, int(rest)
    host, sep, port_s = s.rpartition(":")
    if not sep:
        raise ValueError(f"invalid host:port address: {addr!r}")
    return host, int(port_s)


async def pipe(
    r: asyncio.StreamReader,
    w: asyncio.StreamWriter,
    *,
    idle_timeout_s: float = 300.0,
) -> bool:
    """Copy bytes from `r` to `w`. Returns True on clean EOF, False on network/timeout error."""
    try:
        while True:
            data = await asyncio.wait_for(r.read(65536), timeout=idle_timeout_s)
            if not data:
                break
            w.write(data)
            await w.drain()
        if w.can_write_eof():
            with contextlib.suppress(OSError, RuntimeError):
                w.write_eof()
        return True
    except (OSError, TimeoutError):
        return False


class TcpForwarder:
    """Bounded asyncio TCP forwarder with clean task cancellation on shutdown."""

    def __init__(
        self,
        server: asyncio.base_events.Server,
        active_tasks: set[asyncio.Task[None]],
    ) -> None:
        self._server = server
        self._active_tasks = active_tasks

    @property
    def sockets(self) -> tuple[object, ...]:
        return tuple(self._server.sockets or ())

    def close(self) -> None:
        self._server.close()

    async def wait_closed(self, drain_timeout_s: float = 5.0) -> None:
        if self._active_tasks:
            done, pending = await asyncio.wait(self._active_tasks, timeout=max(0.1, drain_timeout_s))
            _ = done
            for task in pending:
                task.cancel()
            if pending:
                with contextlib.suppress(Exception):
                    await asyncio.gather(*pending, return_exceptions=True)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._server.wait_closed(), timeout=max(0.5, drain_timeout_s))

    async def serve_forever(self) -> None:
        await self._server.serve_forever()

    async def __aenter__(self) -> TcpForwarder:
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.close()
        await self.wait_closed()


async def start_forwarder(
    listen: str,
    target: str,
    *,
    max_conns: int | None = None,
    idle_timeout_s: float | None = None,
    connect_timeout_s: float = 10.0,
) -> TcpForwarder:
    """Start a bounded asyncio TCP forwarder listening on `host:port` and forwarding to `host:port`."""
    lh, lp = _split_host_port(listen)
    th, tp = _split_host_port(target)
    limit = max_conns if max_conns is not None else max(1, int(os.environ.get("AIAGENT_INGRESS_MAX_CONNS", "256")))
    idle_s = (
        idle_timeout_s
        if idle_timeout_s is not None
        else max(1.0, float(os.environ.get("AIAGENT_INGRESS_IDLE_TIMEOUT_S", "300")))
    )
    sem = asyncio.Semaphore(limit)
    active_tasks: set[asyncio.Task[None]] = set()

    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError, RuntimeError):
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            active_tasks.add(task)
        try:
            if sem.locked():
                await _close_writer(cw)
                return
            async with sem:
                try:
                    ur, uw = await asyncio.wait_for(asyncio.open_connection(th, tp), timeout=connect_timeout_s)
                except (OSError, TimeoutError):
                    await _close_writer(cw)
                    return
                t_c2u = asyncio.create_task(pipe(cr, uw, idle_timeout_s=idle_s))
                t_u2c = asyncio.create_task(pipe(ur, cw, idle_timeout_s=idle_s))
                try:
                    done, pending = await asyncio.wait({t_c2u, t_u2c}, return_when=asyncio.FIRST_COMPLETED)
                    first_clean = all(not t.cancelled() and t.result() is True for t in done)
                    if pending:
                        if not first_clean:
                            for t in pending:
                                t.cancel()
                        else:
                            # Allow peer direction a bounded grace window to finish sending its response after half-close.
                            _, still_pending = await asyncio.wait(pending, timeout=min(idle_s, 30.0))
                            for t in still_pending:
                                t.cancel()
                        with contextlib.suppress(Exception):
                            await asyncio.gather(*pending, return_exceptions=True)
                finally:
                    for t in (t_c2u, t_u2c):
                        if not t.done():
                            t.cancel()
                    with contextlib.suppress(Exception):
                        await asyncio.gather(t_c2u, t_u2c, return_exceptions=True)
                    await _close_writer(cw)
                    await _close_writer(uw)
        finally:
            if task is not None:
                active_tasks.discard(task)

    srv = await asyncio.start_server(handle, lh, lp)
    return TcpForwarder(srv, active_tasks)


async def main(listen: str, target: str) -> None:
    fwd = await start_forwarder(listen, target)
    async with fwd:
        await fwd.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
