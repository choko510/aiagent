"""Credential-free TCP forwarder for the published ingress port (`python -m aiagent_core.tcpforward 0.0.0.0:8080 app:8080`).

Docker cannot publish a port from an `internal: true` network, and a container on a normal bridge has an outbound
route. So the `app` container stays on internal networks only and either `sentinel` (via `start_forwarder`) or a
standalone edge forwarder bridges the published port. In the Trusted Control VM the host reverse proxy / nftables
replace it.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys


async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()


async def start_forwarder(listen: str, target: str) -> asyncio.base_events.Server:
    """Start an asyncio TCP forwarder listening on `host:port` and forwarding to `host:port`."""
    lh, lp = listen.rsplit(":", 1)
    th, tp = target.rsplit(":", 1)

    async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(th, int(tp)), timeout=10)
        except Exception:
            cw.close()
            return
        try:
            await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
        finally:
            with contextlib.suppress(Exception):
                cw.close()
            with contextlib.suppress(Exception):
                uw.close()

    return await asyncio.start_server(handle, lh, int(lp))


async def main(listen: str, target: str) -> None:
    srv = await start_forwarder(listen, target)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
