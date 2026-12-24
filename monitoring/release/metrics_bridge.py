"""TLS to the loopback-only host Prometheus. Only Grafana on the isolated bridge."""
import asyncio
import os
from pathlib import Path
import ssl


async def relay(src, dst):
    while chunk := await src.read(65536):
        dst.write(chunk)
        await dst.drain()


async def accept(reader, writer):
    origin = None
    tasks = set()
    try:
        if writer.get_extra_info("peername")[0] != "172.29.44.2":
            return
        upstream, origin = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", 9091), 3)
        tasks = {asyncio.create_task(relay(reader, origin)), asyncio.create_task(relay(upstream, writer))}
        await asyncio.wait(tasks, timeout=300, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        writer.close()
        if origin:
            origin.close()
        await asyncio.gather(*tasks, return_exceptions=True)


async def main():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/opt/asg-health/bridge.crt", Path(os.environ["CREDENTIALS_DIRECTORY"])/"key")
    server = await asyncio.start_server(accept, "172.29.44.1", 9444, ssl=tls, ssl_handshake_timeout=5)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
