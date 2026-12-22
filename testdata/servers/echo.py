"""Local WebSocket echo origin for the compatibility matrix."""

import asyncio
from contextlib import suppress

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed


async def echo(connection):
    with suppress(ConnectionClosed):
        async for message in connection:
            await connection.send(message)


async def main():
    async with serve(echo, None, 8080, compression=None) as server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
