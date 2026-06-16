import asyncio
import socket
import struct

from .crypto import NODE_ID_BYTES
from .punch import P2PStreamReader, P2PStreamWriter, UdpPuncher


def parse_uhp(host: str) -> bytes | None:
    if not host.endswith(".uhp"):
        return None

    node_hex = host[:-4]
    if len(node_hex) != NODE_ID_BYTES * 2:
        return None
    try:
        return bytes.fromhex(node_hex)
    except ValueError:
        return None


async def pipe(reader, writer) -> None:
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break

            writer.write(data)
            if hasattr(writer, "drain"):
                await writer.drain()

    finally:
        close = getattr(writer, "close", None)
        if close is not None:
            close()
        wait_closed = getattr(writer, "wait_closed", None)
        if wait_closed is not None:
            await wait_closed()


def make_handle_client(p2p: UdpPuncher):
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await reader.readexactly(2)
            version, nmethods = data
            if version != 5:
                writer.close()
                return
            await reader.readexactly(nmethods)

            writer.write(b"\x05\x00")
            await writer.drain()

            ver, cmd, _, atyp = await reader.readexactly(4)
            if ver != 5 or cmd != 1:
                writer.close()
                return

            if atyp != 3:
                writer.close()
                return

            length = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(length)).decode()
            node_id = parse_uhp(host)
            if node_id is None:
                writer.close()
                return

            port = struct.unpack(">H", await reader.readexactly(2))[0]
            print(f"[SOCKS CONNECT] {node_id.hex()}:{port}")

            remote_reader, remote_writer = await p2p.open_stream(node_id, "127.0.0.1", port)

            writer.write(
                b"\x05\x00\x00\x01"
                + socket.inet_aton("0.0.0.0")
                + struct.pack(">H", 0)
            )
            await writer.drain()

            await asyncio.gather(
                pipe(reader, remote_writer),
                pipe(remote_reader, writer),
            )

        except Exception as exc:
            print("SOCKS error:", exc)
            writer.close()

    return handle_client


async def handle_stream(
    stream: P2PStreamReader,
    writer: P2PStreamWriter,
    host: str,
    port: int,
) -> None:
    print(f"incoming stream: {host}:{port}")

    try:
        tcp_reader, tcp_writer = await asyncio.open_connection(host, port)
    except Exception as exc:
        print("connect error:", exc)
        writer.close()
        await writer.wait_closed()
        return

    await asyncio.gather(
        pipe(stream, tcp_writer),
        pipe(tcp_reader, writer),
    )


async def run_proxy(p2p: UdpPuncher, host: str, port: int) -> None:
    p2p.on_stream(handle_stream)
    server = await asyncio.start_server(make_handle_client(p2p), host, port)
    print(f"SOCKS5 async proxy on {host}:{port}", flush=True)

    async with server:
        await server.serve_forever()
