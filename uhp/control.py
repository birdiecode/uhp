import asyncio
import json
import os

from .crypto import decode_b64
from .endpoint import Endpoint
from .peer import PeerAddress
from .punch import UdpPuncher


async def handle_control(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    puncher: UdpPuncher,
) -> None:
    try:
        data = await reader.readline()
        if not data:
            return

        cmd = json.loads(data.decode())
        response: dict[str, object] = {"ok": True}

        match cmd.get("cmd"):
            case "stats":
                response["data"] = puncher.stats()

            case "add_peer":
                peer = _peer_from_command(cmd)
                await puncher.add_peer(peer)
                response["data"] = "peer added"

            case "stop":
                puncher.stop.set()
                response["data"] = "stopping"

            case _:
                response = {"ok": False, "error": "unknown command"}

        writer.write((json.dumps(response) + "\n").encode())
        await writer.drain()

    except Exception as exc:
        writer.write((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode())
        await writer.drain()

    finally:
        writer.close()
        await writer.wait_closed()


async def run_control_socket(puncher: UdpPuncher, path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass

    server = await asyncio.start_unix_server(
        lambda reader, writer: handle_control(reader, writer, puncher),
        path=path,
    )

    print(f"control socket: {path}", flush=True)
    try:
        async with server:
            await server.serve_forever()
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


async def send_control_command(path: str, command: dict[str, object]) -> dict[str, object]:
    reader, writer = await asyncio.open_unix_connection(path)
    writer.write((json.dumps(command) + "\n").encode())
    await writer.drain()

    data = await reader.readline()
    writer.close()
    await writer.wait_closed()
    if not data:
        raise RuntimeError("control socket closed without response")
    return json.loads(data.decode())


def _peer_from_command(cmd: dict[str, object]) -> PeerAddress:
    if "peer" in cmd:
        return PeerAddress.parse(str(cmd["peer"]))

    host = str(cmd["host"])
    port = int(cmd["port"])
    public_key = decode_b64(str(cmd["public_key"]))
    if len(public_key) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    return PeerAddress(Endpoint(host, port), public_key)
