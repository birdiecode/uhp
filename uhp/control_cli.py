import argparse
import asyncio
import json

from .config import CONTROL_SOCKET_ENV, default_control_socket
from .control import send_control_command


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Control a running UDP hole punch node.")
    parser.add_argument(
        "--socket",
        "--control-socket",
        dest="control_socket",
        default=default_control_socket(),
        help=f"Unix control socket path, default can be set with {CONTROL_SOCKET_ENV}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("stats", help="show node stats")
    subparsers.add_parser("stop", help="stop the running node")

    add_peer = subparsers.add_parser("add-peer", help="add a peer by share string or host/port/key")
    add_peer.add_argument("peer", nargs="?", help="peer share string: ip:port#public_key")
    add_peer.add_argument("--host")
    add_peer.add_argument("--port", type=int)
    add_peer.add_argument("--public-key")

    return parser


async def amain() -> None:
    args = build_parser().parse_args()

    if args.command == "stats":
        command: dict[str, object] = {"cmd": "stats"}
    elif args.command == "stop":
        command = {"cmd": "stop"}
    elif args.command == "add-peer":
        if args.peer:
            command = {"cmd": "add_peer", "peer": args.peer}
        elif args.host and args.port and args.public_key:
            command = {
                "cmd": "add_peer",
                "host": args.host,
                "port": args.port,
                "public_key": args.public_key,
            }
        else:
            raise SystemExit("add-peer needs PEER or --host --port --public-key")
    else:
        raise SystemExit(f"unknown command: {args.command}")

    response = await send_control_command(args.control_socket, command)
    print(json.dumps(response, indent=2, ensure_ascii=False))


def main() -> None:
    try:
        asyncio.run(amain())
    except FileNotFoundError:
        raise SystemExit(f"control socket not found: {default_control_socket()}") from None
    except ConnectionRefusedError:
        raise SystemExit("control socket refused connection") from None
