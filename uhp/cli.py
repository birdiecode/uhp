import argparse
import asyncio

from .config import CONTROL_SOCKET_ENV, IDENTITY_FILE_ENV, default_control_socket, default_identity_file
from .control import run_control_socket
from .crypto import load_or_create_identity
from .endpoint import Endpoint
from .peer import PeerAddress
from .punch import UdpPuncher
from .socks import run_proxy
from .stun import STUN_HOST, STUN_PORT, StunClient
from .udp import UdpSocket


async def run_stun(args: argparse.Namespace) -> None:
    udp = await UdpSocket.bind(Endpoint(args.bind_host, args.bind_port))
    stun = StunClient(
        udp,
        Endpoint(args.stun_host, args.stun_port),
        timeout=args.timeout,
        attempts=args.attempts,
    )
    public = await stun.get_public_endpoint()
    local = udp.local_endpoint
    print(f"local:  {local}")
    print(f"public: {public}")


async def run_punch(args: argparse.Namespace) -> None:
    crypto = load_or_create_identity(args.identity_file)
    udp = await UdpSocket.bind(Endpoint(args.bind_host, args.bind_port))
    stun = StunClient(
        udp,
        Endpoint(args.stun_host, args.stun_port),
        timeout=args.timeout,
        attempts=args.attempts,
    )
    public = await stun.get_public_endpoint()
    local = udp.local_endpoint

    print(f"local:  {local}", flush=True)
    print(f"public: {public}", flush=True)
    print(f"key:    {crypto.public_key_text}", flush=True)
    print(f"idfile: {args.identity_file}", flush=True)
    print(f"share:  {public}#{crypto.public_key_text}", flush=True)
    print("Send the share value to other clients.", flush=True)

    peers = [PeerAddress.parse(peer) for peer in args.peers]
    print("initial peers:", flush=True)
    for peer in peers:
        print(f"  {peer}", flush=True)
    print("Punching started on the same UDP socket.", flush=True)

    puncher = UdpPuncher(
        udp,
        public,
        crypto.public_key_text,
        crypto,
        peers,
        interval=args.interval,
        keepalive_interval=args.keepalive_interval,
        peer_timeout=args.peer_timeout,
        unconnected_timeout=args.unconnected_timeout,
        ack_timeout=args.ack_timeout,
    )
    tasks = [
        asyncio.create_task(run_control_socket(puncher, args.control_socket)),
        asyncio.create_task(puncher.run()),
    ]
    if not args.no_socks:
        tasks.append(asyncio.create_task(run_proxy(puncher, args.socks_host, args.socks_port)))
    try:
        done, pending = await asyncio.wait(
            tasks,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            task.result()
    finally:
        puncher.stop.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Asyncio UDP STUN client and UDP hole punching demo.",
    )
    parser.add_argument("--bind-host", default="0.0.0.0")
    parser.add_argument("--bind-port", type=int, default=0)
    parser.add_argument("--stun-host", default=STUN_HOST)
    parser.add_argument("--stun-port", type=int, default=STUN_PORT)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--attempts", type=int, default=5)

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("stun", help="print local and public UDP endpoint")

    punch = subparsers.add_parser("punch", help="send encrypted UDP packets to peers")
    punch.add_argument("peers", nargs="*", help="peer addresses, for example 203.0.113.10:45678#public_key")
    punch.add_argument("--interval", type=float, default=0.5, help="punch interval in seconds before peer responds")
    punch.add_argument("--keepalive-interval", type=float, default=30.0, help="keepalive interval after peer responds")
    punch.add_argument("--peer-timeout", type=float, default=90.0, help="remove peer after this many seconds without incoming packets")
    punch.add_argument("--unconnected-timeout", type=float, default=60.0, help="remove unconnected peer after this many seconds")
    punch.add_argument("--ack-timeout", type=float, default=1.0, help="retry encrypted packets after this many seconds without ack")
    punch.add_argument("--socks-host", default="127.0.0.1", help="SOCKS5 listen host")
    punch.add_argument("--socks-port", type=int, default=1080, help="SOCKS5 listen port")
    punch.add_argument("--no-socks", action="store_true", help="disable SOCKS5 proxy")
    punch.add_argument(
        "--identity-file",
        default=default_identity_file(),
        help=f"X25519 private key file, default can be set with {IDENTITY_FILE_ENV}",
    )
    punch.add_argument(
        "--control-socket",
        default=default_control_socket(),
        help=f"Unix socket path for control commands, default can be set with {CONTROL_SOCKET_ENV}",
    )
    return parser


async def amain() -> None:
    args = build_parser().parse_args()
    if args.command == "stun":
        await run_stun(args)
    elif args.command == "punch":
        await run_punch(args)
    else:
        raise SystemExit(f"unknown command: {args.command}")


def main() -> None:
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass
