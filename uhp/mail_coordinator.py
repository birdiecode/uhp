import argparse
import asyncio
import imaplib
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime
from email import message_from_bytes
from email.message import EmailMessage, Message
from email.utils import formatdate, parsedate_to_datetime
from typing import Any

from .config import CONTROL_SOCKET_ENV, default_control_socket
from .control import send_control_command
from .endpoint import Endpoint



PASSWORD_ENV = "UHP_IMAP_PASSWORD"


@dataclass(frozen=True)
class PeerInfo:
    peer_id: str
    ip: str
    port: int
    public_key: str
    uid: str | None = None
    date: datetime | None = None
    raw: dict[str, Any] | None = None

    @classmethod
    def from_json(cls, text: str, uid: str | None = None, date: datetime | None = None) -> "PeerInfo":
        data = json.loads(text)
        public_key = data.get("public_key", data.get("public"))
        if public_key is None:
            raise KeyError("public_key")
        return cls(
            peer_id=str(data["peer_id"]),
            ip=str(data["ip"]),
            port=int(data["port"]),
            public_key=str(public_key),
            uid=uid,
            date=date,
            raw=data,
        )

    @property
    def share(self) -> str:
        return f"{self.ip}:{self.port}#{self.public_key}"

    def fingerprint(self) -> tuple[str, str, int, str]:
        return (self.peer_id, self.ip, self.port, self.public_key)

    def with_updated_at(self) -> "PeerInfo":
        data = dict(self.raw or {})
        data["updated_at"] = int(time.time())
        return PeerInfo(
            peer_id=self.peer_id,
            ip=self.ip,
            port=self.port,
            public_key=self.public_key,
            uid=self.uid,
            date=self.date,
            raw=data,
        )

    def to_json(self) -> str:
        data = dict(self.raw or {})
        data.update(
            {
                "peer_id": self.peer_id,
                "ip": self.ip,
                "port": self.port,
                "public_key": self.public_key,
            }
        )
        return json.dumps(data, ensure_ascii=False, sort_keys=True)


class ImapPeerStore:
    def __init__(
        self,
        imap_host: str,
        email: str,
        password: str,
        folder: str,
    ) -> None:
        self.imap_host = imap_host
        self.email = email
        self.password = password
        self.folder = folder
        self.imap: imaplib.IMAP4_SSL | None = None

    def __enter__(self) -> "ImapPeerStore":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def connect(self) -> None:
        if self.imap is not None:
            return
        self.imap = imaplib.IMAP4_SSL(self.imap_host)
        self.imap.login(self.email, self.password)
        self.ensure_folder()

    def close(self) -> None:
        if self.imap is None:
            return
        try:
            self.imap.logout()
        finally:
            self.imap = None

    def ensure_folder(self) -> None:
        imap = self._imap()
        imap.create(self.folder)
        status, data = imap.select(self.folder)
        if status != "OK":
            raise RuntimeError(f"cannot select IMAP folder {self.folder!r}: {data!r}")

    def publish(self, peer: PeerInfo) -> None:
        self.connect()
        self.delete_peer(peer.peer_id)
        msg = EmailMessage()
        msg["From"] = self.email
        msg["To"] = self.email
        msg["Subject"] = peer.peer_id
        msg["Date"] = formatdate(localtime=True)
        msg.set_content(peer.to_json())
        status, data = self._imap().append(self.folder, "\\Seen", None, msg.as_bytes())
        if status != "OK":
            raise RuntimeError(f"cannot publish peer info: {data!r}")

    def delete_peer(self, peer_id: str) -> int:
        deleted = 0
        for uid, msg in self.fetch_messages():
            if msg.get("Subject") != peer_id:
                continue
            self._imap().uid("STORE", uid, "+FLAGS", "\\Deleted")
            deleted += 1
        if deleted:
            self._imap().expunge()
        return deleted

    def list_peers(self, self_peer_id: str | None = None) -> list[PeerInfo]:
        latest: dict[str, PeerInfo] = {}
        for uid, msg in self.fetch_messages():
            peer = self._message_to_peer(uid, msg)
            if peer is None or peer.peer_id == self_peer_id:
                continue
            current = latest.get(peer.peer_id)
            if current is None or self._is_newer(peer, current):
                latest[peer.peer_id] = peer
        return list(latest.values())

    def fetch_messages(self) -> list[tuple[str, Message]]:
        imap = self._imap()
        imap.noop()
        status, data = imap.uid("SEARCH", None, "ALL")
        if status != "OK" or not data or data[0] is None:
            return []

        messages: list[tuple[str, Message]] = []
        for uid_bytes in data[0].split():
            uid = uid_bytes.decode("ascii")
            status, msg_data = imap.uid("FETCH", uid, "(RFC822)")
            if status != "OK":
                continue
            for item in msg_data:
                if isinstance(item, tuple):
                    messages.append((uid, message_from_bytes(item[1])))
        return messages

    def _message_to_peer(self, uid: str, msg: Message) -> PeerInfo | None:
        text = self._message_text(msg).strip()
        if not text:
            return None
        try:
            date = parsedate_to_datetime(msg.get("Date")) if msg.get("Date") else None
            peer = PeerInfo.from_json(text, uid=uid, date=date)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return None
        if msg.get("Subject") and msg.get("Subject") != peer.peer_id:
            return None
        return peer

    def _message_text(self, msg: Message) -> str:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() != "text/plain":
                    continue
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            return ""

        payload = msg.get_payload(decode=True)
        if payload is None:
            return str(msg.get_payload())
        return payload.decode(msg.get_content_charset() or "utf-8", errors="replace")

    def _imap(self) -> imaplib.IMAP4_SSL:
        if self.imap is None:
            raise RuntimeError("IMAP is not connected")
        return self.imap

    @staticmethod
    def _is_newer(left: PeerInfo, right: PeerInfo) -> bool:
        if left.date and right.date:
            return left.date > right.date
        if left.uid and right.uid:
            return int(left.uid) > int(right.uid)
        return False


async def run_mail_coordinator(args: argparse.Namespace) -> None:
    password = args.imap_password or os.environ.get(PASSWORD_ENV)
    if not password:
        raise SystemExit(f"IMAP password is required: pass --imap-password or set {PASSWORD_ENV}")

    seen: set[tuple[str, str | None]] = set()
    published_fingerprint: tuple[str, str, int, str] | None = None
    while True:
        try:
            stats = await read_node_stats(args.control_socket)
            self_peer = peer_from_stats(stats)
            self_fingerprint = self_peer.fingerprint()

            with ImapPeerStore(args.imap_host, args.email, password, args.folder) as store:
                if self_fingerprint != published_fingerprint:
                    store.publish(self_peer.with_updated_at())
                    published_fingerprint = self_fingerprint
                    print(f"published self: {self_peer.share}", flush=True)

                peers = store.list_peers(self_peer_id=self_peer.peer_id)
                await add_peers(args.control_socket, peers, seen)

            await asyncio.sleep(args.poll_interval)

        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"coordinator error: {exc}", flush=True)
            await asyncio.sleep(args.retry_interval)


async def read_node_stats(control_socket: str) -> dict[str, Any]:
    response = await send_control_command(control_socket, {"cmd": "stats"})
    if not response.get("ok"):
        raise RuntimeError(f"stats failed: {response.get('error', response)!r}")
    data = response.get("data")
    if not isinstance(data, dict):
        raise RuntimeError(f"invalid stats response: {response!r}")
    return data


def peer_from_stats(stats: dict[str, Any]) -> PeerInfo:
    endpoint = Endpoint.parse(str(stats["public_endpoint"]))
    return PeerInfo(
        peer_id=str(stats["node_id"]),
        ip=endpoint.host,
        port=endpoint.port,
        public_key=str(stats["public_key"]),
        raw={
            "peer_id": str(stats["node_id"]),
            "ip": endpoint.host,
            "port": endpoint.port,
            "public_key": str(stats["public_key"]),
            "share": str(stats["share"]),
            "qxs": f"{stats['node_id']}.qxs",
        },
    )


async def add_peers(
    control_socket: str,
    peers: list[PeerInfo],
    seen: set[tuple[str, str | None]],
) -> None:
    for peer in peers:
        marker = (peer.peer_id, peer.uid)
        if marker in seen:
            continue
        seen.add(marker)

        response = await send_control_command(
            control_socket,
            {
                "cmd": "add_peer",
                "host": peer.ip,
                "port": peer.port,
                "public_key": peer.public_key,
            },
        )
        if response.get("ok"):
            print(f"added peer from IMAP: {peer.peer_id} {peer.share}", flush=True)
        else:
            print(f"add peer failed: {peer.peer_id} {response}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Sync QXS peers through an IMAP folder.")
    parser.add_argument("--control-socket", "--socket", default=default_control_socket())
    parser.add_argument("--imap-host")
    parser.add_argument("--email")
    parser.add_argument("--imap-password")
    parser.add_argument("--folder")
    parser.add_argument("--poll-interval", type=float, default=10.0)
    parser.add_argument("--retry-interval", type=float, default=15.0)
    return parser


async def amain() -> None:
    await run_mail_coordinator(build_parser().parse_args())


def main() -> None:
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass
