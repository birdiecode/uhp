import asyncio
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from cryptography.exceptions import InvalidTag

from .crypto import CryptoBox, decode_b64, encode_b64, node_id_from_public_key
from .endpoint import Endpoint
from .peer import PeerAddress
from .udp import UdpSocket


@dataclass
class PendingPacket:
    packet: bytes
    last_sent: float
    attempts: int = 1


@dataclass
class PeerState:
    announced: Endpoint
    actual: Endpoint
    public_key: bytes
    created_at: float = field(default_factory=time.monotonic)
    connected: bool = False
    punch_count: int = 0
    keepalive_count: int = 0
    last_keepalive: float = 0.0
    last_seen: float = 0.0
    next_out_seq: int = 1
    expected_in_seq: int = 1
    pending_acks: dict[int, PendingPacket] | None = None
    receive_buffer: dict[int, bytes] | None = None

    def __post_init__(self) -> None:
        if self.pending_acks is None:
            self.pending_acks = {}
        if self.receive_buffer is None:
            self.receive_buffer = {}


class P2PStreamReader:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.buffer = bytearray()

    async def read(self, n: int = -1) -> bytes:
        while not self.buffer:
            chunk = await self.queue.get()
            if chunk is None:
                return b""
            self.buffer.extend(chunk)

        if n < 0 or n >= len(self.buffer):
            data = bytes(self.buffer)
            self.buffer.clear()
            return data

        data = bytes(self.buffer[:n])
        del self.buffer[:n]
        return data

    def feed_data(self, data: bytes) -> None:
        self.queue.put_nowait(data)

    def feed_eof(self) -> None:
        self.queue.put_nowait(None)


class P2PStreamWriter:
    def __init__(self, puncher: "UdpPuncher", peer: PeerState, stream_id: str) -> None:
        self.puncher = puncher
        self.peer = peer
        self.stream_id = stream_id
        self.closed = False

    def write(self, data: bytes) -> None:
        if self.closed:
            return
        self.puncher._send_stream_frame(
            self.peer,
            {"type": "stream_data", "stream_id": self.stream_id, "data": encode_b64(data)},
        )

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.puncher._send_stream_frame(
            self.peer,
            {"type": "stream_close", "stream_id": self.stream_id},
        )

    async def wait_closed(self) -> None:
        await asyncio.sleep(0)


StreamHandler = Callable[[P2PStreamReader, P2PStreamWriter, str, int], Awaitable[None]]


class UdpPuncher:
    def __init__(
        self,
        udp: UdpSocket,
        public_endpoint: Endpoint,
        public_key: str,
        crypto: CryptoBox,
        peers: list[PeerAddress],
        interval: float = 0.5,
        keepalive_interval: float = 30.0,
        peer_timeout: float = 90.0,
        unconnected_timeout: float = 60.0,
        ack_timeout: float = 1.0,
    ) -> None:
        self.udp = udp
        self.public_endpoint = public_endpoint
        self.public_key = public_key
        self.crypto = crypto
        self.peers = {
            peer.endpoint.sockaddr(): PeerState(
                announced=peer.endpoint,
                actual=peer.endpoint,
                public_key=peer.public_key,
            )
            for peer in peers
        }
        self.interval = interval
        self.keepalive_interval = keepalive_interval
        self.peer_timeout = peer_timeout
        self.unconnected_timeout = unconnected_timeout
        self.ack_timeout = ack_timeout
        self.stop = asyncio.Event()
        self.changed = asyncio.Event()
        self.streams: dict[tuple[str, str], tuple[P2PStreamReader, P2PStreamWriter]] = {}
        self.stream_handler: StreamHandler | None = None

    @property
    def node_id(self) -> bytes:
        return self.crypto.node_id

    @property
    def share(self) -> str:
        return f"{self.public_endpoint}#{self.public_key}"

    def stats(self) -> dict[str, object]:
        return {
            "node_id": self.node_id.hex(),
            "public_endpoint": str(self.public_endpoint),
            "public_key": self.public_key,
            "share": self.share,
            "peers": [
                {
                    "announced": str(peer.announced),
                    "actual": str(peer.actual),
                    "public_key": encode_b64(peer.public_key),
                    "node_id": self._node_id(peer).hex(),
                    "uhp": f"{self._node_id(peer).hex()}.uhp",
                    "share": f"{peer.announced}#{encode_b64(peer.public_key)}",
                    "connected": peer.connected,
                    "created_ago": self._created_ago(peer),
                    "last_seen_ago": self._last_seen_ago(peer),
                    "next_out_seq": peer.next_out_seq,
                    "expected_in_seq": peer.expected_in_seq,
                    "pending_acks": len(peer.pending_acks or {}),
                    "buffered_incoming": len(peer.receive_buffer or {}),
                }
                for peer in self.peers.values()
            ],
        }

    async def add_peer(self, peer: PeerAddress) -> None:
        state = self.peers.get(peer.endpoint.sockaddr())
        if state is None:
            self.peers[peer.endpoint.sockaddr()] = PeerState(
                announced=peer.endpoint,
                actual=peer.endpoint,
                public_key=peer.public_key,
            )
        else:
            state.announced = peer.endpoint
            state.actual = peer.endpoint if not state.connected else state.actual
            state.public_key = peer.public_key
            state.connected = False
            state.created_at = time.monotonic()
            state.last_seen = 0.0
            state.last_keepalive = 0.0
        self.changed.set()

    def on_stream(self, handler: StreamHandler) -> None:
        self.stream_handler = handler

    async def open_stream(
        self,
        node_id: bytes | str,
        host: str,
        port: int,
    ) -> tuple[P2PStreamReader, P2PStreamWriter]:
        peer = self._peer_by_node_id(node_id)
        if peer is None:
            node_hex = node_id if isinstance(node_id, str) else node_id.hex()
            raise ValueError(f"unknown peer node id: {node_hex}")

        stream_id = secrets.token_hex(8)
        reader = P2PStreamReader()
        writer = P2PStreamWriter(self, peer, stream_id)
        self.streams[(self._node_id(peer).hex(), stream_id)] = (reader, writer)
        self._send_stream_frame(
            peer,
            {"type": "stream_open", "stream_id": stream_id, "host": host, "port": port},
        )
        return reader, writer

    async def run(self) -> None:
        tasks = [
            asyncio.create_task(self.recv_loop()),
            asyncio.create_task(self.punch_loop()),
            asyncio.create_task(self.keepalive_loop()),
            asyncio.create_task(self.cleanup_loop()),
            asyncio.create_task(self.retransmit_loop()),
        ]
        try:
            await self.stop.wait()
        finally:
            self.stop.set()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def run_interactive(self) -> None:
        tasks = [
            asyncio.create_task(self.recv_loop()),
            asyncio.create_task(self.punch_loop()),
            asyncio.create_task(self.keepalive_loop()),
            asyncio.create_task(self.cleanup_loop()),
            asyncio.create_task(self.retransmit_loop()),
            asyncio.create_task(self.interactive_sender()),
        ]
        try:
            await tasks[-1]
        except (KeyboardInterrupt, EOFError):
            self.stop.set()
        finally:
            self.stop.set()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def recv_loop(self) -> None:
        while True:
            data, addr = await self.udp.recv()
            endpoint = Endpoint(addr[0], addr[1])
            packet = self._parse_packet(data)
            try:
                peer = self._get_or_create_peer(endpoint, packet.get("from"), packet.get("key"))
            except ValueError as exc:
                print(f"\nIgnored packet from {endpoint}: {exc}")
                print("> ", end="", flush=True)
                continue

            peer.last_seen = time.monotonic()
            if not peer.connected:
                peer.connected = True
                peer.actual = endpoint
                peer.last_keepalive = time.monotonic()
                self.changed.set()
                print(f"\nPeer connected: {peer.announced} via {peer.actual}. Punching stopped for this peer.")
                self.udp.send(self._service_packet("keepalive", 0), peer.actual)
            elif peer.actual != endpoint:
                peer.actual = endpoint
                self.changed.set()

            await self._handle_payload(packet, peer, data)

    async def punch_loop(self) -> None:
        while not self.stop.is_set():
            for peer in list(self.peers.values()):
                if peer.connected:
                    continue
                peer.punch_count += 1
                self.udp.send(self._service_packet("punch", peer.punch_count), peer.actual)
            await self._wait_or_stop(self.interval)

    async def keepalive_loop(self) -> None:
        while not self.stop.is_set():
            now = time.monotonic()
            for peer in list(self.peers.values()):
                if not peer.connected:
                    continue
                if now - peer.last_keepalive < self.keepalive_interval:
                    continue
                peer.keepalive_count += 1
                peer.last_keepalive = now
                self.udp.send(self._service_packet("keepalive", peer.keepalive_count), peer.actual)
            await self._wait_for_change_or_stop(1.0)

    async def cleanup_loop(self) -> None:
        while not self.stop.is_set():
            now = time.monotonic()
            expired = [
                key
                for key, peer in self.peers.items()
                if self._is_peer_expired(peer, now)
            ]
            for key in expired:
                peer = self.peers.pop(key)
                print(f"\nPeer removed by timeout: {peer.announced} via {peer.actual}, connected={peer.connected}")
                print("> ", end="", flush=True)
            if expired:
                self.changed.set()
            await self._wait_or_stop(min(5.0, self.peer_timeout, self.unconnected_timeout))

    async def retransmit_loop(self) -> None:
        while not self.stop.is_set():
            now = time.monotonic()
            for peer in list(self.peers.values()):
                for seq, pending in list((peer.pending_acks or {}).items()):
                    if now - pending.last_sent < self.ack_timeout:
                        continue
                    self.udp.send(pending.packet, peer.actual)
                    pending.last_sent = now
                    pending.attempts += 1
                    print(f"\nRetry encrypted packet seq={seq} to {peer.actual}, attempt={pending.attempts}")
                    print("> ", end="", flush=True)
            await self._wait_or_stop(min(0.25, self.ack_timeout))

    async def interactive_sender(self) -> None:
        print("Type text and press Enter to send. Ctrl+C exits.")
        while not self.stop.is_set():
            line = await asyncio.to_thread(input, "> ")
            if not line:
                continue
            self.send_to_all(line.encode())

    def send_to_all(self, data: bytes) -> None:
        for peer in list(self.peers.values()):
            self.send_encrypted(peer, data)

    def send_encrypted(self, peer: PeerState, data: bytes) -> None:
        seq = peer.next_out_seq
        peer.next_out_seq += 1
        nonce, ciphertext = self.crypto.encrypt(peer.public_key, data)
        packet = (
            f"msg from={self.public_endpoint} key={self.public_key} "
            f"seq={seq} nonce={encode_b64(nonce)} ct={encode_b64(ciphertext)}"
        ).encode()
        if peer.pending_acks is None:
            peer.pending_acks = {}
        peer.pending_acks[seq] = PendingPacket(packet=packet, last_sent=time.monotonic())
        self.udp.send(packet, peer.actual)

    def _send_stream_frame(self, peer: PeerState, frame: dict[str, object]) -> None:
        self.send_encrypted(peer, json.dumps(frame, separators=(",", ":")).encode())

    async def _wait_or_stop(self, timeout: float) -> None:
        try:
            await asyncio.wait_for(self.stop.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    async def _wait_for_change_or_stop(self, timeout: float) -> None:
        self.changed.clear()
        stop_task = asyncio.create_task(self.stop.wait())
        changed_task = asyncio.create_task(self.changed.wait())
        done, pending = await asyncio.wait(
            {stop_task, changed_task},
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            task.result()

    def _service_packet(self, kind: str, count: int) -> bytes:
        return f"{kind} from={self.public_endpoint} key={self.public_key} n={count}".encode()

    def _parse_packet(self, data: bytes) -> dict[str, str]:
        text = data.decode(errors="ignore")
        packet: dict[str, str] = {}
        parts = text.split()
        if parts:
            packet["kind"] = parts[0]
        for part in text.split():
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            packet[key] = value
        return packet

    def _parse_announced_endpoint(self, value: str | None) -> Endpoint | None:
        if value is None:
            return None
        try:
            return Endpoint.parse(value)
        except (ValueError, IndexError):
            return None

    def _parse_public_key(self, value: str | None) -> bytes | None:
        if value is None:
            return None
        try:
            public_key = decode_b64(value)
        except ValueError:
            return None
        if len(public_key) != 32:
            return None
        return public_key

    async def _handle_payload(self, packet: dict[str, str], peer: PeerState, raw: bytes) -> None:
        if packet.get("kind") in {"punch", "keepalive"}:
            return
        if packet.get("kind") == "ack":
            self._handle_ack(packet, peer)
            return
        if packet.get("kind") != "msg":
            self._print_incoming(peer.actual, raw.decode(errors="replace"))
            return

        try:
            seq = self._packet_int(packet, "seq")
            nonce = decode_b64(packet["nonce"])
            ciphertext = decode_b64(packet["ct"])
            plaintext = self.crypto.decrypt(peer.public_key, nonce, ciphertext)
        except (KeyError, ValueError, InvalidTag):
            self._print_incoming(peer.actual, "[encrypted message: decrypt failed]")
            return

        self._send_ack(peer, seq)
        if seq < peer.expected_in_seq:
            return
        if peer.receive_buffer is None:
            peer.receive_buffer = {}
        peer.receive_buffer[seq] = plaintext
        self._deliver_ordered(peer)

    def _handle_ack(self, packet: dict[str, str], peer: PeerState) -> None:
        try:
            seq = self._packet_int(packet, "seq")
        except (KeyError, ValueError):
            return
        if not peer.pending_acks:
            return
        pending = peer.pending_acks.pop(seq, None)
        if pending is None:
            return
        print(f"\nEncrypted packet confirmed by {peer.actual}: seq={seq}")
        print("> ", end="", flush=True)

    def _send_ack(self, peer: PeerState, seq: int) -> None:
        packet = f"ack from={self.public_endpoint} key={self.public_key} seq={seq}".encode()
        self.udp.send(packet, peer.actual)

    def _deliver_ordered(self, peer: PeerState) -> None:
        if peer.receive_buffer is None:
            return
        while peer.expected_in_seq in peer.receive_buffer:
            payload = peer.receive_buffer.pop(peer.expected_in_seq)
            self._handle_ordered_payload(peer, payload)
            peer.expected_in_seq += 1

    def _handle_ordered_payload(self, peer: PeerState, payload: bytes) -> None:
        try:
            frame = json.loads(payload.decode())
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._print_incoming(peer.actual, payload.decode(errors="replace"))
            return

        if not isinstance(frame, dict) or "type" not in frame:
            self._print_incoming(peer.actual, payload.decode(errors="replace"))
            return
        self._handle_stream_frame(peer, frame)

    def _handle_stream_frame(self, peer: PeerState, frame: dict[str, object]) -> None:
        frame_type = frame.get("type")
        stream_id = str(frame.get("stream_id", ""))
        stream_key = (self._node_id(peer).hex(), stream_id)

        if frame_type == "stream_open":
            if self.stream_handler is None:
                return
            host = str(frame["host"])
            port = int(frame["port"])
            reader = P2PStreamReader()
            writer = P2PStreamWriter(self, peer, stream_id)
            self.streams[stream_key] = (reader, writer)
            asyncio.create_task(self.stream_handler(reader, writer, host, port))
            return

        stream = self.streams.get(stream_key)
        if stream is None:
            return
        reader, writer = stream

        if frame_type == "stream_data":
            reader.feed_data(decode_b64(str(frame["data"])))
        elif frame_type == "stream_close":
            reader.feed_eof()
            writer.closed = True
            self.streams.pop(stream_key, None)

    def _print_incoming(self, endpoint: Endpoint, text: str) -> None:
        print(f"\n< {endpoint} {text}")
        print("> ", end="", flush=True)

    def _packet_int(self, packet: dict[str, str], key: str) -> int:
        value = int(packet[key])
        if value < 0:
            raise ValueError(f"{key} must be non-negative")
        return value

    def _node_id(self, peer: PeerState) -> bytes:
        return node_id_from_public_key(peer.public_key)

    def _peer_by_node_id(self, node_id: bytes | str) -> PeerState | None:
        if isinstance(node_id, str):
            wanted = bytes.fromhex(node_id)
        else:
            wanted = node_id
        for peer in self.peers.values():
            if self._node_id(peer) == wanted:
                return peer
        return None

    def _get_or_create_peer(
        self,
        actual: Endpoint,
        announced_text: str | None,
        public_key_text: str | None,
    ) -> PeerState:
        announced = self._parse_announced_endpoint(announced_text)
        public_key = self._parse_public_key(public_key_text)

        if announced is not None:
            peer = self.peers.get(announced.sockaddr())
            if peer is not None:
                if public_key is not None:
                    peer.public_key = public_key
                return peer

        peer = self.peers.get(actual.sockaddr())
        if peer is not None:
            if public_key is not None:
                peer.public_key = public_key
            return peer

        if announced is None:
            announced = actual
        if public_key is None:
            raise ValueError(f"unknown peer {actual} did not provide public key")
        peer = PeerState(announced=announced, actual=actual, public_key=public_key)
        self.peers[announced.sockaddr()] = peer
        return peer

    def _last_seen_ago(self, peer: PeerState) -> float | None:
        if not peer.last_seen:
            return None
        return round(time.monotonic() - peer.last_seen, 3)

    def _created_ago(self, peer: PeerState) -> float:
        return round(time.monotonic() - peer.created_at, 3)

    def _is_peer_expired(self, peer: PeerState, now: float) -> bool:
        if not peer.connected:
            return now - peer.created_at >= self.unconnected_timeout
        return bool(peer.last_seen and now - peer.last_seen >= self.peer_timeout)
