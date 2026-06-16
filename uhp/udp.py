import asyncio
import socket

from .endpoint import Endpoint


class DatagramClient(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.queue: asyncio.Queue[tuple[bytes, tuple[str, int]]] = asyncio.Queue()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.queue.put_nowait((data, addr))

    def error_received(self, exc: Exception) -> None:
        self.queue.put_nowait((f"UDP error: {exc}".encode(), ("0.0.0.0", 0)))


class UdpSocket:
    def __init__(self, protocol: DatagramClient) -> None:
        if protocol.transport is None:
            raise RuntimeError("UDP transport is not ready")
        self.protocol = protocol
        self.transport = protocol.transport

    @classmethod
    async def bind(cls, local: Endpoint) -> "UdpSocket":
        loop = asyncio.get_running_loop()
        protocol = DatagramClient()
        await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=local.sockaddr(),
            family=socket.AF_INET,
            allow_broadcast=False,
        )
        return cls(protocol)

    @property
    def local_endpoint(self) -> Endpoint:
        host, port = self.transport.get_extra_info("sockname")
        return Endpoint(host, port)

    def send(self, data: bytes, endpoint: Endpoint | tuple[str, int]) -> None:
        addr = endpoint.sockaddr() if isinstance(endpoint, Endpoint) else endpoint
        self.transport.sendto(data, addr)

    async def recv(self) -> tuple[bytes, tuple[str, int]]:
        return await self.protocol.queue.get()

    def close(self) -> None:
        self.transport.close()
