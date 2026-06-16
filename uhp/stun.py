import asyncio
import ipaddress
import os
import socket
import struct

from .endpoint import Endpoint
from .udp import UdpSocket


STUN_HOST = "stun.sipnet.net"
STUN_PORT = 3478
MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_RESPONSE = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020


class StunError(RuntimeError):
    pass


class StunClient:
    def __init__(
        self,
        udp: UdpSocket,
        server: Endpoint = Endpoint(STUN_HOST, STUN_PORT),
        timeout: float = 2.0,
        attempts: int = 5,
    ) -> None:
        self.udp = udp
        self.server = server
        self.timeout = timeout
        self.attempts = attempts

    async def get_public_endpoint(self) -> Endpoint:
        resolved_server = await self._resolve_server()
        transaction_id = os.urandom(12)
        request = struct.pack("!HHI", BINDING_REQUEST, 0, MAGIC_COOKIE) + transaction_id

        for attempt in range(1, self.attempts + 1):
            self.udp.send(request, resolved_server)
            try:
                while True:
                    data, addr = await asyncio.wait_for(self.udp.recv(), self.timeout)
                    if addr == resolved_server:
                        return self.parse_response(data, transaction_id)
                    print(f"ignored non-STUN packet from {addr[0]}:{addr[1]}: {data!r}")
            except asyncio.TimeoutError:
                if attempt == self.attempts:
                    raise StunError(f"STUN timeout after {self.attempts} attempts") from None
                await asyncio.sleep(0.25)

        raise AssertionError("unreachable")

    async def _resolve_server(self) -> tuple[str, int]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(
            self.server.host,
            self.server.port,
            family=socket.AF_INET,
            type=socket.SOCK_DGRAM,
        )
        return infos[0][4]

    @staticmethod
    def parse_response(data: bytes, transaction_id: bytes) -> Endpoint:
        if len(data) < 20:
            raise StunError("short STUN response")

        msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
        response_tid = data[8:20]
        if msg_type != BINDING_RESPONSE:
            raise StunError(f"unexpected STUN message type: 0x{msg_type:04x}")
        if cookie != MAGIC_COOKIE:
            raise StunError("bad STUN magic cookie")
        if response_tid != transaction_id:
            raise StunError("STUN transaction id mismatch")
        if len(data) < 20 + msg_len:
            raise StunError("truncated STUN response")

        mapped: Endpoint | None = None
        offset = 20
        end = 20 + msg_len
        while offset + 4 <= end:
            attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
            offset += 4
            value = data[offset : offset + attr_len]
            offset += attr_len + _padding(attr_len)

            if attr_type == ATTR_XOR_MAPPED_ADDRESS:
                return _read_stun_address(attr_type, value, transaction_id)
            if attr_type == ATTR_MAPPED_ADDRESS:
                mapped = _read_stun_address(attr_type, value, transaction_id)

        if mapped is not None:
            return mapped
        raise StunError("STUN response has no mapped address")


def _padding(length: int) -> int:
    return (4 - length % 4) % 4


def _read_stun_address(attr_type: int, value: bytes, transaction_id: bytes) -> Endpoint:
    if len(value) < 4:
        raise StunError("short STUN address attribute")

    family = value[1]
    port = struct.unpack("!H", value[2:4])[0]

    if family == 0x01:
        if len(value) < 8:
            raise StunError("short IPv4 STUN address")
        raw_ip = value[4:8]
        if attr_type == ATTR_XOR_MAPPED_ADDRESS:
            port ^= MAGIC_COOKIE >> 16
            cookie = struct.pack("!I", MAGIC_COOKIE)
            raw_ip = bytes(a ^ b for a, b in zip(raw_ip, cookie))
        return Endpoint(str(ipaddress.ip_address(raw_ip)), port)

    if family == 0x02:
        if len(value) < 20:
            raise StunError("short IPv6 STUN address")
        raw_ip = value[4:20]
        if attr_type == ATTR_XOR_MAPPED_ADDRESS:
            port ^= MAGIC_COOKIE >> 16
            mask = struct.pack("!I", MAGIC_COOKIE) + transaction_id
            raw_ip = bytes(a ^ b for a, b in zip(raw_ip, mask))
        return Endpoint(str(ipaddress.ip_address(raw_ip)), port)

    raise StunError(f"unsupported STUN address family: {family}")
