from dataclasses import dataclass

from .crypto import decode_b64, encode_b64
from .endpoint import Endpoint


@dataclass(frozen=True)
class PeerAddress:
    endpoint: Endpoint
    public_key: bytes

    @classmethod
    def parse(cls, value: str) -> "PeerAddress":
        endpoint_text, public_key_text = value.rsplit("#", 1)
        public_key = decode_b64(public_key_text)
        if len(public_key) != 32:
            raise ValueError("X25519 public key must be 32 bytes")
        return cls(Endpoint.parse(endpoint_text), public_key)

    @property
    def public_key_text(self) -> str:
        return encode_b64(self.public_key)

    def __str__(self) -> str:
        return f"{self.endpoint}#{self.public_key_text}"
