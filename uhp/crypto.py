import base64
import binascii
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


NODE_ID_BYTES = 16


def encode_b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decode_b64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except binascii.Error as exc:
        raise ValueError("bad base64 value") from exc


def node_id_from_public_key(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:NODE_ID_BYTES]


class CryptoBox:
    def __init__(self, private_key: x25519.X25519PrivateKey | None = None) -> None:
        self.private_key = private_key or x25519.X25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.public_key_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_key_text = encode_b64(self.public_key_bytes)
        self.node_id = node_id_from_public_key(self.public_key_bytes)

    def shared_cipher(self, peer_public_key: bytes) -> ChaCha20Poly1305:
        peer_key = x25519.X25519PublicKey.from_public_bytes(peer_public_key)
        shared_secret = self.private_key.exchange(peer_key)
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"udp-hole-punch-x25519-chacha20-poly1305",
        ).derive(shared_secret)
        return ChaCha20Poly1305(key)

    def encrypt(self, peer_public_key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
        nonce = os.urandom(12)
        ciphertext = self.shared_cipher(peer_public_key).encrypt(nonce, plaintext, aad)
        return nonce, ciphertext

    def decrypt(
        self,
        peer_public_key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        aad: bytes = b"",
    ) -> bytes:
        return self.shared_cipher(peer_public_key).decrypt(nonce, ciphertext, aad)
