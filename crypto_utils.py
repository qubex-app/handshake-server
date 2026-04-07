"""
X25519 + ECIES encryption utilities.

Key exchange: X25519 (Curve25519 ECDH)
Hybrid encryption (ECIES):
  1. Generate ephemeral X25519 keypair
  2. ECDH(ephemeral_private, recipient_public) → shared_secret
  3. HKDF-SHA256(shared_secret) → AES-256 key
  4. AES-256-GCM encrypt payload
  5. Output: ephemeral_pub(32) || nonce(12) || ciphertext+tag
"""

import os
import json
import base64
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS_DIR = Path(__file__).parent / "server_keys"
ECIES_INFO = b"p2p-messenger-ecies"


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------

def generate_keypair() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def save_keypair(private_key: X25519PrivateKey, directory: Path = KEYS_DIR):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "private_key.bin").write_bytes(private_key.private_bytes_raw())
    (directory / "public_key.bin").write_bytes(private_key.public_key().public_bytes_raw())


def load_keypair(directory: Path = KEYS_DIR) -> X25519PrivateKey:
    raw = (directory / "private_key.bin").read_bytes()
    return X25519PrivateKey.from_private_bytes(raw)


def get_or_create_keypair(directory: Path = KEYS_DIR) -> X25519PrivateKey:
    # Remove legacy RSA PEM keys if present
    for legacy in ("private_key.pem", "public_key.pem"):
        p = directory / legacy
        if p.exists():
            p.unlink()

    if (directory / "private_key.bin").exists():
        raw = (directory / "private_key.bin").read_bytes()
        if len(raw) == 32:
            return load_keypair(directory)
        # Corrupted or wrong format — regenerate
        (directory / "private_key.bin").unlink()
        (directory / "public_key.bin").unlink(missing_ok=True)

    private_key = generate_keypair()
    save_keypair(private_key, directory)
    return private_key


def public_key_to_b64(public_key: X25519PublicKey) -> str:
    """Return the 32-byte raw public key as URL-safe base64."""
    return base64.b64encode(public_key.public_bytes_raw()).decode()


def b64_to_public_key(b64_str: str) -> X25519PublicKey:
    """Reconstruct an X25519 public key from base64."""
    return X25519PublicKey.from_public_bytes(base64.b64decode(b64_str))


# ---------------------------------------------------------------------------
# ECIES hybrid encryption  (X25519 + HKDF-SHA256 + AES-256-GCM)
# ---------------------------------------------------------------------------

def _ecies_derive_key(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=ECIES_INFO).derive(shared_secret)


def hybrid_encrypt(recipient_public_key: X25519PublicKey, plaintext_dict: dict) -> str:
    """ECIES encrypt a dict.  Returns a single base64 blob:
       ephemeral_pub(32) || nonce(12) || ciphertext+tag
    """
    plaintext = json.dumps(plaintext_dict).encode()

    # Ephemeral keypair
    eph_private = X25519PrivateKey.generate()
    eph_public_bytes = eph_private.public_key().public_bytes_raw()  # 32 bytes

    # ECDH → HKDF → AES key
    shared = eph_private.exchange(recipient_public_key)
    aes_key = _ecies_derive_key(shared)

    # AES-256-GCM
    nonce = os.urandom(12)
    ciphertext_and_tag = AESGCM(aes_key).encrypt(nonce, plaintext, None)

    blob = eph_public_bytes + nonce + ciphertext_and_tag
    return base64.b64encode(blob).decode()


def hybrid_decrypt(private_key: X25519PrivateKey, b64_blob: str) -> dict:
    """ECIES decrypt.  Accepts the base64 blob produced by hybrid_encrypt."""
    blob = base64.b64decode(b64_blob)

    eph_public_bytes = blob[:32]
    nonce = blob[32:44]
    ciphertext_and_tag = blob[44:]

    eph_public = X25519PublicKey.from_public_bytes(eph_public_bytes)
    shared = private_key.exchange(eph_public)
    aes_key = _ecies_derive_key(shared)

    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext_and_tag, None)
    return json.loads(plaintext.decode())
