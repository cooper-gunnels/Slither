# crypto_utils.py
import os
import base64
import struct
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# -------------------------
# Keypair helpers
# -------------------------

def generate_ec_keypair():
    """Generate a P-256 (SECP256R1) private key."""
    return ec.generate_private_key(ec.SECP256R1())

def serialize_public_key_pem(pubkey) -> str:
    """Serialize an EC public key to PEM string."""
    pem = pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")

def load_public_key_pem(pem_str: str):
    """Load a PEM-encoded public key."""
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))

def _pub_der(pubkey) -> bytes:
    """Return SubjectPublicKeyInfo (DER) of a public key."""
    return pubkey.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

# -------------------------
# Handshake salt + HKDF
# -------------------------

def handshake_salt(server_pub_pem: str, client_pub_pem: str) -> bytes:
    """
    Deterministic salt bound to the server's static pubkey and the client's
    ephemeral pubkey. This ties the derived AES key to the actual keypair
    context and thwarts key-substitution games.
    """
    server_pub = load_public_key_pem(server_pub_pem)
    client_pub = load_public_key_pem(client_pub_pem)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"chat-ecdh-salt-v1|")
    digest.update(_pub_der(server_pub))
    digest.update(b"|")
    digest.update(_pub_der(client_pub))
    return digest.finalize()

def derive_shared_key(private_key, peer_public_key, *, salt: bytes,
                      info: bytes = b"chat-ecdh-aesgcm-1") -> bytes:
    """
    ECDH then HKDF(SHA-256) -> 32-byte AES key.
    'salt' MUST be provided (use handshake_salt above).
    """
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hkdf.derive(shared_secret)

# -------------------------
# Cipher bundle
# -------------------------

@dataclass
class CipherBundle:
    nonce_b64: str
    ct_b64: str
    aad_b64: Optional[str] = None  # per-message AAD salt (base64)

# -------------------------
# Message padding / noise
# -------------------------

def add_noise(plaintext: bytes, max_pad: int = 64) -> bytes:
    """
    Prefix plaintext with a 2-byte big-endian length, then add 0..max_pad
    random bytes. Keeps original length recoverable but obscures ciphertext size.
    """
    pad_len = os.urandom(1)[0] % (max_pad + 1)  # 0..max_pad
    header = struct.pack(">H", len(plaintext))
    return header + plaintext + os.urandom(pad_len)

def strip_noise(padded: bytes) -> bytes:
    if len(padded) < 2:
        return b""
    (orig_len,) = struct.unpack(">H", padded[:2])
    return padded[2:2 + orig_len]

# -------------------------
# AES-GCM with AAD salt
# -------------------------

def aesgcm_encrypt(aes_key: bytes, plaintext: bytes, *, aad: bytes = b"",
                   max_pad: int = 64) -> CipherBundle:
    """
    Encrypt with AES-GCM, mixing in (aad || aad_salt) as additional_data
    and adding small random padding inside the ciphertext.
    """
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    aad_salt = os.urandom(8)  # per-message AAD salt
    padded = add_noise(plaintext, max_pad=max_pad)
    ct = aesgcm.encrypt(nonce, padded, aad + aad_salt)
    return CipherBundle(
        nonce_b64=base64.b64encode(nonce).decode(),
        ct_b64=base64.b64encode(ct).decode(),
        aad_b64=base64.b64encode(aad_salt).decode(),
    )

def aesgcm_decrypt(aes_key: bytes, bundle: CipherBundle, *, aad: bytes = b"") -> bytes:
    """Decrypt and remove padding/noise; raises on auth failure."""
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(bundle.nonce_b64)
    ct = base64.b64decode(bundle.ct_b64)
    aad_salt = base64.b64decode(bundle.aad_b64) if bundle.aad_b64 else b""
    padded = aesgcm.decrypt(nonce, ct, aad + aad_salt)
    return strip_noise(padded)
