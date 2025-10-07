# crypto_utils.py
import os
import base64
from dataclasses import dataclass
from typing import Tuple
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ----- ECC key handling -----

def generate_ec_keypair() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())

def serialize_public_key_pem(pubkey: ec.EllipticCurvePublicKey) -> str:
    pem = pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode("utf-8")

def load_public_key_pem(pem_str: str) -> ec.EllipticCurvePublicKey:
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))

def derive_shared_key(
    private_key: ec.EllipticCurvePrivateKey, peer_public_key: ec.EllipticCurvePublicKey
) -> bytes:
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    # Derive a 256-bit AES key with HKDF(SHA-256)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"chat-ecdh-aesgcm-1"
    )
    return hkdf.derive(shared_secret)

# ----- AES-GCM helpers -----

@dataclass
class CipherBundle:
    # What we ship across the wire
    nonce_b64: str
    ct_b64: str

def aesgcm_encrypt(aes_key: bytes, plaintext: bytes, aad: bytes = b"") -> CipherBundle:
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # 96-bit nonce recommended for AES-GCM
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return CipherBundle(
        nonce_b64=base64.b64encode(nonce).decode(),
        ct_b64=base64.b64encode(ct).decode()
    )

def aesgcm_decrypt(aes_key: bytes, bundle: CipherBundle, aad: bytes = b"") -> bytes:
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(bundle.nonce_b64)
    ct = base64.b64decode(bundle.ct_b64)
    return aesgcm.decrypt(nonce, ct, aad)
