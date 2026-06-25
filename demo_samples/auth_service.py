"""
auth_service.py — MediClaims Portal Authentication Service
(Demo sample with intentional quantum-vulnerable cryptography)
"""

import hashlib
import hmac
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import ECDH

SECRET_KEY = "claims-portal-secret-2024"
RSA_KEY_SIZE = 2048

# ── Key generation ────────────────────────────────────────────────────────────

def generate_rsa_keypair():
    """Generate RSA keypair for encrypting claim tokens."""
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()

def generate_ec_keypair():
    """Generate EC keypair for TLS client auth."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key

def ecdh_key_exchange(private_key, peer_public_key):
    """ECDH key exchange for session key derivation."""
    shared_key = private_key.exchange(ECDH(), peer_public_key)
    return shared_key

# ── Encryption ────────────────────────────────────────────────────────────────

def encrypt_claim_token(claim_data: bytes, public_key_pem: bytes) -> bytes:
    """Encrypt a claim token using RSA-OAEP."""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub_key)
    return cipher.encrypt(claim_data)

# ── Hashing & HMAC ────────────────────────────────────────────────────────────

def hash_patient_id(patient_id: str) -> str:
    """Hash patient ID for storage."""
    return hashlib.sha256(patient_id.encode()).hexdigest()

def hash_legacy_record(record_id: str) -> str:
    """Hash legacy record ID (old system)."""
    return hashlib.sha1(record_id.encode()).hexdigest()

def compute_hmac(data: bytes, key: bytes = None) -> str:
    """Compute HMAC-SHA256 for claim integrity."""
    k = key or SECRET_KEY.encode()
    return hmac.new(k, data, hashlib.sha256).hexdigest()

def verify_legacy_checksum(data: str) -> str:
    """Verify old MD5-based integrity check."""
    return hashlib.md5(data.encode()).hexdigest()

# ── TLS Config helpers ────────────────────────────────────────────────────────

TLS_CONFIG = {
    "ssl_protocols": "TLSv1.2 TLSv1.3",
    "ssl_ciphers": "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384",
    "ssl_prefer_server_ciphers": True,
}

# ── Session management ────────────────────────────────────────────────────────

def create_session_token(user_id: str, claim_id: str) -> dict:
    """Create a signed session token for claim workflow."""
    payload = f"{user_id}:{claim_id}".encode()
    signature = compute_hmac(payload)
    token_hash = hashlib.sha256(payload).hexdigest()
    return {
        "token": token_hash,
        "sig": signature,
        "algo": "HMAC-SHA256",
    }
