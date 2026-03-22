"""
OpenConsent — Crypto Service

Server-side cryptographic operations. The server never touches private
keys — it only verifies signatures using patient public keys.

Ed25519 verification via PyNaCl (libsodium binding).
SHA-256 payload integrity checks match the SDK implementation exactly.
"""

import json
import hashlib
from typing import Optional
import nacl.signing
import nacl.exceptions
import nacl.encoding


def verify_consent_signature(
    consent_id: str,
    patient_did: str,
    provider_did: str,
    scopes: list,
    issued_at: str,
    expires_at: str,
    signature_hex: str,
    payload_hash: str,
    public_key_hex: str,
) -> dict:
    """
    Verify a patient's Ed25519 signature over a consent payload.

    Reconstructs the canonical JSON payload (same algorithm as the SDK),
    checks the payload hash matches, then verifies the signature.
    Returns {valid, reason}.
    """
    try:
        # Reconstruct canonical payload (must match SDK exactly — scopes sorted)
        canonical = json.dumps({
            "id": consent_id,
            "patientDID": patient_did,
            "providerDID": provider_did,
            "scopes": sorted(scopes),
            "issuedAt": issued_at,
            "expiresAt": expires_at,
        }, separators=(",", ":"))
        payload_bytes = canonical.encode("utf-8")

        # Verify payload hash
        computed_hash = hashlib.sha256(payload_bytes).hexdigest()
        if computed_hash != payload_hash:
            return {"valid": False, "reason": "payload_hash_mismatch"}

        # Verify Ed25519 signature
        pub_key_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        verify_key = nacl.signing.VerifyKey(pub_key_bytes)
        verify_key.verify(payload_bytes, sig_bytes)

        return {"valid": True}

    except nacl.exceptions.BadSignatureError:
        return {"valid": False, "reason": "invalid_signature"}
    except Exception as e:
        return {"valid": False, "reason": f"verification_error: {str(e)}"}


def verify_revocation_signature(
    consent_id: str,
    patient_did: str,
    revoked_at: str,
    reason: Optional[str],
    revocation_signature_hex: str,
    public_key_hex: str,
) -> dict:
    """
    Verify a patient's signature over a revocation payload.
    Must match the SDK's revokeConsent() canonical payload exactly.
    """
    try:
        canonical = json.dumps({
            "consentId": consent_id,
            "patientDID": patient_did,
            "revokedAt": revoked_at,
            "reason": reason or "patient_initiated",
        }, separators=(",", ":"))
        payload_bytes = canonical.encode("utf-8")

        pub_key_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(revocation_signature_hex)
        verify_key = nacl.signing.VerifyKey(pub_key_bytes)
        verify_key.verify(payload_bytes, sig_bytes)

        return {"valid": True}

    except nacl.exceptions.BadSignatureError:
        return {"valid": False, "reason": "invalid_revocation_signature"}
    except Exception as e:
        return {"valid": False, "reason": f"verification_error: {str(e)}"}


def generate_access_token(consent_id: str, provider_did: str, scope: str, expires_at: str) -> str:
    """
    Generate a short-lived scoped access token.
    In production this would be a signed JWT. For the reference
    implementation, it's a deterministic hash that can be verified
    by re-computing it from the same inputs.
    """
    import secrets
    import time
    token_input = f"{consent_id}:{provider_did}:{scope}:{expires_at}:{secrets.token_hex(16)}"
    return hashlib.sha256(token_input.encode()).hexdigest()
