"""
OpenConsent Server — Integration Test

Tests the full HTTP API lifecycle:
  1. Register patient and provider identities
  2. Issue a signed consent grant
  3. Verify consent (success)
  4. Verify consent for wrong scope (denied)
  5. Revoke consent
  6. Verify consent post-revocation (denied)
  7. Retrieve audit log
  8. Verify audit chain integrity

Uses real Ed25519 cryptography via PyNaCl — same primitives as the SDK.
"""

import pytest
import json
import hashlib
from datetime import datetime, timezone, timedelta
from httpx import AsyncClient, ASGITransport
import nacl.signing
import nacl.encoding

import sys
sys.path.insert(0, ".")
from main import app


def make_identity():
    """Generate a real Ed25519 keypair."""
    signing_key = nacl.signing.SigningKey.generate()
    verify_key = signing_key.verify_key
    priv_bytes = bytes(signing_key)
    pub_bytes = bytes(verify_key)

    # Build DID from public key (simplified base58 for test)
    import base64
    did_suffix = base64.urlsafe_b64encode(pub_bytes).decode().rstrip("=")
    did = f"did:health:{did_suffix[:32]}"
    pub_hex = pub_bytes.hex()

    return {
        "did": did,
        "pub_hex": pub_hex,
        "signing_key": signing_key,
        "did_document": {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": f"{did}#key-1",
                "type": "Ed25519VerificationKey2020",
                "controller": did,
                "publicKeyMultibase": f"z{pub_hex}",
            }],
            "authentication": [f"{did}#key-1"],
        }
    }


def sign_consent_payload(signing_key, consent_id, patient_did, provider_did, scopes, issued_at, expires_at):
    """Sign a consent payload — matches SDK canonical serialization exactly."""
    canonical = json.dumps({
        "id": consent_id,
        "patientDID": patient_did,
        "providerDID": provider_did,
        "scopes": sorted(scopes),
        "issuedAt": issued_at,
        "expiresAt": expires_at,
    }, separators=(",", ":"))
    payload_bytes = canonical.encode("utf-8")
    signed = signing_key.sign(payload_bytes)
    sig_hex = signed.signature.hex()
    hash_hex = hashlib.sha256(payload_bytes).hexdigest()
    return sig_hex, hash_hex


def sign_revocation_payload(signing_key, consent_id, patient_did, revoked_at, reason=None):
    """Sign a revocation payload — matches SDK canonical serialization."""
    canonical = json.dumps({
        "consentId": consent_id,
        "patientDID": patient_did,
        "revokedAt": revoked_at,
        "reason": reason or "patient_initiated",
    }, separators=(",", ":"))
    signed = signing_key.sign(canonical.encode("utf-8"))
    return signed.signature.hex()


@pytest.mark.asyncio
async def test_full_consent_lifecycle():
    patient = make_identity()
    provider = make_identity()

    from src.services.store import ConsentStore
    app.state.store = ConsentStore()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:

        print("\n╔══════════════════════════════════════════════════════════╗")
        print("║     OpenConsent API — Integration Test                   ║")
        print("╚══════════════════════════════════════════════════════════╝\n")

        # ── 1. Health check ────────────────────────────────────────────
        r = await client.get("/health")
        assert r.status_code == 200
        print("  ✓  Health check")

        # ── 2. Register patient ────────────────────────────────────────
        r = await client.post("/identity/register", json={
            "did": patient["did"],
            "public_key_hex": patient["pub_hex"],
            "did_document": patient["did_document"],
        })
        assert r.status_code == 200, r.text
        print(f"  ✓  Patient registered: {patient['did'][:36]}...")

        # ── 3. Duplicate registration rejected ────────────────────────
        r = await client.post("/identity/register", json={
            "did": patient["did"],
            "public_key_hex": patient["pub_hex"],
            "did_document": patient["did_document"],
        })
        assert r.status_code == 409
        print("  ✓  Duplicate registration rejected (409)")

        # ── 4. Register provider ───────────────────────────────────────
        r = await client.post("/identity/register", json={
            "did": provider["did"],
            "public_key_hex": provider["pub_hex"],
            "did_document": provider["did_document"],
        })
        assert r.status_code == 200
        print(f"  ✓  Provider registered: {provider['did'][:36]}...")

        # ── 5. Issue consent ───────────────────────────────────────────
        import uuid
        consent_id = str(uuid.uuid4())
        issued_at = datetime.now(timezone.utc).isoformat()
        expires_at = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
        scopes = ["lab_results", "imaging_reports"]

        sig, phash = sign_consent_payload(
            patient["signing_key"], consent_id,
            patient["did"], provider["did"],
            scopes, issued_at, expires_at
        )

        r = await client.post("/consent/issue", json={
            "consent_id": consent_id,
            "patient_did": patient["did"],
            "provider_did": provider["did"],
            "provider_name": "Holy Name Medical Center",
            "scopes": scopes,
            "duration_days": 90,
            "signature": sig,
            "payload_hash": phash,
            "issued_at": issued_at,
            "expires_at": expires_at,
        })
        assert r.status_code == 200, r.text
        grant = r.json()
        stored_consent_id = grant["id"]
        assert grant["status"] == "active"
        assert "fhir_consent" in grant
        assert grant["fhir_consent"]["resourceType"] == "Consent"
        print(f"  ✓  Consent issued: {stored_consent_id[:16]}... (FHIR R4 resource valid)")

        # ── 6. Invalid signature rejected ─────────────────────────────
        r = await client.post("/consent/issue", json={
            "patient_did": patient["did"],
            "provider_did": provider["did"],
            "provider_name": "Attacker",
            "scopes": ["billing_records"],
            "duration_days": 365,
            "signature": "ff" * 32,   # garbage signature
            "payload_hash": phash,
            "issued_at": issued_at,
            "expires_at": expires_at,
        })
        assert r.status_code == 422
        print("  ✓  Invalid signature rejected (422)")

        # ── 7. Verify consent — valid scope ───────────────────────────
        r = await client.post("/consent/verify", json={
            "consent_id": stored_consent_id,
            "provider_did": provider["did"],
            "requested_scope": "lab_results",
            "access_reason": "Reviewing pre-op bloodwork",
        })
        assert r.status_code == 200
        vr = r.json()
        assert vr["valid"] is True
        assert vr["access_token"] is not None
        print(f"  ✓  Consent verified, access token issued: {vr['access_token'][:16]}...")

        # ── 8. Scope not granted ───────────────────────────────────────
        r = await client.post("/consent/verify", json={
            "consent_id": stored_consent_id,
            "provider_did": provider["did"],
            "requested_scope": "mental_health_notes",
        })
        assert r.status_code == 200
        vr = r.json()
        assert vr["valid"] is False
        assert vr["reason"] == "scope_not_granted"
        print("  ✓  Out-of-scope access denied: scope_not_granted")

        # ── 9. Wrong provider rejected ─────────────────────────────────
        r = await client.post("/consent/verify", json={
            "consent_id": stored_consent_id,
            "provider_did": "did:health:attacker",
            "requested_scope": "lab_results",
        })
        vr = r.json()
        assert vr["valid"] is False
        assert vr["reason"] == "provider_did_mismatch"
        print("  ✓  Wrong provider rejected: provider_did_mismatch")

        # ── 10. Revoke consent ─────────────────────────────────────────
        revoked_at = datetime.now(timezone.utc).isoformat()
        rev_sig = sign_revocation_payload(
            patient["signing_key"], stored_consent_id,
            patient["did"], revoked_at
        )
        r = await client.post("/consent/revoke", json={
            "consent_id": stored_consent_id,
            "patient_did": patient["did"],
            "revocation_signature": rev_sig,
            "revoked_at": revoked_at,
            "reason": "patient_initiated",
        })
        assert r.status_code == 200
        rr = r.json()
        assert rr["status"] == "revoked"
        print(f"  ✓  Consent revoked at {revoked_at[:19]}")

        # ── 11. Post-revocation access denied ─────────────────────────
        r = await client.post("/consent/verify", json={
            "consent_id": stored_consent_id,
            "provider_did": provider["did"],
            "requested_scope": "lab_results",
        })
        vr = r.json()
        assert vr["valid"] is False
        assert vr["reason"] == "consent_revoked"
        print("  ✓  Post-revocation access denied: consent_revoked")

        # ── 12. Audit log ──────────────────────────────────────────────
        r = await client.get(f"/audit/{patient['did']}")
        assert r.status_code == 200
        log = r.json()
        assert log["entry_count"] >= 5
        event_types = [e["event_type"] for e in log["entries"]]
        assert "IDENTITY_CREATED" in event_types
        assert "CONSENT_GRANTED" in event_types
        assert "CONSENT_ACCESSED" in event_types
        assert "ACCESS_DENIED" in event_types
        assert "CONSENT_REVOKED" in event_types
        print(f"  ✓  Audit log: {log['entry_count']} events, all types present")

        # ── 13. Audit chain integrity ──────────────────────────────────
        r = await client.post(f"/audit/verify/{patient['did']}")
        assert r.status_code == 200
        iv = r.json()
        assert iv["valid"] is True
        print(f"  ✓  Audit chain verified: {iv['entry_count']} entries, head {iv['head_hash'][:16]}...")

        print("\n╔══════════════════════════════════════════════════════════╗")
        print("║  ALL TESTS PASSED — API server operational               ║")
        print("╚══════════════════════════════════════════════════════════╝\n")


if __name__ == "__main__":
    import asyncio
    asyncio.run(test_full_consent_lifecycle())
