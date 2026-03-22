"""
OpenConsent — ConsentStore

In-memory store for the reference implementation.
Production deployments should swap this for PostgreSQL or DynamoDB.
The interface is intentionally simple — one class, clean methods.

The audit log is append-only by design. There is no delete method
on audit entries. If you need one for compliance (e.g. GDPR right
to erasure), that's a separate archival operation that itself gets
logged as an audit event.
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, List
from hashlib import sha256
import json


class ConsentStore:
    """
    Reference in-memory store. Thread-safe for single-process use.
    Replace with a persistent backend for production.
    """

    def __init__(self):
        self._identities: Dict[str, dict] = {}      # did -> identity record
        self._consents: Dict[str, dict] = {}         # consent_id -> consent grant
        self._audit_logs: Dict[str, list] = {}       # patient_did -> [entries]
        self._audit_heads: Dict[str, str] = {}       # patient_did -> head chain hash

    GENESIS_HASH = "0" * 64

    # ── Identity ──────────────────────────────────────────────────────────────

    def register_identity(self, did: str, public_key_hex: str, did_document: dict) -> dict:
        record = {
            "did": did,
            "public_key_hex": public_key_hex,
            "did_document": did_document,
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }
        self._identities[did] = record
        self._audit_logs[did] = []
        self._audit_heads[did] = self.GENESIS_HASH
        self._append_audit(did, "IDENTITY_CREATED", f"DID registered: {did}")
        return record

    def get_identity(self, did: str) -> Optional[dict]:
        return self._identities.get(did)

    # ── Consent ───────────────────────────────────────────────────────────────

    def store_consent(self, grant: dict) -> dict:
        self._consents[grant["id"]] = grant
        self._append_audit(
            grant["patient_did"],
            "CONSENT_GRANTED",
            f"Consent issued to {grant['provider_name']}",
            actor_did=grant["provider_did"],
            actor_name=grant["provider_name"],
            consent_id=grant["id"],
            scopes=grant["scopes"],
        )
        return grant

    def get_consent(self, consent_id: str) -> Optional[dict]:
        return self._consents.get(consent_id)

    def revoke_consent(self, consent_id: str, revoked_at: str, reason: Optional[str]) -> Optional[dict]:
        grant = self._consents.get(consent_id)
        if not grant:
            return None
        grant["status"] = "revoked"
        grant["revoked_at"] = revoked_at
        grant["revocation_reason"] = reason
        self._append_audit(
            grant["patient_did"],
            "CONSENT_REVOKED",
            f"Consent revoked. Reason: {reason or 'not specified'}",
            consent_id=consent_id,
        )
        return grant

    def log_access(self, patient_did: str, consent_id: str, provider_did: str,
                   provider_name: str, scope: str, reason: Optional[str]):
        self._append_audit(
            patient_did,
            "CONSENT_ACCESSED",
            f"{scope} accessed by {provider_name}. Reason: {reason or 'not provided'}",
            actor_did=provider_did,
            actor_name=provider_name,
            consent_id=consent_id,
            scopes=[scope],
        )

    def log_denied(self, patient_did: str, consent_id: str, provider_did: str, denial_reason: str):
        self._append_audit(
            patient_did,
            "ACCESS_DENIED",
            f"Access denied: {denial_reason}",
            actor_did=provider_did,
            consent_id=consent_id,
        )

    # ── Audit ─────────────────────────────────────────────────────────────────

    def get_audit_log(self, patient_did: str) -> Optional[dict]:
        if patient_did not in self._audit_logs:
            return None
        entries = self._audit_logs[patient_did]
        return {
            "log_id": f"log-{patient_did[:16]}",
            "patient_did": patient_did,
            "created_at": entries[0]["timestamp"] if entries else datetime.now(timezone.utc).isoformat(),
            "entries": entries,
            "head_hash": self._audit_heads.get(patient_did, self.GENESIS_HASH),
            "entry_count": len(entries),
        }

    def verify_audit_chain(self, patient_did: str) -> dict:
        entries = self._audit_logs.get(patient_did, [])
        prev = self.GENESIS_HASH
        for i, entry in enumerate(entries):
            content = {k: v for k, v in entry.items()
                      if k not in ("previous_hash", "entry_hash", "chain_hash")}
            expected_entry_hash = sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
            if expected_entry_hash != entry["entry_hash"]:
                return {"valid": False, "tampered_at_index": i, "detail": "content_tampered"}
            if entry["previous_hash"] != prev:
                return {"valid": False, "tampered_at_index": i, "detail": "chain_link_broken"}
            expected_chain = sha256(json.dumps({
                "entry_hash": entry["entry_hash"],
                "previous_hash": prev
            }, sort_keys=True).encode()).hexdigest()
            if expected_chain != entry["chain_hash"]:
                return {"valid": False, "tampered_at_index": i, "detail": "chain_hash_invalid"}
            prev = entry["chain_hash"]
        return {"valid": True, "entry_count": len(entries), "head_hash": prev}

    # ── Internal ──────────────────────────────────────────────────────────────

    def _append_audit(self, patient_did: str, event_type: str, detail: str,
                      actor_did: Optional[str] = None, actor_name: Optional[str] = None,
                      consent_id: Optional[str] = None, scopes: Optional[List[str]] = None):
        if patient_did not in self._audit_logs:
            self._audit_logs[patient_did] = []
            self._audit_heads[patient_did] = self.GENESIS_HASH

        entry_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        seq = len(self._audit_logs[patient_did])
        prev_hash = self._audit_heads[patient_did]

        content = {
            "id": entry_id, "seq": seq, "event_type": event_type,
            "patient_did": patient_did, "actor_did": actor_did,
            "actor_name": actor_name, "consent_id": consent_id,
            "scopes_accessed": scopes, "detail": detail, "timestamp": timestamp,
        }
        entry_hash = sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
        chain_hash = sha256(json.dumps(
            {"entry_hash": entry_hash, "previous_hash": prev_hash}, sort_keys=True
        ).encode()).hexdigest()

        entry = {**content, "previous_hash": prev_hash,
                 "entry_hash": entry_hash, "chain_hash": chain_hash}
        self._audit_logs[patient_did].append(entry)
        self._audit_heads[patient_did] = chain_hash
