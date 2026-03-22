"""OpenConsent — Audit Routes"""

from fastapi import APIRouter, HTTPException, Request
from src.models import AuditLogResponse, AuditVerifyResponse, AuditEntryResponse

router = APIRouter()


@router.get("/{patient_did}", response_model=AuditLogResponse)
async def get_audit_log(request: Request, patient_did: str):
    """
    Retrieve the full audit log for a patient.

    This is the patient's complete consent history — every grant,
    access event, revocation, and denial. Can be exported as FHIR
    AuditEvent resources for ONC compliance reporting.
    """
    store = request.app.state.store
    log = store.get_audit_log(patient_did)
    if not log:
        raise HTTPException(status_code=404, detail=f"No audit log found for DID: {patient_did}")

    entries = [
        AuditEntryResponse(
            id=e["id"],
            sequence_number=e["seq"],
            event_type=e["event_type"],
            patient_did=e["patient_did"],
            actor_did=e.get("actor_did"),
            actor_name=e.get("actor_name"),
            consent_id=e.get("consent_id"),
            scopes_accessed=e.get("scopes_accessed"),
            detail=e["detail"],
            timestamp=e["timestamp"],
            entry_hash=e["entry_hash"],
            previous_hash=e["previous_hash"],
            chain_hash=e["chain_hash"],
        )
        for e in log["entries"]
    ]

    return AuditLogResponse(
        log_id=log["log_id"],
        patient_did=log["patient_did"],
        created_at=log["created_at"],
        entries=entries,
        head_hash=log["head_hash"],
        entry_count=log["entry_count"],
    )


@router.post("/verify/{patient_did}", response_model=AuditVerifyResponse)
async def verify_audit_log(request: Request, patient_did: str):
    """
    Verify the integrity of a patient's audit log.

    Recomputes every hash in the chain from genesis. Any modification
    to any entry — including deletion or reordering — will be detected.
    This endpoint is what a regulator, attorney, or patient calls to
    produce cryptographic proof that the log is complete and unmodified.
    """
    store = request.app.state.store

    if not store.get_identity(patient_did):
        raise HTTPException(status_code=404, detail=f"Patient DID not found: {patient_did}")

    result = store.verify_audit_chain(patient_did)

    return AuditVerifyResponse(
        patient_did=patient_did,
        valid=result["valid"],
        entry_count=result.get("entry_count", 0),
        head_hash=result.get("head_hash", ""),
        tampered_at_index=result.get("tampered_at_index"),
        detail=result.get("detail"),
    )
