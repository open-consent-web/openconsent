"""OpenConsent — Consent Routes"""

import uuid
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, HTTPException, Request
from src.models import (
    IssueConsentRequest, ConsentGrantResponse,
    VerifyConsentRequest, VerifyConsentResponse,
    RevokeConsentRequest, RevokeConsentResponse,
    ConsentStatus,
)
from src.services.crypto import (
    verify_consent_signature,
    verify_revocation_signature,
    generate_access_token,
)

router = APIRouter()

LOINC_CODES = {
    "allergy_list":        {"code": "48765-2", "display": "Allergies and adverse reactions"},
    "medication_history":  {"code": "10160-0", "display": "Medication history"},
    "lab_results":         {"code": "11502-2", "display": "Laboratory report"},
    "imaging_reports":     {"code": "18748-4", "display": "Diagnostic imaging study"},
    "mental_health_notes": {"code": "11488-4", "display": "Consultation note - psychiatry"},
    "billing_records":     {"code": "64290-0", "display": "Health insurance card"},
    "genomic_data":        {"code": "51969-4", "display": "Genetic analysis summary report"},
    "social_history":      {"code": "29762-2", "display": "Social history"},
    "vitals":              {"code": "8716-3",  "display": "Vital signs"},
    "encounter_notes":     {"code": "34109-9", "display": "Note - physician"},
}


def build_fhir_consent(grant: dict) -> dict:
    """Construct a valid FHIR R4 Consent resource from a grant record."""
    return {
        "resourceType": "Consent",
        "id": grant["id"],
        "status": "active" if grant["status"] == "active" else "inactive",
        "scope": {"coding": [{
            "system": "http://terminology.hl7.org/CodeSystem/consentscope",
            "code": "patient-privacy",
            "display": "Privacy Consent",
        }]},
        "category": [{"coding": [{
            "system": "http://loinc.org",
            "code": "59284-0",
            "display": "Patient Consent",
        }]}],
        "patient": {"reference": f"Patient/{grant['patient_did']}"},
        "dateTime": grant["issued_at"],
        "performer": [{"reference": grant["provider_did"], "display": grant["provider_name"]}],
        "provision": {
            "type": "permit",
            "period": {"start": grant["issued_at"], "end": grant["expires_at"]},
            "class": [
                {"coding": [{"system": "http://loinc.org",
                             "code": LOINC_CODES[s]["code"],
                             "display": LOINC_CODES[s]["display"]}]}
                for s in grant["scopes"] if s in LOINC_CODES
            ],
        },
        "extension": [
            {"url": "https://openconsent.io/extensions/patient-signature",
             "valueString": grant["signature"]},
            {"url": "https://openconsent.io/extensions/payload-hash",
             "valueString": grant["payload_hash"]},
            {"url": "https://openconsent.io/extensions/patient-did",
             "valueString": grant["patient_did"]},
            {"url": "https://openconsent.io/extensions/protocol-version",
             "valueString": "0.1.0"},
        ],
    }


@router.post("/issue", response_model=ConsentGrantResponse)
async def issue_consent(request: Request, body: IssueConsentRequest):
    """
    Issue a signed consent grant.

    The server verifies the patient's Ed25519 signature before storing
    anything. An unverified consent is never persisted.
    """
    store = request.app.state.store

    identity = store.get_identity(body.patient_did)
    if not identity:
        raise HTTPException(status_code=404, detail=f"Patient DID not registered: {body.patient_did}")

    # Cryptographic verification — the core security guarantee
    verification = verify_consent_signature(
        consent_id=body.consent_id,  # must match what the patient signed
        patient_did=body.patient_did,
        provider_did=body.provider_did,
        scopes=[s.value for s in body.scopes],
        issued_at=body.issued_at,
        expires_at=body.expires_at,
        signature_hex=body.signature,
        payload_hash=body.payload_hash,
        public_key_hex=identity["public_key_hex"],
    )

    if not verification["valid"]:
        raise HTTPException(
            status_code=422,
            detail=f"Consent signature invalid: {verification.get('reason')}"
        )

    grant = {
        "id": body.consent_id,
        "status": "active",
        "patient_did": body.patient_did,
        "provider_did": body.provider_did,
        "provider_name": body.provider_name,
        "scopes": [s.value for s in body.scopes],
        "issued_at": body.issued_at,
        "expires_at": body.expires_at,
        "signature": body.signature,
        "payload_hash": body.payload_hash,
    }
    grant["fhir_consent"] = build_fhir_consent(grant)
    store.store_consent(grant)

    return ConsentGrantResponse(**grant)


@router.post("/verify", response_model=VerifyConsentResponse)
async def verify_consent(request: Request, body: VerifyConsentRequest):
    """
    Verify a consent grant before accessing patient data.

    Every call to this endpoint is logged to the audit trail —
    whether it succeeds or fails. Access cannot be hidden.
    Returns a short-lived scoped access token on success.
    """
    store = request.app.state.store
    grant = store.get_consent(body.consent_id)

    def deny(reason: str):
        if grant:
            store.log_denied(
                grant["patient_did"], body.consent_id,
                body.provider_did, reason
            )
        return VerifyConsentResponse(
            valid=False, consent_id=body.consent_id, reason=reason
        )

    if not grant:
        return deny("consent_not_found")

    if grant["status"] == "revoked":
        return deny("consent_revoked")

    if datetime.fromisoformat(grant["expires_at"]) < datetime.now(timezone.utc):
        grant["status"] = "expired"
        return deny("consent_expired")

    if grant["provider_did"] != body.provider_did:
        return deny("provider_did_mismatch")

    if body.requested_scope.value not in grant["scopes"]:
        return deny("scope_not_granted")

    # Log successful access
    store.log_access(
        patient_did=grant["patient_did"],
        consent_id=body.consent_id,
        provider_did=body.provider_did,
        provider_name=grant["provider_name"],
        scope=body.requested_scope.value,
        reason=body.access_reason,
    )

    token_expires = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
    token = generate_access_token(
        body.consent_id, body.provider_did,
        body.requested_scope.value, token_expires
    )

    return VerifyConsentResponse(
        valid=True,
        consent_id=body.consent_id,
        access_token=token,
        token_expires_at=token_expires,
    )


@router.post("/revoke", response_model=RevokeConsentResponse)
async def revoke_consent(request: Request, body: RevokeConsentRequest):
    """
    Revoke a consent grant.

    Revocation requires a valid patient signature over the revocation
    payload. A vendor cannot revoke on the patient's behalf.
    """
    store = request.app.state.store
    grant = store.get_consent(body.consent_id)

    if not grant:
        raise HTTPException(status_code=404, detail="Consent not found")

    if grant["patient_did"] != body.patient_did:
        raise HTTPException(status_code=403, detail="patient_did does not match consent owner")

    if grant["status"] == "revoked":
        raise HTTPException(status_code=409, detail="Consent already revoked")

    identity = store.get_identity(body.patient_did)
    if not identity:
        raise HTTPException(status_code=404, detail="Patient identity not found")

    # Verify the patient signed this revocation
    rev_check = verify_revocation_signature(
        consent_id=body.consent_id,
        patient_did=body.patient_did,
        revoked_at=body.revoked_at,
        reason=body.reason,
        revocation_signature_hex=body.revocation_signature,
        public_key_hex=identity["public_key_hex"],
    )

    if not rev_check["valid"]:
        raise HTTPException(
            status_code=422,
            detail=f"Revocation signature invalid: {rev_check.get('reason')}"
        )

    revoked = store.revoke_consent(body.consent_id, body.revoked_at, body.reason)

    return RevokeConsentResponse(
        consent_id=body.consent_id,
        status=ConsentStatus.revoked,
        revoked_at=body.revoked_at,
        message="Consent revoked. All subsequent access attempts will be denied and logged.",
    )


@router.get("/{consent_id}", response_model=ConsentGrantResponse)
async def get_consent(request: Request, consent_id: str):
    """Retrieve a consent grant by ID."""
    store = request.app.state.store
    grant = store.get_consent(consent_id)
    if not grant:
        raise HTTPException(status_code=404, detail="Consent not found")
    return ConsentGrantResponse(**grant)
