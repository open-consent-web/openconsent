"""
OpenConsent API — Data Models

All request and response schemas. Using Pydantic v2 for validation.
FHIR R4 Consent resources are embedded in ConsentGrantResponse as
a structured dict — valid FHIR that any FHIR server can ingest.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime


# ── Enums ─────────────────────────────────────────────────────────────────────

class ConsentScope(str, Enum):
    allergy_list        = "allergy_list"
    medication_history  = "medication_history"
    lab_results         = "lab_results"
    imaging_reports     = "imaging_reports"
    mental_health_notes = "mental_health_notes"
    billing_records     = "billing_records"
    genomic_data        = "genomic_data"
    social_history      = "social_history"
    vitals              = "vitals"
    encounter_notes     = "encounter_notes"


class ConsentStatus(str, Enum):
    active  = "active"
    revoked = "revoked"
    expired = "expired"


class AuditEventType(str, Enum):
    identity_created  = "IDENTITY_CREATED"
    consent_granted   = "CONSENT_GRANTED"
    consent_accessed  = "CONSENT_ACCESSED"
    consent_revoked   = "CONSENT_REVOKED"
    consent_expired   = "CONSENT_EXPIRED"
    access_denied     = "ACCESS_DENIED"


# ── Identity ──────────────────────────────────────────────────────────────────

class RegisterIdentityRequest(BaseModel):
    """
    Register a patient DID and public key with the consent server.
    The private key NEVER leaves the patient's device — only the
    public key and DID Document are sent here.
    """
    did: str = Field(
        ...,
        description="W3C Decentralized Identifier, e.g. did:health:86tgCygCY...",
        example="did:health:86tgCygCYCJn2chupLs6Bpo1Au5xN3K7mRdPfq"
    )
    public_key_hex: str = Field(
        ...,
        description="Ed25519 public key, hex-encoded (64 characters)",
        example="a3f9b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1"
    )
    did_document: Dict[str, Any] = Field(
        ...,
        description="W3C DID Document containing verification methods"
    )


class RegisterIdentityResponse(BaseModel):
    did: str
    registered_at: str
    message: str


# ── Consent ───────────────────────────────────────────────────────────────────

class IssueConsentRequest(BaseModel):
    """
    Issue a signed consent grant. The signature must be produced by the
    patient's private key over the canonical payload. The server verifies
    the signature before storing the grant — it will never store an
    unsigned or invalidly-signed consent.
    """
    consent_id: str = Field(..., description="UUID the patient included in the signed payload")
    patient_did: str = Field(..., description="Patient's DID")
    provider_did: str = Field(..., description="Provider's DID")
    provider_name: str = Field(..., description="Human-readable provider name")
    scopes: List[ConsentScope] = Field(
        ...,
        description="Data categories this consent covers",
        example=["lab_results", "imaging_reports"]
    )
    duration_days: int = Field(
        ...,
        ge=1,
        le=3650,
        description="How many days until this consent expires",
        example=90
    )
    signature: str = Field(
        ...,
        description="Patient's Ed25519 signature over the canonical consent payload, hex-encoded"
    )
    payload_hash: str = Field(
        ...,
        description="SHA-256 hash of the signed payload, hex-encoded"
    )
    issued_at: str = Field(
        ...,
        description="ISO 8601 timestamp of when the patient signed"
    )
    expires_at: str = Field(
        ...,
        description="ISO 8601 expiry timestamp"
    )


class ConsentGrantResponse(BaseModel):
    id: str
    status: ConsentStatus
    patient_did: str
    provider_did: str
    provider_name: str
    scopes: List[str]
    issued_at: str
    expires_at: str
    signature: str
    payload_hash: str
    fhir_consent: Dict[str, Any] = Field(
        ...,
        description="Valid FHIR R4 Consent resource"
    )


class VerifyConsentRequest(BaseModel):
    """
    Verify a consent grant before accessing patient data.
    Returns a scoped, time-bounded access token on success.
    Every call to this endpoint is logged — access cannot be hidden.
    """
    consent_id: str
    provider_did: str
    requested_scope: ConsentScope
    access_reason: Optional[str] = Field(
        None,
        description="Clinical reason for access — logged in audit trail"
    )


class VerifyConsentResponse(BaseModel):
    valid: bool
    consent_id: str
    access_token: Optional[str] = Field(
        None,
        description="Short-lived scoped token if consent is valid"
    )
    token_expires_at: Optional[str] = None
    reason: Optional[str] = Field(
        None,
        description="If invalid, why — consent_revoked, consent_expired, invalid_signature, scope_not_granted"
    )


class RevokeConsentRequest(BaseModel):
    """
    Revoke a consent grant. Revocation is a cryptographic event —
    the patient's signature over the revocation payload proves
    they initiated it, not any vendor or intermediary.
    """
    consent_id: str
    patient_did: str
    revocation_signature: str = Field(
        ...,
        description="Patient's Ed25519 signature over the revocation payload"
    )
    revoked_at: str = Field(
        ...,
        description="ISO 8601 timestamp of revocation"
    )
    reason: Optional[str] = Field(
        None,
        description="Reason for revocation — logged but not required"
    )


class RevokeConsentResponse(BaseModel):
    consent_id: str
    status: ConsentStatus
    revoked_at: str
    message: str


# ── Audit ─────────────────────────────────────────────────────────────────────

class AuditEntryResponse(BaseModel):
    id: str
    sequence_number: int
    event_type: str
    patient_did: str
    actor_did: Optional[str]
    actor_name: Optional[str]
    consent_id: Optional[str]
    scopes_accessed: Optional[List[str]]
    detail: str
    timestamp: str
    entry_hash: str
    previous_hash: str
    chain_hash: str


class AuditLogResponse(BaseModel):
    log_id: str
    patient_did: str
    created_at: str
    entries: List[AuditEntryResponse]
    head_hash: str
    entry_count: int


class AuditVerifyResponse(BaseModel):
    patient_did: str
    valid: bool
    entry_count: int
    head_hash: str
    tampered_at_index: Optional[int] = None
    detail: Optional[str] = None
