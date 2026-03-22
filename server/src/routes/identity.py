"""OpenConsent — Identity Routes"""

from fastapi import APIRouter, HTTPException, Request
from src.models import RegisterIdentityRequest, RegisterIdentityResponse

router = APIRouter()


@router.post("/register", response_model=RegisterIdentityResponse)
async def register_identity(request: Request, body: RegisterIdentityRequest):
    """
    Register a patient DID and public key.

    The private key never leaves the patient's device. Only the DID,
    public key, and DID Document are stored here. This endpoint is
    the entry point for any patient onboarding flow.
    """
    store = request.app.state.store

    if store.get_identity(body.did):
        raise HTTPException(status_code=409, detail=f"DID already registered: {body.did}")

    if len(body.public_key_hex) != 64:
        raise HTTPException(
            status_code=422,
            detail="public_key_hex must be 64 hex characters (32-byte Ed25519 public key)"
        )

    record = store.register_identity(
        did=body.did,
        public_key_hex=body.public_key_hex,
        did_document=body.did_document,
    )

    return RegisterIdentityResponse(
        did=record["did"],
        registered_at=record["registered_at"],
        message="Identity registered. Audit log initialised.",
    )


@router.get("/{did}")
async def get_identity(request: Request, did: str):
    """Retrieve a registered patient identity by DID."""
    store = request.app.state.store
    record = store.get_identity(did)
    if not record:
        raise HTTPException(status_code=404, detail=f"DID not found: {did}")
    # Return public info only — never the stored public key in raw form
    return {
        "did": record["did"],
        "registered_at": record["registered_at"],
        "did_document": record["did_document"],
    }
