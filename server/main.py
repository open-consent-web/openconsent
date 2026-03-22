"""
OpenConsent Protocol — Consent API Server

A vendor-agnostic middleware layer that sits between any EHR and any
downstream application. Developers call this API to request, verify,
and audit patient consent. The patient's DID private key remains on
their device; the server only ever sees public keys and signed artifacts.

Architecture
------------
POST /identity/register      Register a patient DID and public key
POST /consent/issue          Issue a signed consent grant
POST /consent/verify         Verify a consent grant before data access
POST /consent/revoke         Revoke a consent grant (patient-signed)
GET  /consent/{id}           Retrieve a consent grant by ID
GET  /audit/{patient_did}    Retrieve the full audit log for a patient
POST /audit/verify/{patient_did}  Verify audit log chain integrity

Every data access event is logged to the tamper-evident audit chain.
Access tokens are scoped, time-bounded, and tied to a specific consent ID.
"""

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import uvicorn

from src.routes import identity, consent, audit
from src.middleware.logging import AuditMiddleware
from src.services.store import ConsentStore


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and tear down application resources."""
    app.state.store = ConsentStore()
    yield
    # Cleanup on shutdown


app = FastAPI(
    title="OpenConsent Protocol API",
    description=(
        "Cryptographic trust layer for FHIR consent enforcement. "
        "Patient-controlled DID identity, signed FHIR R4 Consent resources, "
        "cryptographic revocation, and tamper-evident audit logs."
    ),
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(AuditMiddleware)

app.include_router(identity.router, prefix="/identity", tags=["Identity"])
app.include_router(consent.router, prefix="/consent", tags=["Consent"])
app.include_router(audit.router, prefix="/audit", tags=["Audit"])


@app.get("/", tags=["Health"])
async def root():
    return {
        "protocol": "OpenConsent",
        "version": "0.1.0",
        "spec": "https://github.com/open-consent-web/openconsent",
        "status": "operational",
    }


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
