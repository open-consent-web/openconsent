# OpenConsent Protocol

A cryptographic trust layer for FHIR-based health data consent.

[![Protocol](https://img.shields.io/badge/protocol-v0.1.0-00d4aa)](https://github.com/jayambat/openconsent)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![FHIR R4](https://img.shields.io/badge/FHIR-R4-orange)](https://hl7.org/fhir/R4/)
[![W3C DID](https://img.shields.io/badge/W3C-DID-blueviolet)](https://www.w3.org/TR/did-core/)

---

## Background

FHIR standardized health data interoperability. IHE's Privacy Consent on FHIR (PCF) defined a consent authorization architecture on top of it. Both are necessary. Neither specifies a trust model.

When a patient revokes consent in a current EHR system, a database record changes. Whether that change propagates — and whether it was honored before revocation — depends entirely on the implementing vendor. The patient has no cryptographic proof of what was shared, when, or with whom. Consent revocation is a request, not a guarantee.

This is not a HIPAA violation. It is a structural gap: PCF defines *where* consent decisions are enforced, not *who* cryptographically roots them. This SDK addresses that gap.

---

## What This Protocol Does

Three things, in dependency order:

**1. DID-anchored patient identity.** Each patient holds a [W3C Decentralized Identifier](https://www.w3.org/TR/did-core/) derived from an Ed25519 keypair. The private key stays on the patient's device. The DID is the root of trust — owned by the patient, not by any institution.

**2. Signed FHIR R4 Consent resources.** Every consent grant is a valid FHIR R4 Consent resource carrying the patient's Ed25519 signature over a canonical payload (patient DID, provider DID, scopes, time bounds). Any post-hoc modification invalidates the signature. Revocation is itself a signed artifact, not a status flag.

**3. Hash-chained audit log.** All consent lifecycle events are written to an append-only SHA-256 hash-chained log. Any modification to any historical entry — including deletion or reordering — breaks the chain. The log exports to [IHE BALP](https://profiles.ihe.net/ITI/BALP/)-compatible FHIR AuditEvent resources, satisfying ONC audit requirements under 45 CFR §164.312(b).

---

## Relationship to Existing Standards

This protocol does not replace FHIR, SMART on FHIR, or IHE PCF. It sits on top of them.

| Standard | Provides | Leaves open |
|---|---|---|
| FHIR R4 Consent | Consent resource structure and semantics | Trust model; who roots consent authority |
| IHE PCF | Consent authorization server architecture | Cryptographic enforcement at the patient level |
| SMART on FHIR | OAuth-based access delegation | Patient-key-anchored signing |
| **OpenConsent** | **Cryptographic trust model and audit guarantees** | **Compatible with all of the above** |

PCF defines the access control architecture. OpenConsent specifies the cryptographic trust layer that PCF leaves to implementers. The framing for standards purposes: this is "PCF++ with patient-anchored keys and verifiable revocation."

---

## Protocol Specification

### Actors

| Actor | Role |
|---|---|
| **Patient** | Holds the DID private key; issues and revokes consent grants |
| **Provider** | Requests access to patient data; must verify consent before accessing |
| **Consent Service** | Middleware that issues scoped access tokens against verified grants |
| **Auditor** | Any party (patient, regulator, attorney) verifying the audit log |

### Consent Grant Flow

```
Patient                    Consent Service              Provider
   |                             |                          |
   |-- sign(payload) ----------->|                          |
   |   payload = {id,            |                          |
   |     patientDID, providerDID,|                          |
   |     scopes, issuedAt,       |                          |
   |     expiresAt}              |                          |
   |<-- FHIRConsent + sig -------|                          |
   |                             |<-- requestAccess(scope) -|
   |                             |-- verify(sig, pubkey)    |
   |                             |-- issue(scopedToken) --->|
   |                             |-- log(CONSENT_ACCESSED)->|
```

### Revocation Flow

```
Patient                    Consent Service              Provider
   |                             |                          |
   |-- sign(revocationPayload) ->|                          |
   |<-- revocationReceipt -------|                          |
   |                             |-- log(CONSENT_REVOKED)   |
   |                             |<-- requestAccess(scope) -|
   |                             |-- verify() → DENIED ---->|
   |                             |-- log(ACCESS_DENIED) --->|
```

### Security Properties

| Property | Mechanism |
|---|---|
| Authenticity | Ed25519 signature over canonical JSON payload |
| Integrity | SHA-256 payload hash embedded in grant; any field change invalidates |
| Non-repudiation | Only the patient's DID private key produces a valid signature |
| Tamper-evidence | SHA-256 hash chain in audit log; breaks on any modification |
| Revocability | Revocation is a signed event, not a mutable status field |
| Scope enforcement | Scopes are part of the signed payload; cannot be extended post-issuance |

### Threat Model

**In scope:**
- Vendor silently ignoring a revocation request
- Provider accessing data outside the granted scope
- Third-party forging a consent grant without the patient's key
- Retroactive modification of audit log entries
- Disputes about what data was accessed and when

**Out of scope (v0.1):**
- Key recovery if a patient loses device access — multi-sig guardian model planned for v0.2
- Break-glass emergency access — signed override with mandatory audit flagging, planned for v0.2
- Zero-knowledge selective disclosure — ZK-SNARK predicate proofs over FHIR resources, planned for v0.2
- On-chain anchoring of audit log — optional integration, not required by the base protocol

---

## Installation

```bash
npm install @openconsent/sdk
```

Requires Node.js 18+.

---

## Usage

```typescript
import {
  generatePatientIdentity,
  issueConsent,
  revokeConsent,
  verifyConsent,
  AuditLogger,
} from "@openconsent/sdk";

// Generate a patient DID identity (once; store the private key securely)
const patient = await generatePatientIdentity();
// patient.did → "did:health:86tgCygCYCJn2chupLs6Bpo1Au5..."

// Issue a signed consent grant
const grant = await issueConsent(patient, {
  providerDID: "did:health:HolyNameMedicalCenter",
  providerName: "Holy Name Medical Center",
  scopes: ["lab_results", "imaging_reports", "allergy_list"],
  durationDays: 90,
});
// grant.fhirConsent → valid FHIR R4 Consent resource
// grant.signature   → patient's Ed25519 signature

// Provider verifies the consent before accessing data
const check = await verifyConsent(grant, patient.publicKey);
// → { valid: true }

// Log all events to the tamper-evident audit trail
const audit = new AuditLogger(patient.did);
audit.append({
  eventType: "CONSENT_GRANTED",
  patientDID: patient.did,
  actorName: "Holy Name Medical Center",
  consentId: grant.id,
  detail: "Consent issued",
});

// Revoke consent — produces a signed revocation artifact
const { grant: revoked } = await revokeConsent(patient, grant);

// Post-revocation verification
const postRevoke = await verifyConsent(revoked, patient.publicKey);
// → { valid: false, reason: "consent_revoked" }

// Verify audit log integrity
const integrity = audit.verify();
// → { valid: true }
```

---

## FHIR Consent Resource Output

The SDK produces valid FHIR R4 Consent resources. The patient signature is carried in a protocol extension:

```json
{
  "resourceType": "Consent",
  "id": "29814ae5-...",
  "status": "active",
  "scope": {
    "coding": [{ "system": "http://terminology.hl7.org/CodeSystem/consentscope",
                 "code": "patient-privacy" }]
  },
  "provision": {
    "type": "permit",
    "period": { "start": "2026-03-22T00:00:00Z", "end": "2026-06-20T00:00:00Z" },
    "class": [
      { "coding": [{ "system": "http://loinc.org", "code": "11502-2",
                     "display": "Laboratory report" }] }
    ]
  },
  "extension": [
    {
      "url": "https://openconsent.io/extensions/patient-signature",
      "valueString": "0f9aee0c993577c4..."
    },
    {
      "url": "https://openconsent.io/extensions/payload-hash",
      "valueString": "b9daabac5c713efd..."
    },
    {
      "url": "https://openconsent.io/extensions/patient-did",
      "valueString": "did:health:86tgCygCYCJn2chupLs..."
    }
  ]
}
```

---

## Test Results

Integration test (12 scenarios) and adversarial stress test (21 edge cases), all passing:

```
Scenarios covered:
  Identity
  - DID generation and determinism
  - Public key derived correctly from private key

  Consent signing
  - Consent issuance and signature verification
  - Single-byte signature corruption → rejected
  - Scope injection post-signing → rejected
  - Swapped patient/provider DIDs → rejected
  - Cross-patient signature transfer → rejected
  - Scope ordering normalisation (sorted before signing)
  - Consent revocation with signed revocation artifact
  - Post-revocation access denial
  - Concurrent independent grants verified separately
  - Cross-grant signature swap → rejected

  Audit chain
  - Chain integrity on clean 5-entry log
  - Entry tampering (positions 0, 2, 4) → detected
  - Entry deletion → chain break detected
  - Entry reordering → chain break detected
  - Empty log valid
  - Single-entry log valid

Cryptographic primitives: Ed25519 (noble/ed25519 v2), SHA-256 (noble/hashes)
```

---

## Roadmap

**v0.1.0** (current)
- W3C DID identity generation (Ed25519, base58-encoded)
- Signed FHIR R4 Consent resources with LOINC-coded scopes
- Cryptographic revocation with signed revocation artifacts
- Append-only SHA-256 hash-chained audit log
- IHE BALP-compatible FHIR AuditEvent export

**v0.2.0**
- Zero-knowledge proof selective disclosure (prove a predicate over FHIR data without exposing the underlying record)
- Break-glass emergency access with mandatory cryptographic audit flagging
- Multi-sig key recovery (patient + institutional guardian)
- FastAPI consent server — reference middleware implementation

**v0.3.0**
- HL7 Implementation Guide draft
- Performance benchmarks under clinical load profiles
- ONC certification pathway documentation

---

## Academic Context

This SDK is the reference implementation for a protocol specification paper in preparation. Target venues: *JAMIA*, *npj Digital Medicine*, *NEJM Catalyst*.

Working title: *OpenConsent: A Patient-Anchored Cryptographic Trust Protocol for FHIR Consent Enforcement*

The core argument is that IHE PCF specifies where consent is enforced but does not specify who cryptographically roots the consent decision. In current implementations, that root is the EHR vendor, enforced by policy rather than by math. This protocol makes the patient the cryptographic root in a way that is backward-compatible with existing FHIR infrastructure.

If you are working in FHIR security, SSI/DID health identity, or patient-controlled health records and want to collaborate on the specification or manuscript, open an issue.

---

## Contributing

The protocol is MIT licensed and intentionally open. The goal is adoption as an HL7 Implementation Guide, not a proprietary standard. Issues, pull requests, and protocol feedback are welcome.

---

## License

MIT — see [LICENSE](LICENSE)

---

*OpenConsent Protocol v0.1.0*  
*Primitives: W3C DID Core · FHIR R4 · Ed25519 · SHA-256 · IHE BALP*
