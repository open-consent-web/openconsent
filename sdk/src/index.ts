/**
 * OpenConsent Protocol SDK — v0.1.0
 *
 * The cryptographic trust layer for FHIR consent enforcement.
 *
 * Existing standards (IHE PCF, FHIR Consent, SMART on FHIR) define
 * consent semantics and access control architecture. They deliberately
 * leave the trust model underspecified — enforcement depends on trusting
 * the EHR vendor. This SDK closes that gap.
 *
 * WHAT THIS SDK PROVIDES:
 *   - Patient-controlled DID identity (W3C DID spec, Ed25519)
 *   - Signed FHIR R4 Consent resources (patient key = root of trust)
 *   - Cryptographic consent revocation (math, not a database flag)
 *   - Append-only tamper-evident audit log (IHE BALP-compatible)
 *
 * WHAT THIS SDK DOES NOT DO:
 *   - Store or transmit patient data
 *   - Replace FHIR, SMART on FHIR, or IHE PCF
 *   - Require a blockchain (the hash chain runs anywhere)
 *
 * LICENSE: MIT
 * PROTOCOL SPEC: https://openconsent.io/spec/v0.1
 */

export { generatePatientIdentity, sign, verify } from "./identity/index.js";
export { issueConsent, revokeConsent, verifyConsent } from "./consent/index.js";
export { AuditLogger } from "./audit/index.js";
export type {
  PatientIdentity, DIDDocument
} from "./identity/index.js";
export type {
  ConsentGrant, ConsentRevocation, ConsentScope, FHIRConsent
} from "./consent/index.js";
export type {
  AuditEntry, AuditLog, AuditEventType, FHIRAuditEvent
} from "./audit/index.js";
