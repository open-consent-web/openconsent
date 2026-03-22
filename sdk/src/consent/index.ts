/**
 * OpenConsent Protocol — Consent Module
 *
 * Implements patient-signed FHIR R4 Consent resources.
 *
 * The core insight: a FHIR Consent resource is just a data structure
 * until it carries a cryptographic signature from the patient's DID key.
 * Once signed, the consent grant is:
 *   - Tamper-evident (any modification invalidates the signature)
 *   - Non-repudiable (only the patient's key could have produced it)
 *   - Independently verifiable (anyone with the DID Document can verify)
 *   - Cryptographically revocable (revocation is a signed event, not a flag)
 *
 * This module produces consent artifacts that are valid FHIR R4 Consent
 * resources extended with an OpenConsent signature extension.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { v4 as uuidv4 } from "uuid";
import { sign, verify, PatientIdentity } from "../identity/index.js";

// ── Types ─────────────────────────────────────────────────────────────────────

export type ConsentScope =
  | "allergy_list"
  | "medication_history"
  | "lab_results"
  | "imaging_reports"
  | "mental_health_notes"
  | "billing_records"
  | "genomic_data"
  | "social_history"
  | "vitals"
  | "encounter_notes";

export type ConsentStatus = "active" | "revoked" | "expired";

export interface ConsentGrant {
  id: string;
  status: ConsentStatus;
  patientDID: string;
  providerDID: string;
  providerName: string;
  scopes: ConsentScope[];
  issuedAt: string;
  expiresAt: string;
  signature: string;           // Patient's Ed25519 signature over the consent payload
  signaturePayloadHash: string; // SHA-256 of the payload that was signed
  fhirConsent: FHIRConsent;
}

export interface ConsentRevocation {
  consentId: string;
  revokedAt: string;
  reason?: string;
  signature: string;
  patientDID: string;
}

export interface FHIRConsent {
  resourceType: "Consent";
  id: string;
  status: "active" | "inactive";
  scope: FHIRCodeableConcept;
  category: FHIRCodeableConcept[];
  patient: FHIRReference;
  dateTime: string;
  performer: FHIRReference[];
  provision: FHIRConsentProvision;
  extension: FHIRExtension[];
}

interface FHIRCodeableConcept {
  coding: { system: string; code: string; display: string }[];
}

interface FHIRReference {
  reference: string;
  display?: string;
}

interface FHIRConsentProvision {
  type: "permit" | "deny";
  period: { start: string; end: string };
  data: { meaning: string; reference: FHIRReference }[];
  class: FHIRCodeableConcept[];
}

interface FHIRExtension {
  url: string;
  valueString?: string;
  valueBoolean?: boolean;
}

// ── Scope → FHIR Code Mapping ─────────────────────────────────────────────────

const SCOPE_LOINC: Record<ConsentScope, { code: string; display: string }> = {
  allergy_list:        { code: "48765-2",  display: "Allergies and adverse reactions" },
  medication_history:  { code: "10160-0",  display: "Medication history" },
  lab_results:         { code: "11502-2",  display: "Laboratory report" },
  imaging_reports:     { code: "18748-4",  display: "Diagnostic imaging study" },
  mental_health_notes: { code: "11488-4",  display: "Consultation note - psychiatry" },
  billing_records:     { code: "64290-0",  display: "Health insurance card" },
  genomic_data:        { code: "51969-4",  display: "Genetic analysis summary report" },
  social_history:      { code: "29762-2",  display: "Social history" },
  vitals:              { code: "8716-3",   display: "Vital signs" },
  encounter_notes:     { code: "34109-9",  display: "Note - physician" },
};

// ── Core Functions ────────────────────────────────────────────────────────────

/**
 * Build the canonical payload that gets signed.
 * Deterministic serialization ensures the same inputs always
 * produce the same bytes, which is required for signature verification.
 */
function buildSignaturePayload(params: {
  id: string;
  patientDID: string;
  providerDID: string;
  scopes: ConsentScope[];
  issuedAt: string;
  expiresAt: string;
}): Uint8Array {
  const canonical = JSON.stringify({
    id: params.id,
    patientDID: params.patientDID,
    providerDID: params.providerDID,
    scopes: [...params.scopes].sort(), // sorted for determinism
    issuedAt: params.issuedAt,
    expiresAt: params.expiresAt,
  });
  return new TextEncoder().encode(canonical);
}

/**
 * Issue a signed consent grant.
 *
 * The patient's private key signs a canonical payload containing:
 * the consent ID, both DIDs, the requested scopes, and the time bounds.
 *
 * The resulting FHIRConsent resource carries the signature in an
 * OpenConsent extension, making it self-verifying by any party with
 * access to the patient's DID Document.
 */
export async function issueConsent(
  identity: PatientIdentity,
  params: {
    providerDID: string;
    providerName: string;
    scopes: ConsentScope[];
    durationDays: number;
  }
): Promise<ConsentGrant> {
  const id = uuidv4();
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(
    Date.now() + params.durationDays * 86_400_000
  ).toISOString();

  const payload = buildSignaturePayload({
    id,
    patientDID: identity.did,
    providerDID: params.providerDID,
    scopes: params.scopes,
    issuedAt,
    expiresAt,
  });

  const payloadHash = Buffer.from(sha256(payload)).toString("hex");
  const signature = await sign(payload, identity.privateKey);

  const fhirConsent: FHIRConsent = {
    resourceType: "Consent",
    id,
    status: "active",
    scope: {
      coding: [{
        system: "http://terminology.hl7.org/CodeSystem/consentscope",
        code: "patient-privacy",
        display: "Privacy Consent",
      }],
    },
    category: [{
      coding: [{
        system: "http://loinc.org",
        code: "59284-0",
        display: "Patient Consent",
      }],
    }],
    patient: {
      reference: `Patient/${identity.did}`,
      display: identity.did,
    },
    dateTime: issuedAt,
    performer: [{
      reference: params.providerDID,
      display: params.providerName,
    }],
    provision: {
      type: "permit",
      period: { start: issuedAt, end: expiresAt },
      data: [{
        meaning: "dependents",
        reference: { reference: params.providerDID },
      }],
      class: params.scopes.map(scope => ({
        coding: [{
          system: "http://loinc.org",
          code: SCOPE_LOINC[scope].code,
          display: SCOPE_LOINC[scope].display,
        }],
      })),
    },
    extension: [
      {
        url: "https://openconsent.io/extensions/patient-signature",
        valueString: signature,
      },
      {
        url: "https://openconsent.io/extensions/payload-hash",
        valueString: payloadHash,
      },
      {
        url: "https://openconsent.io/extensions/patient-did",
        valueString: identity.did,
      },
      {
        url: "https://openconsent.io/extensions/protocol-version",
        valueString: "0.1.0",
      },
    ],
  };

  return {
    id,
    status: "active",
    patientDID: identity.did,
    providerDID: params.providerDID,
    providerName: params.providerName,
    scopes: params.scopes,
    issuedAt,
    expiresAt,
    signature,
    signaturePayloadHash: payloadHash,
    fhirConsent,
  };
}

/**
 * Revoke a consent grant.
 *
 * Revocation is itself a signed event — not a database flag.
 * A provider cannot "un-revoke" a consent without producing a new
 * grant signed by the patient. The revocation artifact can be
 * independently verified by regulators and auditors.
 */
export async function revokeConsent(
  identity: PatientIdentity,
  grant: ConsentGrant,
  reason?: string
): Promise<{ grant: ConsentGrant; revocation: ConsentRevocation }> {
  const revokedAt = new Date().toISOString();

  const revocationPayload = new TextEncoder().encode(
    JSON.stringify({
      consentId: grant.id,
      patientDID: identity.did,
      revokedAt,
      reason: reason ?? "patient_initiated",
    })
  );

  const revocationSig = await sign(revocationPayload, identity.privateKey);

  const revocation: ConsentRevocation = {
    consentId: grant.id,
    revokedAt,
    reason,
    signature: revocationSig,
    patientDID: identity.did,
  };

  const revokedGrant: ConsentGrant = {
    ...grant,
    status: "revoked",
    fhirConsent: {
      ...grant.fhirConsent,
      status: "inactive",
      extension: [
        ...grant.fhirConsent.extension,
        {
          url: "https://openconsent.io/extensions/revoked-at",
          valueString: revokedAt,
        },
        {
          url: "https://openconsent.io/extensions/revocation-signature",
          valueString: revocationSig,
        },
      ],
    },
  };

  return { grant: revokedGrant, revocation };
}

/**
 * Verify a consent grant's signature.
 *
 * Any party with the patient's public key can independently verify
 * that a consent resource was genuinely issued by the patient and
 * has not been tampered with since issuance.
 */
export async function verifyConsent(
  grant: ConsentGrant,
  publicKey: Uint8Array
): Promise<{ valid: boolean; reason?: string }> {
  // Check expiry
  if (new Date(grant.expiresAt) < new Date()) {
    return { valid: false, reason: "consent_expired" };
  }

  // Check revocation status
  if (grant.status === "revoked") {
    return { valid: false, reason: "consent_revoked" };
  }

  // Reconstruct the canonical payload
  const payload = buildSignaturePayload({
    id: grant.id,
    patientDID: grant.patientDID,
    providerDID: grant.providerDID,
    scopes: grant.scopes,
    issuedAt: grant.issuedAt,
    expiresAt: grant.expiresAt,
  });

  // Verify payload hash matches
  const computedHash = Buffer.from(sha256(payload)).toString("hex");
  if (computedHash !== grant.signaturePayloadHash) {
    return { valid: false, reason: "payload_hash_mismatch" };
  }

  // Verify signature
  const sigValid = await verify(payload, grant.signature, publicKey);
  if (!sigValid) {
    return { valid: false, reason: "invalid_signature" };
  }

  return { valid: true };
}
