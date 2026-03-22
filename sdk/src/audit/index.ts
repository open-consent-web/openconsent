/**
 * OpenConsent Protocol — Audit Module
 *
 * Implements an append-only, tamper-evident audit log for all consent
 * lifecycle events. Each entry is chained via SHA-256 to the previous
 * entry, forming a hash chain. Any modification to any historical entry
 * invalidates all subsequent entries — this is detectable without a
 * blockchain, using only standard cryptography.
 *
 * Event types:
 *   IDENTITY_CREATED  — new patient DID registered
 *   CONSENT_GRANTED   — signed consent issued to a provider
 *   CONSENT_ACCESSED  — provider read data under an active consent
 *   CONSENT_REVOKED   — patient revoked a consent grant
 *   CONSENT_EXPIRED   — consent passed its expiry without revocation
 *   ACCESS_DENIED     — provider attempted access without valid consent
 *
 * The log can be handed to a regulator, attorney, or patient as
 * cryptographic proof of the full consent history. It maps directly
 * to FHIR AuditEvent resources and satisfies ONC audit requirements
 * under 45 CFR §164.312(b).
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { v4 as uuidv4 } from "uuid";

// ── Types ─────────────────────────────────────────────────────────────────────

export type AuditEventType =
  | "IDENTITY_CREATED"
  | "CONSENT_GRANTED"
  | "CONSENT_ACCESSED"
  | "CONSENT_REVOKED"
  | "CONSENT_EXPIRED"
  | "ACCESS_DENIED";

export interface AuditEntry {
  id: string;
  sequenceNumber: number;
  eventType: AuditEventType;
  patientDID: string;
  actorDID?: string;         // Provider or system that triggered the event
  actorName?: string;
  consentId?: string;
  scopesAccessed?: string[];
  detail: string;
  timestamp: string;
  entryHash: string;         // SHA-256 of this entry's content
  previousHash: string;      // Hash of the previous entry (chain link)
  chainHash: string;         // SHA-256 of (entryHash + previousHash)
}

export interface AuditLog {
  logId: string;
  patientDID: string;
  createdAt: string;
  entries: AuditEntry[];
  headHash: string;          // chainHash of the most recent entry
  entryCount: number;
}

export interface FHIRAuditEvent {
  resourceType: "AuditEvent";
  id: string;
  type: { system: string; code: string; display: string };
  subtype: { system: string; code: string; display: string }[];
  action: string;
  recorded: string;
  outcome: string;
  agent: {
    type: { coding: { system: string; code: string; display: string }[] };
    who: { reference: string; display?: string };
    requestor: boolean;
  }[];
  source: { observer: { reference: string } };
  entity: {
    what: { reference: string };
    role: { system: string; code: string; display: string };
    detail: { type: string; valueString: string }[];
  }[];
}

// ── Hash Utilities ────────────────────────────────────────────────────────────

function hashEntry(content: object): string {
  const bytes = new TextEncoder().encode(JSON.stringify(content));
  return Buffer.from(sha256(bytes)).toString("hex");
}

const GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

// ── AuditLog Class ────────────────────────────────────────────────────────────

export class AuditLogger {
  private log: AuditLog;

  constructor(patientDID: string) {
    this.log = {
      logId: uuidv4(),
      patientDID,
      createdAt: new Date().toISOString(),
      entries: [],
      headHash: GENESIS_HASH,
      entryCount: 0,
    };
  }

  /**
   * Append a new entry to the audit log.
   * Each entry is cryptographically chained to the previous one.
   */
  append(params: {
    eventType: AuditEventType;
    patientDID: string;
    actorDID?: string;
    actorName?: string;
    consentId?: string;
    scopesAccessed?: string[];
    detail: string;
  }): AuditEntry {
    const id = uuidv4();
    const timestamp = new Date().toISOString();
    const sequenceNumber = this.log.entries.length;
    const previousHash = this.log.headHash;

    // Hash the entry content (without chain fields)
    const entryContent = {
      id,
      sequenceNumber,
      eventType: params.eventType,
      patientDID: params.patientDID,
      actorDID: params.actorDID,
      actorName: params.actorName,
      consentId: params.consentId,
      scopesAccessed: params.scopesAccessed,
      detail: params.detail,
      timestamp,
    };

    const entryHash = hashEntry(entryContent);
    const chainHash = hashEntry({ entryHash, previousHash });

    const entry: AuditEntry = {
      ...entryContent,
      previousHash,
      entryHash,
      chainHash,
    };

    this.log.entries.push(entry);
    this.log.headHash = chainHash;
    this.log.entryCount += 1;

    return entry;
  }

  /**
   * Verify the integrity of the entire audit log.
   * Returns true only if every chain link is valid.
   * A false result with an index means that entry was tampered with.
   */
  verify(): { valid: boolean; tampered_at_index?: number; detail?: string } {
    let previousHash = GENESIS_HASH;

    for (let i = 0; i < this.log.entries.length; i++) {
      const entry = this.log.entries[i];

      // Recompute entry hash
      const entryContent = {
        id: entry.id,
        sequenceNumber: entry.sequenceNumber,
        eventType: entry.eventType,
        patientDID: entry.patientDID,
        actorDID: entry.actorDID,
        actorName: entry.actorName,
        consentId: entry.consentId,
        scopesAccessed: entry.scopesAccessed,
        detail: entry.detail,
        timestamp: entry.timestamp,
      };

      const expectedEntryHash = hashEntry(entryContent);
      if (expectedEntryHash !== entry.entryHash) {
        return {
          valid: false,
          tampered_at_index: i,
          detail: `Entry ${i} content hash mismatch`,
        };
      }

      // Verify chain link
      if (entry.previousHash !== previousHash) {
        return {
          valid: false,
          tampered_at_index: i,
          detail: `Entry ${i} chain link broken`,
        };
      }

      const expectedChainHash = hashEntry({
        entryHash: entry.entryHash,
        previousHash,
      });

      if (expectedChainHash !== entry.chainHash) {
        return {
          valid: false,
          tampered_at_index: i,
          detail: `Entry ${i} chain hash mismatch`,
        };
      }

      previousHash = entry.chainHash;
    }

    return { valid: true };
  }

  /**
   * Export the full log. This is what gets handed to regulators,
   * attorneys, or patients requesting an accounting of disclosures.
   */
  export(): AuditLog {
    return JSON.parse(JSON.stringify(this.log));
  }

  /**
   * Convert an audit entry to a FHIR AuditEvent resource.
   * Maps to the IHE BALP (Basic Audit Log Patterns) profile,
   * satisfying ONC certification criteria for audit logging.
   */
  toFHIRAuditEvent(entry: AuditEntry): FHIRAuditEvent {
    return {
      resourceType: "AuditEvent",
      id: entry.id,
      type: {
        system: "http://dicom.nema.org/resources/ontology/DCM",
        code: "110110",
        display: "Patient Record",
      },
      subtype: [{
        system: "https://openconsent.io/audit-event-types",
        code: entry.eventType,
        display: entry.eventType.replace(/_/g, " "),
      }],
      action: entry.eventType.includes("ACCESS") ? "R" : "E",
      recorded: entry.timestamp,
      outcome: "0", // 0 = success
      agent: [
        {
          type: {
            coding: [{
              system: "http://terminology.hl7.org/CodeSystem/v3-RoleClass",
              code: "PAT",
              display: "Patient",
            }],
          },
          who: { reference: `Patient/${entry.patientDID}` },
          requestor: false,
        },
        ...(entry.actorDID ? [{
          type: {
            coding: [{
              system: "http://terminology.hl7.org/CodeSystem/v3-RoleClass",
              code: "PROV",
              display: "Healthcare Provider",
            }],
          },
          who: {
            reference: entry.actorDID,
            display: entry.actorName,
          },
          requestor: true,
        }] : []),
      ],
      source: {
        observer: { reference: "Device/openconsent-audit-service" },
      },
      entity: [
        {
          what: { reference: `Consent/${entry.consentId ?? "unknown"}` },
          role: {
            system: "http://terminology.hl7.org/CodeSystem/object-role",
            code: "3",
            display: "Report",
          },
          detail: [
            { type: "chainHash", valueString: entry.chainHash },
            { type: "previousHash", valueString: entry.previousHash },
            { type: "sequenceNumber", valueString: String(entry.sequenceNumber) },
          ],
        },
      ],
    };
  }

  get headHash(): string {
    return this.log.headHash;
  }

  get entryCount(): number {
    return this.log.entryCount;
  }
}
