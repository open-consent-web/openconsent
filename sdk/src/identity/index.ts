/**
 * OpenConsent Protocol — Identity Module
 * 
 * Generates W3C-compliant Decentralized Identifiers (DIDs) for patients.
 * Private keys never leave the local context. All consent operations
 * are signed with the patient's private key, making the patient — not
 * a vendor — the cryptographic root of trust.
 * 
 * DID method: did:health:<base58-encoded-public-key>
 */

import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { v4 as uuidv4 } from "uuid";

// noble/ed25519 requires sha512 sync support
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

// ── Types ─────────────────────────────────────────────────────────────────────

export interface PatientIdentity {
  did: string;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  publicKeyHex: string;
  didDocument: DIDDocument;
  createdAt: string;
}

export interface DIDDocument {
  "@context": string[];
  id: string;
  verificationMethod: VerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  keyAgreement: string[];
}

export interface VerificationMethod {
  id: string;
  type: string;
  controller: string;
  publicKeyMultibase: string;
}

// ── Encoding ──────────────────────────────────────────────────────────────────

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function toBase58(bytes: Uint8Array): string {
  let num = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  let result = "";
  while (num > 0n) {
    result = BASE58_ALPHABET[Number(num % 58n)] + result;
    num = num / 58n;
  }
  for (const byte of bytes) {
    if (byte === 0) result = "1" + result;
    else break;
  }
  return result;
}

function toMultibase(bytes: Uint8Array): string {
  // 'z' prefix = base58btc multibase encoding
  return "z" + toBase58(bytes);
}

// ── Core Functions ────────────────────────────────────────────────────────────

/**
 * Generate a new patient identity.
 * 
 * Returns a PatientIdentity containing:
 *   - A W3C DID (did:health:<pubkey>)
 *   - Ed25519 keypair
 *   - A DID Document suitable for publication or embedding in FHIR
 * 
 * The private key must be stored securely by the caller (e.g., device
 * secure enclave, encrypted keystore). This function does not persist
 * anything.
 */
export async function generatePatientIdentity(): Promise<PatientIdentity> {
  const privateKey = randomBytes(32);
  const publicKey = await ed.getPublicKeyAsync(privateKey);
  const publicKeyHex = Buffer.from(publicKey).toString("hex");

  // DID is derived deterministically from the public key
  const did = `did:health:${toBase58(publicKey)}`;
  const keyId = `${did}#key-1`;

  const didDocument: DIDDocument = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/ed25519-2020/v1",
    ],
    id: did,
    verificationMethod: [
      {
        id: keyId,
        type: "Ed25519VerificationKey2020",
        controller: did,
        publicKeyMultibase: toMultibase(publicKey),
      },
    ],
    authentication: [keyId],
    assertionMethod: [keyId],
    keyAgreement: [keyId],
  };

  return {
    did,
    publicKey,
    privateKey,
    publicKeyHex,
    didDocument,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Sign arbitrary bytes with the patient's private key.
 * Returns a hex-encoded Ed25519 signature.
 */
export async function sign(
  data: Uint8Array,
  privateKey: Uint8Array
): Promise<string> {
  const sig = await ed.signAsync(data, privateKey);
  return Buffer.from(sig).toString("hex");
}

/**
 * Verify a signature against a patient's public key.
 * Used by providers and auditors to verify consent authenticity.
 */
export async function verify(
  data: Uint8Array,
  signatureHex: string,
  publicKey: Uint8Array
): Promise<boolean> {
  try {
    const sig = Buffer.from(signatureHex, "hex");
    return await ed.verifyAsync(sig, data, publicKey);
  } catch {
    return false;
  }
}

/**
 * Serialize identity for secure storage.
 * Private key is hex-encoded — caller must encrypt before persisting.
 */
export function serializeIdentity(identity: PatientIdentity): string {
  return JSON.stringify({
    did: identity.did,
    publicKeyHex: identity.publicKeyHex,
    privateKeyHex: Buffer.from(identity.privateKey).toString("hex"),
    didDocument: identity.didDocument,
    createdAt: identity.createdAt,
  });
}

/**
 * Restore identity from serialized form.
 * Assumes the caller has already decrypted the stored data.
 */
export function deserializeIdentity(serialized: string): PatientIdentity {
  const data = JSON.parse(serialized);
  return {
    did: data.did,
    publicKey: Buffer.from(data.publicKeyHex, "hex"),
    privateKey: Buffer.from(data.privateKeyHex, "hex"),
    publicKeyHex: data.publicKeyHex,
    didDocument: data.didDocument,
    createdAt: data.createdAt,
  };
}
