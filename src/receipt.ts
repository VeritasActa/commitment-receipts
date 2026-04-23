/**
 * receipt.ts
 *
 * Commitment-based receipt creation and signing.
 *
 * Architecture:
 *   1. Each field is independently committed: H(salt || field_value).
 *   2. The receipt payload contains ONLY commitments, never cleartext.
 *   3. The outer signature covers JCS(commitments + chain metadata).
 *   4. The signature scheme is pluggable. Ed25519 is the mandatory-to-implement
 *      baseline. Swap ed25519.sign for ml_dsa.sign without changing the
 *      commitment structure, chain logic, or selective disclosure mechanism.
 *
 * The salt-hash pattern follows SD-JWT (draft-ietf-oauth-selective-disclosure-jwt),
 * adapted for chained audit logs.
 */

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import {
  commit,
  deriveSalt,
  jcs,
  bytesToHex,
} from "./primitives.js";

// ---- Types ----------------------------------------------------------------

/** The field names that are committed in every receipt. */
export const COMMITTED_FIELDS = [
  "principal",
  "action",
  "resource",
  "decision",
  "context",
  "policy_id",
] as const;

export type CommittedField = (typeof COMMITTED_FIELDS)[number];

/** Cleartext field values before commitment. */
export type ReceiptFields = Record<CommittedField, string>;

/** A single field opening: the cleartext value and its salt (hex). */
export interface FieldOpening {
  value: string;
  salt: string;
}

/** All openings for a committed receipt. Stored by the receipt owner only. */
export type Openings = Record<CommittedField, FieldOpening>;

/** The signed committed receipt. Shareable; contains no cleartext. */
export interface CommittedReceipt {
  type: "scopeblind.receipt.committed.v1";
  commitments: Record<CommittedField, string>;
  sequence: number;
  timestamp: string;
  previousReceiptHash: string | null;
  signature: string;
  publicKey: string;
}

// ---- Construction ---------------------------------------------------------

/**
 * Create and sign a committed receipt.
 *
 * Returns the receipt (safe to share) and the openings (kept secret by owner).
 */
export function createCommittedReceipt(
  fields: ReceiptFields,
  sequence: number,
  previousReceiptHash: string | null,
  signingKey: Uint8Array,
  masterSecret: Uint8Array,
): { receipt: CommittedReceipt; openings: Openings } {
  // 1. Derive per-field salts and compute commitments.
  const openings = {} as Openings;
  const commitments = {} as Record<CommittedField, string>;

  for (const field of COMMITTED_FIELDS) {
    const salt = deriveSalt(masterSecret, sequence, field);
    commitments[field] = commit(fields[field], salt);
    openings[field] = { value: fields[field], salt: bytesToHex(salt) };
  }

  // 2. Build the signable payload. This is what the signature covers.
  //    It contains commitments and chain metadata, never cleartext.
  const payload = {
    type: "scopeblind.receipt.committed.v1" as const,
    commitments,
    sequence,
    timestamp: new Date().toISOString(),
    previousReceiptHash,
  };

  // 3. Sign with Ed25519 over JCS-canonicalized payload.
  //    To use ML-DSA instead, replace this block. Nothing else changes.
  const msg = new TextEncoder().encode(jcs(payload));
  const signature = bytesToHex(ed25519.sign(msg, signingKey));
  const publicKey = bytesToHex(ed25519.getPublicKey(signingKey));

  return {
    receipt: { ...payload, signature, publicKey },
    openings,
  };
}

/**
 * Compute the chain hash for a committed receipt.
 *
 * This becomes the previousReceiptHash of the next receipt.
 * It covers the full committed receipt including the signature,
 * so chain integrity verification requires no openings.
 */
export function receiptHash(receipt: CommittedReceipt): string {
  return bytesToHex(sha256(new TextEncoder().encode(jcs(receipt))));
}
