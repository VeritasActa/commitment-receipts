/**
 * verify.ts
 *
 * Three-phase verification for committed receipts:
 *
 *   Phase 1  Signature   Verify Ed25519 (or ML-DSA) over the commitment vector.
 *   Phase 2  Chain       Verify previousReceiptHash links to the previous receipt.
 *   Phase 3  Openings    Verify that any disclosed (value, salt) pairs match commitments.
 *
 * Phases 1 and 2 require ZERO openings. An auditor can verify chain integrity
 * and signature authenticity without seeing any field values. This is the core
 * property that makes commitment-based receipts useful for privacy-preserving audit.
 */

import { ed25519 } from "@noble/curves/ed25519";
import { jcs, openCommitment, hexToBytes } from "./primitives.js";
import {
  type CommittedReceipt,
  type FieldOpening,
  type CommittedField,
  COMMITTED_FIELDS,
  receiptHash,
} from "./receipt.js";

export interface VerificationResult {
  signatureValid: boolean;
  chainValid: boolean;
  openingsValid: Record<string, boolean>;
  undisclosedFields: string[];
  summary: string;
}

export function verifyReceipt(
  receipt: CommittedReceipt,
  previousReceipt: CommittedReceipt | null,
  openings?: Partial<Record<CommittedField, FieldOpening>>,
): VerificationResult {
  // Phase 1: Signature verification.
  // Reconstruct the exact payload that was signed, then verify.
  const payload = {
    type: receipt.type,
    commitments: receipt.commitments,
    sequence: receipt.sequence,
    timestamp: receipt.timestamp,
    previousReceiptHash: receipt.previousReceiptHash,
  };
  const msg = new TextEncoder().encode(jcs(payload));
  let signatureValid = false;
  try {
    signatureValid = ed25519.verify(
      hexToBytes(receipt.signature),
      msg,
      hexToBytes(receipt.publicKey),
    );
  } catch {
    signatureValid = false;
  }

  // Phase 2: Chain verification.
  let chainValid: boolean;
  if (receipt.previousReceiptHash === null) {
    chainValid = previousReceipt === null;
  } else if (previousReceipt) {
    chainValid = receipt.previousReceiptHash === receiptHash(previousReceipt);
  } else {
    chainValid = false;
  }

  // Phase 3: Selective disclosure verification.
  // For each disclosed field, verify H(salt || value) matches the commitment.
  // Fields without openings remain hidden. This is not an error.
  const openingsValid: Record<string, boolean> = {};
  const undisclosed: string[] = [];

  for (const field of COMMITTED_FIELDS) {
    if (openings && openings[field]) {
      const { value, salt } = openings[field]!;
      openingsValid[field] = openCommitment(
        receipt.commitments[field],
        value,
        hexToBytes(salt),
      );
    } else {
      undisclosed.push(field);
    }
  }

  const allOpeningsValid = Object.values(openingsValid).every((v) => v);
  const overall = signatureValid && chainValid && allOpeningsValid;

  const disclosed = Object.keys(openingsValid).length;
  const summary = overall
    ? `VALID (${disclosed} disclosed, ${undisclosed.length} hidden)`
    : `INVALID (sig=${signatureValid}, chain=${chainValid}, openings=${allOpeningsValid})`;

  return { signatureValid, chainValid, openingsValid, undisclosedFields: undisclosed, summary };
}
