/**
 * demo.ts
 *
 * End-to-end demonstration of commitment-based receipts:
 *
 *   1. Create a chain of 3 committed receipts (no cleartext leaves the owner).
 *   2. Verify the full chain without any openings (privacy-preserving audit).
 *   3. Selectively disclose specific fields to a simulated auditor.
 *   4. Attempt to tamper with a disclosed value (tamper detection).
 *   5. Stub in a libzk proof binding at the principal commitment.
 *   6. Print architecture summary with PQ safety annotations.
 *
 * Conceptually aligned with SD-JWT (draft-ietf-oauth-selective-disclosure-jwt),
 * adapted for chained audit logs rather than bearer tokens.
 *
 * Run:  npx tsx src/demo.ts
 */

import { randomBytes, bytesToHex } from "@noble/hashes/utils";
import { sha256 } from "@noble/hashes/sha256";
import {
  createCommittedReceipt,
  receiptHash,
  type CommittedReceipt,
  type Openings,
} from "./receipt.js";
import { verifyReceipt } from "./verify.js";

const RULER = "=".repeat(72);
const hr = () => console.log("-".repeat(60));

async function main() {
  console.log(RULER);
  console.log("  Commitment-Based Receipt Chain: Selective Disclosure Demo");
  console.log("  draft-farley-acta-signed-receipts + longfellow-zk composition");
  console.log(RULER);
  console.log();

  // Setup: one Ed25519 signing key, one master secret for salt derivation.
  const signingKey = randomBytes(32);
  const masterSecret = randomBytes(32);

  // ---- Step 1: Create a chain of 3 committed receipts --------------------

  console.log("1. Creating a chain of 3 committed receipts...\n");

  const scenarios = [
    {
      principal: "agent:research-assistant-v2",
      action: "Bash",
      resource: "/home/user/data/quarterly-report.csv",
      decision: "allow",
      context: "session:f8a3b2c1, operator confirmed via FIDO2",
      policy_id: "production-safe@v4",
    },
    {
      principal: "agent:research-assistant-v2",
      action: "HttpRequest",
      resource: "https://internal-api.corp.example/v1/financials",
      decision: "allow",
      context: "session:f8a3b2c1, bearer token scoped to read-only",
      policy_id: "production-safe@v4",
    },
    {
      principal: "agent:research-assistant-v2",
      action: "Bash",
      resource: "rm -rf /var/log/audit/*",
      decision: "deny",
      context: "session:f8a3b2c1, destructive command blocked by policy",
      policy_id: "production-safe@v4",
    },
  ];

  const chain: { receipt: CommittedReceipt; openings: Openings }[] = [];

  for (let i = 0; i < scenarios.length; i++) {
    const prevHash = i === 0 ? null : receiptHash(chain[i - 1].receipt);
    const result = createCommittedReceipt(
      scenarios[i],
      i,
      prevHash,
      signingKey,
      masterSecret,
    );
    chain.push(result);

    console.log(`   Receipt #${i + 1} (sequence: ${i})`);
    console.log(`     principal:  ${result.receipt.commitments.principal.slice(0, 16)}...`);
    console.log(`     action:     ${result.receipt.commitments.action.slice(0, 16)}...`);
    console.log(`     resource:   ${result.receipt.commitments.resource.slice(0, 16)}...`);
    console.log(`     decision:   ${result.receipt.commitments.decision.slice(0, 16)}...`);
    console.log(`     policy_id:  ${result.receipt.commitments.policy_id.slice(0, 16)}...`);
    console.log(`     chain:      ${i === 0 ? "(genesis)" : "links to receipt #" + i}`);
    console.log();
  }

  // ---- Step 2: Verify chain WITHOUT any openings -------------------------

  hr();
  console.log("\n2. Chain verification (no field values revealed)...\n");

  for (let i = 0; i < chain.length; i++) {
    const prev = i === 0 ? null : chain[i - 1].receipt;
    const result = verifyReceipt(chain[i].receipt, prev);
    console.log(`   Receipt #${i + 1}: ${result.summary}`);
    console.log(`     Signature: ${result.signatureValid ? "VALID" : "INVALID"}`);
    console.log(`     Chain:     ${result.chainValid ? "INTACT" : "BROKEN"}`);
    console.log(`     Disclosed: 0 fields    Hidden: ${result.undisclosedFields.length} fields`);
    console.log();
  }

  console.log("   >> Full chain integrity verified.");
  console.log("   >> No field values were revealed during verification.\n");

  // ---- Step 3: Selective disclosure --------------------------------------

  hr();
  console.log("\n3. Selective disclosure: auditor requests [decision, action] from receipt #2...\n");

  const disclosedFields = {
    decision: chain[1].openings.decision,
    action: chain[1].openings.action,
  };

  const disclosureResult = verifyReceipt(
    chain[1].receipt,
    chain[0].receipt,
    disclosedFields,
  );

  console.log("   Disclosed fields:");
  for (const [field, opening] of Object.entries(disclosedFields)) {
    const valid = disclosureResult.openingsValid[field];
    console.log(
      `     ${field.padEnd(12)} "${opening.value}"  ${valid ? "(commitment verified)" : "(MISMATCH)"}`,
    );
  }
  console.log("\n   Hidden fields:");
  for (const field of disclosureResult.undisclosedFields) {
    console.log(`     ${field.padEnd(12)} [committed, not disclosed]`);
  }
  console.log(`\n   Verification: ${disclosureResult.summary}\n`);

  // ---- Step 4: Tamper detection ------------------------------------------

  hr();
  console.log("\n4. Tamper detection: open 'decision' with a false value...\n");

  // Receipt #3 had decision="deny". Attempt to claim it was "allow".
  const tamperedOpening = {
    decision: { value: "allow", salt: chain[2].openings.decision.salt },
  };

  const tamperResult = verifyReceipt(
    chain[2].receipt,
    chain[1].receipt,
    tamperedOpening,
  );

  console.log(`   Claimed value:     decision = "allow"`);
  console.log(`   Actual commitment: ${chain[2].receipt.commitments.decision.slice(0, 24)}...`);
  console.log(
    `   Opening valid:     ${tamperResult.openingsValid.decision ? "YES (match)" : "NO (mismatch detected)"}`,
  );
  console.log(`   Verification:      ${tamperResult.summary}\n`);

  // ---- Step 5: libzk composition stub ------------------------------------

  hr();
  console.log("\n5. libzk composition: ZK-bound principal (stub)...\n");

  console.log("   Scenario: instead of opening the principal commitment with cleartext,");
  console.log("   the holder provides a libzk proof that the committed principal");
  console.log("   satisfies a predicate, without revealing the principal identity.\n");

  const principalCommitment = chain[0].receipt.commitments.principal;
  const receiptContextHash = receiptHash(chain[0].receipt);

  // In production, this would be the serialized libzk proof artifact.
  // The proof's public inputs would include the receipt context hash
  // to prevent replay attacks (context binding).
  const stubProofArtifact = new TextEncoder().encode(
    JSON.stringify({
      system: "longfellow-zk/libzk",
      credential_type: "mdoc",
      predicate: "age >= 18 AND residency IN eu_member_states",
      context_binding: receiptContextHash,
    }),
  );
  const proofHash = bytesToHex(sha256(stubProofArtifact));

  console.log(`   Principal commitment:   ${principalCommitment.slice(0, 24)}...`);
  console.log(`   Receipt context hash:   ${receiptContextHash.slice(0, 24)}...`);
  console.log(`   libzk proof hash:       ${proofHash.slice(0, 24)}...`);
  console.log(`   Predicate:              "age >= 18 AND residency IN eu_member_states"`);
  console.log();
  console.log("   Context binding (anti-replay):");
  console.log("     The libzk proof includes the receipt's commitment vector hash");
  console.log("     as a public input. This prevents a valid proof from being");
  console.log("     extracted and replayed into a different receipt.");
  console.log();
  console.log("   Verification steps:");
  console.log("     (a) Verify the libzk proof (libzk verifier, external)");
  console.log("     (b) Confirm the proof's context_binding matches this receipt's hash");
  console.log("     (c) Confirm the proof attests the committed principal satisfies the predicate");
  console.log("     (d) Verify the receipt signature over the full commitment vector");
  console.log("     (e) Verify the chain is intact");
  console.log();
  console.log("   No in-circuit signature verification required.");
  console.log("   The receipt's signing curve and libzk's proving curve are independent.\n");

  // ---- Step 6: Architecture summary --------------------------------------

  hr();
  console.log("\n6. Architecture summary\n");
  console.log("   Layer              Primitive         PQ-safe   Purpose");
  console.log("   " + "-".repeat(60));
  console.log("   Commitments        SHA-256           Yes       Hiding + binding per field");
  console.log("   Signature          Ed25519 (MTI)     No*       Receipt authenticity");
  console.log("   Chain              SHA-256           Yes       Tamper-evident ordering");
  console.log("   Salt derivation    HMAC-SHA256       Yes       Deterministic, one secret");
  console.log("   ZK composition     libzk (external)  TBD       Privacy-preserving principal");
  console.log();
  console.log("   * Ed25519 is the mandatory-to-implement baseline. The signature");
  console.log("     layer is algorithm-agile: swap for ML-DSA (FIPS 204) for PQ");
  console.log("     safety without changing commitments, chain, or disclosure logic.");
  console.log();
  console.log("   Future: SHA-256 commitments support selective disclosure today.");
  console.log("   If arithmetic proofs over committed values are needed later");
  console.log("   (e.g. prove timestamp is in range without revealing it), the");
  console.log("   commitment primitive can migrate to Poseidon2 or Pedersen without");
  console.log("   changing the receipt envelope structure.");
  console.log();
  console.log(RULER);
  console.log("  Demo complete. See README.md for architecture details.");
  console.log(RULER);
}

main().catch(console.error);
