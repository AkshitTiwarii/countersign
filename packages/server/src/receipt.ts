import { canonicalize } from "@countersign/core";
import { sha256 } from "./config";
import { type Signer, verifySignature } from "./signer";

/**
 * Execution receipts: a signed record of what a change set proposed, who approved it, and what
 * actually ran, in a form anyone can verify with the server's public key. Hashes stand in for
 * payloads and results, so a receipt can be shared without exposing customer data.
 */
export const RECEIPT_TYPE = "countersign-receipt/v1";

export type ReceiptOp = {
  n: number;
  tool: string;
  status: string;
  reasons?: string[];
  payload_hash: string;
  executed_args_hash: string | null;
  result_hash: string | null;
  compensation: { status: string; tool?: string; result_hash?: string | null } | null;
};

export type ReceiptBody = {
  type: typeof RECEIPT_TYPE;
  server: string;
  changeset: string;
  template: string;
  purpose: string | null;
  policy_hash: string;
  engine_version: string;
  mandate: Record<string, number>;
  principal: string;
  session_hash: string;
  created_at: number;
  submitted_at: number | null;
  finished_at: number | null;
  approvals: { approver: string; at: number }[];
  status: string;
  summary: { label: string; value: unknown; money: boolean }[];
  set_hash: string | null;
  ops: ReceiptOp[];
  error: string | null;
  audit_head: { seq: number; hash: string } | null;
};

export type Receipt = { receipt: ReceiptBody; public_key: string | null; signature: string | null };

export function receiptMessage(body: ReceiptBody): Buffer {
  return Buffer.from(`${RECEIPT_TYPE}\n${sha256(canonicalize(body))}`);
}

export function signReceipt(body: ReceiptBody, signer?: Signer): Receipt {
  if (!signer) return { receipt: body, public_key: null, signature: null };
  return { receipt: body, public_key: signer.publicKeyRaw, signature: signer.sign(receiptMessage(body)) };
}

/**
 * Check a receipt. Pass the public key you trust for that server (from its config or the dashboard);
 * without one, only internal consistency is checked and the result says so.
 */
export function verifyReceipt(r: Receipt, trustedPublicKey?: string): { ok: boolean; reason?: string; trusted: boolean } {
  if (!r || typeof r !== "object" || !r.receipt || r.receipt.type !== RECEIPT_TYPE) return { ok: false, reason: "not a Countersign receipt", trusted: false };
  if (!r.signature || !r.public_key) return { ok: false, reason: "receipt is not signed", trusted: false };
  if (trustedPublicKey && trustedPublicKey !== r.public_key) return { ok: false, reason: "signed by a different key than the one you trust", trusted: false };
  if (!verifySignature(r.public_key, receiptMessage(r.receipt), r.signature)) return { ok: false, reason: "signature does not match the contents", trusted: false };
  return { ok: true, trusted: Boolean(trustedPublicKey) };
}
