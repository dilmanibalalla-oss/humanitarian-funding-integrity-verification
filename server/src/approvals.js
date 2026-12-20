// Correction approvals. An approver signs: old digest -> new digest for exactly
// one change (DC-11). The same signed message is used in the comparator and the
// ledger, so the approval rule is identical in both (DC-6). The baseline keeps
// approvals without signatures (DC-2).
import { solidityPackedKeccak256, getBytes, verifyMessage } from "ethers";
import { toBytes32 } from "./crypto.js";

export const OPS = { INSERT: 1, UPDATE: 2, REMOVE: 3 };
export const OP_NAMES = { 1: "INSERT", 2: "UPDATE", 3: "REMOVE" };

export function approvalHash({ domain, run, token, op, prevDigest, newDigest, approvalId }) {
  return solidityPackedKeccak256(
    ["address", "bytes32", "bytes32", "uint8", "bytes32", "bytes32", "bytes32"],
    [domain, toBytes32(run), toBytes32(token), OPS[op], toBytes32(prevDigest), toBytes32(newDigest), toBytes32(approvalId)]
  );
}

export async function signApproval(wallet, fields) {
  return wallet.signMessage(getBytes(approvalHash(fields)));
}

export function recoverApprover(fields, signature) {
  try { return verifyMessage(getBytes(approvalHash(fields)), signature); } catch { return null; }
}
