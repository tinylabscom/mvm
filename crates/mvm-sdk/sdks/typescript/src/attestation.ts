/** Host identity data; a valid signature is not measured-boot evidence. */
import { call } from "./_hostlib.js";
import { ATTESTATION_EXPORT, ATTESTATION_STATUS, ATTESTATION_VERIFY } from "./hostabi/methods.js";

export type Trust = { kind: "self_identity" } | { kind: "public_key_file"; path: string };
export interface ReportData { payload: number[]; signature: number[]; signer_id: string }
export interface BodyData {
  schema_version: number;
  identity_pubkey_hex: string;
  nonce_hex: string;
}
export interface VerificationData { signer_id: string; body: BodyData; trust: Trust }
export interface StatusData {
  signer_id: string;
  pubkey_hex: string;
  secret_path: string;
  public_path: string;
}

/** May initialize identity; the report carries no boot or hardware measurement. */
export function exportReport(): ReportData { return call(ATTESTATION_EXPORT, {}); }
/** Explicit trust, never the report's embedded key as authority. */
export function verify(reportPath: string, trust: Trust): VerificationData {
  return call(ATTESTATION_VERIFY, { report_path: reportPath, trust });
}
/** May initialize identity. Paths describe storage, not signing authority. */
export function status(): StatusData { return call(ATTESTATION_STATUS, {}); }
