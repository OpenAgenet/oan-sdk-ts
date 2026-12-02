// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { encode as base58Encode } from "base58-universal";
import type {
  DidDocument,
  RegistrationCredentialRevokeChallenge,
  RegistrationCredentialRevokeRequest,
  RegistrationCredentialRevokeResponse,
  RegistrationCredentialRevocationReason,
  RegistrationCredentialStatusResponse,
} from "../../protocol-types/src/index.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import { validateCurrentCredentialStructure } from "./credential-representation.js";

export const REGISTRATION_CREDENTIAL_REVOCATION_REASONS = [
  "controller_request", "key_compromise", "policy_violation", "operator_action",
  "subject_decommissioned", "issuance_error",
] as const satisfies readonly RegistrationCredentialRevocationReason[];
export const REGISTRATION_CREDENTIAL_REVOCATION_ERROR_CODES = [
  "credential_revocation_disabled", "credential_revocation_identifier_mismatch",
  "credential_revocation_credential_not_found", "credential_revocation_controller_not_current",
  "credential_revocation_authority_unknown", "credential_revocation_idempotency_conflict",
  "invalid_credential_revocation_request", "invalid_controller_signature",
] as const;

export interface CreateRegistrationCredentialRevokeOptions {
  credentialId: string;
  controllerDid: string;
  registrarDid: string;
  controllerDidDocument: DidDocument;
  reasonCode: RegistrationCredentialRevocationReason;
  idempotencyKey: string;
  nonce: string;
  signer: OanSigner;
  created?: Date;
}

export function registrationCredentialRevokeSigningInput(
  challenge: RegistrationCredentialRevokeChallenge,
): Uint8Array {
  validateRevokeChallenge(challenge);
  return new TextEncoder().encode(canonicalJson(challenge));
}

export function registrationCredentialRevokePath(credentialId: string): string {
  if (!credentialId || credentialId.length > 512) throw new Error("credential_revocation_identifier_invalid");
  return `/credentials/${encodeURIComponent(credentialId)}/revoke`;
}

export async function createRegistrationCredentialRevokeRequest(
  options: CreateRegistrationCredentialRevokeOptions,
): Promise<RegistrationCredentialRevokeRequest> {
  const challenge: RegistrationCredentialRevokeChallenge = {
    credentialId: options.credentialId,
    controllerDid: options.controllerDid,
    verificationMethod: options.signer.keyId,
    purpose: "credential-revocation",
    audience: options.registrarDid,
    reasonCode: options.reasonCode,
    idempotencyKey: options.idempotencyKey,
    nonce: options.nonce,
    created: (options.created ?? new Date()).toISOString().replace(".000Z", "Z"),
  };
  validateRevokeChallenge(challenge);
  if (options.signer.algorithm !== "Ed25519"
    || options.controllerDidDocument.id !== options.controllerDid
    || !options.signer.keyId.startsWith(`${options.controllerDid}#`)
    || !(options.controllerDidDocument.capabilityInvocation ?? options.controllerDidDocument.assertionMethod ?? [])
      .includes(options.signer.keyId)) {
    throw new Error("credential_revocation_controller_invalid");
  }
  const signature = await options.signer.signPreparedInput(
    registrationCredentialRevokeSigningInput(challenge),
  );
  if (signature.byteLength !== 64) throw new Error("invalid_signer_signature");
  return {
    challenge,
    controllerDidDocument: structuredClone(options.controllerDidDocument),
    proof: {
      type: "Ed25519Signature2020",
      creator: options.signer.keyId,
      verificationMethod: options.signer.keyId,
      created: challenge.created,
      proofPurpose: "capabilityInvocation",
      proofValue: `z${base58Encode(new Uint8Array(signature))}`,
    },
  };
}

export function parseRegistrationCredentialRevokeResponse(
  value: unknown,
  expectedCredentialId: string,
): RegistrationCredentialRevokeResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid_credential_revocation_response");
  }
  const response = structuredClone(value) as Record<string, unknown>;
  const allowed = new Set(["status", "credentialId", "requestId", "deliveryStatus"]);
  if (response.status !== "revoked" || response.credentialId !== expectedCredentialId
    || Object.keys(response).some(key => !allowed.has(key))
    || typeof response.requestId !== "string" || !response.requestId || response.requestId.length > 256
    || !["ready", "leased", "confirmed", "retry", "dead_letter"].includes(String(response.deliveryStatus))) {
    throw new Error("invalid_credential_revocation_response");
  }
  return response as unknown as RegistrationCredentialRevokeResponse;
}

export function parseRegistrationCredentialStatusResponse(
  value: unknown,
  expected: { issuerDid: string; credentialId: string; subjectDid: string; state?: "active" | "revoked" },
  now: Date = new Date(),
): RegistrationCredentialStatusResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid_credential_status_response");
  }
  const response = structuredClone(value) as Record<string, unknown>;
  const allowed = new Set([
    "issuerDid", "credentialId", "subjectDid", "state", "reasonCode",
    "replacementCredentialId", "requestId", "deliveryStatus", "updatedAt", "nextUpdate",
  ]);
  const updatedAt = typeof response.updatedAt === "string" ? Date.parse(response.updatedAt) : Number.NaN;
  const nextUpdate = typeof response.nextUpdate === "string" ? Date.parse(response.nextUpdate) : Number.NaN;
  const utcTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
  const requestIdValid = response.requestId === undefined || response.requestId === null
    || (typeof response.requestId === "string" && response.requestId.length >= 1 && response.requestId.length <= 256);
  const deliveryStatusValid = response.deliveryStatus === undefined || response.deliveryStatus === null
    || ["ready", "leased", "confirmed", "retry", "dead_letter"].includes(String(response.deliveryStatus));
  const optionalStringValid = (candidate: unknown) => candidate === undefined || candidate === null
    || typeof candidate === "string";
  if (Object.keys(response).some(key => !allowed.has(key))
    || response.issuerDid !== expected.issuerDid
    || response.credentialId !== expected.credentialId
    || response.subjectDid !== expected.subjectDid
    || !["active", "revoked"].includes(String(response.state))
    || (expected.state !== undefined && response.state !== expected.state)
    || !requestIdValid || !deliveryStatusValid
    || !optionalStringValid(response.reasonCode) || !optionalStringValid(response.replacementCredentialId)
    || typeof response.updatedAt !== "string" || !utcTimestamp.test(response.updatedAt)
    || typeof response.nextUpdate !== "string" || !utcTimestamp.test(response.nextUpdate)
    || !Number.isFinite(updatedAt) || !Number.isFinite(nextUpdate)
    || updatedAt > now.getTime() + 300_000 || updatedAt >= nextUpdate || nextUpdate <= now.getTime()) {
    throw new Error("invalid_credential_status_response");
  }
  return response as unknown as RegistrationCredentialStatusResponse;
}

export function assertRegistrationCredentialContinuity(
  previous: Record<string, unknown>,
  replacement: Record<string, unknown>,
  expectedSubjectDid: string,
): void {
  try {
    validateCurrentCredentialStructure(previous);
    validateCurrentCredentialStructure(replacement);
  } catch {
    throw new Error("invalid_credential_reissue_continuity");
  }
  const previousSubject = previous.credentialSubject as Record<string, unknown>;
  const replacementSubject = replacement.credentialSubject as Record<string, unknown>;
  const previousStatus = previous.credentialStatus as Record<string, unknown> | undefined;
  const replacementStatus = replacement.credentialStatus as Record<string, unknown> | undefined;
  if (previous.id === replacement.id || previous.issuer !== replacement.issuer
    || previousSubject.id !== expectedSubjectDid || replacementSubject.id !== expectedSubjectDid
    || typeof previousStatus?.id !== "string" || typeof replacementStatus?.id !== "string"
    || previousStatus.id === replacementStatus.id) {
    throw new Error("invalid_credential_reissue_continuity");
  }
}

function validateRevokeChallenge(challenge: RegistrationCredentialRevokeChallenge): void {
  if (!challenge.credentialId || challenge.credentialId.length > 512
    || !challenge.controllerDid.startsWith("did:oan:") || challenge.controllerDid.length > 256
    || !challenge.verificationMethod.startsWith(`${challenge.controllerDid}#`)
    || challenge.verificationMethod.length > 512
    || challenge.purpose !== "credential-revocation"
    || !challenge.audience.startsWith("did:oan:") || challenge.audience.length > 256
    || !(REGISTRATION_CREDENTIAL_REVOCATION_REASONS as readonly string[]).includes(challenge.reasonCode)
    || challenge.idempotencyKey.length < 16 || challenge.idempotencyKey.length > 256
    || challenge.idempotencyKey.trim() !== challenge.idempotencyKey
    || challenge.nonce.length < 16 || challenge.nonce.length > 256
    || challenge.nonce.trim() !== challenge.nonce
    || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(challenge.created)
    || !Number.isFinite(Date.parse(challenge.created))) {
    throw new Error("invalid_credential_revocation_request");
  }
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(",")}}`;
}
