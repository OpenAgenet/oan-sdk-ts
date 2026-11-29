// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { encode as base58Encode } from "base58-universal";
import type {
  CredentialIssueControl,
  DidDocument,
  RegistrationCredentialIssueChallenge,
  RegistrationCredentialIssueRequest,
} from "../../protocol-types/src/index.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import { validateCurrentCredentialStructure } from "./credential-representation.js";

export interface CreateRegistrationCredentialIssueOptions {
  resourceDid: string;
  controllerDid: string;
  registrarDid: string;
  controllerDidDocument: DidDocument;
  control: CredentialIssueControl;
  nonce: string;
  signer: OanSigner;
  created?: Date;
}

export interface CredentialIssueResponse {
  status: "issued";
  operation: "initial_issue" | "reissue";
  resourceDid: string;
  generation: number;
  credential: Record<string, unknown>;
}

export function parseCredentialIssueResponse(value: unknown, expected: {
  resourceDid: string;
  operation: "initial_issue" | "reissue";
  currentCredentialId?: string;
}): CredentialIssueResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid_credential_issue_response");
  }
  const response = structuredClone(value) as Record<string, unknown>;
  const credential = response.credential;
  if (response.status !== "issued" || response.operation !== expected.operation
    || response.resourceDid !== expected.resourceDid
    || !Number.isSafeInteger(response.generation) || Number(response.generation) < 1
    || !credential || typeof credential !== "object" || Array.isArray(credential)) {
    throw new Error("invalid_credential_issue_response");
  }
  const parsed = credential as Record<string, unknown>;
  try {
    validateCurrentCredentialStructure(parsed);
  } catch {
    throw new Error("invalid_credential_issue_response");
  }
  const subject = parsed.credentialSubject as Record<string, unknown> | undefined;
  if (subject?.id !== expected.resourceDid
    || (expected.operation === "reissue" && parsed.id === expected.currentCredentialId)) {
    throw new Error("invalid_credential_issue_response");
  }
  return response as unknown as CredentialIssueResponse;
}

export async function createRegistrationCredentialIssueRequest(
  options: CreateRegistrationCredentialIssueOptions,
): Promise<RegistrationCredentialIssueRequest> {
  validateControl(options.control);
  if (!options.resourceDid.startsWith("did:oan:") || !options.controllerDid.startsWith("did:oan:")
    || !options.registrarDid.startsWith("did:oan:") || options.nonce.length < 16
    || options.signer.algorithm !== "Ed25519"
    || !options.signer.keyId.startsWith(`${options.controllerDidDocument.id}#`)
    || options.controllerDidDocument.id !== options.controllerDid) {
    throw new Error("invalid_registration_credential_issue_request");
  }
  if (!(options.controllerDidDocument.capabilityInvocation ?? options.controllerDidDocument.assertionMethod ?? [])
    .includes(options.signer.keyId)) {
    throw new Error("credential_issue_verification_method_not_authorized");
  }
  const challenge: RegistrationCredentialIssueChallenge = {
    resourceDid: options.resourceDid,
    controllerDid: options.controllerDid,
    verificationMethod: options.signer.keyId,
    purpose: "registration-credential-issue",
    audience: options.registrarDid,
    control: structuredClone(options.control),
    nonce: options.nonce,
    created: (options.created ?? new Date()).toISOString(),
  };
  const signature = await options.signer.signPreparedInput(
    new TextEncoder().encode(canonicalJson(challenge)),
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

export function validateControl(control: CredentialIssueControl): void {
  if (!control || !["initial_issue", "reissue"].includes(control.operation)
    || typeof control.idempotencyKey !== "string"
    || control.idempotencyKey.length < 16 || control.idempotencyKey.length > 256
    || control.idempotencyKey.trim() !== control.idempotencyKey
    || (control.operation === "initial_issue" && control.currentCredentialId !== undefined)
    || (control.operation === "reissue"
      && (typeof control.currentCredentialId !== "string" || !control.currentCredentialId))) {
    throw new Error("credential_issue_operation_conflict");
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
