// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  EDDSA_JCS_2022,
  OAN_SM2_SM3_JCS_2026,
  OAN_VP_CONTEXTS,
  OAN_VP_PROFILE,
  OAN_VP_TYPES,
  OanVpError,
  type OanPresentationProof,
  type OanPresentationRequest,
  type OanVerifiablePresentation,
} from "../../protocol-types/src/presentation.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import { MLDSA44_JCS_2024 } from "../../protocol-types/src/mldsa44.js";
import type { OanVerificationKey } from "./presentation-crypto.js";
import { canonicalJson } from "./index.js";
import { requestBindingDigest, validatePresentationRequest } from "./presentation-request.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";
import { cryptosuiteForSigner, signPreparedMultibase, verifyPreparedMultibase } from "./presentation-crypto.js";

export const MAX_PRESENTATION_BYTES = 1_048_576;
export const MAX_PRESENTED_CREDENTIALS = 32;
export const MAX_VP_JSON_DEPTH = 64;
export const MAX_VP_CONTAINER_ENTRIES = 256;
export const MAX_VP_STRING_BYTES = 8192;
export const MAX_PRESENTATION_CLOCK_SKEW_MS = 30_000;

export interface CreateUnsignedPresentationPayloadOptions {
  id: string;
  request: OanPresentationRequest;
  holder: string;
  credentials: Record<string, unknown>[];
  createdAt: string;
}

export async function createUnsignedPresentationPayload(
  options: CreateUnsignedPresentationPayloadOptions,
): Promise<OanVerifiablePresentation> {
  validatePresentationRequest(options.request);
  if (options.holder !== options.request.expectedHolder) throw new OanVpError("vp_audience_mismatch");
  if (Date.parse(options.createdAt) < Date.parse(options.request.createdAt) - MAX_PRESENTATION_CLOCK_SKEW_MS
    || Date.parse(options.createdAt) > Date.parse(options.request.expiresAt)) throw new OanVpError("vp_request_expired");
  const presentation: OanVerifiablePresentation = {
    "@context": [...OAN_VP_CONTEXTS],
    id: options.id,
    type: [...OAN_VP_TYPES],
    holder: options.holder,
    verifiableCredential: options.credentials.map(credential => structuredClone(credential)),
    presentationContext: {
      profile: OAN_VP_PROFILE,
      requestId: options.request.requestId,
      verifier: options.request.verifier,
      purpose: options.request.purpose,
      sessionId: options.request.sessionId,
      protocol: options.request.protocol,
      protocolVersion: options.request.protocolVersion,
      operation: options.request.operation,
      requestBindingDigest: await requestBindingDigest(options.request.requestBinding),
      createdAt: options.createdAt,
      expiresAt: options.request.expiresAt,
    },
  };
  await validateVerifiablePresentationStructure(presentation, false);
  return presentation;
}

export interface CreateVerifiablePresentationOptions extends CreateUnsignedPresentationPayloadOptions {
  signer: OanSigner;
}

export async function createVerifiablePresentation(
  options: CreateVerifiablePresentationOptions,
): Promise<OanVerifiablePresentation> {
  const presentation = await createUnsignedPresentationPayload(options);
  return signVerifiablePresentation({
    presentation,
    request: options.request,
    signer: options.signer,
    created: options.createdAt,
  });
}

export async function signVerifiablePresentation(options: {
  presentation: OanVerifiablePresentation;
  request: OanPresentationRequest;
  signer: OanSigner;
  created: string;
}): Promise<OanVerifiablePresentation> {
  if (options.presentation.proof) throw new OanVpError("vp_holder_proof_invalid");
  if (!options.signer.keyId.startsWith(`${options.presentation.holder}#`)
    || options.created !== options.presentation.presentationContext.createdAt) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  await verifyPresentationBindingsInternal(options.presentation, options.request, false);
  const proofOptions = {
    "@context": [...OAN_VP_CONTEXTS] as [...typeof OAN_VP_CONTEXTS],
    type: "DataIntegrityProof" as const,
    cryptosuite: cryptosuiteForSigner(options.signer),
    created: options.created,
    verificationMethod: options.signer.keyId,
    proofPurpose: "authentication" as const,
    challenge: options.request.challenge,
    domain: options.request.domain,
  };
  const input = await presentationSignatureInput(options.presentation, proofOptions);
  return {
    ...structuredClone(options.presentation),
    proof: { ...proofOptions, proofValue: await signPreparedMultibase(options.signer, input) },
  };
}

export async function verifyVerifiablePresentationProof(
  presentation: OanVerifiablePresentation,
  publicKey: OanVerificationKey,
): Promise<void> {
  await validateVerifiablePresentationStructure(presentation);
  const proof = presentation.proof;
  if (!proof || proof.type !== "DataIntegrityProof"
    || proof.proofPurpose !== "authentication" || !proof.verificationMethod.startsWith(`${presentation.holder}#`)
    || proof.created !== presentation.presentationContext.createdAt) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  const { proof: _proof, ...unsigned } = presentation;
  const { proofValue: _proofValue, ...proofOptions } = proof;
  const input = await presentationSignatureInput(unsigned as OanVerifiablePresentation, proofOptions);
  if (!await verifyPreparedMultibase(proof.cryptosuite, input, proof.proofValue, publicKey)) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
}

export async function verifyPresentationBindings(
  presentation: OanVerifiablePresentation,
  request: OanPresentationRequest,
): Promise<void> {
  return verifyPresentationBindingsInternal(presentation, request, true);
}

async function verifyPresentationBindingsInternal(
  presentation: OanVerifiablePresentation,
  request: OanPresentationRequest,
  requireProof: boolean,
): Promise<void> {
  validatePresentationRequest(request);
  await validateVerifiablePresentationStructure(presentation, requireProof);
  const context = presentation.presentationContext;
  if (presentation.holder !== request.expectedHolder || context.verifier !== request.verifier) {
    throw new OanVpError("vp_audience_mismatch");
  }
  if (context.requestId !== request.requestId || context.purpose !== request.purpose
    || context.protocol !== request.protocol || context.protocolVersion !== request.protocolVersion
    || context.operation !== request.operation
    || context.requestBindingDigest !== await requestBindingDigest(request.requestBinding)) {
    throw new OanVpError("vp_request_binding_mismatch");
  }
  if (context.sessionId !== request.sessionId) throw new OanVpError("vp_session_mismatch");
  if (Date.parse(context.createdAt) < Date.parse(request.createdAt) - MAX_PRESENTATION_CLOCK_SKEW_MS
    || Date.parse(context.expiresAt) > Date.parse(request.expiresAt)) {
    throw new OanVpError("vp_request_expired");
  }
  if (presentation.proof?.challenge !== undefined && presentation.proof.challenge !== request.challenge) {
    throw new OanVpError("vp_challenge_mismatch");
  }
  if (presentation.proof?.domain !== undefined && presentation.proof.domain !== request.domain) {
    throw new OanVpError("vp_audience_mismatch");
  }
}

export async function parseVerifiablePresentation(value: unknown): Promise<OanVerifiablePresentation> {
  if (!isRecord(value)) throw new OanVpError("vp_malformed");
  const allowed = new Set(["@context", "id", "type", "holder", "verifiableCredential", "presentationContext", "proof"]);
  if (Object.keys(value).some(key => !allowed.has(key))) throw new OanVpError("vp_malformed");
  const presentation = value as unknown as OanVerifiablePresentation;
  await validateVerifiablePresentationStructure(presentation);
  return presentation;
}

export async function parseVerifiablePresentationJson(input: string): Promise<OanVerifiablePresentation> {
  try {
    if (new TextEncoder().encode(input).length > MAX_PRESENTATION_BYTES) throw new OanVpError("vp_too_large");
    return await parseVerifiablePresentation(parseJsonWithoutDuplicateKeys(input));
  } catch (error) {
    if (error instanceof OanVpError) throw error;
    throw new OanVpError("vp_malformed");
  }
}

export async function validateVerifiablePresentationStructure(
  presentation: OanVerifiablePresentation,
  requireProof = true,
): Promise<void> {
  if (!sameStrings(presentation["@context"], OAN_VP_CONTEXTS)
    || !sameStrings(presentation.type, OAN_VP_TYPES)
    || presentation.presentationContext?.profile !== OAN_VP_PROFILE) {
    throw new OanVpError("vp_profile_unsupported");
  }
  validatePresentationContextShape(presentation.presentationContext);
  if (requireProof && presentation.proof === undefined) throw new OanVpError("vp_holder_proof_invalid");
  if (presentation.proof !== undefined) validateProofShape(presentation.proof);
  if (!bounded(presentation.id, 1, 256) || !bounded(presentation.holder, 1, 512)) {
    throw new OanVpError("vp_malformed");
  }
  if (!Array.isArray(presentation.verifiableCredential)) {
    throw new OanVpError("vp_malformed");
  }
  if (presentation.verifiableCredential.length > MAX_PRESENTED_CREDENTIALS) {
    throw new OanVpError("vp_too_large");
  }
  const digests = new Set<string>();
  for (const credential of presentation.verifiableCredential) {
    if (!isRecord(credential) || !jsonValueWithinLimits(credential, 0)) throw new OanVpError("vp_credential_invalid");
    const digest = await sha256Digest(credential);
    if (digests.has(digest)) throw new OanVpError("vp_credential_invalid");
    digests.add(digest);
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(presentation);
  } catch {
    throw new OanVpError("vp_malformed");
  }
  if (new TextEncoder().encode(serialized).length > MAX_PRESENTATION_BYTES) {
    throw new OanVpError("vp_too_large");
  }
  const created = Date.parse(presentation.presentationContext.createdAt);
  const expires = Date.parse(presentation.presentationContext.expiresAt);
  if (!Number.isFinite(created) || !Number.isFinite(expires) || created >= expires) {
    throw new OanVpError("vp_request_expired");
  }
}

function validatePresentationContextShape(context: OanVerifiablePresentation["presentationContext"]): void {
  const allowed = new Set(["profile", "requestId", "verifier", "purpose", "sessionId", "protocol", "protocolVersion", "operation", "requestBindingDigest", "createdAt", "expiresAt"]);
  if (!isRecord(context) || Object.keys(context).some(key => !allowed.has(key))) throw new OanVpError("vp_malformed");
  if (!bounded(context.requestId, 1, 256) || !bounded(context.verifier, 1, 512)
    || !bounded(context.purpose, 1, 128) || !bounded(context.sessionId, 1, 256)
    || !bounded(context.protocol, 1, 64) || !bounded(context.operation, 1, 256)
    || !bounded(context.createdAt, 1, 64) || !bounded(context.expiresAt, 1, 64)) {
    throw new OanVpError("vp_malformed");
  }
  if (context.protocolVersion !== undefined && !bounded(context.protocolVersion, 1, 64)) throw new OanVpError("vp_malformed");
  if (context.requestBindingDigest !== undefined && !/^sha256:[0-9a-fA-F]{64}$/.test(context.requestBindingDigest)) throw new OanVpError("vp_malformed");
}

function validateProofShape(proof: OanPresentationProof): void {
  const allowed = new Set(["@context", "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "challenge", "domain", "proofValue"]);
  if (!isRecord(proof) || Object.keys(proof).some(key => !allowed.has(key))
    || !Array.isArray(proof["@context"])
    || proof["@context"].length !== OAN_VP_CONTEXTS.length
    || proof["@context"].some((entry, index) => entry !== OAN_VP_CONTEXTS[index])
    || proof.type !== "DataIntegrityProof" || ![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(proof.cryptosuite)
    || proof.proofPurpose !== "authentication" || typeof proof.created !== "string" || !Number.isFinite(Date.parse(proof.created))
    || !bounded(proof.verificationMethod, 1, 1024)
    || !bounded(proof.challenge, 16, 512)
    || !bounded(proof.domain, 1, 2048)
    || !validProofValue(proof.cryptosuite, proof.proofValue)) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
}

export async function presentationSignatureInput(
  presentation: OanVerifiablePresentation,
  proofOptions: Omit<OanPresentationProof, "proofValue">,
): Promise<Uint8Array> {
  const { proof: _proof, ...unsigned } = presentation;
  if (proofOptions.cryptosuite === EDDSA_JCS_2022 || proofOptions.cryptosuite === MLDSA44_JCS_2024) {
    const proofHash = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(canonicalJson(proofOptions)),
    ));
    const documentHash = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(canonicalJson(unsigned)),
    ));
    const input = new Uint8Array(proofHash.byteLength + documentHash.byteLength);
    input.set(proofHash);
    input.set(documentHash, proofHash.byteLength);
    return input;
  }
  return new TextEncoder().encode(canonicalJson({ document: unsigned, proofOptions }));
}

function validProofValue(cryptosuite: OanPresentationProof["cryptosuite"], proofValue: unknown): proofValue is string {
  if (typeof proofValue !== "string") return false;
  if (cryptosuite === MLDSA44_JCS_2024) return proofValue.length === 3228 && /^u[A-Za-z0-9_-]+$/.test(proofValue);
  return new TextEncoder().encode(proofValue).length <= 1024 && /^z[1-9A-HJ-NP-Za-km-z]+$/.test(proofValue);
}

export async function presentationDigest(value: unknown): Promise<string> {
  return sha256Digest(value);
}

async function sha256Digest(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(value)));
  return `sha256:${Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("")}`;
}


function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  return Array.isArray(left) && left.length === right.length && left.every((value, index) => value === right[index]);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function bounded(value: unknown, min: number, max: number): value is string {
  if (typeof value !== "string") return false;
  const length = new TextEncoder().encode(value).length;
  return length >= min && length <= max;
}

function jsonValueWithinLimits(value: unknown, depth: number, ancestors = new WeakSet<object>()): boolean {
  if (depth > MAX_VP_JSON_DEPTH) return false;
  if (typeof value === "string") return new TextEncoder().encode(value).length <= MAX_VP_STRING_BYTES;
  if (Array.isArray(value)) {
    if (ancestors.has(value) || value.length > MAX_VP_CONTAINER_ENTRIES) return false;
    ancestors.add(value);
    const valid = value.every(item => jsonValueWithinLimits(item, depth + 1, ancestors));
    ancestors.delete(value);
    return valid;
  }
  if (isRecord(value)) {
    if (ancestors.has(value)) return false;
    const entries = Object.entries(value);
    if (entries.length > MAX_VP_CONTAINER_ENTRIES) return false;
    ancestors.add(value);
    const valid = entries.every(([key, item]) => new TextEncoder().encode(key).length <= MAX_VP_STRING_BYTES
      && jsonValueWithinLimits(item, depth + 1, ancestors));
    ancestors.delete(value);
    return valid;
  }
  return value === null || typeof value === "boolean" || typeof value === "number";
}
