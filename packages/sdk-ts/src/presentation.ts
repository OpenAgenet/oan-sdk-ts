// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { decode as base58Decode, encode as base58Encode } from "base58-universal";
import {
  OAN_EDDSA_JCS_2026,
  OAN_SM2_SM3_JCS_2026,
  OAN_VP_CONTEXTS_V1,
  OAN_VP_PROFILE_V1,
  OAN_VP_TYPES_V1,
  OanVpError,
  type OanPresentationProof,
  type OanPresentationRequest,
  type OanVerifiablePresentation,
} from "../../protocol-types/src/presentation.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import { canonicalJson } from "./index.js";
import { requestBindingDigest, validatePresentationRequest } from "./presentation-request.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";

export const MAX_PRESENTATION_BYTES = 1_048_576;
export const MAX_PRESENTED_CREDENTIALS = 32;
export const MAX_VP_JSON_DEPTH = 64;
export const MAX_VP_CONTAINER_ENTRIES = 256;
export const MAX_VP_STRING_BYTES = 8192;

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
  if (Date.parse(options.createdAt) < Date.parse(options.request.createdAt)
    || Date.parse(options.createdAt) > Date.parse(options.request.expiresAt)) throw new OanVpError("vp_request_expired");
  const presentation: OanVerifiablePresentation = {
    "@context": [...OAN_VP_CONTEXTS_V1],
    id: options.id,
    type: [...OAN_VP_TYPES_V1],
    holder: options.holder,
    verifiableCredential: options.credentials.map(credential => structuredClone(credential)),
    presentationContext: {
      profile: OAN_VP_PROFILE_V1,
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

/** Production creation path: it never returns a VP without a holder proof. */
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
  if (options.signer.algorithm !== "Ed25519"
    || !options.signer.keyId.startsWith(`${options.presentation.holder}#`)
    || options.created !== options.presentation.presentationContext.createdAt) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  await verifyPresentationBindingsInternal(options.presentation, options.request, false);
  const proofOptions = {
    type: "DataIntegrityProof" as const,
    cryptosuite: OAN_EDDSA_JCS_2026,
    created: options.created,
    verificationMethod: options.signer.keyId,
    proofPurpose: "authentication" as const,
    challenge: options.request.challenge,
    domain: options.request.domain,
  };
  const input = presentationSignatureInput(options.presentation, proofOptions);
  const signature = new Uint8Array(await options.signer.signPreparedInput(input));
  const publicJwk = await options.signer.publicKey();
  if (signature.length !== 64 || "d" in publicJwk || !await verifyEd25519(input, signature, publicJwk)) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  return {
    ...structuredClone(options.presentation),
    proof: { ...proofOptions, proofValue: `z${base58Encode(signature)}` },
  };
}

export async function verifyVerifiablePresentationProof(
  presentation: OanVerifiablePresentation,
  publicKeyJwk: Record<string, unknown>,
): Promise<void> {
  await validateVerifiablePresentationStructure(presentation);
  const proof = presentation.proof;
  if (!proof || proof.type !== "DataIntegrityProof" || proof.cryptosuite !== OAN_EDDSA_JCS_2026
    || proof.proofPurpose !== "authentication" || !proof.verificationMethod.startsWith(`${presentation.holder}#`)
    || proof.created !== presentation.presentationContext.createdAt
    || !proof.proofValue.startsWith("z")) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  const { proof: _proof, ...unsigned } = presentation;
  const { proofValue: _proofValue, ...proofOptions } = proof;
  const input = presentationSignatureInput(unsigned as OanVerifiablePresentation, proofOptions);
  let signature: Uint8Array;
  try {
    signature = new Uint8Array(base58Decode(proof.proofValue.slice(1)));
  } catch {
    throw new OanVpError("vp_holder_proof_invalid");
  }
  if (signature.length !== 64 || !await verifyEd25519(input, signature, publicKeyJwk)) {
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
  if (Date.parse(context.createdAt) < Date.parse(request.createdAt)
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
  if (!sameStrings(presentation["@context"], OAN_VP_CONTEXTS_V1)
    || !sameStrings(presentation.type, OAN_VP_TYPES_V1)
    || presentation.presentationContext?.profile !== OAN_VP_PROFILE_V1) {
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
  const allowed = new Set(["type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "challenge", "domain", "proofValue"]);
  if (!isRecord(proof) || Object.keys(proof).some(key => !allowed.has(key))
    || proof.type !== "DataIntegrityProof" || ![OAN_EDDSA_JCS_2026, OAN_SM2_SM3_JCS_2026].includes(proof.cryptosuite)
    || proof.proofPurpose !== "authentication" || typeof proof.created !== "string" || !Number.isFinite(Date.parse(proof.created))
    || !bounded(proof.verificationMethod, 1, 1024)
    || !bounded(proof.challenge, 16, 512)
    || !bounded(proof.domain, 1, 2048)
    || !bounded(proof.proofValue, 2, 1024) || !/^z[1-9A-HJ-NP-Za-km-z]+$/.test(proof.proofValue)) {
    throw new OanVpError("vp_holder_proof_invalid");
  }
}

export function presentationSignatureInput(
  presentation: OanVerifiablePresentation,
  proofOptions: Omit<OanPresentationProof, "proofValue">,
): Uint8Array {
  const { proof: _proof, ...unsigned } = presentation;
  return new TextEncoder().encode(canonicalJson({ document: unsigned, proofOptions }));
}

export async function presentationDigest(value: unknown): Promise<string> {
  return sha256Digest(value);
}

async function sha256Digest(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(value)));
  return `sha256:${Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("")}`;
}

async function verifyEd25519(input: Uint8Array, signature: Uint8Array, jwk: Record<string, unknown>): Promise<boolean> {
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || "d" in jwk) return false;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk as JsonWebKey, "Ed25519", false, ["verify"]);
    return crypto.subtle.verify("Ed25519", key, new Uint8Array(signature), new Uint8Array(input));
  } catch {
    return false;
  }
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
