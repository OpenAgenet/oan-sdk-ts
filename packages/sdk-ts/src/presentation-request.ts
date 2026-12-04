// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  OAN_VP_REQUEST_PROFILE,
  OAN_PRESENTATION_REQUEST_SIGNATURE,
  EDDSA_JCS_2022,
  OAN_SM2_SM3_JCS_2026,
  OAN_VP_CONTEXTS,
  OanVpError,
  type OanCredentialRequirement,
  type OanCredentialRequirementItem,
  type OanPresentationRequest,
  type OanRequestBinding,
  type OanSignedPresentationRequest,
} from "../../protocol-types/src/presentation.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import { MLDSA44_JCS_2024 } from "../../protocol-types/src/mldsa44.js";
import type { OanVerificationKey } from "./presentation-crypto.js";
import { INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE } from "../../protocol-types/src/infrastructure-admission.js";
import { canonicalJson } from "./index.js";
import { cryptosuiteForSigner, signPreparedMultibase, verifyPreparedMultibase } from "./presentation-crypto.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";

export const DEFAULT_PRESENTATION_REQUEST_LIFETIME_MS = 60_000;
export const MAX_PRESENTATION_REQUEST_BYTES = 65_536;
export const MAX_SIGNED_PRESENTATION_REQUEST_BYTES = 131_072;
export const MAX_CREDENTIAL_REQUIREMENTS = 32;
export const MAX_REQUIRED_CLAIMS = 64;

export interface CreatePresentationRequestOptions {
  requestId: string;
  verifier: string;
  expectedHolder: string;
  purpose: string;
  challenge: string;
  domain: string;
  createdAt: string;
  expiresAt: string;
  sessionId: string;
  protocol: string;
  protocolVersion?: string;
  operation: string;
  requiredCredentials?: OanCredentialRequirementItem[];
  optionalCredentials?: OanCredentialRequirementItem[];
  requestBinding?: OanRequestBinding;
}

export function createPresentationRequest(options: CreatePresentationRequestOptions): OanPresentationRequest {
  const request: OanPresentationRequest = {
    profile: OAN_VP_REQUEST_PROFILE,
    requestId: options.requestId,
    verifier: options.verifier,
    expectedHolder: options.expectedHolder,
    audience: options.expectedHolder,
    purpose: options.purpose,
    challenge: options.challenge,
    domain: options.domain,
    createdAt: options.createdAt,
    expiresAt: options.expiresAt,
    sessionId: options.sessionId,
    protocol: options.protocol,
    protocolVersion: options.protocolVersion,
    operation: options.operation,
    requiredCredentials: options.requiredCredentials ?? [],
    optionalCredentials: options.optionalCredentials ?? [],
    requestBinding: options.requestBinding,
  };
  validatePresentationRequest(request);
  return request;
}

export function parsePresentationRequest(value: unknown): OanPresentationRequest {
  if (!isRecord(value)) throw new OanVpError("vp_malformed");
  const allowed = new Set([
    "profile", "requestId", "verifier", "expectedHolder", "audience", "purpose", "challenge", "domain",
    "createdAt", "expiresAt", "sessionId", "protocol", "protocolVersion", "operation",
    "requiredCredentials", "optionalCredentials", "requestBinding",
  ]);
  if (Object.keys(value).some(key => !allowed.has(key))) throw new OanVpError("vp_malformed");
  const request = value as unknown as OanPresentationRequest;
  validatePresentationRequest(request);
  return request;
}

export function parsePresentationRequestJson(input: string): OanPresentationRequest {
  try {
    if (new TextEncoder().encode(input).length > MAX_PRESENTATION_REQUEST_BYTES) throw new OanVpError("vp_too_large");
    return parsePresentationRequest(parseJsonWithoutDuplicateKeys(input));
  } catch (error) {
    if (error instanceof OanVpError) throw error;
    throw new OanVpError("vp_malformed");
  }
}

export async function signPresentationRequest(
  request: OanPresentationRequest,
  signer: OanSigner,
): Promise<OanSignedPresentationRequest> {
  validatePresentationRequest(request);
  if (!signer.keyId.startsWith(`${request.verifier}#`)) throw new OanVpError("vp_malformed");
  const cryptosuite = cryptosuiteForSigner(signer);
  const proofConfiguration = cryptosuite === MLDSA44_JCS_2024 ? {
    "@context": [...OAN_VP_CONTEXTS] as [...typeof OAN_VP_CONTEXTS],
    type: "DataIntegrityProof" as const,
    cryptosuite,
    created: request.createdAt,
    verificationMethod: signer.keyId,
    proofPurpose: "authentication" as const,
  } : undefined;
  const proofValue = await signPreparedMultibase(
    signer,
    proofConfiguration
      ? await mldsa44PresentationRequestSignatureInput(request, proofConfiguration)
      : presentationRequestSignatureInput(request),
  );
  return {
    request,
    signature: proofConfiguration ? {...proofConfiguration, proofValue} : {
      type: "DataIntegrityProof",
      cryptosuite,
      verificationMethod: signer.keyId,
      proofPurpose: "authentication",
      proofValue,
    },
  };
}

export async function verifySignedPresentationRequest(
  signed: OanSignedPresentationRequest,
  publicKey: OanVerificationKey,
): Promise<void> {
  validateSignedPresentationRequestShape(signed);
  if (!await verifyPreparedMultibase(
    signed.signature.cryptosuite,
    signed.signature.cryptosuite === MLDSA44_JCS_2024
      ? await mldsa44PresentationRequestSignatureInput(signed.request, proofWithoutValue(signed.signature))
      : presentationRequestSignatureInput(signed.request),
    signed.signature.proofValue,
    publicKey,
  )) throw new OanVpError("vp_request_signature_invalid");
}

export function parseSignedPresentationRequestJson(input: string): OanSignedPresentationRequest {
  try {
    if (new TextEncoder().encode(input).length > MAX_SIGNED_PRESENTATION_REQUEST_BYTES) {
      throw new OanVpError("vp_too_large");
    }
    const value = parseJsonWithoutDuplicateKeys(input);
    if (!isRecord(value) || Object.keys(value).some(key => !["request", "signature"].includes(key))) {
      throw new OanVpError("vp_malformed");
    }
    const signed = value as unknown as OanSignedPresentationRequest;
    validateSignedPresentationRequestShape(signed);
    return signed;
  } catch (error) {
    if (error instanceof OanVpError) throw error;
    throw new OanVpError("vp_malformed");
  }
}

export function presentationRequestSignatureInput(request: OanPresentationRequest): Uint8Array {
  validatePresentationRequest(request);
  return new TextEncoder().encode(canonicalJson({
    profile: OAN_PRESENTATION_REQUEST_SIGNATURE,
    request,
  }));
}

async function mldsa44PresentationRequestSignatureInput(
  request: OanPresentationRequest,
  proofConfiguration: Omit<OanSignedPresentationRequest["signature"], "proofValue">,
): Promise<Uint8Array> {
  const proofHash = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(canonicalJson(proofConfiguration)),
  ));
  const documentHash = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(canonicalJson({...request, "@context": proofConfiguration["@context"]})),
  ));
  const input = new Uint8Array(64);
  input.set(proofHash);
  input.set(documentHash, 32);
  return input;
}

function proofWithoutValue(
  proof: OanSignedPresentationRequest["signature"],
): Omit<OanSignedPresentationRequest["signature"], "proofValue"> {
  const {proofValue: _proofValue, ...configuration} = proof;
  return configuration;
}

function validateSignedPresentationRequestShape(signed: OanSignedPresentationRequest): void {
  if (!isRecord(signed) || !isRecord(signed.signature)) throw new OanVpError("vp_malformed");
  validatePresentationRequest(signed.request);
  const proof = signed.signature;
  if (Object.keys(proof).some(key => !["@context", "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "proofValue"].includes(key))
    || proof.type !== "DataIntegrityProof"
    || ![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(proof.cryptosuite)
    || proof.proofPurpose !== "authentication"
    || !proof.verificationMethod.startsWith(`${signed.request.verifier}#`)
    || !bounded(proof.verificationMethod, 1, 1024)
    || (proof.cryptosuite === MLDSA44_JCS_2024
      ? !Array.isArray(proof["@context"]) || proof["@context"].length !== OAN_VP_CONTEXTS.length
        || proof["@context"].some((entry, index) => entry !== OAN_VP_CONTEXTS[index])
        || proof.created !== signed.request.createdAt
        || typeof proof.proofValue !== "string" || proof.proofValue.length !== 3228
        || !/^u[A-Za-z0-9_-]+$/.test(proof.proofValue)
      : proof["@context"] !== undefined || proof.created !== undefined
        || !bounded(proof.proofValue, 2, 1024)
        || !/^z[1-9A-HJ-NP-Za-km-z]+$/.test(proof.proofValue))) {
    throw new OanVpError("vp_request_signature_invalid");
  }
}

export function validatePresentationRequest(request: OanPresentationRequest): void {
  if (request.profile !== OAN_VP_REQUEST_PROFILE) throw new OanVpError("vp_profile_unsupported");
  if (!bounded(request.requestId, 1, 256) || !bounded(request.verifier, 1, 512)
    || !bounded(request.expectedHolder, 1, 512) || !bounded(request.audience, 1, 512)
    || !bounded(request.purpose, 1, 128) || !bounded(request.challenge, 16, 512)
    || !bounded(request.domain, 1, 2048) || !bounded(request.sessionId, 1, 256)
    || !bounded(request.protocol, 1, 64) || !bounded(request.operation, 1, 256)) {
    throw new OanVpError("vp_malformed");
  }
  if (request.audience !== request.expectedHolder) throw new OanVpError("vp_audience_mismatch");
  if (request.protocolVersion !== undefined && !bounded(request.protocolVersion, 1, 64)) {
    throw new OanVpError("vp_malformed");
  }
  const created = parseTime(request.createdAt);
  const expires = parseTime(request.expiresAt);
  if (expires <= created || expires - created > DEFAULT_PRESENTATION_REQUEST_LIFETIME_MS) {
    throw new OanVpError("vp_request_expired");
  }
  if (!Array.isArray(request.requiredCredentials) || !Array.isArray(request.optionalCredentials)
    || request.requiredCredentials.length + request.optionalCredentials.length > MAX_CREDENTIAL_REQUIREMENTS) {
    throw new OanVpError("vp_malformed");
  }
  for (const requirement of [...request.requiredCredentials, ...request.optionalCredentials]) validateRequirementItem(requirement);
  if (request.requestBinding) {
    validateRequestBinding(request.requestBinding, request.expectedHolder);
    if (request.requestBinding.infrastructureAdmission !== undefined
      && (request.protocol !== "oan-infrastructure-admission" || request.protocolVersion !== "1.0"
        || !([["infrastructure-node-admission", "infrastructure.admission.establish"], ["infrastructure-node-reauthentication", "infrastructure.admission.refresh"]]
          .some(([purpose, operation]) => request.purpose === purpose && request.operation === operation))
        || normalizeAdmissionDomain(request.domain) !== request.domain
        || normalizeAdmissionEndpoint(request.requestBinding.target) !== request.requestBinding.target)) {
      throw new OanVpError("vp_malformed");
    }
  }
}

export async function requestBindingDigest(binding: OanRequestBinding | undefined): Promise<string | undefined> {
  if (!binding) return undefined;
  validateRequestBinding(binding);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(binding)));
  return `sha256:${Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("")}`;
}

export async function presentationRequestDigest(request: OanPresentationRequest): Promise<string> {
  validatePresentationRequest(request);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(request)));
  return `sha256:${Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("")}`;
}

export function requiredCredentialsSatisfied(
  request: OanPresentationRequest,
  credentials: Record<string, unknown>[],
): boolean {
  validatePresentationRequest(request);
  const credentialOwner = new Array<number | undefined>(credentials.length).fill(undefined);
  const assign = (itemIndex: number, visited: boolean[]): boolean => {
    for (let credentialIndex = 0; credentialIndex < credentials.length; credentialIndex += 1) {
      if (visited[credentialIndex]
        || !requirementAlternatives(request.requiredCredentials[itemIndex])
          .some(requirement => credentialMatches(requirement, credentials[credentialIndex]))) {
        continue;
      }
      visited[credentialIndex] = true;
      const previousItem = credentialOwner[credentialIndex];
      if (previousItem === undefined || assign(previousItem, visited)) {
        credentialOwner[credentialIndex] = itemIndex;
        return true;
      }
    }
    return false;
  };
  return request.requiredCredentials.every((_, itemIndex) =>
    assign(itemIndex, new Array(credentials.length).fill(false) as boolean[]));
}

function validateRequirementItem(item: OanCredentialRequirementItem): void {
  if (isRecord(item) && Object.keys(item).length === 1 && Array.isArray(item.oneOf)) {
    if (item.oneOf.length < 1 || item.oneOf.length > MAX_CREDENTIAL_REQUIREMENTS) {
      throw new OanVpError("vp_malformed");
    }
    for (const requirement of item.oneOf) validateRequirement(requirement);
    return;
  }
  validateRequirement(item as OanCredentialRequirement);
}

function requirementAlternatives(item: OanCredentialRequirementItem): OanCredentialRequirement[] {
  return "oneOf" in item ? item.oneOf : [item];
}

function credentialMatches(requirement: OanCredentialRequirement, credential: Record<string, unknown>): boolean {
  const types = typeof credential.type === "string"
    ? [credential.type]
    : Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === "string") : [];
  if (!types.includes(requirement.type)) return false;
  const issuer = typeof credential.issuer === "string"
    ? credential.issuer
    : isRecord(credential.issuer) && typeof credential.issuer.id === "string" ? credential.issuer.id : undefined;
  if (requirement.trustedIssuers.length > 0 && (issuer === undefined || !requirement.trustedIssuers.includes(issuer))) {
    return false;
  }
  return requirement.requiredClaims.every(pointer => resolveJsonPointer(credential, pointer) !== undefined);
}

function resolveJsonPointer(value: unknown, pointer: string): unknown {
  let current = value;
  for (const encodedSegment of pointer.split("/").slice(1)) {
    const segment = encodedSegment.replace(/~1/g, "/").replace(/~0/g, "~");
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(segment)) return undefined;
      current = current[Number(segment)];
    } else if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, segment)) {
      current = current[segment];
    } else {
      return undefined;
    }
  }
  return current;
}

function validateRequirement(requirement: OanCredentialRequirement): void {
  const allowed = new Set(["type", "trustedIssuers", "requiredClaims"]);
  if (!isRecord(requirement) || Object.keys(requirement).some(key => !allowed.has(key))
    || !bounded(requirement.type, 1, 256)
    || !Array.isArray(requirement.trustedIssuers) || !Array.isArray(requirement.requiredClaims)
    || requirement.requiredClaims.length > MAX_REQUIRED_CLAIMS
    || new Set(requirement.trustedIssuers).size !== requirement.trustedIssuers.length
    || new Set(requirement.requiredClaims).size !== requirement.requiredClaims.length
    || requirement.trustedIssuers.some(value => !bounded(value, 1, 512))
    || requirement.requiredClaims.some(value => typeof value !== "string" || !isRestrictedJsonPointer(value))) {
    throw new OanVpError("vp_malformed");
  }
}

function validateRequestBinding(binding: OanRequestBinding, expectedHolder?: string): void {
  const allowed = new Set(["httpMethod", "target", "contentType", "businessPayloadDigest", "serviceRef", "infrastructureAdmission"]);
  if (!isRecord(binding) || Object.keys(binding).some(key => !allowed.has(key))
    || !bounded(binding.target, 1, 4096)
    || !bounded(binding.serviceRef, 1, 1024)
    || (binding.httpMethod !== undefined && (!bounded(binding.httpMethod, 1, 16) || !/^[A-Z]+$/.test(binding.httpMethod)))
    || (binding.contentType !== undefined && !bounded(binding.contentType, 1, 256))
    || (binding.businessPayloadDigest !== undefined && !/^sha256:[0-9a-fA-F]{64}$/.test(binding.businessPayloadDigest))) {
    throw new OanVpError("vp_malformed");
  }
  if (binding.infrastructureAdmission !== undefined) {
    const value = binding.infrastructureAdmission;
    const keys = ["profile", "instanceId", "bootId", "verificationMethodId", "role", "challengeRequestDigest", "vpCryptosuite", "credentialCryptosuites", "maxPresentationBytes", "maxCredentials"];
    if (!isRecord(value) || Object.keys(value).length !== keys.length || Object.keys(value).some(key => !keys.includes(key))
      || value.profile !== INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE
      || !bounded(value.instanceId, 1, 256) || !bounded(value.bootId, 16, 256)
      || !bounded(value.verificationMethodId, 1, 1024)
      || !value.verificationMethodId.includes("#") || value.verificationMethodId.endsWith("#")
      || (expectedHolder !== undefined && !value.verificationMethodId.startsWith(`${expectedHolder}#`))
      || !["registrar", "discovery", "vc_issuer"].includes(value.role)
      || !/^sha256:[0-9a-f]{64}$/.test(value.challengeRequestDigest)
      || ![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(value.vpCryptosuite)
      || !Array.isArray(value.credentialCryptosuites) || value.credentialCryptosuites.length === 0
      || value.credentialCryptosuites.length > 64 || new Set(value.credentialCryptosuites).size !== value.credentialCryptosuites.length
      || value.credentialCryptosuites.some(suite => ![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(suite))
      || !Number.isSafeInteger(value.maxPresentationBytes) || value.maxPresentationBytes <= 0 || value.maxPresentationBytes > 16 * 1024 * 1024
      || !Number.isSafeInteger(value.maxCredentials) || value.maxCredentials <= 0 || value.maxCredentials > 256) {
      throw new OanVpError("vp_malformed");
    }
  }
}

function isRestrictedJsonPointer(pointer: string): boolean {
  return pointer.startsWith("/") && new TextEncoder().encode(pointer).length <= 512
    && pointer.split("/").slice(1).every(segment => segment.length > 0
      && !segment.includes("*") && !segment.includes("..") && /^(?:[^~]|~[01])*$/.test(segment));
}

function normalizeAdmissionDomain(input: string): string {
  let url: URL;
  try { url = new URL(input.includes("://") ? input : `https://${input}`); } catch { throw new OanVpError("vp_malformed"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
    || (url.pathname !== "" && url.pathname !== "/")) throw new OanVpError("vp_malformed");
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) throw new OanVpError("vp_malformed");
  return url.port && url.port !== "443" ? `${host}:${url.port}` : host;
}

function normalizeAdmissionEndpoint(input: string): string {
  const lower = input.toLowerCase();
  if (lower.includes("/../") || lower.endsWith("/..") || lower.includes("/./")
    || lower.endsWith("/.") || lower.includes("%2e")) throw new OanVpError("vp_malformed");
  let url: URL;
  try { url = new URL(input); } catch { throw new OanVpError("vp_malformed"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || !url.hostname) {
    throw new OanVpError("vp_malformed");
  }
  url.hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!url.hostname) throw new OanVpError("vp_malformed");
  if (url.port === "443") url.port = "";
  if (!url.pathname) url.pathname = "/";
  return url.toString();
}

function parseTime(value: string): number {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw new OanVpError("vp_malformed");
  return parsed;
}

function bounded(value: unknown, min: number, max: number): value is string {
  if (typeof value !== "string") return false;
  const length = new TextEncoder().encode(value).length;
  return length >= min && length <= max;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
