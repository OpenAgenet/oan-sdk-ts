// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  OAN_VP_REQUEST_PROFILE_V1,
  OanVpError,
  type OanCredentialRequirement,
  type OanCredentialRequirementItem,
  type OanPresentationRequest,
  type OanRequestBinding,
} from "../../protocol-types/src/presentation.js";
import { canonicalJson } from "./index.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";

export const DEFAULT_PRESENTATION_REQUEST_LIFETIME_MS = 60_000;
export const MAX_PRESENTATION_REQUEST_BYTES = 65_536;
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
    profile: OAN_VP_REQUEST_PROFILE_V1,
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

export function validatePresentationRequest(request: OanPresentationRequest): void {
  if (request.profile !== OAN_VP_REQUEST_PROFILE_V1) throw new OanVpError("vp_profile_unsupported");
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
  if (request.requestBinding) validateRequestBinding(request.requestBinding);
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

/**
 * Evaluates deterministic request predicates only. Proof, status and local
 * issuer-trust checks remain the caller's responsibility. A credential may
 * satisfy at most one top-level required item in Profile v1.
 */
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

function validateRequestBinding(binding: OanRequestBinding): void {
  const allowed = new Set(["httpMethod", "target", "contentType", "businessPayloadDigest", "serviceRef"]);
  if (!isRecord(binding) || Object.keys(binding).some(key => !allowed.has(key))
    || !bounded(binding.target, 1, 4096)
    || !bounded(binding.serviceRef, 1, 1024)
    || (binding.httpMethod !== undefined && (!bounded(binding.httpMethod, 1, 16) || !/^[A-Z]+$/.test(binding.httpMethod)))
    || (binding.contentType !== undefined && !bounded(binding.contentType, 1, 256))
    || (binding.businessPayloadDigest !== undefined && !/^sha256:[0-9a-fA-F]{64}$/.test(binding.businessPayloadDigest))) {
    throw new OanVpError("vp_malformed");
  }
}

function isRestrictedJsonPointer(pointer: string): boolean {
  return pointer.startsWith("/") && new TextEncoder().encode(pointer).length <= 512
    && pointer.split("/").slice(1).every(segment => segment.length > 0
      && !segment.includes("*") && !segment.includes("..") && /^(?:[^~]|~[01])*$/.test(segment));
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
