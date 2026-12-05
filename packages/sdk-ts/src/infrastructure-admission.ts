// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  INFRASTRUCTURE_ADMISSION_BINDING_PROFILE,
  INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE,
  INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE,
  INFRASTRUCTURE_ADMISSION_GRANT_PROFILE,
  INFRASTRUCTURE_ADMISSION_PROTOCOL,
  INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION,
  INFRASTRUCTURE_ADMISSION_SIGNATURE_PROFILE,
  type InfrastructureAdmissionBinding,
  type InfrastructureAdmissionCapabilities,
  type InfrastructureAdmissionChallengeRequest,
  type InfrastructureAdmissionGrant,
  type InfrastructureAdmissionProof,
  type InfrastructureOperation,
  type VcIssuerAuthorizationPolicy,
} from "../../protocol-types/src/infrastructure-admission.js";
import {
  EDDSA_JCS_2022,
  OAN_SM2_SM3_JCS_2026,
} from "../../protocol-types/src/presentation.js";
import {
  decodeMldsa44ProofValue,
  MLDSA44_JCS_2024,
} from "../../protocol-types/src/mldsa44.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import type { OanVcIssuerAuthorizationCredential } from "../../protocol-types/src/index.js";
import { canonicalJson } from "./index.js";
import {
  cryptosuiteForSigner,
  signPreparedMultibase,
  verifyPreparedMultibase,
  type OanVerificationKey,
} from "./presentation-crypto.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";
import { validateOanCredentialSchemaBindings } from "./credential-representation.js";

export const MAX_INFRASTRUCTURE_ADMISSION_BYTES = 1_048_576;
export const MAX_ADMISSION_PRESENTATION_BYTES = 16 * 1024 * 1024;
export const MAX_ADMISSION_CREDENTIALS = 256;

type AdmissionDocument = InfrastructureAdmissionCapabilities
  | InfrastructureAdmissionChallengeRequest
  | InfrastructureAdmissionGrant
  | InfrastructureAdmissionBinding;

const operationIds = new Set<InfrastructureOperation>([
  "infrastructure.admission.establish", "infrastructure.admission.refresh",
  "infrastructure.admission.disconnect", "root.resources.verify-and-publish",
  "discovery.resources.sync-authorized", "discovery.resources.sync-confirm",
  "vc-issuer.credentials.issue", "vc-issuer.status.sync",
]);

export function normalizeInfrastructureDomain(input: string): string {
  const value = input.includes("://") ? input : `https://${input}`;
  let url: URL;
  try { url = new URL(value); } catch { throw new Error("admission_request_malformed"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
    || (url.pathname !== "" && url.pathname !== "/")) throw new Error("admission_request_malformed");
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) throw new Error("admission_request_malformed");
  return url.port && url.port !== "443" ? `${host}:${url.port}` : host;
}

export function normalizeInfrastructureHttpsEndpoint(input: string): string {
  const lower = input.toLowerCase();
  if (lower.includes("/../") || lower.endsWith("/..") || lower.includes("/./")
    || lower.endsWith("/.") || lower.includes("%2e")) throw new Error("admission_request_malformed");
  let url: URL;
  try { url = new URL(input); } catch { throw new Error("admission_request_malformed"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
    || !url.hostname) {
    throw new Error("admission_request_malformed");
  }
  url.hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!url.hostname) throw new Error("admission_request_malformed");
  if (url.port === "443") url.port = "";
  if (!url.pathname) url.pathname = "/";
  return url.toString();
}

export async function signInfrastructureAdmissionDocument<T extends AdmissionDocument>(
  document: Omit<T, "proof">,
  signer: OanSigner,
  proofPurpose: InfrastructureAdmissionProof["proofPurpose"],
): Promise<T> {
  const proof: InfrastructureAdmissionProof = {
    type: "DataIntegrityProof",
    cryptosuite: cryptosuiteForSigner(signer),
    verificationMethod: signer.keyId,
    proofPurpose,
    proofValue: await signPreparedMultibase(signer, infrastructureAdmissionSignatureInput(document)),
  };
  const signed = { ...structuredClone(document), proof } as T;
  validateInfrastructureAdmissionDocument(signed);
  return signed;
}

export async function verifyInfrastructureAdmissionDocument(
  document: AdmissionDocument,
  publicKey: OanVerificationKey,
): Promise<void> {
  validateInfrastructureAdmissionDocument(document);
  if (!await verifyPreparedMultibase(
    document.proof.cryptosuite,
    infrastructureAdmissionSignatureInput(document),
    document.proof.proofValue,
    publicKey,
  )) throw new Error("admission_node_signature_invalid");
}

export function infrastructureAdmissionSignatureInput(document: object): Uint8Array {
  const unsigned = { ...document } as Record<string, unknown>;
  delete unsigned.proof;
  return new TextEncoder().encode(canonicalJson({
    profile: INFRASTRUCTURE_ADMISSION_SIGNATURE_PROFILE,
    document: unsigned,
  }));
}

export async function infrastructureAdmissionDigest(document: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(document)));
  return `sha256:${Buffer.from(digest).toString("hex")}`;
}

export async function vcIssuerAuthorizationPolicyDigest(
  policy: VcIssuerAuthorizationPolicy,
): Promise<string> {
  validateVcIssuerAuthorizationPolicy(policy);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(policy)));
  return `sha256:${Buffer.from(digest).toString("hex")}`;
}

export function validateVcIssuerAuthorizationPolicy(
  policy: VcIssuerAuthorizationPolicy,
): void {
  if (!validStrings(policy.authorizedCredentialTypes)
    || !policy.authorizedCredentialTypes.every((value, index) => value === value.trim()
      && Buffer.byteLength(value, "utf8") <= 256
      && (index === 0 || policy.authorizedCredentialTypes[index - 1] < value))
    || !isNormalizedEndpoint(policy.credentialStatusEndpoint)) {
    throw new Error("vc_issuer_policy_invalid");
  }
}

export function validateVcIssuerAuthorizationCredentialShape(
  credential: OanVcIssuerAuthorizationCredential,
): void {
  const value = credential as unknown as Record<string, unknown>;
  try {
    validateOanCredentialSchemaBindings(value);
  } catch {
    throw new Error("vc_issuer_credential_invalid");
  }
  const subject = isRecord(value.credentialSubject) ? value.credentialSubject : undefined;
  const schema = isRecord(value.credentialSchema) ? value.credentialSchema : undefined;
  if (!Array.isArray(value.type)
    || value.type.length !== 2
    || value.type[0] !== "VerifiableCredential"
    || value.type[1] !== "OANVCIssuerAuthorizationCredential"
    || !subject
    || subject.role !== "vc_issuer"
    || subject.subjectType !== "infrastructure_node"
    || subject.resourceType !== "vc_issuer_node"
    || !isNormalizedEndpoint(subject.endpoint)
    || !Array.isArray(subject.authorizedDomains)
    || subject.authorizedDomains.length !== 0
    || !isDigest(subject.didDocumentHash)
    || !isDigest(subject.governancePolicyHash)
    || !isRecord(value.credentialStatus)
    || value.credentialStatus.type !== "OANCredentialStatus"
    || value.credentialStatus.credentialId !== value.id
    || value.credentialStatus.subjectDid !== subject.id
    || value.credentialStatus.issuerDid !== value.issuer
    || !schema
    || schema.id !== "https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential"
    || schema.type !== "JsonSchema") {
    throw new Error("vc_issuer_credential_invalid");
  }
  validateVcIssuerAuthorizationPolicy({
    authorizedCredentialTypes: subject.authorizedCredentialTypes as string[],
    credentialStatusEndpoint: subject.credentialStatusEndpoint as string,
  });
}

export function assertVcIssuerGrantScope(
  grant: InfrastructureAdmissionGrant,
  requestedCredentialTypes: readonly string[],
): void {
  validateInfrastructureAdmissionDocument(grant);
  if (grant.role !== "vc_issuer" || !grant.authorizedCredentialTypes
    || !validStrings(requestedCredentialTypes)
    || requestedCredentialTypes.some(value => !grant.authorizedCredentialTypes?.includes(value))
    || grant.allowedOperations.some(operation => !operation.startsWith("vc-issuer."))) {
    throw new Error("admission_role_scope_mismatch");
  }
}

export function parseInfrastructureAdmissionJson(input: string): AdmissionDocument {
  if (new TextEncoder().encode(input).length > MAX_INFRASTRUCTURE_ADMISSION_BYTES) {
    throw new Error("admission_request_malformed");
  }
  let value: unknown;
  try { value = parseJsonWithoutDuplicateKeys(input); } catch { throw new Error("admission_request_malformed"); }
  validateInfrastructureAdmissionDocument(value);
  return value;
}

export function negotiateInfrastructureCapabilities(
  capabilities: InfrastructureAdmissionCapabilities,
  requested: Pick<InfrastructureAdmissionChallengeRequest, "role" | "supportedVpProfiles" | "supportedCryptosuites" | "supportedProtocolVersions">,
): { vpProfile: string; cryptosuite: string; protocolVersion: string } {
  validateInfrastructureAdmissionDocument(capabilities);
  if (!capabilities.roles.includes(requested.role)) throw new Error("admission_role_scope_mismatch");
  const vpProfile = capabilities.vpProfiles.find(value => requested.supportedVpProfiles.includes(value));
  const cryptosuite = capabilities.vpCryptosuites.find(value => requested.supportedCryptosuites.includes(value));
  const protocolVersion = requested.supportedProtocolVersions.find(value => value === capabilities.protocolVersion);
  if (!vpProfile || !cryptosuite || !protocolVersion) throw new Error("admission_protocol_unsupported");
  return { vpProfile, cryptosuite, protocolVersion };
}

export function validateInfrastructureAdmissionDocument(value: unknown): asserts value is AdmissionDocument {
  if (!isRecord(value) || typeof value.profile !== "string" || !isRecord(value.proof)) {
    throw new Error("admission_request_malformed");
  }
  switch (value.profile) {
    case INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE: validateCapabilities(value); break;
    case INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE: validateChallenge(value); break;
    case INFRASTRUCTURE_ADMISSION_GRANT_PROFILE: validateGrant(value); break;
    case INFRASTRUCTURE_ADMISSION_BINDING_PROFILE: validateBinding(value); break;
    default: throw new Error("admission_protocol_unsupported");
  }
}

function validateCapabilities(value: Record<string, unknown>): void {
  exactKeys(value, ["profile", "protocol", "protocolVersion", "rootDid", "vpProfiles", "vpCryptosuites", "credentialTypes", "credentialCryptosuites", "roles", "operations", "maxPresentationBytes", "maxCredentials", "issuedAt", "expiresAt", "proof"]);
  if (value.protocol !== INFRASTRUCTURE_ADMISSION_PROTOCOL || value.protocolVersion !== INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION
    || !isDid(value.rootDid) || !validStrings(value.vpProfiles) || !validStrings(value.vpCryptosuites)
    || !validStrings(value.credentialTypes) || !validStrings(value.credentialCryptosuites) || !validRoles(value.roles) || !validOperations(value.operations)
    || !positiveInteger(value.maxPresentationBytes) || value.maxPresentationBytes > MAX_ADMISSION_PRESENTATION_BYTES
    || !positiveInteger(value.maxCredentials) || value.maxCredentials > MAX_ADMISSION_CREDENTIALS
    || !orderedTimes(value.issuedAt, value.expiresAt)) throw new Error("admission_request_malformed");
  validateProof(value.proof, value.rootDid, "assertionMethod");
}

function validateChallenge(value: Record<string, unknown>): void {
  exactKeys(value, ["profile", "requestId", "idempotencyKey", "subjectDid", "role", "instanceId", "bootId", "verificationMethodId", "endpoint", "didDocumentStableHash", "clientNonce", "supportedVpProfiles", "supportedCryptosuites", "supportedProtocolVersions", "proof"]);
  if (!bounded(value.requestId, 1, 256) || !bounded(value.idempotencyKey, 16, 256) || !isDid(value.subjectDid)
    || !validRoles([value.role]) || !bounded(value.instanceId, 1, 256) || !bounded(value.bootId, 16, 256)
    || !methodFor(value.verificationMethodId, value.subjectDid) || !isNormalizedEndpoint(value.endpoint)
    || !isDigest(value.didDocumentStableHash) || !bounded(value.clientNonce, 16, 512)
    || !validStrings(value.supportedVpProfiles) || !validStrings(value.supportedCryptosuites)
    || !validStrings(value.supportedProtocolVersions)) throw new Error("admission_request_malformed");
  validateProof(value.proof, value.subjectDid, "authentication");
}

function validateGrant(value: Record<string, unknown>): void {
  exactKeys(value, ["profile", "grantId", "sessionId", "subjectDid", "role", "instanceId", "bootId", "verificationMethodId", "allowedOperations", "authorizedDomains", "authorizedCredentialTypes", "credentialStatusEndpoint", "endpoint", "credentialDigests", "governanceVersion", "policyVersion", "credentialPolicyVersion", "admissionEpoch", "issuedAt", "expiresAt", "reauthenticateAfter", "rootDid", "proof"], ["authorizedCredentialTypes", "credentialStatusEndpoint"]);
  if (!bounded(value.grantId, 1, 256) || !bounded(value.sessionId, 1, 256) || !isDid(value.subjectDid)
    || !isDid(value.rootDid) || !validRoles([value.role]) || !bounded(value.instanceId, 1, 256)
    || !bounded(value.bootId, 16, 256) || !methodFor(value.verificationMethodId, value.subjectDid)
    || !validOperations(value.allowedOperations) || !validStrings(value.authorizedDomains, true)
    || !(value.authorizedDomains as unknown[]).every(isNormalizedDomain) || !isNormalizedEndpoint(value.endpoint)
    || !validStrings(value.credentialDigests) || !(value.credentialDigests as unknown[]).every(isDigest)
    || !bounded(value.governanceVersion, 1, 256) || !bounded(value.policyVersion, 1, 256) || !bounded(value.credentialPolicyVersion, 1, 256)
    || !nonNegativeInteger(value.admissionEpoch) || !orderedTimes(value.issuedAt, value.reauthenticateAfter)
    || !orderedTimes(value.reauthenticateAfter, value.expiresAt)) throw new Error("admission_request_malformed");
  const issuerScope = validStrings(value.authorizedCredentialTypes)
    && (value.authorizedCredentialTypes as string[]).every((item, index, values) => item === item.trim()
      && Buffer.byteLength(item, "utf8") <= 256
      && (index === 0 || values[index - 1] < item))
    && isNormalizedEndpoint(value.credentialStatusEndpoint);
  const operations = value.allowedOperations as InfrastructureOperation[];
  const operationsMatchRole = operations.every(operation => (
    value.role === "registrar" && operation === "root.resources.verify-and-publish"
  ) || (
    value.role === "discovery" && ["discovery.resources.sync-authorized", "discovery.resources.sync-confirm"].includes(operation)
  ) || (
    value.role === "vc_issuer" && ["vc-issuer.credentials.issue", "vc-issuer.status.sync"].includes(operation)
  ));
  if ((value.role === "vc_issuer") !== issuerScope
    || (value.role === "vc_issuer" && (value.authorizedDomains as string[]).length !== 0)
    || !operationsMatchRole) throw new Error("admission_role_scope_mismatch");
  validateProof(value.proof, value.rootDid, "assertionMethod");
}

function validateBinding(value: Record<string, unknown>): void {
  exactKeys(value, ["profile", "sessionId", "grantDigest", "upstreamEnvelopeDigest", "method", "path", "signedAt", "verificationMethodId", "proof"]);
  if (!bounded(value.sessionId, 1, 256) || !isDigest(value.grantDigest) || !isDigest(value.upstreamEnvelopeDigest)
    || !["GET", "POST", "PUT", "PATCH", "DELETE"].includes(String(value.method))
    || typeof value.path !== "string" || normalizeAdmissionPath(value.path) !== value.path
    || !validTime(value.signedAt) || value.verificationMethodId !== (value.proof as Record<string, unknown>).verificationMethod) {
    throw new Error("admission_binding_invalid");
  }
  const controller = String(value.verificationMethodId).split("#", 1)[0];
  validateProof(value.proof, controller, "authentication");
}

function validateProof(value: unknown, controller: unknown, purpose: string): void {
  if (!isRecord(value)) throw new Error("admission_node_signature_invalid");
  exactKeys(value, ["type", "cryptosuite", "verificationMethod", "proofPurpose", "proofValue"]);
  if (value.type !== "DataIntegrityProof"
    || ![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(String(value.cryptosuite) as never)
    || value.proofPurpose !== purpose || !methodFor(value.verificationMethod, controller)
    || !validAdmissionProofValue(value.cryptosuite, value.proofValue)) {
    throw new Error("admission_node_signature_invalid");
  }
}

function validAdmissionProofValue(cryptosuite: unknown, proofValue: unknown): boolean {
  if (typeof proofValue !== "string") return false;
  if (cryptosuite === MLDSA44_JCS_2024) {
    try {
      decodeMldsa44ProofValue(proofValue);
      return true;
    } catch {
      return false;
    }
  }
  return bounded(proofValue, 2, 1024) && /^z[1-9A-HJ-NP-Za-km-z]+$/.test(proofValue);
}

function exactKeys(value: Record<string, unknown>, keys: string[], optional: string[] = []): void {
  const allowed = new Set(keys);
  const required = keys.filter(key => !optional.includes(key));
  if (required.some(key => !(key in value)) || Object.keys(value).some(key => !allowed.has(key))) {
    throw new Error("admission_request_malformed");
  }
}

function validStrings(value: unknown, allowEmpty = false): value is string[] {
  return Array.isArray(value) && value.length <= 64 && (allowEmpty || value.length > 0)
    && value.every(item => bounded(item, 1, 1024)) && new Set(value).size === value.length;
}

function validRoles(value: unknown): boolean {
  return Array.isArray(value) && value.length > 0 && value.length <= 3
    && value.every(item => ["registrar", "discovery", "vc_issuer"].includes(String(item)))
    && new Set(value).size === value.length;
}

function validOperations(value: unknown): boolean {
  return Array.isArray(value) && value.length > 0 && value.length <= operationIds.size
    && value.every(item => operationIds.has(item as InfrastructureOperation)) && new Set(value).size === value.length;
}

function isDid(value: unknown): value is string {
  return typeof value === "string" && /^did:oan:[1-9A-HJ-NP-Za-km-z]{5}:[1-9A-HJ-NP-Za-km-z]{32}$/.test(value);
}

function isDigest(value: unknown): value is string { return typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value); }
function bounded(value: unknown, min: number, max: number): value is string { return typeof value === "string" && Buffer.byteLength(value, "utf8") >= min && Buffer.byteLength(value, "utf8") <= max; }
function positiveInteger(value: unknown): value is number { return Number.isSafeInteger(value) && Number(value) > 0; }
function nonNegativeInteger(value: unknown): value is number { return Number.isSafeInteger(value) && Number(value) >= 0; }
function validTime(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) return false;
  const parsed = Date.parse(value);
  const canonical = value.includes(".") ? value : value.replace(/Z$/, ".000Z");
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === canonical;
}
function orderedTimes(left: unknown, right: unknown): boolean { return validTime(left) && validTime(right) && Date.parse(left) < Date.parse(right); }
function methodFor(value: unknown, controller: unknown): value is string { return typeof value === "string" && typeof controller === "string" && value.startsWith(`${controller}#`) && bounded(value, 1, 1024); }
function isNormalizedDomain(value: unknown): value is string { try { return typeof value === "string" && normalizeInfrastructureDomain(value) === value; } catch { return false; } }
function isNormalizedEndpoint(value: unknown): value is string { try { return typeof value === "string" && normalizeInfrastructureHttpsEndpoint(value) === value; } catch { return false; } }
function isRecord(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }

function normalizeAdmissionPath(input: string): string {
  const lower = input.toLowerCase();
  if (!input.startsWith("/") || Buffer.byteLength(input, "utf8") > 4096
    || /[?#\\%]/.test(input) || input.includes("//") || lower.includes("/./")
    || lower.endsWith("/.") || lower.includes("/../") || lower.endsWith("/..")
    || /[\u0000-\u001f\u007f]/.test(input)) throw new Error("admission_binding_invalid");
  return input;
}
