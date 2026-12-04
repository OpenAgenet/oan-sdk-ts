// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { OanVpError } from "../../protocol-types/src/presentation.js";
import { MLDSA44_PROOF_VALUE_LENGTH } from "../../protocol-types/src/mldsa44.js";
import { builtinCredentialPolicy } from "./credential-policy.js";
import { MAX_PRESENTATION_BYTES } from "./presentation.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";

const VC_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const OAN_CREDENTIAL_CONTEXT = "https://www.openagenet.xyz/ns/credentials";
const ENVELOPED_VC_TYPE = "EnvelopedVerifiableCredential";
const OAN_CREDENTIAL_TYPES = new Set([
  "OANInfrastructureAuthorizationCredential",
  "OANVCIssuerAuthorizationCredential",
  "OANResourceRegistrationCredential",
  "OANBusinessFactCredential",
  "OANQualificationCredential",
  "OANAuditResultCredential",
  "OANSelfClaimedCapabilityCredential",
]);
const PROOF_FIELDS = new Set(["@context", "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "proofValue"]);
const OAN_TOP_LEVEL_FIELDS = new Set([
  "@context", "id", "type", "issuer", "validFrom", "validUntil", "credentialSubject",
  "credentialStatus", "credentialSchema", "proof",
]);
const STATUS_FIELDS = new Set(["id", "type", "credentialId", "subjectDid", "issuerDid"]);
const OAN_SUBJECT_FIELDS: Record<string, readonly string[]> = {
  OANInfrastructureAuthorizationCredential: [
    "id", "role", "subjectType", "resourceType", "endpoint", "authorizedDomains",
    "didDocumentHash", "authorizedCredentialTypes", "credentialStatusEndpoint", "governancePolicyHash",
  ],
  OANVCIssuerAuthorizationCredential: [
    "id", "role", "subjectType", "resourceType", "endpoint", "authorizedDomains",
    "didDocumentHash", "authorizedCredentialTypes", "credentialStatusEndpoint", "governancePolicyHash",
  ],
  OANResourceRegistrationCredential: [
    "id", "resourceType", "subjectType", "registrarDid", "didDocumentHash", "metadataHash",
    "packageHash", "packageVersion", "hashAlgorithm", "authorizedDomains", "externalIdentifiers", "lifecycleState",
  ],
  OANBusinessFactCredential: ["id", "subjectType", "factType", "claim"],
  OANQualificationCredential: ["id", "subjectType", "qualificationType", "qualification"],
  OANAuditResultCredential: ["id", "subjectType", "auditType", "result", "auditedAt"],
  OANSelfClaimedCapabilityCredential: ["id", "capability", "claim"],
};
const OAN_REQUIRED_SUBJECT_FIELDS: Record<string, readonly string[]> = {
  OANInfrastructureAuthorizationCredential: ["id", "role", "subjectType", "resourceType", "didDocumentHash"],
  OANVCIssuerAuthorizationCredential: [
    "id", "role", "subjectType", "resourceType", "endpoint", "authorizedDomains", "didDocumentHash",
    "authorizedCredentialTypes", "credentialStatusEndpoint", "governancePolicyHash",
  ],
  OANResourceRegistrationCredential: OAN_SUBJECT_FIELDS.OANResourceRegistrationCredential,
  OANBusinessFactCredential: OAN_SUBJECT_FIELDS.OANBusinessFactCredential,
  OANQualificationCredential: OAN_SUBJECT_FIELDS.OANQualificationCredential,
  OANAuditResultCredential: OAN_SUBJECT_FIELDS.OANAuditResultCredential,
  OANSelfClaimedCapabilityCredential: OAN_SUBJECT_FIELDS.OANSelfClaimedCapabilityCredential,
};

export type CredentialRepresentation = "json-ld-data-integrity" | "enveloped" | "unsupported";

export interface PreservedCredential {
  representation: CredentialRepresentation;
  mediaType: string;
  rawJson: string;
  parsed: Record<string, unknown>;
}

export function parsePreservedCredential(rawJson: string, mediaType: string): PreservedCredential {
  if (new TextEncoder().encode(rawJson).length > MAX_PRESENTATION_BYTES) throw new OanVpError("vp_too_large");
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutDuplicateKeys(rawJson);
  } catch {
    throw new OanVpError("vp_malformed");
  }
  const mediaTypeBytes = typeof mediaType === "string" ? new TextEncoder().encode(mediaType).length : 0;
  if (!isRecord(parsed) || mediaTypeBytes < 1 || mediaTypeBytes > 256) {
    throw new OanVpError("vp_malformed");
  }
  return { representation: classifyCredentialRepresentation(parsed), mediaType, rawJson, parsed };
}

export async function prepareCredentialForPresentation(
  credential: Readonly<PreservedCredential>,
): Promise<Record<string, unknown>> {
  if (credential.representation === "unsupported") throw new OanVpError("vp_credential_invalid");
  return structuredClone(credential.parsed);
}

export function validateCurrentCredentialStructure(value: Record<string, unknown>): void {
  const contexts = value["@context"];
  const types = value.type;
  const proof = value.proof;
  if (!Array.isArray(contexts) || contexts.length !== 2
    || contexts[0] !== VC_CONTEXT || contexts[1] !== OAN_CREDENTIAL_CONTEXT
    || new Set(contexts).size !== contexts.length
    || !Array.isArray(types) || types.length < 1 || types[0] !== "VerifiableCredential"
    || types.some((entry) => typeof entry !== "string" || !entry) || new Set(types).size !== types.length
    || typeof value.id !== "string" || !value.id
    || typeof value.issuer !== "string" || !value.issuer
    || typeof value.validFrom !== "string" || !Number.isFinite(Date.parse(value.validFrom))
    || "issuanceDate" in value || "expirationDate" in value
    || !isRecord(value.credentialSubject)
    || !isRecord(proof) || proof.type !== "DataIntegrityProof"
    || !Array.isArray(proof["@context"])
    || proof["@context"].length !== contexts.length
    || proof["@context"].some((entry, index) => entry !== contexts[index])
    || !["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026", "mldsa44-jcs-2024"].includes(String(proof.cryptosuite))
    || typeof proof.created !== "string" || !Number.isFinite(Date.parse(proof.created))
    || proof.proofPurpose !== "assertionMethod"
    || typeof proof.verificationMethod !== "string"
    || !proof.verificationMethod.startsWith(`${value.issuer}#`)
    || typeof proof.proofValue !== "string"
    || (["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026"].includes(String(proof.cryptosuite))
      && !/^z[1-9A-HJ-NP-Za-km-z]+$/.test(proof.proofValue))
    || (proof.cryptosuite === "mldsa44-jcs-2024"
      && (proof.proofValue.length !== MLDSA44_PROOF_VALUE_LENGTH || !/^u[A-Za-z0-9_-]+$/.test(proof.proofValue)))) {
    throw new OanVpError("vp_credential_invalid");
  }
  if (Object.keys(proof).some((field) => !PROOF_FIELDS.has(field))) throw new OanVpError("vp_credential_invalid");
  if (value.validUntil !== undefined
    && (typeof value.validUntil !== "string" || !Number.isFinite(Date.parse(value.validUntil))
      || Date.parse(value.validUntil) <= Date.parse(value.validFrom as string))) {
    throw new OanVpError("vp_credential_invalid");
  }
}

export function validateOanCredentialSchemaBindings(value: Record<string, unknown>): void {
  validateCurrentCredentialStructure(value);
  const types = value.type as unknown[];
  const credentialType = types.find((entry): entry is string => typeof entry === "string" && OAN_CREDENTIAL_TYPES.has(entry));
  if (!credentialType) return;
  if ((value.type as unknown[]).length !== 2
    || Object.keys(value).some((field) => !OAN_TOP_LEVEL_FIELDS.has(field))) {
    throw new OanVpError("vp_credential_invalid");
  }
  const schema = value.credentialSchema;
  const expectedSchema = builtinCredentialPolicy(credentialType)?.schema;
  if (!isRecord(schema) || schema.type !== "JsonSchema"
    || schema.id !== expectedSchema
    || Object.keys(schema).some((field) => field !== "id" && field !== "type")) {
    throw new OanVpError("vp_credential_invalid");
  }
  const requiresStatus = credentialType !== "OANSelfClaimedCapabilityCredential";
  if (requiresStatus || value.credentialStatus !== undefined) {
    const status = value.credentialStatus;
    if (!isRecord(status) || status.type !== "OANCredentialStatus"
      || typeof status.id !== "string" || !status.id
      || Object.keys(status).some((field) => !STATUS_FIELDS.has(field))) throw new OanVpError("vp_credential_invalid");
  }
  const subject = value.credentialSubject as Record<string, unknown>;
  const allowedSubjectFields = OAN_SUBJECT_FIELDS[credentialType];
  const requiredSubjectFields = OAN_REQUIRED_SUBJECT_FIELDS[credentialType];
  if (!allowedSubjectFields || !requiredSubjectFields || requiredSubjectFields.some((field) => !(field in subject))
    || Object.keys(subject).some((field) => !allowedSubjectFields.includes(field))) {
    throw new OanVpError("vp_credential_invalid");
  }
}

export function classifyCredentialRepresentation(value: Record<string, unknown>): CredentialRepresentation {
  const types = Array.isArray(value.type) ? value.type : [];
  if (types.includes(ENVELOPED_VC_TYPE)
    && Array.isArray(value["@context"])
    && value["@context"][0] === VC_CONTEXT) return "enveloped";
  const contexts = Array.isArray(value["@context"]) ? value["@context"] : [];
  if (contexts.includes(VC_CONTEXT)) return "json-ld-data-integrity";
  return "unsupported";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
