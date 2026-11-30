// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

export const OAN_CREDENTIAL_TYPES = [
  "OANInfrastructureAuthorizationCredential",
  "OANVCIssuerAuthorizationCredential",
  "OANResourceRegistrationCredential",
  "OANBusinessFactCredential",
  "OANQualificationCredential",
  "OANAuditResultCredential",
  "OANSelfClaimedCapabilityCredential",
] as const;

export type OanCredentialType = typeof OAN_CREDENTIAL_TYPES[number];

export const OAN_SUBJECT_FIELDS: Record<OanCredentialType, readonly string[]> = {
  OANInfrastructureAuthorizationCredential: [
    "id", "role", "subjectType", "resourceType", "didDocumentHash", "endpoint",
    "authorizedDomains", "authorizedCredentialTypes", "credentialStatusEndpoint", "governancePolicyHash",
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

export const OAN_REQUIRED_SUBJECT_FIELDS: Record<OanCredentialType, readonly string[]> = {
  OANInfrastructureAuthorizationCredential: ["id", "role", "subjectType", "resourceType", "didDocumentHash"],
  OANVCIssuerAuthorizationCredential: OAN_SUBJECT_FIELDS.OANVCIssuerAuthorizationCredential,
  OANResourceRegistrationCredential: OAN_SUBJECT_FIELDS.OANResourceRegistrationCredential,
  OANBusinessFactCredential: OAN_SUBJECT_FIELDS.OANBusinessFactCredential,
  OANQualificationCredential: OAN_SUBJECT_FIELDS.OANQualificationCredential,
  OANAuditResultCredential: OAN_SUBJECT_FIELDS.OANAuditResultCredential,
  OANSelfClaimedCapabilityCredential: OAN_SUBJECT_FIELDS.OANSelfClaimedCapabilityCredential,
};

export function oanCredentialType(typeNames: readonly string[]): OanCredentialType | undefined {
  return OAN_CREDENTIAL_TYPES.find((value) => typeNames.includes(value));
}
