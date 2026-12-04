// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { OanPresentationRequestProof } from "./presentation.js";

export const INFRASTRUCTURE_ADMISSION_PROTOCOL = "oan-infrastructure-admission" as const;
export const INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION = "1.0" as const;
export const INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE = "oan-infrastructure-admission-capability-v1" as const;
export const INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE = "oan-infrastructure-admission-challenge-v1" as const;
export const INFRASTRUCTURE_ADMISSION_GRANT_PROFILE = "oan-infrastructure-admission-grant-v1" as const;
export const INFRASTRUCTURE_ADMISSION_BINDING_PROFILE = "oan-infrastructure-admission-binding-v1" as const;
export const INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE = "oan-infrastructure-admission-request-binding-v1" as const;
export const INFRASTRUCTURE_ADMISSION_SIGNATURE_PROFILE = "oan-infrastructure-admission-signature-v1" as const;

export type InfrastructureNodeRole = "registrar" | "discovery" | "vc_issuer";

export type InfrastructureOperation =
  | "infrastructure.admission.establish"
  | "infrastructure.admission.refresh"
  | "infrastructure.admission.disconnect"
  | "root.resources.verify-and-publish"
  | "discovery.resources.sync-authorized"
  | "discovery.resources.sync-confirm"
  | "vc-issuer.credentials.issue"
  | "vc-issuer.status.sync";

export type InfrastructureAdmissionProof = Omit<OanPresentationRequestProof, "proofPurpose"> & {
  proofPurpose: "authentication" | "assertionMethod";
};

export interface VcIssuerAuthorizationPolicy {
  authorizedCredentialTypes: string[];
  credentialStatusEndpoint: string;
}

export interface InfrastructureAuthorizationVcIssuePayload {
  subjectDid: string;
  role: "registrar" | "discovery" | "vc_issuer";
  didDocument: Record<string, unknown>;
  didDocumentStableHash: string;
  authorizedDomains: string[];
  endpoint?: string;
  vcIssuerPolicy?: VcIssuerAuthorizationPolicy;
}

export interface InfrastructureAdmissionCapabilities {
  profile: typeof INFRASTRUCTURE_ADMISSION_CAPABILITY_PROFILE;
  protocol: typeof INFRASTRUCTURE_ADMISSION_PROTOCOL;
  protocolVersion: typeof INFRASTRUCTURE_ADMISSION_PROTOCOL_VERSION;
  rootDid: string;
  vpProfiles: string[];
  vpCryptosuites: string[];
  credentialTypes: string[];
  credentialCryptosuites: string[];
  roles: InfrastructureNodeRole[];
  operations: InfrastructureOperation[];
  maxPresentationBytes: number;
  maxCredentials: number;
  issuedAt: string;
  expiresAt: string;
  proof: InfrastructureAdmissionProof;
}

export interface InfrastructureAdmissionChallengeRequest {
  profile: typeof INFRASTRUCTURE_ADMISSION_CHALLENGE_PROFILE;
  requestId: string;
  idempotencyKey: string;
  subjectDid: string;
  role: InfrastructureNodeRole;
  instanceId: string;
  bootId: string;
  verificationMethodId: string;
  endpoint: string;
  didDocumentStableHash: string;
  clientNonce: string;
  supportedVpProfiles: string[];
  supportedCryptosuites: string[];
  supportedProtocolVersions: string[];
  proof: InfrastructureAdmissionProof;
}

export interface InfrastructureAdmissionGrant {
  profile: typeof INFRASTRUCTURE_ADMISSION_GRANT_PROFILE;
  grantId: string;
  sessionId: string;
  subjectDid: string;
  role: InfrastructureNodeRole;
  instanceId: string;
  bootId: string;
  verificationMethodId: string;
  allowedOperations: InfrastructureOperation[];
  authorizedDomains: string[];
  authorizedCredentialTypes?: string[];
  credentialStatusEndpoint?: string;
  endpoint: string;
  credentialDigests: string[];
  governanceVersion: string;
  policyVersion: string;
  credentialPolicyVersion: string;
  admissionEpoch: number;
  issuedAt: string;
  expiresAt: string;
  reauthenticateAfter: string;
  rootDid: string;
  proof: InfrastructureAdmissionProof;
}

export interface InfrastructureAdmissionBinding {
  profile: typeof INFRASTRUCTURE_ADMISSION_BINDING_PROFILE;
  sessionId: string;
  grantDigest: string;
  upstreamEnvelopeDigest: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  signedAt: string;
  verificationMethodId: string;
  proof: InfrastructureAdmissionProof;
}

export interface InfrastructureAdmissionRequestBinding {
  profile: typeof INFRASTRUCTURE_ADMISSION_REQUEST_BINDING_PROFILE;
  instanceId: string;
  bootId: string;
  verificationMethodId: string;
  role: InfrastructureNodeRole;
  challengeRequestDigest: string;
  vpCryptosuite: "eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024";
  credentialCryptosuites: ("eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024")[];
  maxPresentationBytes: number;
  maxCredentials: number;
}

export const INFRASTRUCTURE_ADMISSION_ERROR_CODES = [
  "admission_request_malformed", "admission_protocol_unsupported",
  "admission_node_signature_invalid", "admission_challenge_expired",
  "admission_challenge_replayed", "admission_vp_invalid",
  "admission_credential_invalid", "admission_governance_inactive",
  "admission_role_scope_mismatch", "admission_instance_limit_exceeded",
  "admission_state_unavailable", "admission_session_expired",
  "admission_session_revoked", "admission_required", "admission_binding_invalid",
  "admission_idempotency_conflict", "admission_runtime_unavailable",
] as const;

export type InfrastructureAdmissionErrorCode = typeof INFRASTRUCTURE_ADMISSION_ERROR_CODES[number];
