// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { InfrastructureAdmissionRequestBinding } from "./infrastructure-admission.js";
import { MLDSA44_JCS_2024 } from "./mldsa44.js";

export const OAN_VP_REQUEST_PROFILE = "oan-vp-request" as const;
export const OAN_VP_PROFILE = "oan-vp" as const;
export const OAN_VP_CONTEXTS = [
  "https://www.w3.org/ns/credentials/v2",
  "https://www.openagenet.xyz/ns/credentials",
] as const;
export const OAN_VP_TYPES = ["VerifiablePresentation", "OanAgentPresentation"] as const;
export const EDDSA_JCS_2022 = "eddsa-jcs-2022" as const;
export const OAN_SM2_SM3_JCS_2026 = "oan-sm2-sm3-jcs-2026" as const;
export type OanPresentationCryptosuite = typeof EDDSA_JCS_2022 | typeof OAN_SM2_SM3_JCS_2026 | typeof MLDSA44_JCS_2024;
export const OAN_PRESENTATION_REQUEST_SIGNATURE = "oan-presentation-request-signature" as const;

export const OAN_VP_ERROR_CODES = [
  "vp_malformed", "vp_profile_unsupported", "vp_request_unknown", "vp_request_expired",
  "vp_request_signature_invalid",
  "vp_challenge_mismatch", "vp_replay_detected", "vp_audience_mismatch", "vp_session_mismatch",
  "vp_request_binding_mismatch", "vp_holder_proof_invalid", "vp_holder_key_version_unknown",
  "vp_holder_relationship_invalid", "vp_credential_missing", "vp_credential_invalid",
  "vp_credential_expired", "vp_credential_revoked", "vp_credential_status_unknown",
  "vp_issuer_untrusted", "vp_issuer_authorization_time_invalid", "vp_governance_rejected",
  "vp_policy_denied", "vp_too_large", "vp_crypto_timeout", "vp_crypto_budget_exceeded",
] as const;

export type OanVpErrorCode = typeof OAN_VP_ERROR_CODES[number];

export class OanVpError extends Error {
  constructor(public readonly code: OanVpErrorCode, message?: string) {
    super(message ?? code);
    this.name = "OanVpError";
  }
}

export interface OanCredentialRequirement {
  type: string;
  trustedIssuers: string[];
  requiredClaims: string[];
}

export interface OanCredentialRequirementOneOf {
  oneOf: OanCredentialRequirement[];
}

export type OanCredentialRequirementItem = OanCredentialRequirement | OanCredentialRequirementOneOf;

export interface OanRequestBinding {
  httpMethod?: string;
  target: string;
  contentType?: string;
  businessPayloadDigest?: string;
  serviceRef: string;
  infrastructureAdmission?: InfrastructureAdmissionRequestBinding;
}

export interface OanPresentationRequest {
  profile: typeof OAN_VP_REQUEST_PROFILE;
  requestId: string;
  verifier: string;
  expectedHolder: string;
  audience: string;
  purpose: string;
  challenge: string;
  domain: string;
  createdAt: string;
  expiresAt: string;
  sessionId: string;
  protocol: string;
  protocolVersion?: string;
  operation: string;
  requiredCredentials: OanCredentialRequirementItem[];
  optionalCredentials: OanCredentialRequirementItem[];
  requestBinding?: OanRequestBinding;
}

export interface OanPresentationRequestProof {
  "@context"?: [...typeof OAN_VP_CONTEXTS];
  type: "DataIntegrityProof";
  cryptosuite: OanPresentationCryptosuite;
  created?: string;
  verificationMethod: string;
  proofPurpose: "authentication";
  proofValue: string;
}

export interface OanSignedPresentationRequest {
  request: OanPresentationRequest;
  signature: OanPresentationRequestProof;
}

export interface OanPresentationContext {
  profile: typeof OAN_VP_PROFILE;
  requestId: string;
  verifier: string;
  purpose: string;
  sessionId: string;
  protocol: string;
  protocolVersion?: string;
  operation: string;
  requestBindingDigest?: string;
  createdAt: string;
  expiresAt: string;
}

export interface OanPresentationProof {
  "@context": [...typeof OAN_VP_CONTEXTS];
  type: "DataIntegrityProof";
  cryptosuite: OanPresentationCryptosuite;
  created: string;
  verificationMethod: string;
  proofPurpose: "authentication";
  challenge: string;
  domain: string;
  proofValue: string;
}

export interface OanVerifiablePresentation {
  "@context": [...typeof OAN_VP_CONTEXTS];
  id: string;
  type: [...typeof OAN_VP_TYPES];
  holder: string;
  verifiableCredential: Record<string, unknown>[];
  presentationContext: OanPresentationContext;
  proof?: OanPresentationProof;
}

export interface OanPresentationVerificationResult {
  schemaVersion: "1";
  contractDigest: string;
  decision: "allow" | "deny";
  errorCode?: OanVpErrorCode | null;
  representation: "json-ld-data-integrity";
  cryptosuite: string;
  mediaType: "application/vp";
  verifierVersion: string;
  caller: string;
  tenant: string;
  holder: string;
  verifier: string;
  requestId: string;
  sessionId: string;
  operation: string;
  requestBindingDigest?: string;
  presentationDigest: string;
  presentation: {
    structure: OanVerificationCheckState;
    holderProof: OanVerificationCheckState;
    requestBinding: OanVerificationCheckState;
    replay: OanReplayCheckState;
  };
  verification: {
    structure: OanVerificationCheckState;
    holderProof: OanVerificationCheckState;
    credentialProofs: OanVerificationCheckState;
  };
  validation: {
    requestBinding: OanVerificationCheckState;
    replay: OanReplayCheckState;
    credentialStatus: OanVerificationCheckState;
    issuerAuthorization: OanVerificationCheckState;
    governance: OanVerificationCheckState;
    policy: OanVerificationCheckState;
  };
  credentials: OanCredentialVerificationResult[];
  governance: { state: OanGovernanceState; freshness: OanFreshnessState };
  effectiveClaims: { subjectDid: string; credentialTypes: string[] };
  receiptId: string;
  verifiedAt: string;
  expiresAt: string;
}

export type OanVerificationCheckState = "valid" | "invalid" | "unknown" | "not_checked";
export type OanReplayCheckState = "fresh" | "replayed" | "unknown" | "not_checked";
export type OanCredentialStatusState = "active" | "suspended" | "revoked" | "expired" | "unknown" | "stale" | "not_checked";
export type OanClaimsPolicyState = "satisfied" | "unsatisfied" | "not_checked";
export type OanGovernanceState = "active" | "suspended" | "revoked" | "unknown" | "stale" | "not_checked";
export type OanFreshnessState = "current" | "stale" | "unknown" | "not_checked";

export interface OanCredentialVerificationResult {
  type: string;
  issuer: string;
  subject: string;
  cryptosuite: OanPresentationCryptosuite;
  verificationMethod: string;
  signature: OanVerificationCheckState;
  status: OanCredentialStatusState;
  issuerAuthorization: OanVerificationCheckState;
  claimsPolicy: OanClaimsPolicyState;
}

export interface OanVpCapability {
  schemaVersion: "1";
  profiles: readonly [typeof OAN_VP_PROFILE];
  contractDigest: string;
  cryptosuites: readonly string[];
  maxPresentationBytes: number;
  operations: readonly ("presentation.request.create" | "presentation.request.verify" | "presentation.create" | "presentation.verify" | "presentation.receipt.inspect")[];
}
