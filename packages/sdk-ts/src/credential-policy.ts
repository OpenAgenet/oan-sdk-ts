// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

export type IssuerAuthorizationMode = "at-issuance" | "current" | "both";
export type AuthorizationState = "valid" | "invalid" | "unknown";
export type HolderRelationshipMode = "subject" | "subject_or_controller" | "subject_controller_or_delegated";

export interface CredentialTypePolicy {
  credentialType: string;
  schema: string;
  allowedCryptosuites: string[];
  issuerAuthorization: IssuerAuthorizationMode;
  requireStatus: boolean;
  holderRelationship: HolderRelationshipMode;
  allowedClaims: string[];
  sensitiveClaims: string[];
  maxPresentationSeconds: number;
  purposes: string[];
}

export function evaluateIssuerAuthorization(
  mode: IssuerAuthorizationMode,
  atIssuance: AuthorizationState,
  current: AuthorizationState,
): AuthorizationState {
  if (mode === "at-issuance") return atIssuance;
  if (mode === "current") return current;
  if (atIssuance === "invalid" || current === "invalid") return "invalid";
  if (atIssuance === "unknown" || current === "unknown") return "unknown";
  return "valid";
}

export function evaluateHolderRelationship(options: {
  mode: HolderRelationshipMode;
  holder: string;
  subject: string;
  subjectBindingVerified: boolean;
  currentControllers?: string[];
  validDelegation?: boolean;
}): boolean {
  if (!options.subjectBindingVerified) return false;
  if (options.holder === options.subject) return true;
  if (options.mode === "subject") return false;
  if ((options.currentControllers ?? []).includes(options.holder)) return true;
  return options.mode === "subject_controller_or_delegated" && options.validDelegation === true;
}

export function builtinCredentialPolicy(credentialType: string): CredentialTypePolicy | undefined {
  const schema = credentialType === "OANVCIssuerAuthorizationCredential"
    ? "https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential"
    : `https://www.openagenet.xyz/schemas/credentials/${credentialType}.json`;
  const common = {
    credentialType,
    schema,
    allowedCryptosuites: ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026", "mldsa44-jcs-2024"],
    allowedClaims: ["/credentialSubject/id", "/credentialStatus"],
    sensitiveClaims: [],
    maxPresentationSeconds: 60,
  };
  switch (credentialType) {
    case "OANInfrastructureAuthorizationCredential":
    case "OANVCIssuerAuthorizationCredential":
      return { ...common, issuerAuthorization: "both", requireStatus: true, holderRelationship: "subject_controller_or_delegated", purposes: ["infrastructure-admission"] };
    case "OANResourceRegistrationCredential":
      return { ...common, issuerAuthorization: "current", requireStatus: true, holderRelationship: "subject_or_controller", purposes: ["protected-resource-invocation"] };
    case "OANAuditResultCredential":
    case "OANQualificationCredential":
    case "OANBusinessFactCredential":
      return { ...common, issuerAuthorization: "at-issuance", requireStatus: true, holderRelationship: "subject_controller_or_delegated", purposes: ["business-qualification"] };
    case "OANSelfClaimedCapabilityCredential":
      return { ...common, issuerAuthorization: "current", requireStatus: false, holderRelationship: "subject", purposes: ["capability-description"] };
    default:
      return undefined;
  }
}
