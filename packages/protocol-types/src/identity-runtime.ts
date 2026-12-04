// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

/** Experimental edge identity context, carried inside existing signed envelopes.
 * This does not change Registrar/Discovery wire contracts or proof algorithms.
 */
export interface IdentityMessageContext {
  profile: "oan-message-v1";
  senderDid: string;
  audienceDid: string;
  purpose: "request" | "response" | "challenge" | "event";
  protocol: "http" | "mcp" | "a2a";
  sessionId: string;
  messageId: string;
  requestId: string;
  createdAt: string;
  expiresAt: string;
  nonce: string;
  payloadDigest: string;
}

/** A successful individual check is not equivalent to trust-chain validation. */
export interface IdentityVerificationReport {
  valid: boolean;
  checks: Array<{ name: string; status: "passed" | "failed" | "not_checked"; code?: string }>;
}

export interface IdentityKeyCapability {
  keyId: string;
  algorithm: "Ed25519" | "SM2" | "ML-DSA-44";
  publicKey:
    | {format: "jwk"; algorithm: "Ed25519" | "SM2"; publicKeyJwk: Record<string, unknown>}
    | {format: "multikey"; algorithm: "ML-DSA-44"; publicKeyMultibase: string};
  purposes: string[];
  canSign: boolean;
}

export interface CryptographicCapabilitiesV2Draft {
  schemaVersion: "2-draft";
  identitySigningAlgorithms: ("Ed25519" | "SM2" | "ML-DSA-44")[];
  credentialIssuanceCryptosuites: ("eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024")[];
  credentialVerificationCryptosuites: ("eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024")[];
  presentationSigningCryptosuites: ("eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024")[];
  presentationVerificationCryptosuites: ("eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024")[];
  keys: IdentityKeyCapability[];
}
