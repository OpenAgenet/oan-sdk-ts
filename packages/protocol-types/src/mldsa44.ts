// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import * as base64url from "base64url-universal";

export const MLDSA44_JCS_2024 = "mldsa44-jcs-2024" as const;
export const MLDSA44_PUBLIC_KEY_MULTICODEC = 0x1210 as const;
export const MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT = new Uint8Array([0x90, 0x24]);
export const MLDSA44_PUBLIC_KEY_LENGTH = 1312 as const;
export const MLDSA44_SIGNATURE_LENGTH = 2420 as const;
export const MLDSA44_PUBLIC_KEY_MULTIBASE_LENGTH = 1753 as const;
export const MLDSA44_PROOF_VALUE_LENGTH = 3228 as const;
export const MLDSA44_DATA_INTEGRITY_CONTEXT = "https://w3id.org/security/data-integrity/v2" as const;
export const MLDSA44_MULTIKEY_CONTEXT = "https://w3id.org/security/multikey/v1" as const;

export interface OanMultikeyPublicKey extends Record<string, unknown> {
  type: "Multikey";
  publicKeyMultibase: string;
}

export function encodeMldsa44PublicKeyMultibase(publicKey: Uint8Array): string {
  if (publicKey.length !== MLDSA44_PUBLIC_KEY_LENGTH) throw new Error("invalid_mldsa44_public_key");
  const value = new Uint8Array(MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT.length + publicKey.length);
  value.set(MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT, 0);
  value.set(publicKey, MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT.length);
  return `u${base64url.encode(value)}`;
}

export function decodeMldsa44PublicKeyMultibase(value: string): Uint8Array {
  if (value.length !== MLDSA44_PUBLIC_KEY_MULTIBASE_LENGTH || !value.startsWith("u")) {
    throw new Error("invalid_mldsa44_public_key");
  }
  const decoded = base64url.decode(value.slice(1));
  if (decoded.length !== MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT.length + MLDSA44_PUBLIC_KEY_LENGTH
    || decoded[0] !== MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT[0]
    || decoded[1] !== MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT[1]
    || base64url.encode(decoded) !== value.slice(1)) {
    throw new Error("invalid_mldsa44_public_key");
  }
  return new Uint8Array(decoded.slice(MLDSA44_PUBLIC_KEY_MULTICODEC_VARINT.length));
}

export function encodeMldsa44ProofValue(signature: Uint8Array): string {
  if (signature.length !== MLDSA44_SIGNATURE_LENGTH) throw new Error("invalid_mldsa44_signature");
  return `u${base64url.encode(signature)}`;
}

export function decodeMldsa44ProofValue(value: string): Uint8Array {
  if (value.length !== MLDSA44_PROOF_VALUE_LENGTH || !value.startsWith("u")) {
    throw new Error("invalid_mldsa44_signature");
  }
  const decoded = base64url.decode(value.slice(1));
  if (decoded.length !== MLDSA44_SIGNATURE_LENGTH || base64url.encode(decoded) !== value.slice(1)) {
    throw new Error("invalid_mldsa44_signature");
  }
  return new Uint8Array(decoded);
}
