// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { decode as base64urlDecode, encode as base64urlEncode } from 'base64url-universal';
import { decode as base58Decode, encode as base58Encode } from 'base58-universal';
import type { OanSigner } from '../../protocol-types/src/signer.js';
import type { DidDocument } from '../../protocol-types/src/index.js';
import {
  decodeMldsa44PublicKeyMultibase,
  MLDSA44_JCS_2024,
  type OanMultikeyPublicKey,
} from '../../protocol-types/src/mldsa44.js';
import { OAN_SM2_SM3_JCS_2026 } from '../../protocol-types/src/presentation.js';
import { canonicalJson } from './index.js';
import { cryptosuiteForSigner, signPreparedMultibase, verifyPreparedMultibase } from './presentation-crypto.js';
import { validateCurrentCredentialStructure } from './credential-representation.js';

export interface CredentialDataIntegrityProof {
  '@context': [string, string];
  type: 'DataIntegrityProof';
  cryptosuite: 'eddsa-jcs-2022' | typeof OAN_SM2_SM3_JCS_2026 | typeof MLDSA44_JCS_2024;
  created: string;
  verificationMethod: string;
  proofPurpose: 'assertionMethod';
  proofValue: string;
}

export async function credentialSignatureInput(
  credential: Record<string, unknown>,
  proofConfiguration: Omit<CredentialDataIntegrityProof, 'proofValue'>,
): Promise<Uint8Array> {
  const { proof: _proof, ...unsecured } = credential;
  const proofHash = new Uint8Array(await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(canonicalJson(proofConfiguration)),
  ));
  const documentHash = new Uint8Array(await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(canonicalJson(unsecured)),
  ));
  const input = new Uint8Array(64);
  input.set(proofHash);
  input.set(documentHash, 32);
  return input;
}

export async function signVerifiableCredential(
  unsecuredCredential: Record<string, unknown>,
  signer: OanSigner,
  created = new Date().toISOString(),
): Promise<Record<string, unknown>> {
  if (!['Ed25519', 'SM2', 'ML-DSA-44'].includes(signer.algorithm) || 'proof' in unsecuredCredential
    || typeof unsecuredCredential.issuer !== 'string'
    || !signer.keyId.startsWith(`${unsecuredCredential.issuer}#`)) throw new Error('vp_credential_invalid');
  const proofConfiguration = {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://www.openagenet.xyz/ns/credentials',
    ] as [string, string],
    type: 'DataIntegrityProof' as const,
    cryptosuite: cryptosuiteForSigner(signer),
    created: new Date(Date.parse(created)).toISOString(),
    verificationMethod: signer.keyId,
    proofPurpose: 'assertionMethod' as const,
  };
  const proofValue = await signPreparedMultibase(
    signer, await credentialSignatureInput(unsecuredCredential, proofConfiguration),
  );
  const credential = { ...structuredClone(unsecuredCredential), proof: { ...proofConfiguration, proofValue } };
  validateCurrentCredentialStructure(credential);
  return credential;
}

export async function verifyVerifiableCredential(
  credential: Record<string, unknown>,
  publicKey: Record<string, unknown> | OanMultikeyPublicKey,
): Promise<void> {
  validateCurrentCredentialStructure(credential);
  const proof = credential.proof as CredentialDataIntegrityProof;
  const { proofValue, ...proofConfiguration } = proof;
  if (!await verifyPreparedMultibase(
    proof.cryptosuite, await credentialSignatureInput(credential, proofConfiguration), proofValue, publicKey,
  )) throw new Error('vp_credential_invalid');
}

export async function verifyVerifiableCredentialWithDidDocument(
  credential: Record<string, unknown>,
  didDocument: DidDocument,
): Promise<void> {
  validateCurrentCredentialStructure(credential);
  const issuer = String(credential.issuer);
  const proof = credential.proof as CredentialDataIntegrityProof;
  if (didDocument.id !== issuer || !didDocument.assertionMethod?.includes(proof.verificationMethod)) {
    throw new Error('vp_credential_invalid');
  }
  const method = didDocument.verificationMethod?.find((entry) => entry.id === proof.verificationMethod);
  if (!method || method.controller !== issuer) {
    throw new Error('vp_credential_invalid');
  }
  if (proof.cryptosuite === MLDSA44_JCS_2024) {
    if (method.type !== 'Multikey' || typeof method.publicKeyMultibase !== 'string'
      || method.publicKeyJwk !== undefined) throw new Error('vp_credential_invalid');
    try { decodeMldsa44PublicKeyMultibase(method.publicKeyMultibase); } catch { throw new Error('vp_credential_invalid'); }
    await verifyVerifiableCredential(credential, {
      type: 'Multikey', publicKeyMultibase: method.publicKeyMultibase,
    });
    return;
  }
  if (proof.cryptosuite === OAN_SM2_SM3_JCS_2026) {
    if (method.type !== 'SM2VerificationKey2020' || method.publicKeyMultibase !== undefined
      || !method.publicKeyJwk || typeof method.publicKeyJwk !== 'object') {
      throw new Error('vp_credential_invalid');
    }
    await verifyVerifiableCredential(credential, method.publicKeyJwk as Record<string, unknown>);
    return;
  }
  if (method.type !== 'Multikey' || typeof method.publicKeyMultibase !== 'string'
    || method.publicKeyJwk !== undefined) throw new Error('vp_credential_invalid');
  let bytes: Uint8Array;
  try { bytes = base58Decode(method.publicKeyMultibase.slice(1)); } catch { throw new Error('vp_credential_invalid'); }
  if (!method.publicKeyMultibase.startsWith('z') || bytes.length !== 34
    || bytes[0] !== 0xed || bytes[1] !== 0x01) throw new Error('vp_credential_invalid');
  await verifyVerifiableCredential(credential, {kty: 'OKP', crv: 'Ed25519', x: base64urlEncode(bytes.slice(2))});
}

export function ed25519PublicKeyMultibase(publicKeyJwk: Record<string, unknown>): string {
  if (publicKeyJwk.kty !== 'OKP' || publicKeyJwk.crv !== 'Ed25519'
    || typeof publicKeyJwk.x !== 'string' || 'd' in publicKeyJwk) throw new Error('invalid_public_key');
  const key = base64urlDecode(publicKeyJwk.x);
  if (key.byteLength !== 32) throw new Error('invalid_public_key');
  const bytes = new Uint8Array(34);
  bytes.set([0xed, 0x01]);
  bytes.set(key, 2);
  return `z${base58Encode(bytes)}`;
}
