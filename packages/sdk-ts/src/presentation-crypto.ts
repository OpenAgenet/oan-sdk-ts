// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { decode as base58Decode, encode as base58Encode } from "base58-universal";
import { sm2 } from "sm-crypto";
import * as MldsaMultikey from "@digitalbazaar/mldsa-multikey";
import {
  EDDSA_JCS_2022,
  OAN_SM2_SM3_JCS_2026,
  type OanPresentationProof,
} from "../../protocol-types/src/presentation.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";
import {
  decodeMldsa44ProofValue,
  encodeMldsa44ProofValue,
  MLDSA44_JCS_2024,
  type OanMultikeyPublicKey,
} from "../../protocol-types/src/mldsa44.js";

export type OanCryptosuite = typeof EDDSA_JCS_2022 | typeof OAN_SM2_SM3_JCS_2026 | typeof MLDSA44_JCS_2024;
export type OanVerificationKey = Record<string, unknown> | OanMultikeyPublicKey;

export function cryptosuiteForSigner(signer: OanSigner): OanCryptosuite {
  if (signer.algorithm === "Ed25519") return EDDSA_JCS_2022;
  return signer.algorithm === "SM2" ? OAN_SM2_SM3_JCS_2026 : MLDSA44_JCS_2024;
}

export async function signPreparedMultibase(signer: OanSigner, input: Uint8Array): Promise<string> {
  const signature = new Uint8Array(await signer.signPreparedInput(new Uint8Array(input)));
  const cryptosuite = cryptosuiteForSigner(signer);
  if (signature.length !== (cryptosuite === MLDSA44_JCS_2024 ? 2420 : 64)) {
    throw new Error("invalid_signer_signature");
  }
  const publicKey = await signer.publicKey();
  if (!await verifyPreparedInput(cryptosuite, input, signature, publicKey)) {
    throw new Error("invalid_signer_signature");
  }
  return cryptosuite === MLDSA44_JCS_2024 ? encodeMldsa44ProofValue(signature) : `z${base58Encode(signature)}`;
}

export async function verifyPreparedMultibase(
  cryptosuite: OanCryptosuite,
  input: Uint8Array,
  proofValue: string,
  publicKey: OanVerificationKey,
): Promise<boolean> {
  try {
    const signature = cryptosuite === MLDSA44_JCS_2024
      ? decodeMldsa44ProofValue(proofValue)
      : /^z[1-9A-HJ-NP-Za-km-z]+$/.test(proofValue) ? base58Decode(proofValue.slice(1)) : new Uint8Array();
    return signature.length === (cryptosuite === MLDSA44_JCS_2024 ? 2420 : 64)
      && await verifyPreparedInput(cryptosuite, input, signature, publicKey);
  } catch {
    return false;
  }
}

export function proofCryptosuite(proof: Pick<OanPresentationProof, "cryptosuite">): OanCryptosuite {
  if (![EDDSA_JCS_2022, OAN_SM2_SM3_JCS_2026, MLDSA44_JCS_2024].includes(proof.cryptosuite)) {
    throw new Error("unsupported_presentation_cryptosuite");
  }
  return proof.cryptosuite;
}

async function verifyPreparedInput(
  cryptosuite: OanCryptosuite,
  input: Uint8Array,
  signature: Uint8Array,
  publicKey: OanVerificationKey,
): Promise<boolean> {
  if (cryptosuite === MLDSA44_JCS_2024) {
    if (publicKey.type !== "Multikey" || typeof publicKey.publicKeyMultibase !== "string") return false;
    try {
      const keyPair = await MldsaMultikey.from({key: publicKey});
      return keyPair.verifier().verify({data: new Uint8Array(input), signature: new Uint8Array(signature)});
    } catch {
      return false;
    }
  }
  if (cryptosuite === EDDSA_JCS_2022) {
    if (publicKey.kty !== "OKP" || publicKey.crv !== "Ed25519"
      || typeof publicKey.x !== "string" || "d" in publicKey) return false;
    try {
      const key = await crypto.subtle.importKey("jwk", publicKey as JsonWebKey, "Ed25519", false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, new Uint8Array(signature), new Uint8Array(input));
    } catch {
      return false;
    }
  }
  if (publicKey.kty !== "EC" || publicKey.crv !== "SM2"
    || typeof publicKey.x !== "string" || typeof publicKey.y !== "string" || "d" in publicKey) return false;
  try {
    const x = Buffer.from(publicKey.x as string, "base64url");
    const y = Buffer.from(publicKey.y as string, "base64url");
    if (x.length !== 32 || y.length !== 32) return false;
    return sm2.doVerifySignature(
      Array.from(input),
      Buffer.from(signature).toString("hex"),
      `04${x.toString("hex")}${y.toString("hex")}`,
      { hash: true, der: false, userId: "1234567812345678" },
    );
  } catch {
    return false;
  }
}
