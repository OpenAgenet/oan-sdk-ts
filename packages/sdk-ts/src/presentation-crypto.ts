// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { decode as base58Decode, encode as base58Encode } from "base58-universal";
import { sm2 } from "sm-crypto";
import {
  OAN_EDDSA_JCS_2026,
  OAN_SM2_SM3_JCS_2026,
  type OanPresentationProof,
} from "../../protocol-types/src/presentation.js";
import type { OanSigner } from "../../protocol-types/src/signer.js";

export type OanCryptosuite = typeof OAN_EDDSA_JCS_2026 | typeof OAN_SM2_SM3_JCS_2026;

export function cryptosuiteForSigner(signer: OanSigner): OanCryptosuite {
  return signer.algorithm === "Ed25519" ? OAN_EDDSA_JCS_2026 : OAN_SM2_SM3_JCS_2026;
}

export async function signPreparedMultibase(signer: OanSigner, input: Uint8Array): Promise<string> {
  const signature = new Uint8Array(await signer.signPreparedInput(new Uint8Array(input)));
  if (signature.length !== 64) throw new Error("invalid_signer_signature");
  const publicKey = await signer.publicKey();
  if (!await verifyPreparedInput(cryptosuiteForSigner(signer), input, signature, publicKey)) {
    throw new Error("invalid_signer_signature");
  }
  return `z${base58Encode(signature)}`;
}

export async function verifyPreparedMultibase(
  cryptosuite: OanCryptosuite,
  input: Uint8Array,
  proofValue: string,
  publicKeyJwk: Record<string, unknown>,
): Promise<boolean> {
  if (!/^z[1-9A-HJ-NP-Za-km-z]+$/.test(proofValue)) return false;
  try {
    const signature = base58Decode(proofValue.slice(1));
    return signature.length === 64
      && await verifyPreparedInput(cryptosuite, input, signature, publicKeyJwk);
  } catch {
    return false;
  }
}

export function proofCryptosuite(proof: Pick<OanPresentationProof, "cryptosuite">): OanCryptosuite {
  if (proof.cryptosuite !== OAN_EDDSA_JCS_2026 && proof.cryptosuite !== OAN_SM2_SM3_JCS_2026) {
    throw new Error("unsupported_presentation_cryptosuite");
  }
  return proof.cryptosuite;
}

async function verifyPreparedInput(
  cryptosuite: OanCryptosuite,
  input: Uint8Array,
  signature: Uint8Array,
  publicKeyJwk: Record<string, unknown>,
): Promise<boolean> {
  if (cryptosuite === OAN_EDDSA_JCS_2026) {
    if (publicKeyJwk.kty !== "OKP" || publicKeyJwk.crv !== "Ed25519"
      || typeof publicKeyJwk.x !== "string" || "d" in publicKeyJwk) return false;
    try {
      const key = await crypto.subtle.importKey("jwk", publicKeyJwk as JsonWebKey, "Ed25519", false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, new Uint8Array(signature), new Uint8Array(input));
    } catch {
      return false;
    }
  }
  if (publicKeyJwk.kty !== "EC" || publicKeyJwk.crv !== "SM2"
    || typeof publicKeyJwk.x !== "string" || typeof publicKeyJwk.y !== "string" || "d" in publicKeyJwk) return false;
  try {
    const x = Buffer.from(publicKeyJwk.x, "base64url");
    const y = Buffer.from(publicKeyJwk.y, "base64url");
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
