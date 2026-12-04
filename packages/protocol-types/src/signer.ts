// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {ml_dsa44} from "@noble/post-quantum/ml-dsa.js";
import * as MldsaMultikey from "@digitalbazaar/mldsa-multikey";

import {
  decodeMldsa44PublicKeyMultibase,
  MLDSA44_SIGNATURE_LENGTH,
  type OanMultikeyPublicKey,
} from "./mldsa44.js";

export type OanSigningAlgorithm = "Ed25519" | "SM2" | "ML-DSA-44";
export type OanSignerPublicKey = OanEd25519PublicJwk | OanSm2Jwk | OanMultikeyPublicKey;

/** Trusted SDK/Runtime interface. Never expose this byte-signing API as an agent tool. */
export interface OanSigner {
  readonly keyId: string;
  readonly algorithm: OanSigningAlgorithm;
  publicKey(): Promise<OanSignerPublicKey>;
  signPreparedInput(input: Uint8Array): Promise<Uint8Array>;
}

export interface Mldsa44SeedProvider {
  loadSeed(): Promise<Uint8Array>;
}

export interface OanEd25519PublicJwk extends Record<string, unknown> {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
}

export interface OanSm2Jwk extends Record<string, unknown> {
  kty: "EC";
  crv: "SM2";
  x: string;
  y: string;
  d?: string;
}

/** Compatibility adapter; the resulting signer never returns its private JWK. */
export async function createJwkOanSigner(
  keyId: string,
  privateKeyJwk: JsonWebKey,
): Promise<OanSigner> {
  if (privateKeyJwk.kty !== "OKP" || privateKeyJwk.crv !== "Ed25519" || !privateKeyJwk.d || !privateKeyJwk.x) {
    throw new Error("invalid_ed25519_private_jwk");
  }
  const key = await globalThis.crypto.subtle.importKey("jwk", privateKeyJwk, "Ed25519", false, ["sign"]);
  const publicJwk: OanEd25519PublicJwk = { kty: "OKP", crv: "Ed25519", x: privateKeyJwk.x };
  return {
    keyId,
    algorithm: "Ed25519",
    async publicKey() { return { ...publicJwk }; },
    async signPreparedInput(input) {
      return new Uint8Array(await globalThis.crypto.subtle.sign("Ed25519", key, new Uint8Array(input)));
    },
  };
}

export async function createSm2JwkOanSigner(
  keyId: string,
  privateKeyJwk: OanSm2Jwk,
): Promise<OanSigner> {
  const { sm2 } = await import("sm-crypto");
  const x = decodeBase64Url(privateKeyJwk.x, 32);
  const y = decodeBase64Url(privateKeyJwk.y, 32);
  const d = privateKeyJwk.d ? decodeBase64Url(privateKeyJwk.d, 32) : undefined;
  if (privateKeyJwk.kty !== "EC" || privateKeyJwk.crv !== "SM2" || !d) {
    throw new Error("invalid_sm2_private_jwk");
  }
  const publicKey = `04${toHex(x)}${toHex(y)}`;
  const privateKey = toHex(d);
  return {
    keyId,
    algorithm: "SM2",
    async publicKey() {
      return { kty: "EC", crv: "SM2", x: privateKeyJwk.x, y: privateKeyJwk.y };
    },
    async signPreparedInput(input) {
      const signature = sm2.doSignature(Array.from(input), privateKey, {
        hash: true,
        der: false,
        publicKey,
        userId: "1234567812345678",
      });
      return fromHex(signature, 64);
    },
  };
}

export async function createMldsa44OanSigner(
  keyId: string,
  seedProvider: Mldsa44SeedProvider,
): Promise<OanSigner> {
  const suppliedSeed = await seedProvider.loadSeed();
  if (!(suppliedSeed instanceof Uint8Array) || suppliedSeed.length !== 32) {
    throw new Error("invalid_mldsa44_seed");
  }
  const seed = new Uint8Array(suppliedSeed);
  try {
    const {publicKey} = ml_dsa44.keygen(seed);
    const keyPair = await MldsaMultikey.fromRaw({
      algorithm: "ML-DSA-44",
      secretKey: seed,
      publicKey,
    });
    const exported = await keyPair.export({publicKey: true, includeContext: false});
    const publicKeyMultibase = exported.publicKeyMultibase;
    if (typeof publicKeyMultibase !== "string") throw new Error("invalid_mldsa44_public_key");
    decodeMldsa44PublicKeyMultibase(publicKeyMultibase);
    const signer = keyPair.signer();
    const verifier = keyPair.verifier();
    return {
      keyId,
      algorithm: "ML-DSA-44",
      async publicKey() {
        return {type: "Multikey", publicKeyMultibase};
      },
      async signPreparedInput(input) {
        const prepared = new Uint8Array(input);
        const signature = new Uint8Array(await signer.sign({data: prepared}));
        if (signature.length !== MLDSA44_SIGNATURE_LENGTH
          || !await verifier.verify({data: prepared, signature})) {
          throw new Error("invalid_mldsa44_signature");
        }
        return signature;
      },
    };
  } finally {
    seed.fill(0);
  }
}

/** Adapt to the existing JSON-LD suite: its canonicalization remains authoritative. */
export async function asDataIntegritySigner(signer: OanSigner, expectedKeyId: string) {
  if (signer.algorithm !== "Ed25519" || signer.keyId !== expectedKeyId) {
    throw new Error("signer_key_binding_mismatch");
  }
  const jwk = await signer.publicKey();
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || "d" in jwk) {
    throw new Error("invalid_signer_public_key");
  }
  const key = await globalThis.crypto.subtle.importKey("jwk", jwk as JsonWebKey, "Ed25519", false, ["verify"]);
  return {
    id: signer.keyId,
    async sign({ data }: { data: Uint8Array }) {
      const prepared = new Uint8Array(data);
      const signature = new Uint8Array(await signer.signPreparedInput(new Uint8Array(prepared)));
      if (signature.length !== 64 || !await globalThis.crypto.subtle.verify("Ed25519", key, signature, prepared)) {
        throw new Error("invalid_signer_signature");
      }
      return signature;
    },
  };
}

function decodeBase64Url(value: string, expectedLength: number): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid_sm2_jwk_encoding");
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (bytes.length !== expectedLength) throw new Error("invalid_sm2_jwk_encoding");
  return bytes;
}

function toHex(value: Uint8Array): string {
  return Array.from(value, byte => byte.toString(16).padStart(2, "0")).join("");
}

function fromHex(value: string, expectedLength: number): Uint8Array {
  if (!/^[0-9a-f]+$/i.test(value) || value.length !== expectedLength * 2) {
    throw new Error("invalid_sm2_signature");
  }
  return new Uint8Array(Buffer.from(value, "hex"));
}
