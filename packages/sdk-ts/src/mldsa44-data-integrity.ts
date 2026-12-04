// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import * as MldsaMultikey from "@digitalbazaar/mldsa-multikey";
import canonicalize from "canonicalize";

import {
  decodeMldsa44ProofValue,
  decodeMldsa44PublicKeyMultibase,
  encodeMldsa44ProofValue,
  MLDSA44_DATA_INTEGRITY_CONTEXT,
  MLDSA44_JCS_2024,
  MLDSA44_MULTIKEY_CONTEXT,
  type OanSigner,
} from "../../protocol-types/src/index.js";

const MLDSA44_STEP1_CONTEXTS = [
  "https://www.w3.org/ns/did/v1",
  "https://openagenet.xyz/did-oan-specs/v1",
  MLDSA44_DATA_INTEGRITY_CONTEXT,
  MLDSA44_MULTIKEY_CONTEXT,
] as const;

export interface Mldsa44DataIntegrityProof {
  "@context": unknown;
  type: "DataIntegrityProof";
  cryptosuite: typeof MLDSA44_JCS_2024;
  created: string;
  verificationMethod: string;
  proofPurpose: string;
  proofValue: string;
  [key: string]: unknown;
}

export interface Mldsa44VerificationMethod {
  id: string;
  type: "Multikey";
  controller: string;
  publicKeyMultibase: string;
}

export interface Mldsa44PreparedInput {
  proofOptionsJcs: string;
  documentJcs: string;
  proofHashHex: string;
  documentHashHex: string;
  verifyData: Uint8Array;
}

export function parseMldsa44JsonStrict(input: string): unknown {
  const parser = new StrictJsonParser(input);
  parser.parseValue();
  parser.skipWhitespace();
  if (parser.position !== input.length) throw new Error("invalid_json");
  const value: unknown = JSON.parse(input);
  validateIJson(value);
  return value;
}

class StrictJsonParser {
  position = 0;
  private depth = 0;

  constructor(private readonly input: string) {}

  parseValue(): void {
    this.skipWhitespace();
    const char = this.input[this.position];
    if ((char === "{" || char === "[") && this.depth >= 64) throw new Error("json_too_deep");
    if (char === "{") {
      this.depth += 1;
      this.parseObject();
      this.depth -= 1;
    } else if (char === "[") {
      this.depth += 1;
      this.parseArray();
      this.depth -= 1;
    } else if (char === "\"") {
      this.parseString();
    } else if (char === "t") {
      this.consumeLiteral("true");
    } else if (char === "f") {
      this.consumeLiteral("false");
    } else if (char === "n") {
      this.consumeLiteral("null");
    } else if (char === "-" || (char >= "0" && char <= "9")) {
      this.parseNumber();
    } else {
      throw new Error("invalid_json");
    }
  }

  skipWhitespace(): void {
    while (/\s/.test(this.input[this.position] ?? "")
      && " \n\r\t".includes(this.input[this.position])) this.position += 1;
  }

  private parseObject(): void {
    this.consume("{");
    this.skipWhitespace();
    if (this.consumeIf("}")) return;
    const keys = new Set<string>();
    while (true) {
      this.skipWhitespace();
      const key = this.parseString();
      if (keys.has(key)) throw new Error("duplicate_json_key");
      keys.add(key);
      this.skipWhitespace();
      this.consume(":");
      this.parseValue();
      this.skipWhitespace();
      if (this.consumeIf("}")) return;
      this.consume(",");
    }
  }

  private parseArray(): void {
    this.consume("[");
    this.skipWhitespace();
    if (this.consumeIf("]")) return;
    while (true) {
      this.parseValue();
      this.skipWhitespace();
      if (this.consumeIf("]")) return;
      this.consume(",");
    }
  }

  private parseString(): string {
    const start = this.position;
    this.consume("\"");
    let escaped = false;
    while (this.position < this.input.length) {
      const char = this.input[this.position++];
      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === "\"") {
        return JSON.parse(this.input.slice(start, this.position));
      } else if (char.charCodeAt(0) <= 0x1f) {
        throw new Error("invalid_json");
      }
    }
    throw new Error("invalid_json");
  }

  private parseNumber(): void {
    const start = this.position;
    while (this.position < this.input.length
      && !" \n\r\t,]}".includes(this.input[this.position])) this.position += 1;
    const value: unknown = JSON.parse(this.input.slice(start, this.position));
    validateIJson(value);
  }

  private consumeLiteral(literal: string): void {
    if (!this.input.startsWith(literal, this.position)) throw new Error("invalid_json");
    this.position += literal.length;
  }

  private consume(expected: string): void {
    if (!this.consumeIf(expected)) throw new Error("invalid_json");
  }

  private consumeIf(expected: string): boolean {
    if (this.input[this.position] !== expected) return false;
    this.position += 1;
    return true;
  }
}

export async function signMldsa44DataIntegrity(
  document: Record<string, unknown>,
  signer: OanSigner,
  options: {created: string; proofPurpose: string},
): Promise<Mldsa44DataIntegrityProof> {
  if (signer.algorithm !== "ML-DSA-44") throw new Error("cryptosuite_key_mismatch");
  validateMldsa44Contexts(document["@context"]);
  const proof: Omit<Mldsa44DataIntegrityProof, "@context" | "proofValue"> & {"@context"?: unknown} = {
    type: "DataIntegrityProof",
    cryptosuite: MLDSA44_JCS_2024,
    created: normalizeCreated(options.created),
    verificationMethod: signer.keyId,
    proofPurpose: options.proofPurpose,
  };
  proof["@context"] = structuredClone(document["@context"]);
  const prepared = await prepareMldsa44DataIntegrityInput(structuredClone(document), proof);
  const signature = await signer.signPreparedInput(new Uint8Array(prepared.verifyData));
  const proofValue = encodeMldsa44ProofValue(signature);
  if (!("@context" in proof)) throw new Error("mldsa44_context_missing");
  return {...proof, proofValue} as Mldsa44DataIntegrityProof;
}

export async function signMldsa44ObjectDataIntegrity(
  document: Record<string, unknown>,
  signer: OanSigner,
  options: {created: string; proofPurpose: string},
): Promise<Mldsa44DataIntegrityProof> {
  if (signer.algorithm !== "ML-DSA-44") throw new Error("cryptosuite_key_mismatch");
  const contexts = document["@context"];
  if (!Array.isArray(contexts) || contexts.length === 0
    || contexts.some(value => typeof value !== "string")
    || new Set(contexts).size !== contexts.length) throw new Error("invalid_mldsa44_context");
  const proof: Omit<Mldsa44DataIntegrityProof, "proofValue"> = {
    "@context": structuredClone(contexts),
    type: "DataIntegrityProof",
    cryptosuite: MLDSA44_JCS_2024,
    created: normalizeCreated(options.created),
    verificationMethod: signer.keyId,
    proofPurpose: options.proofPurpose,
  };
  const prepared = await prepareMldsa44DataIntegrityInput(structuredClone(document), proof);
  return {
    ...proof,
    proofValue: encodeMldsa44ProofValue(await signer.signPreparedInput(prepared.verifyData)),
  } as Mldsa44DataIntegrityProof;
}

export async function verifyMldsa44DataIntegrity(
  document: Record<string, unknown>,
  proof: Mldsa44DataIntegrityProof,
  verificationMethod: Mldsa44VerificationMethod,
): Promise<void> {
  if (proof.type !== "DataIntegrityProof" || proof.cryptosuite !== MLDSA44_JCS_2024) {
    throw new Error("unsupported_cryptosuite");
  }
  normalizeCreated(proof.created);
  if (typeof proof.verificationMethod !== "string" || proof.verificationMethod.length === 0
    || typeof proof.proofPurpose !== "string" || proof.proofPurpose.length === 0) {
    throw new Error("invalid_mldsa44_proof");
  }
  if (proof.verificationMethod !== verificationMethod.id
    || verificationMethod.type !== "Multikey") {
    throw new Error("proof_key_mismatch");
  }
  const documentContexts = validateMldsa44Contexts(document["@context"]);
  const proofContexts = validateMldsa44Contexts(proof["@context"]);
  if (JSON.stringify(documentContexts) !== JSON.stringify(proofContexts)) {
    throw new Error("mldsa44_context_mismatch");
  }
  decodeMldsa44PublicKeyMultibase(verificationMethod.publicKeyMultibase);
  const signature = decodeMldsa44ProofValue(proof.proofValue);
  const prepared = await prepareMldsa44DataIntegrityInput(
    structuredClone(document),
    {...structuredClone(proof)},
  );
  const keyPair = await MldsaMultikey.from({key: {...verificationMethod}});
  const verified = await keyPair.verifier().verify({
    data: new Uint8Array(prepared.verifyData),
    signature,
  });
  if (!verified) throw new Error("invalid_mldsa44_signature");
}

export async function prepareMldsa44DataIntegrityInput(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
): Promise<Mldsa44PreparedInput> {
  validateIJson(document);
  validateIJson(proof);
  const proofOptions = {...proof};
  delete proofOptions.proofValue;
  document["@context"] = structuredClone(proofOptions["@context"]);
  const proofJcs = canonicalize(proofOptions);
  const documentJcs = canonicalize(document);
  if (proofJcs === undefined || documentJcs === undefined) {
    throw new Error("invalid_jcs_input");
  }
  const [proofHash, documentHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", new TextEncoder().encode(proofJcs)),
    crypto.subtle.digest("SHA-256", new TextEncoder().encode(documentJcs)),
  ]);
  const output = new Uint8Array(64);
  output.set(new Uint8Array(proofHash), 0);
  output.set(new Uint8Array(documentHash), 32);
  return {
    proofOptionsJcs: proofJcs,
    documentJcs,
    proofHashHex: bytesToHex(new Uint8Array(proofHash)),
    documentHashHex: bytesToHex(new Uint8Array(documentHash)),
    verifyData: output,
  };
}

function bytesToHex(value: Uint8Array): string {
  return Array.from(value, byte => byte.toString(16).padStart(2, "0")).join("");
}

function validateIJson(value: unknown): void {
  if (typeof value === "number" && (!Number.isFinite(value)
    || (Number.isInteger(value) && !Number.isSafeInteger(value)))) {
    throw new Error("invalid_ijson_number");
  }
  if (Array.isArray(value)) {
    for (const item of value) validateIJson(item);
  } else if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) validateIJson(item);
  }
}

export function validateMldsa44Contexts(value: unknown): string[] {
  if (!Array.isArray(value) || value.some(item => typeof item !== "string")) {
    throw new Error("invalid_mldsa44_context");
  }
  const contexts = value as string[];
  if (contexts.length !== MLDSA44_STEP1_CONTEXTS.length
    || contexts.some((item, index) => item !== MLDSA44_STEP1_CONTEXTS[index])
    || new Set(contexts).size !== contexts.length) {
    throw new Error("invalid_mldsa44_context");
  }
  return [...contexts];
}

function normalizeCreated(value: string): string {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)
    || new Date(value).toISOString().replace(".000Z", "Z") !== value) {
    throw new Error("invalid_proof_created");
  }
  return value;
}
