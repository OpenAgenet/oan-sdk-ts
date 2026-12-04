// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import test from "node:test";
import canonicalize from "canonicalize";
import {ml_dsa44} from "@noble/post-quantum/ml-dsa.js";

import {
  createMldsa44OanSigner,
  decodeMldsa44ProofValue,
  decodeMldsa44PublicKeyMultibase,
  encodeMldsa44ProofValue,
  encodeMldsa44PublicKeyMultibase,
  MLDSA44_PROOF_VALUE_LENGTH,
  MLDSA44_PUBLIC_KEY_MULTIBASE_LENGTH,
} from "../packages/protocol-types/src/index.js";
import {
  parseMldsa44JsonStrict,
  prepareMldsa44DataIntegrityInput,
  signMldsa44DataIntegrity,
  verifyMldsa44DataIntegrity,
  validateMldsa44Contexts,
} from "../packages/sdk-ts/src/mldsa44-data-integrity.js";

const contexts = [
  "https://www.w3.org/ns/did/v1",
  "https://openagenet.xyz/did-oan-specs/v1",
  "https://w3id.org/security/data-integrity/v2",
  "https://w3id.org/security/multikey/v1",
];
const did = "did:oan:2Xr85:6AbcDefghijkmnopqrstuvwxyz123456";
const keyId = `${did}#key-mldsa44`;

async function crossLanguageFixture(): Promise<Record<string, any>> {
  const url = new URL("../../oan-protocol-common/test-fixtures/mldsa44/step1-cross-language.json", import.meta.url);
  return JSON.parse(await readFile(url, "utf8"));
}

test("ML-DSA-44 Multikey and proof encodings enforce exact boundaries", () => {
  const publicKey = new Uint8Array(1312).fill(0x5a);
  const multikey = encodeMldsa44PublicKeyMultibase(publicKey);
  assert.equal(multikey.length, MLDSA44_PUBLIC_KEY_MULTIBASE_LENGTH);
  assert.deepEqual(decodeMldsa44PublicKeyMultibase(multikey), publicKey);
  assert.throws(() => decodeMldsa44PublicKeyMultibase(`z${multikey.slice(1)}`));
  assert.throws(() => decodeMldsa44PublicKeyMultibase(multikey.slice(0, -1)));
  assert.throws(() => decodeMldsa44PublicKeyMultibase(`${multikey.slice(0, -1)}+`));

  const signature = new Uint8Array(2420).fill(0xa5);
  const proofValue = encodeMldsa44ProofValue(signature);
  assert.equal(proofValue.length, MLDSA44_PROOF_VALUE_LENGTH);
  assert.deepEqual(decodeMldsa44ProofValue(proofValue), signature);
  assert.throws(() => decodeMldsa44ProofValue(`${proofValue}=`));
  assert.throws(() => encodeMldsa44ProofValue(signature.slice(0, -1)));
  assert.throws(() => decodeMldsa44ProofValue(`${proofValue.slice(0, -1)}+`));
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const lastIndex = alphabet.indexOf(proofValue.at(-1)!);
  const nonCanonicalLast = alphabet[(lastIndex & 0b111100) | ((lastIndex + 1) & 0b000011)];
  assert.throws(() => decodeMldsa44ProofValue(`${proofValue.slice(0, -1)}${nonCanonicalLast}`));
});

test("ML-DSA-44 Context order and uniqueness are frozen", () => {
  assert.deepEqual(validateMldsa44Contexts(contexts), contexts);
  assert.throws(() => validateMldsa44Contexts([...contexts].reverse()));
  assert.throws(() => validateMldsa44Contexts([...contexts, contexts.at(-1)]));
  assert.throws(() => validateMldsa44Contexts([...contexts.slice(0, -1), "https://example.com/unknown"]));
  assert.throws(() => validateMldsa44Contexts(["https://example.com/unknown", ...contexts.slice(1)]));
});

test("strict JSON parsing rejects decoded duplicate keys, unsafe numbers, and excessive nesting", () => {
  assert.deepEqual(parseMldsa44JsonStrict('{"a":1,"nested":{"b":2}}'), {a: 1, nested: {b: 2}});
  assert.throws(() => parseMldsa44JsonStrict('{"a":1,"a":2}'));
  assert.throws(() => parseMldsa44JsonStrict('{"a":1,"\\u0061":2}'));
  assert.throws(() => parseMldsa44JsonStrict('{"nested":{"b":1,"b":2}}'));
  assert.throws(() => parseMldsa44JsonStrict('{"unsafe":9007199254740992}'));
  assert.throws(() => parseMldsa44JsonStrict(`${"[".repeat(65)}0${"]".repeat(65)}`));
});

test("NIST FIPS 204 ACVP key generation and verification vectors pass", async () => {
  const url = new URL("../../oan-protocol-common/test-fixtures/mldsa44/nist-acvp-fips204.json", import.meta.url);
  const fixture = JSON.parse(await readFile(url, "utf8"));
  const generated = ml_dsa44.keygen(Buffer.from(fixture.keyGen.seed, "hex"));
  assert.equal(Buffer.from(generated.publicKey).toString("hex"), fixture.keyGen.publicKey);
  assert.equal(
    ml_dsa44.internal.verify(
      Buffer.from(fixture.sigVer.signature, "hex"),
      Buffer.from(fixture.sigVer.message, "hex"),
      Buffer.from(fixture.sigVer.publicKey, "hex"),
    ),
    fixture.sigVer.expected,
  );
  const tamperedMessage = Buffer.from(fixture.sigVer.message, "hex");
  tamperedMessage[0] ^= 1;
  assert.equal(ml_dsa44.internal.verify(
    Buffer.from(fixture.sigVer.signature, "hex"),
    tamperedMessage,
    Buffer.from(fixture.sigVer.publicKey, "hex"),
  ), false);
});

test("controlled Context copies pass canonical integrity checks without network access", async () => {
  const root = new URL("../../oan-protocol-common/contexts/mldsa44/", import.meta.url);
  const manifest = JSON.parse(await readFile(new URL("manifest.json", root), "utf8"));
  assert.equal(manifest.offlineOnly, true);
  for (const entry of manifest.entries) {
    const value = JSON.parse(await readFile(new URL(entry.file, root), "utf8"));
    const digest = createHash("sha256").update(canonicalize(value)!).digest("hex");
    assert.equal(digest, entry.canonicalSha256);
  }
  const tampered = {"@context": {tampered: true}};
  const digest = createHash("sha256").update(canonicalize(tampered)!).digest("hex");
  assert.notEqual(digest, manifest.entries[0].canonicalSha256);
});

test("browser-facing ML-DSA adapter does not import Node APIs or use Buffer", async () => {
  const url = new URL("../packages/sdk-ts/src/mldsa44-data-integrity.ts", import.meta.url);
  const source = await readFile(url, "utf8");
  assert.doesNotMatch(source, /from ["']node:/);
  assert.doesNotMatch(source, /\bBuffer\b/);
});

test("ML-DSA-44 seed provider produces a non-exporting self-verifying signer", async () => {
  const seed = new Uint8Array(32).fill(0x42);
  const signer = await createMldsa44OanSigner(keyId, {
    async loadSeed() { return new Uint8Array(seed); },
  });
  const publicKey = await signer.publicKey();
  const multikey = publicKey as Record<string, unknown>;
  assert.equal(signer.algorithm, "ML-DSA-44");
  assert.equal(multikey.type, "Multikey");
  assert.equal(typeof multikey.publicKeyMultibase, "string");
  assert.equal("secretKeyMultibase" in multikey, false);
  assert.equal("seed" in signer, false);
  const signature = await signer.signPreparedInput(new TextEncoder().encode("OAN"));
  assert.equal(signature.length, 2420);
  assert.deepEqual(seed, new Uint8Array(32).fill(0x42));
  await assert.rejects(() => createMldsa44OanSigner(keyId, {
    async loadSeed() { return new Uint8Array(31); },
  }));
});

test("Digital Bazaar ML-DSA-44 JCS adapter signs, verifies, and rejects tampering", async () => {
  const signer = await createMldsa44OanSigner(keyId, {
    async loadSeed() { return new Uint8Array(32).fill(0x24); },
  });
  const publicKey = await signer.publicKey();
  const multikey = publicKey as Record<string, unknown>;
  assert.equal(multikey.type, "Multikey");
  assert.equal(typeof multikey.publicKeyMultibase, "string");
  const verificationMethod = {
    id: keyId,
    type: "Multikey" as const,
    controller: did,
    publicKeyMultibase: multikey.publicKeyMultibase as string,
  };
  const document = {
    "@context": contexts,
    id: "urn:uuid:12345678-1234-5678-1234-567812345678",
    type: ["ExampleDocument"],
    value: "OAN ML-DSA-44 cross-language vector",
  };
  const proof = await signMldsa44DataIntegrity(document, signer, {
    created: "2026-12-04T00:00:00Z",
    proofPurpose: "assertionMethod",
  });
  assert.equal(proof.cryptosuite, "mldsa44-jcs-2024");
  assert.equal(proof.proofValue.length, MLDSA44_PROOF_VALUE_LENGTH);
  assert.deepEqual(proof["@context"], contexts);
  await verifyMldsa44DataIntegrity(document, proof, verificationMethod);
  await assert.rejects(() => verifyMldsa44DataIntegrity(
    {...document, value: "tampered"}, proof, verificationMethod,
  ));
  await assert.rejects(() => verifyMldsa44DataIntegrity(
    document, {...proof, proofValue: `z${proof.proofValue.slice(1)}`}, verificationMethod,
  ));
  await assert.rejects(() => verifyMldsa44DataIntegrity(
    document, {...proof, created: "2026-12-04T00:00:00.000Z"}, verificationMethod,
  ));
  await assert.rejects(() => verifyMldsa44DataIntegrity(
    document, {...proof, proofPurpose: ""}, verificationMethod,
  ));
});

test("Rust and TypeScript share the frozen ML-DSA-44 vector", async () => {
  const fixture = await crossLanguageFixture();
  const rustProofUrl = new URL("../../oan-protocol-common/test-fixtures/mldsa44/step1-rust-proof.json", import.meta.url);
  const rustProof = JSON.parse(await readFile(rustProofUrl, "utf8"));
  const signer = await createMldsa44OanSigner(fixture.verificationMethod, {
    async loadSeed() { return new Uint8Array(Buffer.from(fixture.seedHex, "hex")); },
  });
  const publicKey = await signer.publicKey() as Record<string, unknown>;
  const proof = await signMldsa44DataIntegrity(fixture.document, signer, {
    created: fixture.proof.created,
    proofPurpose: fixture.proof.proofPurpose,
  });
  assert.equal(publicKey.publicKeyMultibase, fixture.publicKeyMultibase);
  const prepared = await prepareMldsa44DataIntegrityInput(fixture.document, fixture.proof);
  assert.equal(prepared.proofOptionsJcs, fixture.intermediate.proofOptionsJcs);
  assert.equal(prepared.documentJcs, fixture.intermediate.documentJcs);
  assert.equal(prepared.proofHashHex, fixture.intermediate.proofHashHex);
  assert.equal(prepared.documentHashHex, fixture.intermediate.documentHashHex);
  assert.equal(Buffer.from(prepared.verifyData).toString("hex"), fixture.intermediate.verifyDataHex);
  assert.equal(canonicalize(fixture.jcsEdgeCase.value), fixture.jcsEdgeCase.jcs);
  assert.equal(
    createHash("sha256").update(fixture.jcsEdgeCase.jcs).digest("hex"),
    fixture.jcsEdgeCase.sha256,
  );
  await assert.rejects(() => prepareMldsa44DataIntegrityInput(
    {...fixture.document, unsafe: Number.MAX_SAFE_INTEGER + 1},
    fixture.proof,
  ));
  await verifyMldsa44DataIntegrity(fixture.document, proof, {
    id: fixture.verificationMethod,
    type: "Multikey",
    controller: did,
    publicKeyMultibase: fixture.publicKeyMultibase,
  });
  await verifyMldsa44DataIntegrity(fixture.document, fixture.proof, {
    id: fixture.verificationMethod,
    type: "Multikey",
    controller: did,
    publicKeyMultibase: fixture.publicKeyMultibase,
  });
  await verifyMldsa44DataIntegrity(fixture.document, rustProof, {
    id: fixture.verificationMethod,
    type: "Multikey",
    controller: did,
    publicKeyMultibase: fixture.publicKeyMultibase,
  });
});
