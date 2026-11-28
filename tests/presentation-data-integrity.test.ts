// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import type { OanPresentationRequest, OanVerifiablePresentation } from "../packages/protocol-types/src/presentation.js";
import {
  verifyPresentationBindings,
  verifyVerifiablePresentationProof,
} from "../packages/sdk-ts/src/index.js";

async function fixture() {
  return JSON.parse(await readFile(new URL("../../oan-protocol-common/test-fixtures/vp/oan-vp-v1-cross-language.json", import.meta.url), "utf8"));
}

test("frozen Ed25519 VP fixture verifies byte-for-byte", async () => {
  const vector = await fixture();
  await verifyVerifiablePresentationProof(vector.signedPresentation, vector.key.publicKeyJwk);
  await verifyPresentationBindings(vector.signedPresentation, vector.request);
});

test("holder, challenge, domain and VC tampering are rejected", async () => {
  const vector = await fixture();
  for (const mutate of ["holder", "challenge", "domain", "credential"] as const) {
    const presentation = structuredClone(vector.signedPresentation) as OanVerifiablePresentation;
    if (mutate === "holder") presentation.holder = "did:oan:attacker";
    if (mutate === "challenge") presentation.proof!.challenge = "other";
    if (mutate === "domain") presentation.proof!.domain = "https://evil.example";
    if (mutate === "credential") presentation.verifiableCredential[0]!.issuer = "did:oan:attacker";
    await assert.rejects(verifyVerifiablePresentationProof(presentation, vector.key.publicKeyJwk), /vp_holder_proof_invalid/);
  }
});

test("business request binding tampering is rejected independently of the proof", async () => {
  const vector = await fixture();
  const request = structuredClone(vector.request) as OanPresentationRequest;
  request.requestBinding!.target = "https://attacker.example/invoke";
  await assert.rejects(verifyPresentationBindings(vector.signedPresentation, request), /vp_request_binding_mismatch/);
});

test("unknown cryptosuite is rejected without fallback", async () => {
  const vector = await fixture();
  const presentation = structuredClone(vector.signedPresentation) as OanVerifiablePresentation;
  (presentation.proof as { cryptosuite: string }).cryptosuite = "unknown-suite";
  await assert.rejects(verifyVerifiablePresentationProof(presentation, vector.key.publicKeyJwk), /vp_holder_proof_invalid/);
});

test("SM2 profile is explicit and not silently downgraded by the TypeScript verifier", async () => {
  const vector = await fixture();
  const presentation = structuredClone(vector.signedPresentation) as OanVerifiablePresentation;
  presentation.proof!.cryptosuite = "oan-sm2-sm3-jcs-2026";
  await assert.rejects(
    verifyVerifiablePresentationProof(presentation, vector.key.publicKeyJwk),
    /vp_holder_proof_invalid/,
  );
});
