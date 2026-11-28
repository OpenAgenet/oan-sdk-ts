// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import type { OanPresentationProof, OanPresentationVerificationResult, OanVerifiablePresentation } from "../packages/protocol-types/src/presentation.js";
import { OAN_VP_ERROR_CODES } from "../packages/protocol-types/src/presentation.js";
import {
  canonicalJson,
  presentationDigest,
  presentationRequestDigest,
  presentationSignatureInput,
  requestBindingDigest,
} from "../packages/sdk-ts/src/index.js";

test("TypeScript canonical bytes and digests match the shared Rust fixture", async () => {
  const vector = JSON.parse(await readFile(new URL("../../oan-protocol-common/test-fixtures/vp/oan-vp-v1-cross-language.json", import.meta.url), "utf8"));
  assert.equal(canonicalJson(vector.request), vector.requestCanonical);
  assert.equal(await presentationRequestDigest(vector.request), vector.requestDigest);
  assert.equal(canonicalJson(vector.request.requestBinding), vector.requestBindingCanonical);
  assert.equal(await requestBindingDigest(vector.request.requestBinding), vector.requestBindingDigest);
  assert.equal(
    new TextDecoder().decode(presentationSignatureInput(
      vector.unsignedPresentation as OanVerifiablePresentation,
      vector.proofOptions as Omit<OanPresentationProof, "proofValue">,
    )),
    vector.signatureInputCanonical,
  );
  assert.equal(await presentationDigest(vector.signedPresentation), vector.presentationDigest);
});

test("stable VP error codes match the shared Rust fixture", async () => {
  const expected = JSON.parse(await readFile(new URL("../../oan-protocol-common/test-fixtures/vp/error-codes-v1.json", import.meta.url), "utf8"));
  assert.deepEqual(OAN_VP_ERROR_CODES, expected);
});

test("layered verification result fixture conforms to the shared TypeScript contract", async () => {
  const result = JSON.parse(await readFile(new URL("../../oan-protocol-common/test-fixtures/vp/verification-result-v1.json", import.meta.url), "utf8")) as OanPresentationVerificationResult;
  assert.equal(result.schemaVersion, "1");
  assert.equal(result.presentation.replay, "fresh");
  assert.equal(result.credentials[0]?.status, "active");
  assert.equal(result.governance.freshness, "current");
  assert.equal(result.mediaType, "application/vp");
});
