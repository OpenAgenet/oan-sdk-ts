// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import {
  createMinimalVerifiablePresentation,
  parseMinimalVerifiablePresentation,
  parsePresentationRequestJson,
  parseVerifiablePresentation,
  parseVerifiablePresentationJson,
} from "../packages/sdk-ts/src/index.js";

test("legacy minimal VP remains parseable but cannot pass the production parser", async () => {
  const legacy = createMinimalVerifiablePresentation({ holder: "did:oan:holder" });
  assert.equal(parseMinimalVerifiablePresentation(legacy).holder, "did:oan:holder");
  await assert.rejects(parseVerifiablePresentation(legacy), /vp_profile_unsupported/);
});

test("raw JSON entry points reject duplicate keys including escaped equivalents", async () => {
  assert.throws(() => parsePresentationRequestJson('{"profile":"oan-vp-request-v1","profile":"oan-vp-request-v1"}'), /vp_malformed/);
  await assert.rejects(
    parseVerifiablePresentationJson('{"id":"one","\\u0069d":"two"}'),
    /vp_malformed/,
  );
});

test("unknown top-level fields are rejected instead of silently ignored", async () => {
  await assert.rejects(parseVerifiablePresentation({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials/v1"],
    id: "urn:uuid:vp",
    type: ["VerifiablePresentation", "OanAgentPresentation"],
    holder: "did:oan:holder",
    verifiableCredential: [],
    presentationContext: { profile: "oan-vp-v1" },
    unexpected: true,
  }), /vp_malformed/);
});

test("excessively nested and oversized JSON is rejected before production use", async () => {
  const deep = `{"profile":${"[".repeat(65)}0${"]".repeat(65)}}`;
  assert.throws(() => parsePresentationRequestJson(deep), /vp_malformed/);
  const oversized = `{"padding":"${"x".repeat(1_048_576)}"}`;
  await assert.rejects(parseVerifiablePresentationJson(oversized), /vp_too_large/);
  const oversizedRequest = `{"padding":"${"x".repeat(65_536)}"}`;
  assert.throws(() => parsePresentationRequestJson(oversizedRequest), /vp_too_large/);
});
