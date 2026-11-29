// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import {
  parsePresentationRequestJson,
  parseVerifiablePresentation,
  parseVerifiablePresentationJson,
} from "../packages/sdk-ts/src/index.js";

test("historical minimal VP is rejected by the only production parser", async () => {
  await assert.rejects(parseVerifiablePresentation({
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    type: ["VerifiablePresentation"], holder: "did:oan:holder", verifiableCredential: [],
  }), /vp_profile_unsupported/);
});

test("raw JSON entry points reject duplicate keys including escaped equivalents", async () => {
  assert.throws(() => parsePresentationRequestJson('{"profile":"oan-vp-request","profile":"oan-vp-request"}'), /vp_malformed/);
  await assert.rejects(
    parseVerifiablePresentationJson('{"id":"one","\\u0069d":"two"}'),
    /vp_malformed/,
  );
});

test("unknown top-level fields are rejected instead of silently ignored", async () => {
  await assert.rejects(parseVerifiablePresentation({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    id: "urn:uuid:vp",
    type: ["VerifiablePresentation", "OanAgentPresentation"],
    holder: "did:oan:holder",
    verifiableCredential: [],
    presentationContext: { profile: "oan-vp" },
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
