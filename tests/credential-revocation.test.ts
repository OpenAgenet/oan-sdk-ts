// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  CREDENTIAL_REVOCATION_ACTIONS,
  canonicalCredentialRevocationHex32,
  credentialIdDigest,
  credentialRevocationConfigBcsBytes,
  credentialRevocationConfigParamsHash,
  credentialRevocationIssuerKey,
  validateCredentialRevocationPublishPayload,
} from "../packages/governance-ts/src/index.js";

const fixture = JSON.parse(await readFile(new URL(
  "../../oan-protocol-common/test-fixtures/credential-revocation/cross-language.json",
  import.meta.url,
), "utf8"));
const payload = fixture.configPayload;

test("revocation configuration uses the shared BCS layout", async () => {
  const bytes = credentialRevocationConfigBcsBytes(payload);
  assert.deepEqual(Array.from(bytes.slice(0, 3)), [71, 1, 12]);
  assert.equal(new TextDecoder().decode(bytes.slice(3, 15)), "did:oan:test");
  assert.equal(Buffer.from(bytes).toString("hex"), fixture.configPayloadBcsHex);
  assert.equal(await credentialRevocationConfigParamsHash(payload), fixture.configParamsHash);
});

test("credential digest is issuer namespaced", async () => {
  const first = await credentialIdDigest(fixture.issuerDid, fixture.credentialId);
  const second = await credentialIdDigest("did:oan:issuer-b", "urn:uuid:1");
  assert.equal(first, fixture.credentialIdDigest);
  assert.equal(await credentialRevocationIssuerKey(fixture.issuerDid), fixture.issuerKey);
  assert.notEqual(first, second);
});

test("revocation action constants remain aligned with governance", () => {
  assert.deepEqual(Object.values(CREDENTIAL_REVOCATION_ACTIONS), [61, 62, 63, 71, 72, 73, 74]);
});

test("revocation object identifiers use the shared canonical form", () => {
  assert.equal(canonicalCredentialRevocationHex32(`0x${"AB".repeat(32)}`), "ab".repeat(32));
  assert.throws(
    () => canonicalCredentialRevocationHex32("11"),
    /credential_revocation_hex_32_invalid/,
  );
});

test("revocation publish payload rejects malformed protocol boundaries", () => {
  const valid = {
    issuerDid: fixture.issuerDid,
    issuerStateId: "11".repeat(32),
    credentialIdDigest: fixture.credentialIdDigest,
    idempotencyKey: "credential-revocation-0001",
    publishConfigVersion: 1,
  };
  assert.doesNotThrow(() => validateCredentialRevocationPublishPayload(valid));
  assert.throws(
    () => validateCredentialRevocationPublishPayload({ ...valid, issuerStateId: "11" }),
    /credential_revocation_state_id_invalid/,
  );
  assert.throws(
    () => validateCredentialRevocationPublishPayload({ ...valid, idempotencyKey: " short" }),
    /credential_revocation_idempotency_key_invalid/,
  );
  assert.throws(
    () => validateCredentialRevocationPublishPayload({ ...valid, publishConfigVersion: 0 }),
    /credential_revocation_config_version_invalid/,
  );
});
