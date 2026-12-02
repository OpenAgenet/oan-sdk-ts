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
import {
  assertRegistrationCredentialContinuity,
  createRegistrationCredentialRevokeRequest,
  parseRegistrationCredentialRevokeResponse,
  parseRegistrationCredentialStatusResponse,
  registrationCredentialRevokePath,
  registrationCredentialRevokeSigningInput,
} from "../packages/sdk-ts/src/index.js";

const fixture = JSON.parse(await readFile(new URL(
  "../../oan-protocol-common/test-fixtures/credential-revocation/cross-language.json",
  import.meta.url,
), "utf8"));
const payload = fixture.configPayload;

test("registration revocation signing input matches the Rust fixture", async () => {
  const challenge = fixture.registrationRevokeChallenge;
  assert.equal(new TextDecoder().decode(registrationCredentialRevokeSigningInput(challenge)),
    fixture.registrationRevokeCanonicalJson);
  const request = await createRegistrationCredentialRevokeRequest({
    credentialId: challenge.credentialId,
    controllerDid: challenge.controllerDid,
    registrarDid: challenge.audience,
    controllerDidDocument: {
      id: challenge.controllerDid,
      verificationMethod: [{ id: challenge.verificationMethod, type: "Ed25519VerificationKey2020",
        controller: challenge.controllerDid, publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: "A".repeat(43) } }],
      capabilityInvocation: [challenge.verificationMethod],
    },
    reasonCode: challenge.reasonCode,
    idempotencyKey: challenge.idempotencyKey,
    nonce: challenge.nonce,
    created: new Date(challenge.created),
    signer: {
      algorithm: "Ed25519",
      keyId: challenge.verificationMethod,
      async publicKey() { return { kty: "OKP", crv: "Ed25519", x: "A".repeat(43) }; },
      async signPreparedInput(input) {
        assert.equal(new TextDecoder().decode(input), fixture.registrationRevokeCanonicalJson);
        return new Uint8Array(64).fill(7);
      },
    },
  });
  assert.equal(request.challenge.credentialId, challenge.credentialId);
  assert.deepEqual(request.challenge, fixture.registrationRevokeRequest.challenge);
  assert.equal(request.proof.proofPurpose, "capabilityInvocation");
});

test("registration revocation response is bound to the requested credential", () => {
  assert.equal(parseRegistrationCredentialRevokeResponse({ status: "revoked", credentialId: "urn:uuid:old",
    requestId: "request-1", deliveryStatus: "ready" }, "urn:uuid:old").requestId, "request-1");
  assert.throws(() => parseRegistrationCredentialRevokeResponse({ status: "revoked", credentialId: "urn:uuid:other",
    requestId: "request-1", deliveryStatus: "ready" }, "urn:uuid:old"), /invalid_credential_revocation_response/);
  assert.throws(() => parseRegistrationCredentialRevokeResponse({ status: "revoked", credentialId: "urn:uuid:old",
    requestId: "request-1", deliveryStatus: "ready", privateKey: "must-not-pass" }, "urn:uuid:old"),
  /invalid_credential_revocation_response/);
  assert.throws(() => parseRegistrationCredentialRevokeResponse({ status: "revoked", credentialId: "urn:uuid:old",
    requestId: "x".repeat(257), deliveryStatus: "ready" }, "urn:uuid:old"),
  /invalid_credential_revocation_response/);
  assert.throws(() => parseRegistrationCredentialRevokeResponse({ status: "revoked", credentialId: "urn:uuid:old",
    requestId: "request-1", deliveryStatus: "unknown" }, "urn:uuid:old"),
  /invalid_credential_revocation_response/);
  assert.equal(registrationCredentialRevokePath("urn:uuid:old/value"),
    "/credentials/urn%3Auuid%3Aold%2Fvalue/revoke");
});

test("registration credential status is bound to issuer, subject and freshness", () => {
  const now = new Date("2026-12-02T00:00:00Z");
  const status = {
    issuerDid: "did:oan:registrar", credentialId: "urn:uuid:old", subjectDid: "did:oan:subject",
    state: "revoked", requestId: "request-1", deliveryStatus: "ready",
    updatedAt: "2026-12-01T23:59:59Z", nextUpdate: "2026-12-02T00:01:00Z",
  };
  assert.equal(parseRegistrationCredentialStatusResponse(status, {
    issuerDid: status.issuerDid, credentialId: status.credentialId,
    subjectDid: status.subjectDid, state: "revoked",
  }, now).requestId, "request-1");
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, issuerDid: "did:oan:other" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, nextUpdate: "2026-12-01T23:59:59Z" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, updatedAt: status.nextUpdate },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, deliveryStatus: "unknown" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, state: "active" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId,
      subjectDid: status.subjectDid, state: "revoked" }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, updatedAt: "2026-12-02T00:06:00Z" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, updatedAt: "2026-12-01T23:59:59+00:00" },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
  assert.throws(() => parseRegistrationCredentialStatusResponse(
    { ...status, debug: true },
    { issuerDid: status.issuerDid, credentialId: status.credentialId, subjectDid: status.subjectDid }, now,
  ), /invalid_credential_status_response/);
});

test("credential reissue continuity preserves issuer and subject while rotating the identifier", async () => {
  const vector = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json",
    import.meta.url,
  ), "utf8"));
  const previous = structuredClone(vector.securedCredential);
  previous.credentialStatus = {
    id: "https://registrar.example/credentials/current/status",
    type: "OANCredentialStatus",
  };
  const replacement = structuredClone(previous);
  replacement.id = "urn:uuid:replacement-credential";
  replacement.credentialStatus.id = "https://registrar.example/credentials/replacement/status";
  assert.doesNotThrow(() => assertRegistrationCredentialContinuity(
    previous, replacement, previous.credentialSubject.id,
  ));
  replacement.credentialSubject.id = "did:oan:other";
  assert.throws(() => assertRegistrationCredentialContinuity(
    previous, replacement, previous.credentialSubject.id,
  ), /invalid_credential_reissue_continuity/);
  replacement.credentialSubject.id = previous.credentialSubject.id;
  replacement.credentialStatus.id = previous.credentialStatus.id;
  assert.throws(() => assertRegistrationCredentialContinuity(
    previous, replacement, previous.credentialSubject.id,
  ), /invalid_credential_reissue_continuity/);
});

test("registration revocation challenges require canonical UTC timestamps", () => {
  assert.throws(() => registrationCredentialRevokeSigningInput({
    ...fixture.registrationRevokeChallenge,
    created: "2026-12-02T08:00:00+08:00",
  }), /invalid_credential_revocation_request/);
});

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
