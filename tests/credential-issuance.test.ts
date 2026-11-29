// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  createJwkOanSigner,
  createOanIdentityRecord,
  createRegistrationCredentialIssueRequest,
  parseCredentialIssueResponse,
  validateControl,
} from "../packages/sdk-ts/src/index.js";

test("registration credential issue request binds the signed challenge to the requested operation", async () => {
  const identity = await createOanIdentityRecord({ label: "controller", resourceType: "agent_service", kind: "agent" });
  const signer = await createJwkOanSigner(identity.verificationMethodId, identity.privateKeyJwk);
  const request = await createRegistrationCredentialIssueRequest({
    resourceDid: "did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY",
    controllerDid: identity.did,
    registrarDid: "did:oan:Def34:23456789ABCDEFGHJKLMNPQRSTUVWXYZ",
    controllerDidDocument: identity.didDocument,
    control: { operation: "initial_issue", idempotencyKey: "issue-request-0001" },
    nonce: "challenge-nonce-0001",
    signer,
    created: new Date("2026-11-29T00:00:00.000Z"),
  });

  assert.equal(request.challenge.purpose, "registration-credential-issue");
  assert.deepEqual(request.challenge.control, {
    operation: "initial_issue",
    idempotencyKey: "issue-request-0001",
  });
  assert.equal(request.proof.verificationMethod, identity.verificationMethodId);
  assert.match(request.proof.proofValue, /^z/);
});

test("credential issue response validation binds generation, operation and resource subject", () => {
  assert.throws(() => parseCredentialIssueResponse({
    status: "issued", operation: "reissue", resourceDid: "did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY",
    generation: 0, credential: {},
  }, {
    resourceDid: "did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY",
    operation: "reissue", currentCredentialId: "urn:uuid:old",
  }), /invalid_credential_issue_response/);
});

test("credential issue response accepts the frozen current credential representation", async () => {
  const vector = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json",
    import.meta.url,
  ), "utf8"));
  const resourceDid = vector.securedCredential.credentialSubject.id;
  const response = parseCredentialIssueResponse({
    status: "issued", operation: "initial_issue", resourceDid, generation: 1,
    credential: vector.securedCredential,
  }, { resourceDid, operation: "initial_issue" });
  assert.equal(response.credential.id, vector.securedCredential.id);
});

test("credential issue control rejects ambiguous initial and replacement operations", () => {
  assert.throws(() => validateControl({
    operation: "initial_issue",
    idempotencyKey: "issue-request-0002",
    currentCredentialId: "urn:uuid:current",
  }), /credential_issue_operation_conflict/);
  assert.throws(() => validateControl({
    operation: "reissue",
    idempotencyKey: "issue-request-0003",
  }), /credential_issue_operation_conflict/);
  assert.doesNotThrow(() => validateControl({
    operation: "reissue",
    idempotencyKey: "issue-request-0004",
    currentCredentialId: "urn:uuid:current",
  }));
});

test("registration credential request rejects a signer outside controller capabilityInvocation", async () => {
  const identity = await createOanIdentityRecord({ label: "controller", resourceType: "agent_service", kind: "agent" });
  const signer = await createJwkOanSigner(identity.verificationMethodId, identity.privateKeyJwk);
  await assert.rejects(createRegistrationCredentialIssueRequest({
    resourceDid: "did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY",
    controllerDid: identity.did,
    registrarDid: "did:oan:Def34:23456789ABCDEFGHJKLMNPQRSTUVWXYZ",
    controllerDidDocument: { ...identity.didDocument, capabilityInvocation: [] },
    control: { operation: "initial_issue", idempotencyKey: "issue-request-0005" },
    nonce: "challenge-nonce-0005",
    signer,
  }), /credential_issue_verification_method_not_authorized/);
});
