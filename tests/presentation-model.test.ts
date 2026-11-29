// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import type { ResolvedDelegationLink } from "../packages/sdk-ts/src/delegation.js";
import {
  DelegationError,
  builtinCredentialPolicy,
  createJwkOanSigner,
  createPresentationRequest,
  createUnsignedPresentationPayload,
  createVerifiablePresentation,
  evaluateHolderRelationship,
  evaluateIssuerAuthorization,
  parsePreservedCredential,
  parsePresentationRequest,
  parseVerifiablePresentation,
  presentationDigest,
  presentationRequestDigest,
  prepareCredentialForPresentation,
  requiredCredentialsSatisfied,
  validateDelegationChain,
} from "../packages/sdk-ts/src/index.js";

const createdAt = "2026-11-28T10:00:00Z";

function request() {
  return createPresentationRequest({
    requestId: "urn:uuid:request",
    verifier: "did:oan:verifier",
    expectedHolder: "did:oan:holder",
    purpose: "protected-resource-invocation",
    challenge: "challenge-with-sufficient-entropy",
    domain: "https://agent.example.com",
    createdAt,
    expiresAt: "2026-11-28T10:01:00Z",
    sessionId: "session-1",
    protocol: "http",
    protocolVersion: "1.1",
    operation: "POST /invoke",
    requiredCredentials: [{ type: "OANResourceRegistrationCredential", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] }],
    requestBinding: {
      httpMethod: "POST",
      target: "https://agent.example.com/invoke",
      serviceRef: "did:oan:verifier#service",
      businessPayloadDigest: `sha256:${"a".repeat(64)}`,
    },
  });
}

test("request and VP models reject wrong audience and duplicate credentials", async () => {
  const valid = request();
  assert.equal(valid.audience, valid.expectedHolder);
  assert.throws(() => parsePresentationRequest({ ...valid, audience: "did:oan:other" }), /vp_audience_mismatch/);
  const credential = { type: ["VerifiableCredential", "ExampleCredential"], credentialSubject: { id: valid.expectedHolder } };
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp",
    request: valid,
    holder: valid.expectedHolder,
    credentials: [credential, credential],
    createdAt,
  }), /vp_credential_invalid/);
});

test("presentation creation tolerates only bounded cross-host clock skew", async () => {
  const valid = request();
  const credential = { type: ["VerifiableCredential", "ExampleCredential"], credentialSubject: { id: valid.expectedHolder } };
  const withinSkew = new Date(Date.parse(valid.createdAt) - 30_000).toISOString();
  const presentation = await createUnsignedPresentationPayload({
    id: "urn:uuid:vp-clock-skew", request: valid, holder: valid.expectedHolder,
    credentials: [credential], createdAt: withinSkew,
  });
  assert.equal(presentation.presentationContext.createdAt, withinSkew);
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp-clock-skew-exceeded", request: valid, holder: valid.expectedHolder,
    credentials: [credential], createdAt: new Date(Date.parse(valid.createdAt) - 30_001).toISOString(),
  }), /vp_request_expired/);
});

test("credential order remains part of the presentation digest", async () => {
  const valid = request();
  const first = { id: "urn:credential:first", type: ["VerifiableCredential", "ExampleCredential"] };
  const second = { id: "urn:credential:second", type: ["VerifiableCredential", "ExampleCredential"] };
  const forward = await createUnsignedPresentationPayload({
    id: "urn:uuid:vp", request: valid, holder: valid.expectedHolder, credentials: [first, second], createdAt,
  });
  const reverse = await createUnsignedPresentationPayload({
    id: "urn:uuid:vp", request: valid, holder: valid.expectedHolder, credentials: [second, first], createdAt,
  });
  assert.equal(await presentationDigest(forward), await presentationDigest(forward));
  assert.notEqual(await presentationDigest(forward), await presentationDigest(reverse));
});

test("credential requirements use top-level AND, explicit oneOf and no implicit credential reuse", async () => {
  const base = request();
  const requested = parsePresentationRequest({
    ...base,
    requiredCredentials: [
      ...base.requiredCredentials,
      { oneOf: [
        { type: "OANQualificationCredential", trustedIssuers: ["did:oan:qualification-issuer"], requiredClaims: ["/credentialSubject/level"] },
        { type: "OANAuditResultCredential", trustedIssuers: [], requiredClaims: ["/credentialSubject/result"] },
      ] },
    ],
  });
  const registration = {
    type: ["VerifiableCredential", "OANResourceRegistrationCredential"],
    issuer: "did:oan:registrar",
    credentialSubject: { id: "did:oan:resource" },
  };
  const audit = {
    type: ["VerifiableCredential", "OANAuditResultCredential"],
    issuer: "did:oan:auditor",
    credentialSubject: { result: "pass" },
  };
  assert.equal(requiredCredentialsSatisfied(requested, [registration, audit]), true);
  assert.equal(requiredCredentialsSatisfied(requested, [registration]), false);
  assert.match(await presentationRequestDigest(requested), /^sha256:[0-9a-f]{64}$/);

  const repeated = parsePresentationRequest({
    ...base,
    requiredCredentials: [base.requiredCredentials[0], base.requiredCredentials[0]],
  });
  assert.equal(requiredCredentialsSatisfied(repeated, [registration]), false);
});

test("oneOf matching reassigns credentials and enforces issuer and escaped claims", () => {
  const base = request();
  const reassignment = parsePresentationRequest({
    ...base,
    requiredCredentials: [
      { oneOf: [
        { type: "TypeA", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] },
        { type: "TypeB", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] },
      ] },
      { type: "TypeA", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] },
    ],
  });
  const typeA = { type: ["VerifiableCredential", "TypeA"], issuer: "did:oan:a", credentialSubject: { id: "a" } };
  const typeB = { type: ["VerifiableCredential", "TypeB"], issuer: "did:oan:b", credentialSubject: { id: "b" } };
  assert.equal(requiredCredentialsSatisfied(reassignment, [typeA, typeB]), true);

  const constrained = parsePresentationRequest({
    ...base,
    requiredCredentials: [{
      type: "TypeA", trustedIssuers: ["did:oan:trusted"],
      requiredClaims: ["/credentialSubject/a~1b/~0value"],
    }],
    optionalCredentials: [{ type: "OptionalType", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] }],
  });
  assert.equal(requiredCredentialsSatisfied(constrained, [{
    type: "TypeA", issuer: { id: "did:oan:trusted" }, credentialSubject: { "a/b": { "~value": null } },
  }]), true);
  assert.equal(requiredCredentialsSatisfied(constrained, [{
    type: "TypeA", issuer: "did:oan:other", credentialSubject: { "a/b": { "~value": true } },
  }]), false);
});

test("request rejects empty oneOf, aggregate overflow, invalid lifetime and binding method", () => {
  const base = request();
  assert.throws(() => parsePresentationRequest({ ...base, requiredCredentials: [{ oneOf: [] }] }), /vp_malformed/);
  const item = { type: "TypeA", trustedIssuers: [], requiredClaims: ["/credentialSubject/id"] };
  assert.throws(() => parsePresentationRequest({
    ...base, requiredCredentials: Array(17).fill(item), optionalCredentials: Array(16).fill(item),
  }), /vp_malformed/);
  assert.throws(() => parsePresentationRequest({ ...base, expiresAt: "2026-11-28T10:01:01Z" }), /vp_request_expired/);
  assert.throws(() => parsePresentationRequest({
    ...base, requestBinding: { ...base.requestBinding!, httpMethod: "post" },
  }), /vp_malformed/);
});

test("request validation uses UTF-8 byte limits and strict JSON Pointer escapes", () => {
  const base = request();
  assert.throws(() => parsePresentationRequest({ ...base, purpose: "中".repeat(43) }), /vp_malformed/);
  assert.throws(() => parsePresentationRequest({
    ...base,
    requiredCredentials: [{ type: "ExampleCredential", trustedIssuers: [], requiredClaims: ["/credentialSubject/~2bad"] }],
  }), /vp_malformed/);
});

test("unsupported profiles, contexts and presentation limits fail locally", async () => {
  const valid = request();
  assert.throws(() => parsePresentationRequest({ ...valid, profile: "oan-vp-request-unknown" }), /vp_profile_unsupported/);
  const credential = { type: ["VerifiableCredential", "ExampleCredential"], credentialSubject: { id: valid.expectedHolder } };
  const presentation = await createUnsignedPresentationPayload({
    id: "urn:uuid:vp", request: valid, holder: valid.expectedHolder, credentials: [credential], createdAt,
  });
  await assert.rejects(parseVerifiablePresentation({ ...presentation, "@context": ["https://example.invalid/context"] }), /vp_profile_unsupported/);
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp-large", request: valid, holder: valid.expectedHolder,
    credentials: Array.from({ length: 33 }, (_, index) => ({ ...credential, id: `urn:credential:${index}` })), createdAt,
  }), /vp_too_large/);
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp-long-claim", request: valid, holder: valid.expectedHolder,
    credentials: [{ ...credential, credentialSubject: { note: "x".repeat(8193) } }], createdAt,
  }), /vp_credential_invalid/);
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp-long-utf8-claim", request: valid, holder: valid.expectedHolder,
    credentials: [{ ...credential, credentialSubject: { note: "中".repeat(2731) } }], createdAt,
  }), /vp_credential_invalid/);
});

test("production creation is signer-driven and unsigned payloads are not production-parseable", async () => {
  const valid = request();
  const credential = { type: ["VerifiableCredential", "ExampleCredential"], credentialSubject: { id: valid.expectedHolder } };
  const unsigned = await createUnsignedPresentationPayload({
    id: "urn:uuid:vp-unsigned", request: valid, holder: valid.expectedHolder, credentials: [credential], createdAt,
  });
  await assert.rejects(parseVerifiablePresentation(unsigned), /vp_holder_proof_invalid/);
  const signer = await createJwkOanSigner(`${valid.expectedHolder}#authentication-1`, {
    kty: "OKP", crv: "Ed25519",
    d: "nWGxne_9Wm-2iBE5YB_DJ77j8l_uFZxA7pY9n7o8lOE",
    x: "bIWse64ejDbFqk_oLVrUMY62tQX0ggU_ICp_Li4vB_M",
  });
  const signed = await createVerifiablePresentation({
    id: "urn:uuid:vp-signed", request: valid, holder: valid.expectedHolder, credentials: [credential], createdAt, signer,
  });
  assert.equal(signed.proof?.verificationMethod, signer.keyId);
  assert.ok(signed.proof?.proofValue.startsWith("z"));
});

test("credential policy preserves unknown issuer state", () => {
  assert.equal(evaluateIssuerAuthorization("both", "valid", "unknown"), "unknown");
  const policy = builtinCredentialPolicy("OANInfrastructureAuthorizationCredential");
  assert.equal(policy?.issuerAuthorization, "both");
  assert.equal("schemaVersion" in (policy ?? {}), false);
  assert.equal(builtinCredentialPolicy("UnknownCredential"), undefined);
});

test("historical credential bytes are preserved but cannot enter a presentation", async () => {
  const raw = '{"type":["VerifiableCredential","OANResourceRegistrationCredential"],"issuer":"did:oan:issuer","subject":{"id":"did:oan:subject"}}';
  const credential = parsePreservedCredential(raw, "application/json");
  assert.equal(credential.representation, "unsupported");
  assert.equal(credential.rawJson, raw);
  await assert.rejects(prepareCredentialForPresentation(credential), /vp_credential_invalid/);
  assert.throws(() => parsePreservedCredential(raw, "中".repeat(86)), /vp_malformed/);
});

test("current and standard enveloped credentials pass without rewriting", async () => {
  for (const value of [
    { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiableCredential"], issuer: "did:oan:issuer" },
    { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["EnvelopedVerifiableCredential"], id: "data:application/vc+json;base64,ZXhhbXBsZQ" },
  ]) {
    const raw = JSON.stringify(value);
    const preserved = parsePreservedCredential(raw, "application/vc+ld+json");
    assert.deepEqual(await prepareCredentialForPresentation(preserved), value);
    assert.equal(preserved.rawJson, raw);
  }
});

test("programmatic cyclic credential input fails with a stable VP error", async () => {
  const cyclic: Record<string, unknown> = { type: ["VerifiableCredential", "ExampleCredential"] };
  cyclic.self = cyclic;
  await assert.rejects(createUnsignedPresentationPayload({
    id: "urn:uuid:vp-cycle", request: request(), holder: "did:oan:holder", credentials: [cyclic], createdAt,
  }), /vp_credential_invalid/);
});

test("holder relationship accepts only subject, current controller or explicit delegation", () => {
  assert.equal(evaluateHolderRelationship({ mode: "subject", holder: "did:oan:s", subject: "did:oan:s", subjectBindingVerified: true }), true);
  assert.equal(evaluateHolderRelationship({ mode: "subject_or_controller", holder: "did:oan:c", subject: "did:oan:s", subjectBindingVerified: true, currentControllers: ["did:oan:c"] }), true);
  assert.equal(evaluateHolderRelationship({ mode: "subject_controller_or_delegated", holder: "did:oan:d", subject: "did:oan:s", subjectBindingVerified: true, validDelegation: true }), true);
  assert.equal(evaluateHolderRelationship({ mode: "subject_or_controller", holder: "did:oan:d", subject: "did:oan:s", subjectBindingVerified: true, validDelegation: true }), false);
  assert.equal(evaluateHolderRelationship({ mode: "subject", holder: "did:oan:s", subject: "did:oan:s", subjectBindingVerified: false }), false);
});

test("delegation chain rejects operation expansion", () => {
  const base = {
    id: "urn:delegation:1", resourceScopes: ["resource-1"], operations: ["invoke"],
    purposeDigest: `sha256:${"a".repeat(64)}`, validFrom: "2026-11-28T09:59:00Z",
    validUntil: "2026-11-28T10:05:00Z", maxDepth: 4,
  };
  const chain = [
    { credentialDigest: "digest-1", active: true, subject: { ...base, delegator: "did:oan:owner", delegatee: "did:oan:a", mayDelegate: true } },
    { credentialDigest: "digest-2", active: true, subject: { ...base, id: "urn:delegation:2", delegator: "did:oan:a", delegatee: "did:oan:b", operations: ["invoke", "delete"], mayDelegate: false, upstreamCredentialDigest: "digest-1" } },
  ];
  assert.throws(() => validateDelegationChain({ chain, expectedDelegator: "did:oan:owner", expectedHolder: "did:oan:b", operation: "invoke", resourceScope: "resource-1", now: createdAt }), (error: unknown) => error instanceof DelegationError && error.code === "delegation_operation_expanded");
});

test("delegation chain rejects disabled delegation, broken links, cycles and excessive depth", () => {
  const base = {
    id: "urn:delegation:1", resourceScopes: ["resource-1"], operations: ["invoke"],
    purposeDigest: `sha256:${"a".repeat(64)}`, validFrom: "2026-11-28T09:59:00Z",
    validUntil: "2026-11-28T10:05:00Z", maxDepth: 8,
  };
  const makeChain = (): ResolvedDelegationLink[] => [
    { credentialDigest: "digest-1", active: true, subject: { ...base, delegator: "did:oan:owner", delegatee: "did:oan:a", mayDelegate: true } },
    { credentialDigest: "digest-2", active: true, subject: { ...base, id: "urn:delegation:2", delegator: "did:oan:a", delegatee: "did:oan:b", mayDelegate: false, upstreamCredentialDigest: "digest-1" } },
  ];
  const run = (chain: ReturnType<typeof makeChain>, expectedHolder = "did:oan:b") => validateDelegationChain({ chain, expectedDelegator: "did:oan:owner", expectedHolder, operation: "invoke", resourceScope: "resource-1", now: createdAt });
  const disabled = makeChain(); disabled[0]!.subject.mayDelegate = false;
  assert.throws(() => run(disabled), /delegation_not_permitted/);
  const broken = makeChain(); broken[1]!.subject.upstreamCredentialDigest = "wrong";
  assert.throws(() => run(broken), /delegation_chain_broken/);
  const cycle = makeChain(); cycle[1]!.credentialDigest = "digest-1";
  assert.throws(() => run(cycle), /delegation_chain_cycle/);
  const tooDeep = Array.from({ length: 9 }, (_, index) => ({
    credentialDigest: `digest-${index}`, active: true,
    subject: { ...base, id: `urn:delegation:${index}`, delegator: `did:oan:${index}`, delegatee: `did:oan:${index + 1}`, mayDelegate: true, upstreamCredentialDigest: index === 0 ? undefined : `digest-${index - 1}` },
  }));
  assert.throws(() => run(tooDeep, "did:oan:9"), /delegation_chain_too_deep/);

  const invalidDate = makeChain(); invalidDate[0]!.subject.validFrom = "not-a-date";
  assert.throws(() => run(invalidDate), /delegation_expired_or_inactive/);
  const inverted = makeChain(); inverted[0]!.subject.validFrom = "2026-11-28T10:04:00Z"; inverted[0]!.subject.validUntil = "2026-11-28T10:03:00Z";
  assert.throws(() => run(inverted), /delegation_expired_or_inactive/);
  const excessiveDeclaredDepth = makeChain(); excessiveDeclaredDepth.forEach(link => { link.subject.maxDepth = 9; });
  assert.throws(() => run(excessiveDeclaredDepth), /delegation_chain_too_deep/);
  const expandedScope = makeChain(); expandedScope[1]!.subject.resourceScopes = ["resource-1", "resource-2"];
  assert.throws(() => run(expandedScope), /delegation_scope_expanded/);
});
