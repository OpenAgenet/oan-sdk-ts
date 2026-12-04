// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from "node:assert/strict";
import test from "node:test";

import {
  createMldsa44OanSigner,
  createJwkOanSigner,
  createSm2JwkOanSigner,
  createOanIdentityRecord,
  createPresentationRequest,
  createUnsignedPresentationPayload,
  prepareDidMultikeyContinuityUpdate,
  signMldsa44ObjectDataIntegrity,
  signPresentationRequest,
  signVerifiableCredential,
  signVerifiablePresentation,
  verifyDidDocumentContinuity,
  verifyPinnedDidDocument,
  verifySignedPresentationRequest,
  verifyVerifiableCredentialWithDidDocument,
  verifyVerifiablePresentationProof,
  validateOanCredentialSchemaBindings,
} from "../packages/sdk-ts/src/index.js";
import type {DidDocument} from "../packages/protocol-types/src/index.js";

const did = "did:oan:K7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz";
const method = `${did}#key-mldsa44`;

async function signer(seedByte: number, keyId = method) {
  return createMldsa44OanSigner(keyId, {async loadSeed() { return new Uint8Array(32).fill(seedByte); }});
}

test("ML-DSA-44 signs and verifies OAN VC, VP, and Presentation Request", async () => {
  const key = await signer(7);
  const publicKey = await key.publicKey();
  const didDocument: DidDocument = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://openagenet.xyz/did-oan-specs/v1",
      "https://w3id.org/security/data-integrity/v2",
      "https://w3id.org/security/multikey/v1",
    ],
    id: did,
    verificationMethod: [{id: method, type: "Multikey", controller: did, publicKeyMultibase: publicKey.publicKeyMultibase as string}],
    authentication: [method],
    assertionMethod: [method],
  };
  const vc = await signVerifiableCredential({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    id: "urn:uuid:mldsa44-vc",
    type: ["VerifiableCredential", "OANSelfClaimedCapabilityCredential"],
    issuer: did,
    validFrom: "2026-12-05T00:00:00Z",
    credentialSubject: {id: did, capability: "test", claim: {enabled: true}},
    credentialSchema: {id: "https://www.openagenet.xyz/schemas/credentials/OANSelfClaimedCapabilityCredential.json", type: "JsonSchema"},
  }, key, "2026-12-05T00:00:00Z");
  await verifyVerifiableCredentialWithDidDocument(vc, didDocument);

  const request = createPresentationRequest({
    requestId: "mldsa44-request", verifier: did, expectedHolder: did,
    purpose: "agent-authentication", challenge: "0123456789abcdef0123456789abcdef",
    domain: `urn:oan:vp:${did}`, createdAt: "2026-12-05T00:00:00Z",
    expiresAt: "2026-12-05T00:01:00Z", sessionId: "mldsa44-session",
    protocol: "a2a", operation: "message.send",
    requiredCredentials: [{type: "OANSelfClaimedCapabilityCredential", trustedIssuers: [did], requiredClaims: ["/credentialSubject/capability"]}],
  });
  const signedRequest = await signPresentationRequest(request, key);
  await verifySignedPresentationRequest(signedRequest, publicKey);
  const unsigned = await createUnsignedPresentationPayload({
    id: "urn:uuid:mldsa44-vp", request, holder: did, credentials: [vc], createdAt: request.createdAt,
  });
  const vp = await signVerifiablePresentation({presentation: unsigned, request, signer: key, created: request.createdAt});
  await verifyVerifiablePresentationProof(vp, publicKey);
  assert.equal(vp.proof?.cryptosuite, "mldsa44-jcs-2024");
  assert.equal(vp.proof?.proofValue.length, 3228);

  const wrongIssuerDocument = structuredClone(didDocument);
  wrongIssuerDocument.id = "did:oan:TEST:wrong-issuer";
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(vc, wrongIssuerDocument), /vp_credential_invalid/);
  const missingAssertion = structuredClone(didDocument);
  missingAssertion.assertionMethod = [];
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(vc, missingAssertion), /vp_credential_invalid/);
  const wrongMethod = structuredClone(vc);
  (wrongMethod.proof as Record<string, unknown>).verificationMethod = `${did}#wrong-key`;
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(wrongMethod, didDocument), /vp_credential_invalid/);
  const wrongSuite = structuredClone(vc);
  (wrongSuite.proof as Record<string, unknown>).cryptosuite = "eddsa-jcs-2022";
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(wrongSuite, didDocument), /vp_credential_invalid/);

  const substitutedRequest = structuredClone(signedRequest);
  substitutedRequest.signature.cryptosuite = "eddsa-jcs-2022";
  await assert.rejects(verifySignedPresentationRequest(substitutedRequest, publicKey), /vp_request_signature_invalid/);
  const tamperedRequest = structuredClone(signedRequest);
  tamperedRequest.request.audience = "did:oan:TEST:other-audience";
  await assert.rejects(verifySignedPresentationRequest(tamperedRequest, publicKey), /vp_audience_mismatch/);
});

test("SM2 signs and verifies an OAN VC through the common three-suite path", async () => {
  const issuer = "did:oan:TEST:sm2-issuer";
  const methodId = `${issuer}#key-sm2`;
  const privateKeyJwk = {
    kty: "EC" as const, crv: "SM2" as const,
    d: Buffer.alloc(32, 0).fill(1, 31).toString("base64url"),
    x: Buffer.from("32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7", "hex").toString("base64url"),
    y: Buffer.from("bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0", "hex").toString("base64url"),
  };
  const {d: _private, ...publicKeyJwk} = privateKeyJwk;
  const sm2Signer = await createSm2JwkOanSigner(methodId, privateKeyJwk);
  const didDocument: DidDocument = {
    id: issuer,
    verificationMethod: [{id: methodId, type: "SM2VerificationKey2020", controller: issuer, publicKeyJwk}],
    assertionMethod: [methodId],
  };
  const credential = await signVerifiableCredential({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    id: "urn:uuid:sm2-vc", type: ["VerifiableCredential", "ExampleCredential"], issuer,
    validFrom: "2026-12-05T00:00:00Z", credentialSubject: {id: did, capability: "test"},
  }, sm2Signer, "2026-12-05T00:00:00Z");
  assert.equal((credential.proof as Record<string, unknown>).cryptosuite, "oan-sm2-sm3-jcs-2026");
  await verifyVerifiableCredentialWithDidDocument(credential, didDocument);
  const tampered = structuredClone(credential);
  (tampered.credentialSubject as Record<string, unknown>).capability = "tampered";
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(tampered, didDocument), /vp_credential_invalid/);
});

test("every built-in OAN VC type uses the same ML-DSA-44 signing and verification path", async () => {
  const key = await signer(21);
  const publicKey = await key.publicKey();
  const didDocument: DidDocument = {
    id: did,
    verificationMethod: [{id: method, type: "Multikey", controller: did, publicKeyMultibase: publicKey.publicKeyMultibase as string}],
    assertionMethod: [method],
  };
  const subjects: Record<string, Record<string, unknown>> = {
    OANInfrastructureAuthorizationCredential: {
      id: did, role: "registrar", subjectType: "infrastructure_node", resourceType: "registrar_node",
      didDocumentHash: `sha256:${"1".repeat(64)}`,
    },
    OANVCIssuerAuthorizationCredential: {
      id: did, role: "vc_issuer", subjectType: "infrastructure_node", resourceType: "vc_issuer_node",
      endpoint: "https://issuer.example/vc", authorizedDomains: ["audit.security"],
      didDocumentHash: `sha256:${"2".repeat(64)}`, authorizedCredentialTypes: ["OANAuditResultCredential"],
      credentialStatusEndpoint: "https://issuer.example/status", governancePolicyHash: `sha256:${"3".repeat(64)}`,
    },
    OANResourceRegistrationCredential: {
      id: did, resourceType: "agent_service", subjectType: "agent_service", registrarDid: did,
      didDocumentHash: `sha256:${"4".repeat(64)}`, metadataHash: `sha256:${"5".repeat(64)}`,
      packageHash: `sha256:${"6".repeat(64)}`, packageVersion: "1.0.0", hashAlgorithm: "sha256",
      authorizedDomains: [], externalIdentifiers: [], lifecycleState: "active",
    },
    OANBusinessFactCredential: {id: did, subjectType: "organization", factType: "membership", claim: {level: "gold"}},
    OANQualificationCredential: {id: did, subjectType: "agent_service", qualificationType: "service", qualification: {grade: "A"}},
    OANAuditResultCredential: {id: did, subjectType: "agent_service", auditType: "security", result: {passed: true}, auditedAt: "2026-12-05T00:00:00Z"},
    OANSelfClaimedCapabilityCredential: {id: did, capability: "test", claim: {enabled: true}},
  };
  for (const [credentialType, credentialSubject] of Object.entries(subjects)) {
    const schemaId = credentialType === "OANVCIssuerAuthorizationCredential"
      ? "https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential"
      : `https://www.openagenet.xyz/schemas/credentials/${credentialType}.json`;
    const unsecured: Record<string, unknown> = {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
      id: `urn:uuid:${credentialType}`, type: ["VerifiableCredential", credentialType], issuer: did,
      validFrom: "2026-12-05T00:00:00Z", credentialSubject,
      credentialSchema: {id: schemaId, type: "JsonSchema"},
    };
    if (credentialType !== "OANSelfClaimedCapabilityCredential") {
      unsecured.credentialStatus = {id: `https://issuer.example/status/${credentialType}`, type: "OANCredentialStatus"};
    }
    const credential = await signVerifiableCredential(unsecured, key, "2026-12-05T00:00:00Z");
    validateOanCredentialSchemaBindings(credential);
    await verifyVerifiableCredentialWithDidDocument(credential, didDocument);
  }
});

test("ML-DSA-44 VP supports 1, 4, 16, and 32 credentials with mixed inner suites", async () => {
  const holderKey = await signer(17);
  const holderPublic = await holderKey.publicKey();
  const edIssuer = await createOanIdentityRecord({label: "ed-issuer", resourceType: "controller", kind: "subject"});
  const edSigner = await createJwkOanSigner(edIssuer.verificationMethodId, edIssuer.privateKeyJwk);
  const credentials: Record<string, unknown>[] = [];
  credentials.push(await signVerifiableCredential({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    id: "urn:uuid:ed-vc", type: ["VerifiableCredential", "ExampleCredential"], issuer: edIssuer.did,
    validFrom: "2026-12-05T00:00:00Z", credentialSubject: {id: did, sequence: 0},
  }, edSigner, "2026-12-05T00:00:00Z"));
  const sm2Issuer = "did:oan:TEST:sm2-mixed-issuer";
  const sm2Method = `${sm2Issuer}#key-sm2`;
  const sm2Private = {
    kty: "EC" as const, crv: "SM2" as const,
    d: Buffer.alloc(32, 0).fill(1, 31).toString("base64url"),
    x: Buffer.from("32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7", "hex").toString("base64url"),
    y: Buffer.from("bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0", "hex").toString("base64url"),
  };
  const sm2Signer = await createSm2JwkOanSigner(sm2Method, sm2Private);
  credentials.push(await signVerifiableCredential({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    id: "urn:uuid:sm2-mixed-vc", type: ["VerifiableCredential", "ExampleCredential"], issuer: sm2Issuer,
    validFrom: "2026-12-05T00:00:00Z", credentialSubject: {id: did, sequence: 1},
  }, sm2Signer, "2026-12-05T00:00:00Z"));
  for (let index = 2; index < 32; index += 1) {
    credentials.push(await signVerifiableCredential({
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
      id: `urn:uuid:mldsa44-vc-${index}`, type: ["VerifiableCredential", "ExampleCredential"], issuer: did,
      validFrom: "2026-12-05T00:00:00Z", credentialSubject: {id: did, sequence: index},
    }, holderKey, "2026-12-05T00:00:00Z"));
  }
  for (const count of [1, 4, 16, 32]) {
    const request = createPresentationRequest({
      requestId: `request-${count}`, verifier: did, expectedHolder: did, purpose: "agent-authentication",
      challenge: `0123456789abcdef0123456789abcdef-${count}`, domain: `urn:oan:vp:${did}`,
      createdAt: "2026-12-05T00:00:00Z", expiresAt: "2026-12-05T00:01:00Z",
      sessionId: `session-${count}`, protocol: "a2a", operation: "message.send",
    });
    const unsigned = await createUnsignedPresentationPayload({
      id: `urn:uuid:vp-${count}`, request, holder: did, credentials: credentials.slice(0, count), createdAt: request.createdAt,
    });
    const vp = await signVerifiablePresentation({presentation: unsigned, request, signer: holderKey, created: request.createdAt});
    await verifyVerifiablePresentationProof(vp, holderPublic);
    if (count >= 4) {
      assert.deepEqual(vp.verifiableCredential.slice(0, 3).map(credential =>
        (credential.proof as Record<string, unknown>).cryptosuite),
      ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026", "mldsa44-jcs-2024"]);
    }
    if (count === 32) {
      const tampered = structuredClone(vp);
      ((tampered.verifiableCredential[1].proof as Record<string, unknown>).proofValue as string) += "A";
      await assert.rejects(verifyVerifiablePresentationProof(tampered, holderPublic), /vp_holder_proof_invalid/);
    }
  }

  const traditionalRequest = createPresentationRequest({
    requestId: "traditional-outer-request", verifier: did, expectedHolder: edIssuer.did,
    purpose: "agent-authentication", challenge: "traditional-outer-challenge-0123456789abcdef",
    domain: `urn:oan:vp:${did}`, createdAt: "2026-12-05T00:00:00Z", expiresAt: "2026-12-05T00:01:00Z",
    sessionId: "traditional-outer-session", protocol: "a2a", operation: "message.send",
  });
  const traditionalUnsigned = await createUnsignedPresentationPayload({
    id: "urn:uuid:traditional-outer-vp", request: traditionalRequest, holder: edIssuer.did,
    credentials: [credentials[2]], createdAt: traditionalRequest.createdAt,
  });
  const traditionalVp = await signVerifiablePresentation({
    presentation: traditionalUnsigned, request: traditionalRequest, signer: edSigner,
    created: traditionalRequest.createdAt,
  });
  await verifyVerifiablePresentationProof(traditionalVp, edIssuer.publicKeyJwk);
  assert.equal(traditionalVp.proof?.cryptosuite, "eddsa-jcs-2022");
  assert.equal((traditionalVp.verifiableCredential[0].proof as Record<string, unknown>).cryptosuite, "mldsa44-jcs-2024");
});

test("ML-DSA-44 controls a subsequent DID document update", async () => {
  const key = await signer(11);
  const publicKey = await key.publicKey();
  const unsigned: DidDocument = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://openagenet.xyz/did-oan-specs/v1",
      "https://w3id.org/security/data-integrity/v2",
      "https://w3id.org/security/multikey/v1",
    ],
    id: did,
    verificationMethod: [{id: method, type: "Multikey", controller: did, publicKeyMultibase: publicKey.publicKeyMultibase as string}],
    authentication: [method], assertionMethod: [method], capabilityInvocation: [method],
  };
  const previous = {...unsigned, proof: await signMldsa44ObjectDataIntegrity(unsigned, key, {
    created: "2026-12-05T00:00:00Z", proofPurpose: "assertionMethod",
  })};
  const resolved = await verifyPinnedDidDocument(previous, {
    expectedDid: did, publicKeyMultibase: publicKey.publicKeyMultibase as string,
  });
  assert.equal(resolved.valid, true);
  const nextKey = await signer(12, `${did}#key-mldsa44-next`);
  const nextPublic = await nextKey.publicKey();
  const currentUnsigned = prepareDidMultikeyContinuityUpdate(previous, {
    methodId: `${did}#key-mldsa44-next`, publicKeyMultibase: nextPublic.publicKeyMultibase as string,
  });
  const current = {...currentUnsigned, proof: await signMldsa44ObjectDataIntegrity(currentUnsigned, key, {
    created: "2026-12-05T00:00:01Z", proofPurpose: "assertionMethod",
  })};
  await verifyDidDocumentContinuity(previous, current, publicKey);

  const removedHistoricalMethod = structuredClone(current);
  removedHistoricalMethod.verificationMethod = removedHistoricalMethod.verificationMethod?.filter(entry => entry.id !== method);
  removedHistoricalMethod.authentication = removedHistoricalMethod.authentication?.filter(entry => entry !== method);
  removedHistoricalMethod.assertionMethod = removedHistoricalMethod.assertionMethod?.filter(entry => entry !== method);
  removedHistoricalMethod.capabilityInvocation = removedHistoricalMethod.capabilityInvocation?.filter(entry => entry !== method);
  await assert.rejects(verifyDidDocumentContinuity(previous, removedHistoricalMethod, publicKey));

  const wrongControlKey = await signer(99, method);
  await assert.rejects(verifyDidDocumentContinuity(previous, current, await wrongControlKey.publicKey()));
});
