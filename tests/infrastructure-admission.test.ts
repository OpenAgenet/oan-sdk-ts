// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  canonicalJson,
} from "../packages/sdk-ts/src/index.js";
import {
  createJwkOanSigner,
  createMldsa44OanSigner,
  createSm2JwkOanSigner,
} from "../packages/protocol-types/src/signer.js";
import {
  createPresentationRequest,
  parseSignedPresentationRequestJson,
  presentationRequestSignatureInput,
  signPresentationRequest,
  verifySignedPresentationRequest,
} from "../packages/sdk-ts/src/presentation-request.js";
import {
  infrastructureAdmissionDigest,
  assertVcIssuerGrantScope,
  negotiateInfrastructureCapabilities,
  normalizeInfrastructureDomain,
  normalizeInfrastructureHttpsEndpoint,
  parseInfrastructureAdmissionJson,
  signInfrastructureAdmissionDocument,
  verifyInfrastructureAdmissionDocument,
  validateVcIssuerAuthorizationCredentialShape,
  vcIssuerAuthorizationPolicyDigest,
} from "../packages/sdk-ts/src/infrastructure-admission.js";
import type { OanVcIssuerAuthorizationCredential } from "../packages/protocol-types/src/index.js";
import type {
  InfrastructureAdmissionBinding,
  InfrastructureAdmissionCapabilities,
  InfrastructureAdmissionChallengeRequest,
  InfrastructureAdmissionGrant,
} from "../packages/protocol-types/src/infrastructure-admission.js";

const verifierDid = "did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY";
const holderDid = "did:oan:Def34:23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

function request() {
  return createPresentationRequest({
    requestId: "request-1", verifier: verifierDid, expectedHolder: holderDid,
    purpose: "infrastructure-admission", challenge: "challenge-with-entropy",
    domain: "root.example.com", createdAt: "2026-11-28T10:00:00Z",
    expiresAt: "2026-11-28T10:01:00Z", sessionId: "session-1",
    protocol: "oan-infrastructure-admission", protocolVersion: "1.0",
    operation: "infrastructure.admission.establish",
  });
}

test("Ed25519 and SM2 sign and verify the same Presentation Request contract", async () => {
  const edPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const edPrivate = await crypto.subtle.exportKey("jwk", edPair.privateKey);
  const edPublic = await crypto.subtle.exportKey("jwk", edPair.publicKey);
  const edSigner = await createJwkOanSigner(`${verifierDid}#key-1`, edPrivate);
  const edSigned = await signPresentationRequest(request(), edSigner);
  await verifySignedPresentationRequest(parseSignedPresentationRequestJson(JSON.stringify(edSigned)), edPublic as Record<string, unknown>);

  const sm2Jwk = {
    kty: "EC" as const, crv: "SM2" as const,
    d: Buffer.alloc(32, 0).fill(1, 31).toString("base64url"),
    x: Buffer.from("32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7", "hex").toString("base64url"),
    y: Buffer.from("bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0", "hex").toString("base64url"),
  };
  const { d: _d, ...sm2PublicJwk } = sm2Jwk;
  const sm2Signer = await createSm2JwkOanSigner(`${verifierDid}#key-1`, sm2Jwk);
  const sm2Signed = await signPresentationRequest(request(), sm2Signer);
  await verifySignedPresentationRequest(sm2Signed, sm2PublicJwk);
  await assert.rejects(() => verifySignedPresentationRequest(edSigned, sm2PublicJwk), /vp_request_signature_invalid/);
  await assert.rejects(() => verifySignedPresentationRequest({
    ...edSigned, signature: { ...edSigned.signature, cryptosuite: "oan-sm2-sm3-jcs-2026" },
  }, edPublic as Record<string, unknown>), /vp_request_signature_invalid/);
  await assert.rejects(() => verifySignedPresentationRequest({
    ...edSigned, signature: { ...edSigned.signature, proofValue: "z0" },
  }, edPublic as Record<string, unknown>), /vp_request_signature_invalid/);
  await assert.rejects(() => verifySignedPresentationRequest({
    ...sm2Signed, request: { ...sm2Signed.request, operation: "infrastructure.admission.refresh" },
  }, sm2PublicJwk), /vp_request_signature_invalid/);
});

test("ML-DSA-44 signs and verifies infrastructure admission documents with strict proof encoding", async () => {
  const method = `${holderDid}#key-mldsa44`;
  const seed = new Uint8Array(32).fill(73);
  const signer = await createMldsa44OanSigner(method, {
    async loadSeed() { return new Uint8Array(seed); },
  });
  const publicKey = await signer.publicKey();
  const unsigned: Omit<InfrastructureAdmissionChallengeRequest, "proof"> = {
    profile: "oan-infrastructure-admission-challenge-v1",
    requestId: "request-mldsa44-1",
    idempotencyKey: "idempotency-mldsa44-1",
    subjectDid: holderDid,
    role: "registrar",
    instanceId: "registrar-mldsa44-1",
    bootId: "boot-mldsa44-with-entropy",
    verificationMethodId: method,
    endpoint: "https://registrar.example.com/",
    didDocumentStableHash: `sha256:${"a".repeat(64)}`,
    clientNonce: "client-mldsa44-with-entropy",
    supportedVpProfiles: ["oan-vp"],
    supportedCryptosuites: ["mldsa44-jcs-2024", "eddsa-jcs-2022"],
    supportedProtocolVersions: ["1.0"],
  };
  const signed = await signInfrastructureAdmissionDocument<InfrastructureAdmissionChallengeRequest>(
    unsigned,
    signer,
    "authentication",
  );

  assert.equal(signed.proof.cryptosuite, "mldsa44-jcs-2024");
  assert.equal(signed.proof.proofValue.length, 3228);
  await verifyInfrastructureAdmissionDocument(signed, publicKey);

  for (const proofValue of [
    signed.proof.proofValue.slice(0, -1),
    `z${signed.proof.proofValue.slice(1)}`,
    `${signed.proof.proofValue}=`,
  ]) {
    await assert.rejects(
      () => verifyInfrastructureAdmissionDocument({
        ...signed,
        proof: { ...signed.proof, proofValue },
      }, publicKey),
      /admission_node_signature_invalid/,
    );
  }
  await assert.rejects(
    () => verifyInfrastructureAdmissionDocument({
      ...signed,
      proof: { ...signed.proof, cryptosuite: "eddsa-jcs-2022" },
    }, publicKey),
    /admission_node_signature_invalid/,
  );
});

test("shared Rust and TypeScript request vectors remain byte compatible", async () => {
  const vector = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/infrastructure-admission/step1-cross-language.json",
    import.meta.url,
  ), "utf8"));
  assert.equal(Buffer.from(presentationRequestSignatureInput(vector.request)).toString(), vector.signatureInput);
  await verifySignedPresentationRequest({
    request: vector.request,
    signature: {
      type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${vector.request.verifier}#key-1`, proofPurpose: "authentication",
      proofValue: vector.ed25519.proofValue,
    },
  }, vector.ed25519.publicKeyJwk);
  await verifySignedPresentationRequest({
    request: vector.request,
    signature: {
      type: "DataIntegrityProof", cryptosuite: "oan-sm2-sm3-jcs-2026",
      verificationMethod: `${vector.request.verifier}#key-1`, proofPurpose: "authentication",
      proofValue: vector.sm2.proofValue,
    },
  }, vector.sm2.publicKeyJwk);
  await verifySignedPresentationRequest({
    request: vector.request,
    signature: {
      type: "DataIntegrityProof", cryptosuite: "oan-sm2-sm3-jcs-2026",
      verificationMethod: `${vector.request.verifier}#key-1`, proofPurpose: "authentication",
      proofValue: vector.sm2.rustProofValue,
    },
  }, vector.sm2.publicKeyJwk);
  assert.equal(canonicalJson(vector.grant), vector.grantCanonical);
  assert.equal(await infrastructureAdmissionDigest(vector.grant), vector.grantDigest);
  assert.equal(canonicalJson(vector.binding), vector.bindingCanonical);
  assert.equal(await infrastructureAdmissionDigest(vector.binding), vector.bindingDigest);
  for (const [name, cryptosuite] of [["ed25519", "eddsa-jcs-2022"], ["sm2", "oan-sm2-sm3-jcs-2026"]] as const) {
    await verifyInfrastructureAdmissionDocument({
      ...vector.grant,
      proof: {
        type: "DataIntegrityProof", cryptosuite,
        verificationMethod: `${vector.request.verifier}#key-1`, proofPurpose: "assertionMethod",
        proofValue: vector.grantProofs[name],
      },
    }, vector[name].publicKeyJwk);
    await verifyInfrastructureAdmissionDocument({
      ...vector.binding,
      proof: {
        type: "DataIntegrityProof", cryptosuite,
        verificationMethod: `${vector.request.expectedHolder}#key-1`, proofPurpose: "authentication",
        proofValue: vector.bindingProofs[name],
      },
    }, vector[name].publicKeyJwk);
  }
  assert.equal(normalizeInfrastructureDomain(vector.normalization.domainInput), vector.normalization.domain);
  assert.equal(normalizeInfrastructureHttpsEndpoint(vector.normalization.endpointInput), vector.normalization.endpoint);
});

test("infrastructure Presentation Request binding fails closed on context substitution", async () => {
  const vector = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/infrastructure-admission/step1-cross-language.json",
    import.meta.url,
  ), "utf8"));
  const extension = vector.request.requestBinding.infrastructureAdmission;
  for (const suites of [
    { vpCryptosuite: "mldsa44-jcs-2024", credentialCryptosuites: ["eddsa-jcs-2022"] },
    { vpCryptosuite: "eddsa-jcs-2022", credentialCryptosuites: ["mldsa44-jcs-2024"] },
  ] as const) {
    assert.doesNotThrow(() => presentationRequestSignatureInput({
      ...vector.request,
      requestBinding: {
        ...vector.request.requestBinding,
        infrastructureAdmission: { ...extension, ...suites },
      },
    }));
  }
  for (const suites of [
    { vpCryptosuite: "unknown-suite", credentialCryptosuites: ["eddsa-jcs-2022"] },
    { vpCryptosuite: "eddsa-jcs-2022", credentialCryptosuites: ["unknown-suite"] },
    { vpCryptosuite: "eddsa-jcs-2022", credentialCryptosuites: ["eddsa-jcs-2022", "eddsa-jcs-2022"] },
  ]) {
    assert.throws(() => presentationRequestSignatureInput({
      ...vector.request,
      requestBinding: {
        ...vector.request.requestBinding,
        infrastructureAdmission: { ...extension, ...suites },
      },
    }), /vp_malformed/);
  }
  for (const changed of [
    { purpose: "infrastructure-node-reauthentication" },
    { operation: "infrastructure.admission.refresh" },
    { domain: "ROOT.EXAMPLE.COM" },
    { requestBinding: { ...vector.request.requestBinding, infrastructureAdmission: { ...extension, maxPresentationBytes: 16 * 1024 * 1024 + 1 } } },
    { requestBinding: { ...vector.request.requestBinding, infrastructureAdmission: { ...extension, verificationMethodId: `${verifierDid}#key-1` } } },
  ]) {
    assert.throws(() => presentationRequestSignatureInput({ ...vector.request, ...changed }), /vp_malformed/);
  }
  for (const changed of [
    { requestBinding: { ...vector.request.requestBinding, target: "https://root.example.com/other" } },
    { requestBinding: { ...vector.request.requestBinding, infrastructureAdmission: { ...extension, instanceId: "registrar-2" } } },
  ]) {
    await assert.rejects(() => verifySignedPresentationRequest({
      request: { ...vector.request, ...changed },
      signature: {
        type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022",
        verificationMethod: `${vector.request.verifier}#key-1`, proofPurpose: "authentication",
        proofValue: vector.ed25519.proofValue,
      },
    }, vector.ed25519.publicKeyJwk), /vp_request_signature_invalid/);
  }
});

test("grant normalization, signature, digest, and negotiation are deterministic", async () => {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const signer = await createJwkOanSigner(`${verifierDid}#key-1`, privateJwk);
  const unsigned: Omit<InfrastructureAdmissionGrant, "proof"> = {
    profile: "oan-infrastructure-admission-grant-v1", grantId: "grant-1", sessionId: "session-1",
    subjectDid: holderDid, role: "registrar", instanceId: "registrar-1", bootId: "boot-id-with-entropy",
    verificationMethodId: `${holderDid}#key-1`, allowedOperations: ["root.resources.verify-and-publish"],
    authorizedDomains: ["registrar.example.com"], endpoint: "https://registrar.example.com/",
    credentialDigests: [`sha256:${"a".repeat(64)}`], governanceVersion: "1", policyVersion: "1", credentialPolicyVersion: "1",
    admissionEpoch: 1, issuedAt: "2026-11-28T10:00:00Z", reauthenticateAfter: "2026-11-28T10:10:00Z",
    expiresAt: "2026-11-28T10:20:00Z", rootDid: verifierDid,
  };
  const grant = await signInfrastructureAdmissionDocument<InfrastructureAdmissionGrant>(unsigned, signer, "assertionMethod");
  await verifyInfrastructureAdmissionDocument(grant, publicJwk as Record<string, unknown>);
  assert.equal(await infrastructureAdmissionDigest(grant), await infrastructureAdmissionDigest(structuredClone(grant)));
  assert.equal(normalizeInfrastructureDomain("https://REGISTRAR.EXAMPLE.COM:443/"), "registrar.example.com");
  assert.equal(normalizeInfrastructureHttpsEndpoint("https://REGISTRAR.EXAMPLE.COM:443"), "https://registrar.example.com/");
  assert.throws(() => normalizeInfrastructureHttpsEndpoint("https://registrar.example.com/?debug=1"));

  const capabilities = {
    profile: "oan-infrastructure-admission-capability-v1", protocol: "oan-infrastructure-admission",
    protocolVersion: "1.0", rootDid: verifierDid, vpProfiles: ["oan-vp"],
    vpCryptosuites: ["eddsa-jcs-2022"], credentialTypes: ["OANInfrastructureAuthorizationCredential"],
    credentialCryptosuites: ["eddsa-jcs-2022"], roles: ["registrar"],
    operations: ["infrastructure.admission.establish"], maxPresentationBytes: 1048576, maxCredentials: 32,
    issuedAt: "2026-11-28T10:00:00Z", expiresAt: "2026-11-28T11:00:00Z",
  } as Omit<InfrastructureAdmissionCapabilities, "proof">;
  const signedCapabilities = await signInfrastructureAdmissionDocument<InfrastructureAdmissionCapabilities>(capabilities, signer, "assertionMethod");
  assert.equal(negotiateInfrastructureCapabilities(signedCapabilities, {
    role: "registrar", supportedVpProfiles: ["oan-vp"],
    supportedCryptosuites: ["eddsa-jcs-2022"], supportedProtocolVersions: ["1.0"],
  }).protocolVersion, "1.0");

  const policyOrdered = await signInfrastructureAdmissionDocument<InfrastructureAdmissionCapabilities>({
    ...capabilities,
    vpCryptosuites: ["oan-sm2-sm3-jcs-2026", "eddsa-jcs-2022"],
  }, signer, "assertionMethod");
  assert.equal(negotiateInfrastructureCapabilities(policyOrdered, {
    role: "registrar", supportedVpProfiles: ["oan-vp"],
    supportedCryptosuites: ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026"], supportedProtocolVersions: ["1.0"],
  }).cryptosuite, "oan-sm2-sm3-jcs-2026");
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({ ...grant, unexpected: true })), /admission_request_malformed/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify(grant).replace(
    '"grantId":"grant-1"', '"grantId":"duplicate","grantId":"grant-1"',
  )), /admission_request_malformed/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({
    ...grant, authorizedDomains: Array.from({ length: 65 }, (_, index) => `domain-${index}.example.com`),
  })), /admission_request_malformed/);
});

test("VC Issuer grants require governance scope and a matching status endpoint", async () => {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const signer = await createJwkOanSigner(`${verifierDid}#key-1`, privateJwk);
  const unsigned: Omit<InfrastructureAdmissionGrant, "proof"> = {
    profile: "oan-infrastructure-admission-grant-v1", grantId: "grant-issuer", sessionId: "session-issuer",
    subjectDid: holderDid, role: "vc_issuer", instanceId: "issuer-1", bootId: "boot-id-with-entropy",
    verificationMethodId: `${holderDid}#key-1`, allowedOperations: ["vc-issuer.credentials.issue"],
    authorizedDomains: [], authorizedCredentialTypes: ["OANAuditResultCredential", "OANQualificationCredential"],
    credentialStatusEndpoint: "https://issuer.example/credentials/status", endpoint: "https://issuer.example/",
    credentialDigests: [`sha256:${"a".repeat(64)}`], governanceVersion: "1", policyVersion: "1",
    credentialPolicyVersion: "vc-issuer-authorization-v1", admissionEpoch: 1,
    issuedAt: "2026-11-28T10:00:00Z", reauthenticateAfter: "2026-11-28T10:10:00Z",
    expiresAt: "2026-11-28T10:20:00Z", rootDid: verifierDid,
  };
  const grant = await signInfrastructureAdmissionDocument<InfrastructureAdmissionGrant>(unsigned, signer, "assertionMethod");
  await verifyInfrastructureAdmissionDocument(grant, publicJwk as Record<string, unknown>);
  assertVcIssuerGrantScope(grant, ["OANAuditResultCredential", "OANQualificationCredential"]);
  assertVcIssuerGrantScope(grant, ["OANQualificationCredential"]);
  assert.equal(await vcIssuerAuthorizationPolicyDigest({
    authorizedCredentialTypes: ["OANAuditResultCredential", "OANQualificationCredential"],
    credentialStatusEndpoint: "https://issuer.example/credentials/status",
  }), "sha256:3f5d6b7a32595777ed8dad88b7b4e77dfcb5a8da73d424a87b2ff7b7e43ba61d");
  await assert.rejects(() => vcIssuerAuthorizationPolicyDigest({
    authorizedCredentialTypes: ["OANQualificationCredential", "OANAuditResultCredential"],
    credentialStatusEndpoint: "https://issuer.example/credentials/status",
  }), /vc_issuer_policy_invalid/);
  await assert.rejects(() => vcIssuerAuthorizationPolicyDigest({
    authorizedCredentialTypes: ["OANAuditResultCredential"],
    credentialStatusEndpoint: "https://ISSUER.example/credentials/status",
  }), /vc_issuer_policy_invalid/);
  assert.throws(() => assertVcIssuerGrantScope(grant, ["OANResourceRegistrationCredential"]), /admission_role_scope_mismatch/);
  assert.throws(() => assertVcIssuerGrantScope(grant, []), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({ ...grant, credentialStatusEndpoint: undefined })), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({ ...grant, role: "registrar" })), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({
    ...grant, allowedOperations: ["root.resources.verify-and-publish"],
  })), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({
    ...grant, authorizedDomains: ["example"],
  })), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({
    ...grant, authorizedCredentialTypes: ["OANAuditResultCredential", "OANAuditResultCredential"],
  })), /admission_role_scope_mismatch/);
  assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify({
    ...grant, authorizedCredentialTypes: ["OANQualificationCredential", "OANAuditResultCredential"],
  })), /admission_role_scope_mismatch/);
});

test("VC Issuer authorization credential shape is role and Schema specific", () => {
  const credential: OanVcIssuerAuthorizationCredential = {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
    type: ["VerifiableCredential", "OANVCIssuerAuthorizationCredential"],
    issuer: verifierDid,
    validFrom: "2026-11-28T10:00:00Z",
    credentialSubject: {
      id: holderDid,
      role: "vc_issuer",
      subjectType: "infrastructure_node",
      resourceType: "vc_issuer_node",
      endpoint: "https://issuer.example/",
      authorizedDomains: [],
      didDocumentHash: `sha256:${"a".repeat(64)}`,
      authorizedCredentialTypes: ["OANAuditResultCredential", "OANQualificationCredential"],
      credentialStatusEndpoint: "https://issuer.example/credentials/status",
      governancePolicyHash: `sha256:${"b".repeat(64)}`,
    },
    id: "urn:oan:vc:issuer-authorization",
    credentialStatus: {
      id: "https://root.example/v1/credentials/status",
      type: "OANCredentialStatus",
      credentialId: "urn:oan:vc:issuer-authorization",
      subjectDid: holderDid,
      issuerDid: verifierDid,
    },
    credentialSchema: {
      id: "https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential",
      type: "JsonSchema",
    },
    proof: {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"],
      type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022", created: "2026-11-28T10:00:00Z",
      verificationMethod: `${verifierDid}#key-multikey`, proofPurpose: "assertionMethod", proofValue: "zProof",
    },
  };
  validateVcIssuerAuthorizationCredentialShape(credential);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    credentialSubject: { ...credential.credentialSubject, authorizedDomains: ["example"] } as never,
  }), /vc_issuer_credential_invalid/);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    credentialSchema: { ...credential.credentialSchema, type: "Other" } as never,
  }), /vc_issuer_credential_invalid/);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    credentialStatus: { ...credential.credentialStatus, issuerDid: holderDid },
  }), /vc_issuer_credential_invalid/);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    credentialSubject: {
      ...credential.credentialSubject,
      governancePolicyHash: `sha256:${"A".repeat(64)}`,
    },
  }), /vc_issuer_credential_invalid/);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    credentialStatus: { ...credential.credentialStatus, credentialId: "urn:oan:vc:other" },
  }), /vc_issuer_credential_invalid/);
  assert.throws(() => validateVcIssuerAuthorizationCredentialShape({
    ...credential,
    issuanceDate: credential.validFrom,
  } as never), /vc_issuer_credential_invalid/);
  for (const invalid of [
    {
      ...credential,
      "@context": ["https://www.openagenet.xyz/ns/credentials", "https://www.w3.org/ns/credentials/v2"],
    },
    {
      ...credential,
      proof: { ...(credential.proof as Record<string, unknown>), "@context": undefined },
    },
    {
      ...credential,
      proof: { ...(credential.proof as Record<string, unknown>), cryptosuite: "eddsa-jcs-2026" },
    },
    {
      ...credential,
      proof: { ...(credential.proof as Record<string, unknown>), verificationMethod: `${holderDid}#key-multikey` },
    },
    {
      ...credential,
      credentialSchema: undefined,
    },
  ]) {
    assert.throws(
      () => validateVcIssuerAuthorizationCredentialShape(invalid as never),
      /vc_issuer_credential_invalid/,
    );
  }
});

test("capability and challenge contracts reject downgrade, duplication, oversize, and tampering", async () => {
  const rootPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const rootPrivate = await crypto.subtle.exportKey("jwk", rootPair.privateKey);
  const rootPublic = await crypto.subtle.exportKey("jwk", rootPair.publicKey);
  const rootSigner = await createJwkOanSigner(`${verifierDid}#key-1`, rootPrivate);
  const capabilities = await signInfrastructureAdmissionDocument<InfrastructureAdmissionCapabilities>({
    profile: "oan-infrastructure-admission-capability-v1", protocol: "oan-infrastructure-admission",
    protocolVersion: "1.0", rootDid: verifierDid, vpProfiles: ["oan-vp"],
    vpCryptosuites: ["oan-sm2-sm3-jcs-2026", "eddsa-jcs-2022"],
    credentialTypes: ["OANInfrastructureAuthorizationCredential"],
    credentialCryptosuites: ["eddsa-jcs-2022"], roles: ["registrar"],
    operations: ["infrastructure.admission.establish"], maxPresentationBytes: 1048576,
    maxCredentials: 32, issuedAt: "2026-11-28T10:00:00.000Z", expiresAt: "2026-11-28T11:00:00.000Z",
  }, rootSigner, "assertionMethod");
  await verifyInfrastructureAdmissionDocument(capabilities, rootPublic as Record<string, unknown>);
  assert.equal(negotiateInfrastructureCapabilities(capabilities, {
    role: "registrar", supportedVpProfiles: ["oan-vp"],
    supportedCryptosuites: ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026"],
    supportedProtocolVersions: ["1.0"],
  }).cryptosuite, "oan-sm2-sm3-jcs-2026");

  const nodePair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const nodePrivate = await crypto.subtle.exportKey("jwk", nodePair.privateKey);
  const nodePublic = await crypto.subtle.exportKey("jwk", nodePair.publicKey);
  const nodeSigner = await createJwkOanSigner(`${holderDid}#key-1`, nodePrivate);
  const challenge = await signInfrastructureAdmissionDocument<InfrastructureAdmissionChallengeRequest>({
    profile: "oan-infrastructure-admission-challenge-v1", requestId: "request-1",
    idempotencyKey: "idempotency-key-1", subjectDid: holderDid, role: "registrar",
    instanceId: "registrar-1", bootId: "boot-id-with-entropy",
    verificationMethodId: `${holderDid}#key-1`, endpoint: "https://registrar.example.com/",
    didDocumentStableHash: `sha256:${"a".repeat(64)}`, clientNonce: "client-nonce-with-entropy",
    supportedVpProfiles: ["oan-vp"],
    supportedCryptosuites: ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026"],
    supportedProtocolVersions: ["1.0"],
  }, nodeSigner, "authentication");
  await verifyInfrastructureAdmissionDocument(challenge, nodePublic as Record<string, unknown>);
  for (const changed of [
    { instanceId: "registrar-2" }, { bootId: "another-boot-with-entropy" },
    { endpoint: "https://registrar.example.com/other" },
    { didDocumentStableHash: `sha256:${"b".repeat(64)}` }, { role: "discovery" as const },
  ]) {
    await assert.rejects(
      () => verifyInfrastructureAdmissionDocument({ ...challenge, ...changed }, nodePublic as Record<string, unknown>),
      /admission_node_signature_invalid/,
    );
  }
  for (const invalid of [
    { ...capabilities, vpCryptosuites: ["eddsa-jcs-2022", "eddsa-jcs-2022"] },
    { ...capabilities, maxPresentationBytes: 16 * 1024 * 1024 + 1 },
    { ...capabilities, credentialTypes: [] },
    { ...challenge, endpoint: "https://registrar.example.com/%2e%2e/admin" },
    { ...challenge, didDocumentStableHash: `sha256:${"A".repeat(64)}` },
    { ...challenge, supportedProtocolVersions: Array.from({ length: 65 }, () => "1.0") },
  ]) {
    assert.throws(() => parseInfrastructureAdmissionJson(JSON.stringify(invalid)), /admission_request_malformed/);
  }
});

test("admission binding rejects changes to every protected request dimension", async () => {
  const vector = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/infrastructure-admission/step1-cross-language.json",
    import.meta.url,
  ), "utf8"));
  const signed = {
    ...vector.binding,
    proof: {
      type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${vector.request.expectedHolder}#key-1`, proofPurpose: "authentication",
      proofValue: vector.bindingProofs.ed25519,
    },
  } as InfrastructureAdmissionBinding;
  for (const change of [
    { method: "PUT" }, { path: "/root/resources/other" }, { sessionId: "session-2" },
    { grantDigest: `sha256:${"e".repeat(64)}` }, { upstreamEnvelopeDigest: `sha256:${"e".repeat(64)}` },
  ]) {
    await assert.rejects(
      () => verifyInfrastructureAdmissionDocument({ ...signed, ...change } as InfrastructureAdmissionBinding, vector.ed25519.publicKeyJwk),
      /admission_node_signature_invalid/,
    );
  }
  for (const change of [
    { path: "/root/%2e%2e/admin" },
    { grantDigest: `sha256:${"A".repeat(64)}` },
    { signedAt: "2026-11-28T18:02:00+08:00" },
    { signedAt: "2026-02-30T10:02:00Z" },
  ]) {
    assert.throws(
      () => parseInfrastructureAdmissionJson(JSON.stringify({ ...signed, ...change })),
      /admission_binding_invalid|admission_request_malformed/,
    );
  }
});
