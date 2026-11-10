// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  assertDidOan,
  assertUsableLifecycle,
  buildRegistrationCredentialExternalIdentifiers,
  buildDiscoveryQuery,
  createAgentIdentity,
  createControllerIdentity,
  createAgentServiceDraft,
  attachControllerAuthorizationProof,
  createDefaultSubjectIdentity,
  createEmptyIdentityStoreSnapshot,
  createMcpServerDraft,
  createResourceDidDocumentDraft,
  createRegistrationSubmissionFromIdentity,
  createSkillDraft,
  createToolApiDraft,
  exportIdentityBundle,
  getArtifactReferences,
  inferResourceTypeFromDidOan,
  importIdentityBundle,
  importIdentityMaterials,
  exportIdentityFile,
  validateIdentitySigningKey,
  normalizeDidDocumentForOan,
  normalizeDidOanReference,
  normalizeDidOan,
  normalizeRegistrationSubmissionForOan,
  OanVerificationError,
  summarizeDiscoveryCandidate,
  summarizeLifecycleSnapshot,
  summarizeTrustFromPackage,
  upsertIdentityRecord,
  validateDidDocumentDraft,
  validateOanIdentityRecord,
  verifyArtifactReferenceMaterial,
  verifyCandidateMatchesPackage,
  hasDidOanSemanticConflict,
  canonicalJson,
  createMinimalVerifiablePresentation,
  hashRegistrationPackageBinding,
  hashDidDocumentWithProof,
  didDocumentSignatureInput,
  finalizeRegistrationSubmissionWithProof,
  finalizeRegistrationUpdateSubmissionWithProof,
  getRegistrationExternalIdentifierIds,
  parseDidOan,
  parseMinimalVerifiablePresentation,
  signDidDocumentProof,
  verifyResourcePackageShape,
} from "../packages/sdk-ts/src/index.js";
import type { DidDocument, ResourceDiscoveryCandidate, ResourcePackage } from "../packages/protocol-types/src/index.js";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(message);
  }
}

function expectNoThrow(fn: () => void): void {
  fn();
}

function expectVerificationCode(fn: () => void, code: string): void {
  try {
    fn();
  } catch (error) {
    if (error instanceof OanVerificationError && error.code === code) {
      return;
    }
    throw error;
  }
  throw new Error(`expected verification error: ${code}`);
}

function expectThrow(fn: () => void, message: string): void {
  try {
    fn();
  } catch {
    return;
  }
  throw new Error(message);
}

function samplePackage(): ResourcePackage {
  const resourceDid = "did:oan:K7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz";
  return {
    packageVersion: "1.0.0",
    resourceDid,
    resourceType: "agent_service",
    didDocument: {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://openagenet.xyz/did-oan-specs/v1",
        "https://w3id.org/security/suites/ed25519-2020/v1",
      ],
      id: resourceDid,
      service: [
        {
          id: `${resourceDid}#service`,
          type: "AgentService",
          serviceEndpoint: "https://example.org/agent/invoke",
          protocol: "https",
        },
      ],
      oanMetadata: {
        subjectType: "agent_service",
        resourceType: "agent_service",
        resourceDescription: {
          name: "Fixture Agent",
          description: "Test agent service",
          capabilityTags: ["test.agent"],
        },
        authorizedDomains: ["legal"],
        packageInfo: {
          manifestUrl: "https://example.org/agent/manifest.json",
          packageHash: "sha256:package",
          version: "1.0.0",
        },
      },
    },
    didDocumentHash: "sha256:did",
    metadataHash: "sha256:metadata",
    packageHash: "sha256:package",
    hashAlgorithm: "sha256",
    metadata: {
      resourceDid,
      resourceType: "agent_service",
      subjectType: "agent_service",
      subjectDid: resourceDid,
      name: "Fixture Agent",
      description: "Test agent service",
      capabilityTags: ["test.agent"],
      authorizedDomains: ["legal"],
      protocolBindings: [],
      services: [],
      lifecycleState: "active",
      packageVersion: "1.0.0",
      packageHash: "sha256:package",
      metadataHash: "sha256:metadata",
      hashAlgorithm: "sha256",
      updatedAt: "2026-06-04T00:00:00Z",
    },
    rootProof: {
      rootDid: "did:oan:P9aBc:8YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
      packageClaims: {
        resourceDid,
        resourceType: "agent_service",
        version: "1.0.0",
        didDocumentHash: "sha256:did",
        metadataHash: "sha256:metadata",
        packageHash: "sha256:package",
        hashAlgorithm: "sha256",
        lifecycleState: "active",
        authorizedDomains: ["legal"],
      },
    },
    createdAt: "2026-06-04T00:00:00Z",
  };
}

const pkg = samplePackage();
expectNoThrow(() => assertDidOan(pkg.resourceDid));
assert(normalizeDidOan(pkg.resourceDid) === pkg.resourceDid, "did normalization mismatch");
expectNoThrow(() => verifyResourcePackageShape(pkg));
expectNoThrow(() => assertUsableLifecycle(pkg));

const candidate: ResourceDiscoveryCandidate = {
  resourceDid: pkg.resourceDid,
  resourceType: "agent_service",
  score: 1,
  version: "1.0.0",
  lifecycleState: "active",
};
expectNoThrow(() =>
  verifyCandidateMatchesPackage(candidate, pkg, { versionMode: "exact", version: "1.0.0" }),
);

expectVerificationCode(
  () => verifyCandidateMatchesPackage(candidate, pkg, { versionMode: "exact", version: "2.0.0" }),
  "exact_version_mismatch",
);

const tampered = samplePackage();
tampered.rootProof.packageClaims!.metadataHash = "sha256:evil";
expectVerificationCode(
  () => verifyResourcePackageShape(tampered),
  "root_claim_mismatch",
);

const tamperedDomains = samplePackage();
tamperedDomains.rootProof.packageClaims!.authorizedDomains = ["finance"];
expectVerificationCode(
  () => verifyResourcePackageShape(tamperedDomains),
  "root_claim_mismatch",
);

assert(!hasDidOanSemanticConflict(pkg.resourceDid, { subjectType: "skill", resourceType: "skill" }), "DID must not encode resource type");

const oanVector = JSON.parse(
  readFileSync(
    resolve("../oan-protocol-common/test-fixtures/did-oan-cross-language.json"),
    "utf8",
  ),
) as {
  did: { value: string; routingCode: string; suffixCode: string };
  didCases: Array<{
    id: string;
    did: string;
    expected: "valid" | "invalid";
    routingCode?: string;
    suffixCode?: string;
  }>;
  canonicalJsonCase: { value: unknown; canonical: string };
  documentWithoutProof: Record<string, unknown>;
  proof: Record<string, unknown>;
  signatureInputCanonical: string;
  completeDocumentHashSha256: string;
  proofMutationHashSha256: string;
  externalIdentifierMutationHashSha256: string;
};
assertDidOan(oanVector.did.value);
const parsedProfileDid = parseDidOan(oanVector.did.value);
assert(parsedProfileDid.routingCode === oanVector.did.routingCode, "parseDidOan routingCode mismatch");
assert(parsedProfileDid.suffixCode === oanVector.did.suffixCode, "parseDidOan suffixCode mismatch");
assert(
  normalizeDidOanReference(`${oanVector.did.value}#key-1`) ===
    `${oanVector.did.value}#key-1`,
  "DID reference normalization should preserve fragments",
);
assert(inferResourceTypeFromDidOan(oanVector.did.value) === undefined, "DID must not infer resource type");
assert(
  !hasDidOanSemanticConflict(oanVector.did.value, {
    subjectType: "skill",
    resourceType: "agent_service",
  }),
  "DID semantic conflict must not depend on metadata resource type",
);
expectThrow(
  () => parseDidOan("did:oan:A7bC:DYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz"),
  "four-character routing-code must be rejected",
);
expectThrow(
  () => parseDidOan("did:oan:A7bCd:DYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz1"),
  "33-character suffix-code must be rejected",
);
expectThrow(
  () => parseDidOan("did:oan:0OIl1:DYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz"),
  "Base58 forbidden characters must be rejected",
);
assert(!("registrarCode" in parsedProfileDid), "legacy registrarCode alias must not be exposed");
assert(!("resourceSuffix" in parsedProfileDid), "legacy resourceSuffix alias must not be exposed");
const [, , vectorRoutingCode, vectorSuffixCode] = oanVector.did.value.split(":");
assert(vectorRoutingCode === oanVector.did.routingCode, "routing-code parse mismatch");
assert(vectorSuffixCode === oanVector.did.suffixCode, "suffix-code parse mismatch");
const normalizedDidUrlDocument = normalizeRegistrationSubmissionForOan({
  resourceDid: oanVector.did.value,
  resourceType: "skill",
  didDocument: {
    id: oanVector.did.value,
    controller: `${oanVector.did.value}#controller`,
    verificationMethod: [
      {
        id: `${oanVector.did.value}#key-1`,
        type: "Ed25519VerificationKey2020",
        controller: `${oanVector.did.value}#controller`,
        publicKeyMultibase: "zReplaceWithPublicKey",
      },
    ],
    authentication: [`${oanVector.did.value}#key-1`],
    assertionMethod: [`${oanVector.did.value}#key-1`],
    oanMetadata: {
      subjectType: "skill",
      resourceType: "skill",
      controllerDid: `${oanVector.did.value}#controller`,
    },
  },
  packageVersion: "1.0.0",
  metadataHash: "sha256:metadata",
  packageHash: "sha256:package",
  hashAlgorithm: "sha256",
});
assert(
  normalizedDidUrlDocument.didDocument.controller === `${oanVector.did.value}#controller`,
  "DID URL controller reference should retain fragment",
);
assert(
  normalizedDidUrlDocument.didDocument.verificationMethod?.[0]?.controller ===
    `${oanVector.did.value}#controller`,
  "verificationMethod controller DID URL should retain fragment",
);
for (const didCase of oanVector.didCases) {
  if (didCase.expected === "valid") {
    assertDidOan(didCase.did);
    const [, , routingCode, suffixCode] = didCase.did.split(":");
    assert(routingCode === didCase.routingCode, `${didCase.id} routing-code mismatch`);
    assert(suffixCode === didCase.suffixCode, `${didCase.id} suffix-code mismatch`);
  } else {
    expectThrow(() => assertDidOan(didCase.did), `${didCase.id} should be rejected`);
  }
}
assert(canonicalJson(oanVector.canonicalJsonCase.value) === oanVector.canonicalJsonCase.canonical, "canonical JSON vector mismatch");
assert(
  new TextDecoder().decode(didDocumentSignatureInput(oanVector.documentWithoutProof as any)) ===
    oanVector.signatureInputCanonical,
  "DID document signature input vector mismatch",
);
assert(
  !("creator" in oanVector.proof) &&
    !("cryptoSuite" in oanVector.proof) &&
    !("hashAlgorithm" in oanVector.proof) &&
    !("cryptoSuite" in (oanVector.documentWithoutProof.verificationMethod as any[])[0]),
  "DID proof fixture must not expose legacy proof algorithm fields",
);
const completeVectorDocument = {
  ...oanVector.documentWithoutProof,
  proof: oanVector.proof,
};
assert(
  new TextDecoder().decode(didDocumentSignatureInput(completeVectorDocument as any)) ===
    oanVector.signatureInputCanonical,
  "DID document proof must be excluded from signature input",
);
assert(
  await hashDidDocumentWithProof(completeVectorDocument as any) === oanVector.completeDocumentHashSha256,
  "DID document final hash vector mismatch",
);
assert(
  await hashDidDocumentWithProof({
    ...completeVectorDocument,
    proof: { ...oanVector.proof, proofValue: "fixture-proof-value-mutated" },
  } as any) === oanVector.proofMutationHashSha256,
  "proof mutation hash vector mismatch",
);
const externalIdentifierMutationDocument = structuredClone(completeVectorDocument) as any;
externalIdentifierMutationDocument.oanMetadata.externalIdentifiers[0].id = "urn:example:skill:changed";
assert(
  await hashDidDocumentWithProof(externalIdentifierMutationDocument) === oanVector.externalIdentifierMutationHashSha256,
  "external identifier mutation hash vector mismatch",
);

const packageInfo = getArtifactReferences(pkg);
assert(packageInfo.manifestUrl === "https://example.org/agent/manifest.json", "manifest url mismatch");
expectNoThrow(() => verifyArtifactReferenceMaterial(packageInfo));
expectVerificationCode(
  () => verifyArtifactReferenceMaterial({ manifestUrl: "https://example.org/skill.json" }),
  "artifact_hash_missing",
);

const skillDraft = createSkillDraft({
  resourceDid: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Contract Review Skill",
  description: "Review contracts and flag legal risks.",
  capabilityTags: ["legal.contract-review"],
  authorizedDomains: ["legal"],
  manifestUrl: "https://example.org/skills/contract-review.json",
  packageHash: "sha256:skill-package",
});
assert(skillDraft.oanMetadata?.resourceType === "skill", "skill draft resource type mismatch");
assert(skillDraft.oanMetadata?.authorizedDomains?.[0] === "legal", "skill draft authorized domain mismatch");
assert(skillDraft.service?.[0]?.type === "OANSkillManifest", "skill draft service type mismatch");
assert(
  skillDraft.oanMetadata?.packageInfo?.manifestUrl === "https://example.org/skills/contract-review.json",
  "skill manifest url mismatch",
);

const portableSkill = createSkillDraft({
  resourceDid: "did:oan:K7mQ9:8YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Portable Skill",
  packageHash: "sha256:portable-skill",
});
assert((portableSkill.service ?? []).length === 0, "portable skill should not require a service endpoint");
const portableSkillReport = validateDidDocumentDraft(portableSkill, {
  resourceDid: portableSkill.id,
  resourceType: "skill",
});
assert(portableSkillReport.ok, "portable skill draft should validate cleanly");

const mcpDraft = createMcpServerDraft({
  resourceDid: "did:oan:K7mQ9:9YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Legal MCP Server",
  serviceEndpoint: "https://example.org/mcp",
});
assert(mcpDraft.service?.[0]?.type === "OANMCPServer", "mcp draft service type mismatch");

const apiDraft = createToolApiDraft({
  resourceDid: "did:oan:K7mQ9:AYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Risk API",
  serviceEndpoint: "https://example.org/openapi.json",
});
assert(apiDraft.service?.[0]?.type === "OANToolAPI", "tool api draft service type mismatch");

const agentDraft = createAgentServiceDraft({
  resourceDid: "did:oan:K7mQ9:BYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Risk Agent",
  serviceEndpoint: "https://example.org/agent/invoke",
});
assert(agentDraft.oanMetadata?.resourceType === "agent_service", "agent draft resource type mismatch");
assert(agentDraft.controller === agentDraft.id, "agent draft controller should default to subject DID");

const normalizedSubmission = normalizeRegistrationSubmissionForOan({
  resourceDid: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  resourceType: "agent_service",
  didDocument: {
    id: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    controller: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    verificationMethod: [
      {
        id: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz#key-1",
        type: "Ed25519VerificationKey2020",
        controller: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
      },
    ],
    oanMetadata: {
      subjectType: "agent_service",
      resourceType: "agent_service",
      controllerDid: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    },
  },
  packageVersion: "1.0.0",
  metadataHash: "sha256:metadata",
  packageHash: "sha256:package",
  hashAlgorithm: "sha256",
});
assert(
  normalizedSubmission.resourceDid === "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  "submission did normalization mismatch",
);
assert(
  normalizedSubmission.didDocument.verificationMethod?.[0]?.controller ===
    "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  "verification method controller normalization mismatch",
);

const normalizedDocument = normalizeDidDocumentForOan({
  id: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  service: [
    {
      id: "did:oan:k7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz#manifest",
      type: "OANSkillManifest",
      serviceEndpoint: "https://example.org/skill.json",
    },
  ],
  oanMetadata: {
    subjectType: "skill",
    resourceType: "skill",
  },
});
assert(normalizedDocument.id === "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz", "document did normalization mismatch");
assert(
  normalizedDocument.service?.[0]?.id === "did:oan:k7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz#manifest",
  "service id normalization mismatch",
);

expectNoThrow(() =>
  createSkillDraft({
    resourceDid: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    name: "Skill with registrar-routed DID",
  }),
);

const invalidReport = validateDidDocumentDraft({
  id: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  service: [{ id: "did:oan:k7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz#svc", type: "Svc", serviceEndpoint: "https://x" }],
  oanMetadata: {
    subjectType: "agent_service",
    resourceType: "agent_service",
    protocolBindings: [{ id: "b1", protocol: "https", serviceRef: "#missing" }],
    packageInfo: { manifestUrl: "https://example.org/agent.json" },
  },
}, {
  resourceDid: "did:oan:k7mQ9:CYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  resourceType: "agent_service",
});
assert(!invalidReport.ok, "invalid draft report should fail");
assert(invalidReport.issues.length >= 2, "invalid draft report should contain multiple issues");

const builtQuery = buildDiscoveryQuery({
  query: "  legal skill  ",
  capabilityTags: [" legal.contract-review ", ""],
  resourceType: "skill",
  limit: 10,
});
assert(builtQuery.query === "legal skill", "query should be trimmed");
assert(builtQuery.capabilityTags?.[0] === "legal.contract-review", "capability tag should be normalized");
const queryWithoutResourceType = buildDiscoveryQuery({
  query: "legal skill",
  resourceType: "" as any,
});
assert(
  queryWithoutResourceType.resourceType === undefined,
  "empty resource type should be omitted",
);

const trustSummary = summarizeTrustFromPackage(pkg);
assert(trustSummary.level === "verified", "package trust summary should be verified");
assert(trustSummary.checks.includes("package binding verified"), "trust summary should include binding verification");

const discoverySummary = summarizeDiscoveryCandidate(candidate, pkg);
assert(discoverySummary.resourceDid === pkg.resourceDid, "discovery summary did mismatch");
assert(discoverySummary.authorizedDomains[0] === "legal", "discovery summary authorized domain mismatch");
assert(discoverySummary.primaryEndpoint === "https://example.org/agent/invoke", "discovery summary endpoint mismatch");
assert(discoverySummary.trust.level === "verified", "discovery summary trust level mismatch");

const lifecycleSummary = summarizeLifecycleSnapshot({
  stage: "published-to-cdn",
  registrarAccepted: true,
  rootObserved: true,
  cdnObserved: true,
  discoveryVisible: false,
  observations: ["root package exists"],
});
assert(lifecycleSummary.level === "warning", "lifecycle summary should be warning before discovery visibility");
assert(lifecycleSummary.warnings.some((item) => item.includes("published-to-cdn")), "lifecycle warning should include stage");

const subjectIdentity = await createDefaultSubjectIdentity("SDK Test Subject");
const controllerIdentity = await createControllerIdentity("External Controller");
const defaultResourceDraft = createResourceDidDocumentDraft({
  resourceDid: "did:oan:K7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  resourceType: "skill",
  name: "Default external identifier behavior",
});
assert(
  !Object.prototype.hasOwnProperty.call(defaultResourceDraft.oanMetadata ?? {}, "externalIdentifiers"),
  "default resource DID Documents should omit externalIdentifiers",
);
const sdkExternalIdentifiers = [
  {
    id: "devil109/n8n-workflows",
    resolutionServiceEndpoint: "https://huggingface.co/spaces",
  },
  {
    id: "6747420043",
    resolutionServiceEndpoint: "https://apps.example.org",
  },
];
assert(
  controllerIdentity.didDocument.oanMetadata?.subjectType === "controller" &&
    controllerIdentity.didDocument.oanMetadata?.resourceType === "controller",
  "controller identity should use controller/controller profile",
);
assert(
  controllerIdentity.didDocument.controller === controllerIdentity.did,
  "controller identity should be self-controlled",
);
const agentIdentity = await createAgentIdentity("SDK Test Skill", "skill", subjectIdentity.did, {
  registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  description: "Generated identity-backed skill",
  capabilityTags: ["sdk.identity"],
  authorizedDomains: ["legal"],
  manifestUrl: "https://example.org/skills/sdk-test.json",
  externalIdentifiers: sdkExternalIdentifiers,
});
assert(
  agentIdentity.didDocument.controller === subjectIdentity.did,
  "resource identity should preserve an external controller",
);
assert(
  agentIdentity.didDocument.verificationMethod?.[0]?.controller === agentIdentity.did,
  "resource verification method should be controlled by the resource DID",
);
assert(
  JSON.stringify(agentIdentity.didDocument.oanMetadata?.externalIdentifiers) ===
    JSON.stringify(sdkExternalIdentifiers),
  "resource identity should preserve external identifiers",
);
validateOanIdentityRecord(agentIdentity);
const signedDocument = await signDidDocumentProof(subjectIdentity.didDocument, subjectIdentity);
assert(signedDocument.proof?.type === "Ed25519Signature2020", "DID proof type mismatch");
assert(!("creator" in (signedDocument.proof ?? {})), "DID proof must not contain creator");
assert(!("cryptoSuite" in (signedDocument.proof ?? {})), "DID proof must not contain cryptoSuite");
assert(!("hashAlgorithm" in (signedDocument.proof ?? {})), "DID proof must not contain hashAlgorithm");
assert(signedDocument.proof?.proofValue.startsWith("z"), "DID proof must use Multibase");
assert(new TextDecoder().decode(didDocumentSignatureInput(signedDocument)) === new TextDecoder().decode(didDocumentSignatureInput({ ...signedDocument, proof: undefined })), "DID signature input mismatch");
const documentHash = await hashDidDocumentWithProof(signedDocument);
assert(/^[0-9a-f]{64}$/.test(documentHash), "DID document hash format mismatch");
for (const nativeId of ["devil109/n8n-workflows", "6747420043"]) {
  const nativeIdDocument = structuredClone(subjectIdentity.didDocument);
  nativeIdDocument.oanMetadata = {
    ...(nativeIdDocument.oanMetadata as any),
    externalIdentifiers: [{
      id: nativeId,
      resolutionServiceEndpoint: "https://example.org/resolve",
    }],
  };
  const signedNativeIdDocument = await signDidDocumentProof(nativeIdDocument, subjectIdentity);
  assert(
    signedNativeIdDocument.proof?.proofValue.startsWith("z"),
    `native external identifier ${nativeId} should be signable`,
  );
}
const tamperedSignedDocument = {
  ...signedDocument,
  oanMetadata: {
    ...(signedDocument.oanMetadata ?? {
      subjectType: "developer",
      resourceType: "developer",
    }),
    lifecycleState: "tampered",
  },
};
assert(
  await hashDidDocumentWithProof(tamperedSignedDocument) !== documentHash,
  "DID document hash should change after post-proof field mutation",
);
const endpointMutatedDocument = structuredClone(signedDocument);
endpointMutatedDocument.oanMetadata = {
  ...(endpointMutatedDocument.oanMetadata as any),
  externalIdentifiers: [
    {
      id: "urn:example:skill",
      resolutionServiceEndpoint: "https://resolver.example/changed",
    },
  ],
};
assert(
  await hashDidDocumentWithProof(endpointMutatedDocument) !== documentHash,
  "external identifier endpoint mutation must change DID document hash",
);
const externalIdDocument = createSkillDraft({
  resourceDid: "did:oan:K7mQ9:DYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "External ID Skill",
  externalIdentifiers: [{ id: "devil109/n8n-workflows", resolutionServiceEndpoint: "https://huggingface.co/spaces" }],
});
assert(
  getRegistrationExternalIdentifierIds(externalIdDocument)[0] === "devil109/n8n-workflows",
  "native external identifier id missing",
);
assert(
  JSON.stringify(buildRegistrationCredentialExternalIdentifiers(externalIdDocument)) ===
    JSON.stringify([{ id: "devil109/n8n-workflows" }]),
  "registration credential external identifiers must omit resolution endpoints",
);
const numericExternalIdDocument = createSkillDraft({
  resourceDid: "did:oan:K7mQ9:EYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "Numeric External ID Skill",
  externalIdentifiers: [{ id: "6747420043", resolutionServiceEndpoint: "https://apps.example.org" }],
});
assert(
  getRegistrationExternalIdentifierIds(numericExternalIdDocument)[0] === "6747420043",
  "numeric native external identifier id missing",
);
const noExternalIdDocument = createSkillDraft({
  resourceDid: "did:oan:K7mQ9:EYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  name: "No External ID Skill",
});
assert(
  getRegistrationExternalIdentifierIds(noExternalIdDocument).length === 0,
  "external identifiers should remain optional",
);
const presentation = createMinimalVerifiablePresentation({
  holder: subjectIdentity.did,
  verifiableCredential: [
    {
      type: ["VerifiableCredential", "OANRegistrationCredential"],
      credentialSubject: { id: agentIdentity.did },
    },
  ],
});
assert(parseMinimalVerifiablePresentation(presentation).holder === subjectIdentity.did, "VP holder mismatch");
const identitySubmission = createRegistrationSubmissionFromIdentity(agentIdentity, {
  manifestUrl: "https://example.org/skills/sdk-test.json",
  packageHash: "sha256:sdk-test-package",
  metadataHash: "sha256:sdk-test-metadata",
});
assert(identitySubmission.resourceDid === agentIdentity.did, "identity-backed submission did mismatch");
assert(
  identitySubmission.didDocument.oanMetadata?.authorizedDomains?.[0] === "legal",
  "identity-backed submission authorized domain mismatch",
);
assert(
  JSON.stringify(identitySubmission.didDocument.oanMetadata?.externalIdentifiers) ===
    JSON.stringify(sdkExternalIdentifiers),
  "identity-backed submission should preserve external identifiers from identity",
);
assert(identitySubmission.didDocument.verificationMethod?.[0]?.publicKeyJwk, "identity-backed draft should carry publicKeyJwk");
assert(
  !("cryptoSuite" in (identitySubmission.didDocument.verificationMethod?.[0] ?? {})),
  "identity-backed draft must not carry legacy cryptoSuite",
);
identitySubmission.didDocumentHash = "sha256:sdk-test-did-document";
await attachControllerAuthorizationProof(identitySubmission, {
  controllerIdentity: subjectIdentity,
  registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
});
const controllerProof = identitySubmission.controllerAuthorizationProof;
assert(controllerProof, "controllerAuthorizationProof should be attached");
assert(
  controllerProof.challenge.controllerDid === subjectIdentity.did,
  "controller proof should bind subject identity as controller",
);
assert(
  controllerProof.challenge.resourceDid === agentIdentity.did,
  "controller proof should bind resource DID",
);
assert(
  !JSON.stringify(identitySubmission).includes("privateKeyJwk"),
  "controller proof submission should not contain privateKeyJwk",
);
assert(
  !("cryptoSuite" in (controllerProof.controllerDidDocument.verificationMethod?.[0] ?? {})),
  "controller DID document must not declare legacy cryptoSuite",
);
const verifyKey = await globalThis.crypto.subtle.importKey(
  "jwk",
  subjectIdentity.publicKeyJwk as JsonWebKey,
  { name: "Ed25519" },
  false,
  ["verify"],
);
const signature = base58MultibaseToBytes(controllerProof.proof.proofValue);
const verified = await globalThis.crypto.subtle.verify(
  { name: "Ed25519" },
  verifyKey,
  signature.buffer as ArrayBuffer,
  new TextEncoder().encode(testCanonicalJson(controllerProof.challenge)),
);
assert(verified, "controllerAuthorizationProof signature should verify");
const finalizedIdentitySubmission = await finalizeRegistrationSubmissionWithProof(
  createRegistrationSubmissionFromIdentity(agentIdentity, {
    manifestUrl: "https://example.org/skills/sdk-test.json",
    packageHash: "sha256:sdk-test-package",
    metadataHash: "sha256:sdk-test-metadata",
    externalIdentifiers: [
      {
        id: "override-platform-id",
        resolutionServiceEndpoint: "https://override.example.org",
      },
    ],
  }),
  {
    resourceIdentity: agentIdentity,
    controllerIdentity: subjectIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  finalizedIdentitySubmission.didDocument.proof?.verificationMethod === `${agentIdentity.did}#key-1`,
  "resource DID Document must be signed by the resource identity",
);
const hashProjectionDocument = JSON.parse(JSON.stringify(finalizedIdentitySubmission.didDocument)) as DidDocument;
delete (hashProjectionDocument.oanMetadata?.resourceDescription as Record<string, unknown> | undefined)?.useCases;
delete (hashProjectionDocument.oanMetadata?.resourceDescription as Record<string, unknown> | undefined)?.inputs;
delete (hashProjectionDocument.oanMetadata?.resourceDescription as Record<string, unknown> | undefined)?.outputs;
assert(
  finalizedIdentitySubmission.didDocumentHash ===
    `sha256:${await hashDidDocumentWithProof(hashProjectionDocument)}`,
  "DID document hash must use the registrar wire serialization projection",
);
assert(
  finalizedIdentitySubmission.subjectControlProof?.challenge.subjectDid === agentIdentity.did,
  "finalized submission must bind subject control proof to the resource DID",
);
assert(
  finalizedIdentitySubmission.subjectControlProof?.challenge.didDocumentHash ===
    finalizedIdentitySubmission.didDocumentHash,
  "subject control proof must bind the finalized DID document hash",
);
assert(
  finalizedIdentitySubmission.subjectControlProof?.challenge.registrarDid ===
    "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  "subject control proof must bind the registrar DID",
);
assert(
  finalizedIdentitySubmission.subjectControlProof?.challenge.purpose === "resource-registration",
  "subject control proof must use the registration purpose",
);
assert(
  finalizedIdentitySubmission.subjectControlProof?.proof.verificationMethod ===
    `${agentIdentity.did}#key-1`,
  "subject control proof must be signed by the resource identity",
);
const subjectProof = finalizedIdentitySubmission.subjectControlProof!;
const subjectSignature = base58MultibaseToBytes(subjectProof.proof.proofValue);
const subjectVerified = await globalThis.crypto.subtle.verify(
  { name: "Ed25519" },
  await globalThis.crypto.subtle.importKey(
    "jwk",
    agentIdentity.publicKeyJwk as JsonWebKey,
    { name: "Ed25519" },
    false,
    ["verify"],
  ),
  subjectSignature.buffer as ArrayBuffer,
  new TextEncoder().encode(testCanonicalJson(subjectProof.challenge)),
);
assert(subjectVerified, "subject control proof signature should verify");
assert(
  finalizedIdentitySubmission.didDocument.oanMetadata?.externalIdentifiers?.[0]?.id === "override-platform-id",
  "explicit submission external identifiers should override identity defaults",
);
assert(
  finalizedIdentitySubmission.didDocument.oanMetadata?.externalIdentifiers?.[0]?.resolutionServiceEndpoint ===
    "https://override.example.org",
  "explicit submission external identifier resolution endpoint should be preserved",
);
const clearedExternalIdentifierSubmission = createRegistrationSubmissionFromIdentity(agentIdentity, {
  manifestUrl: "https://example.org/skills/sdk-test.json",
  externalIdentifiers: [],
});
assert(
  clearedExternalIdentifierSubmission.didDocument.oanMetadata?.externalIdentifiers?.length === 0,
  "explicit empty external identifiers should clear identity defaults for a submission",
);
assert(
  /^sha256:[0-9a-f]{64}$/.test(finalizedIdentitySubmission.didDocumentHash ?? ""),
  "finalized submission didDocumentHash should keep hash algorithm prefix",
);
assert(
  finalizedIdentitySubmission.controllerAuthorizationProof?.challenge.didDocumentHash ===
    finalizedIdentitySubmission.didDocumentHash,
  "controller authorization challenge should bind prefixed didDocumentHash",
);
assert(
  finalizedIdentitySubmission.packageHash ===
    `sha256:${await hashRegistrationPackageBinding(finalizedIdentitySubmission)}`,
  "finalized submission packageHash should bind final didDocumentHash",
);
const selfControllerIdentity = await createAgentIdentity("Self Controlled Skill", "skill", undefined, {
  registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  manifestUrl: "https://example.org/skills/self-controlled.json",
});
const selfControllerSubmission = await finalizeRegistrationSubmissionWithProof(
  createRegistrationSubmissionFromIdentity(selfControllerIdentity, {
    manifestUrl: "https://example.org/skills/self-controlled.json",
    packageHash: "sha256:self-controller-package",
    metadataHash: "sha256:self-controller-metadata",
  }),
  {
    resourceIdentity: selfControllerIdentity,
    controllerIdentity: selfControllerIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  !selfControllerSubmission.controllerAuthorizationProof,
  "self-controller submission must not attach external controllerAuthorizationProof",
);
assert(
  selfControllerSubmission.didDocument.oanMetadata?.packageInfo?.metadataHash ===
    selfControllerSubmission.metadataHash,
  "direct finalization must prepare and embed metadataHash without a separate preparation call",
);
assert(
  selfControllerSubmission.metadataHash !== "sha256:self-controller-metadata" &&
    selfControllerSubmission.packageHash !== "sha256:self-controller-package",
  "direct finalization must replace caller placeholders with hashes of finalized material",
);
assert(
  selfControllerSubmission.didDocumentHash ===
    `sha256:${await hashDidDocumentWithProof(selfControllerSubmission.didDocument)}`,
  "direct finalization must hash the signed document after embedding metadataHash",
);
assert(
  selfControllerSubmission.packageHash ===
    `sha256:${await hashRegistrationPackageBinding(selfControllerSubmission)}`,
  "direct finalization must bind the final document and metadata hashes",
);
assert(
  !!selfControllerSubmission.subjectControlProof &&
    selfControllerSubmission.subjectControlProof.challenge.subjectDid === selfControllerIdentity.did,
  "self-controller submission must include subject control proof",
);
const transferSubmission = createRegistrationSubmissionFromIdentity(agentIdentity, {
  packageVersion: "2.0.0",
  manifestUrl: "https://example.org/skills/sdk-test-v2.json",
});
transferSubmission.didDocument.controller = controllerIdentity.did;
transferSubmission.didDocument.oanMetadata!.controllerDid = controllerIdentity.did;
transferSubmission.didDocument.oanMetadata!.publisherDid = controllerIdentity.did;
const finalizedTransfer = await finalizeRegistrationUpdateSubmissionWithProof(
  transferSubmission,
  {
    currentState: {
      didDocument: finalizedIdentitySubmission.didDocument,
      packageVersion: finalizedIdentitySubmission.packageVersion,
    },
    currentAuthorityIdentity: subjectIdentity,
    nextResourceIdentity: agentIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  finalizedTransfer.didDocument.oanMetadata?.packageInfo?.previousVersion ===
    finalizedIdentitySubmission.packageVersion,
  "updates must bind the previous accepted version before signing",
);
assert(
  finalizedTransfer.didDocument.oanMetadata?.packageInfo?.metadataHash ===
    finalizedTransfer.metadataHash,
  "updates must bind the finalized metadata hash before signing",
);
assert(
  finalizedTransfer.didDocumentHash ===
    `sha256:${await hashDidDocumentWithProof(finalizedTransfer.didDocument)}`,
  "direct update finalization must hash the signed document after preparing update material",
);
assert(
  finalizedTransfer.didDocument.oanMetadata?.controllerDid === controllerIdentity.did,
  "the candidate document must retain the next controller",
);
assert(
  finalizedTransfer.controllerAuthorizationProof?.challenge.controllerDid === subjectIdentity.did,
  "A-to-B transfer must be authorized by current controller A",
);
assert(
  finalizedTransfer.controllerAuthorizationProof?.proof.verificationMethod ===
    subjectIdentity.verificationMethodId,
  "A-to-B transfer must not require B to sign the takeover",
);
assert(
  finalizedTransfer.subjectControlProof?.proof.verificationMethod === agentIdentity.verificationMethodId,
  "externally controlled updates must prove possession of the candidate resource key",
);
assert(
  finalizedTransfer.controllerAuthorizationProof?.challenge.didDocumentHash ===
    finalizedTransfer.didDocumentHash &&
    finalizedTransfer.controllerAuthorizationProof.challenge.metadataHash ===
    finalizedTransfer.metadataHash,
  "current-controller authorization must bind the finalized target hashes",
);
assert(
  finalizedTransfer.packageHash ===
    `sha256:${await hashRegistrationPackageBinding(finalizedTransfer)}`,
  "updated package hash must bind the finalized update state",
);
assert(
  !JSON.stringify(finalizedTransfer).includes("privateKeyJwk"),
  "update submissions must never expose private identity material",
);
const transferControllerProof = finalizedTransfer.controllerAuthorizationProof!;
const transferAuthorizedByA = await globalThis.crypto.subtle.verify(
  { name: "Ed25519" },
  await globalThis.crypto.subtle.importKey(
    "jwk",
    subjectIdentity.publicKeyJwk as JsonWebKey,
    { name: "Ed25519" },
    false,
    ["verify"],
  ),
  base58MultibaseToBytes(transferControllerProof.proof.proofValue).buffer as ArrayBuffer,
  new TextEncoder().encode(testCanonicalJson(transferControllerProof.challenge)),
);
assert(transferAuthorizedByA, "A-to-B controller proof must cryptographically verify with A's key");

const externalToSelfCandidate = createRegistrationSubmissionFromIdentity(agentIdentity, {
  packageVersion: "2.0.0",
  manifestUrl: "https://example.org/skills/sdk-test-self-owned.json",
});
externalToSelfCandidate.didDocument.controller = agentIdentity.did;
externalToSelfCandidate.didDocument.oanMetadata!.controllerDid = agentIdentity.did;
externalToSelfCandidate.didDocument.oanMetadata!.publisherDid = agentIdentity.did;
const externalToSelf = await finalizeRegistrationUpdateSubmissionWithProof(
  externalToSelfCandidate,
  {
    currentState: {
      didDocument: finalizedIdentitySubmission.didDocument,
      packageVersion: finalizedIdentitySubmission.packageVersion,
    },
    currentAuthorityIdentity: subjectIdentity,
    nextResourceIdentity: agentIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  externalToSelf.controllerAuthorizationProof?.challenge.controllerDid === subjectIdentity.did,
  "external-to-self transfer must still be authorized by the old external controller",
);
assert(
  externalToSelf.didDocument.oanMetadata?.controllerDid === agentIdentity.did,
  "external-to-self transfer must preserve the self-controlled candidate state",
);

const selfToExternalCandidate = createRegistrationSubmissionFromIdentity(selfControllerIdentity, {
  packageVersion: "2.0.0",
  manifestUrl: "https://example.org/skills/self-controlled-by-b.json",
});
selfToExternalCandidate.didDocument.controller = controllerIdentity.did;
selfToExternalCandidate.didDocument.oanMetadata!.controllerDid = controllerIdentity.did;
selfToExternalCandidate.didDocument.oanMetadata!.publisherDid = controllerIdentity.did;
const selfToExternal = await finalizeRegistrationUpdateSubmissionWithProof(
  selfToExternalCandidate,
  {
    currentState: {
      didDocument: selfControllerSubmission.didDocument,
      packageVersion: selfControllerSubmission.packageVersion,
    },
    currentAuthorityIdentity: selfControllerIdentity,
    nextResourceIdentity: selfControllerIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  !selfToExternal.controllerAuthorizationProof,
  "self-to-external transfer must be authorized by the old resource subject proof",
);
assert(
  selfToExternal.didDocument.oanMetadata?.controllerDid === controllerIdentity.did,
  "self-to-external transfer must retain the next controller declaration",
);

let wrongCurrentAuthorityRejected = false;
try {
  await finalizeRegistrationUpdateSubmissionWithProof(
    createRegistrationSubmissionFromIdentity(agentIdentity, {
      packageVersion: "2.0.0",
    }),
    {
      currentState: {
        didDocument: finalizedIdentitySubmission.didDocument,
        packageVersion: finalizedIdentitySubmission.packageVersion,
      },
      currentAuthorityIdentity: controllerIdentity,
      nextResourceIdentity: agentIdentity,
      registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    },
  );
} catch (error) {
  wrongCurrentAuthorityRejected =
    error instanceof Error && error.message === "current_authority_identity_mismatch";
}
assert(wrongCurrentAuthorityRejected, "SDK must reject an identity that is not the current authority");

const refreshedCandidate = createRegistrationSubmissionFromIdentity(agentIdentity, {
  packageVersion: "3.0.0",
});
refreshedCandidate.didDocument.controller = controllerIdentity.did;
refreshedCandidate.didDocument.oanMetadata!.controllerDid = controllerIdentity.did;
refreshedCandidate.didDocument.oanMetadata!.publisherDid = controllerIdentity.did;
const refreshedAfterConflict = await finalizeRegistrationUpdateSubmissionWithProof(
  refreshedCandidate,
  {
    currentState: {
      didDocument: finalizedTransfer.didDocument,
      packageVersion: finalizedTransfer.packageVersion,
    },
    currentAuthorityIdentity: controllerIdentity,
    nextResourceIdentity: agentIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  refreshedAfterConflict.controllerAuthorizationProof?.challenge.controllerDid === controllerIdentity.did,
  "a retry after refreshing current state must be signed by the refreshed controller",
);
assert(
  refreshedAfterConflict.didDocument.oanMetadata?.packageInfo?.previousVersion === "2.0.0",
  "a refreshed retry must not reuse the stale previousVersion",
);
assert(
  refreshedAfterConflict.controllerAuthorizationProof?.challenge.nonce !==
    finalizedTransfer.controllerAuthorizationProof?.challenge.nonce,
  "a refreshed retry must use a new authorization nonce",
);

const inconsistentCurrentVersion = JSON.parse(
  JSON.stringify(finalizedIdentitySubmission.didDocument),
) as DidDocument;
inconsistentCurrentVersion.oanMetadata!.packageInfo!.version = "unexpected-version";
let inconsistentCurrentVersionRejected = false;
try {
  await finalizeRegistrationUpdateSubmissionWithProof(
    createRegistrationSubmissionFromIdentity(agentIdentity, { packageVersion: "2.0.0" }),
    {
      currentState: {
        didDocument: inconsistentCurrentVersion,
        packageVersion: finalizedIdentitySubmission.packageVersion,
      },
      currentAuthorityIdentity: subjectIdentity,
      nextResourceIdentity: agentIdentity,
      registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    },
  );
} catch (error) {
  inconsistentCurrentVersionRejected =
    error instanceof Error && error.message === "current_state_version_mismatch";
}
assert(inconsistentCurrentVersionRejected, "SDK must reject an inconsistent current version");

const inconsistentCurrentController = JSON.parse(
  JSON.stringify(finalizedIdentitySubmission.didDocument),
) as DidDocument;
inconsistentCurrentController.oanMetadata!.controllerDid = controllerIdentity.did;
let inconsistentCurrentControllerRejected = false;
try {
  await finalizeRegistrationUpdateSubmissionWithProof(
    createRegistrationSubmissionFromIdentity(agentIdentity, { packageVersion: "2.0.0" }),
    {
      currentState: {
        didDocument: inconsistentCurrentController,
        packageVersion: finalizedIdentitySubmission.packageVersion,
      },
      currentAuthorityIdentity: subjectIdentity,
      nextResourceIdentity: agentIdentity,
      registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    },
  );
} catch (error) {
  inconsistentCurrentControllerRejected =
    error instanceof Error && error.message === "current_state_controller_mismatch";
}
assert(inconsistentCurrentControllerRejected, "SDK must reject an inconsistent current controller");

const rotatedSelfIdentity = await createAgentIdentity(
  "Self Controlled Skill Rotated",
  "skill",
  undefined,
  {
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    did: selfControllerIdentity.did,
    manifestUrl: "https://example.org/skills/self-controlled-v2.json",
  },
);
const selfRotationCandidate = createRegistrationSubmissionFromIdentity(rotatedSelfIdentity, {
  packageVersion: "2.0.0",
  manifestUrl: "https://example.org/skills/self-controlled-v2.json",
});
const finalizedSelfRotation = await finalizeRegistrationUpdateSubmissionWithProof(
  selfRotationCandidate,
  {
    currentState: {
      didDocument: selfControllerSubmission.didDocument,
      packageVersion: selfControllerSubmission.packageVersion,
    },
    currentAuthorityIdentity: selfControllerIdentity,
    nextResourceIdentity: rotatedSelfIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  },
);
assert(
  !finalizedSelfRotation.controllerAuthorizationProof,
  "self-controlled key rotation must not invent an external controller proof",
);
const selfRotationSubjectProof = finalizedSelfRotation.subjectControlProof!;
const oldKeyVerifiedRotation = await globalThis.crypto.subtle.verify(
  { name: "Ed25519" },
  await globalThis.crypto.subtle.importKey(
    "jwk",
    selfControllerIdentity.publicKeyJwk as JsonWebKey,
    { name: "Ed25519" },
    false,
    ["verify"],
  ),
  base58MultibaseToBytes(selfRotationSubjectProof.proof.proofValue).buffer as ArrayBuffer,
  new TextEncoder().encode(testCanonicalJson(selfRotationSubjectProof.challenge)),
);
assert(oldKeyVerifiedRotation, "self-controlled key rotation must be authorized by the old key");
assert(
  finalizedSelfRotation.didDocument.verificationMethod?.[0]?.publicKeyJwk?.x ===
    rotatedSelfIdentity.publicKeyJwk.x,
  "the candidate DID document must publish the rotated resource key",
);
const mismatchedSubmission = createRegistrationSubmissionFromIdentity(agentIdentity, {
  manifestUrl: "https://example.org/skills/sdk-test.json",
  packageHash: "sha256:sdk-test-package",
  metadataHash: "sha256:sdk-test-metadata",
});
mismatchedSubmission.didDocumentHash = "sha256:sdk-test-did-document";
mismatchedSubmission.didDocument.oanMetadata = {
  ...(mismatchedSubmission.didDocument.oanMetadata ?? {
    subjectType: "skill",
    resourceType: "skill",
  }),
  controllerDid: "did:oan:QwErT:11111111111111111111111111111111",
};
let mismatchRejected = false;
try {
  await attachControllerAuthorizationProof(mismatchedSubmission, {
    controllerIdentity: subjectIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  });
} catch (error) {
  mismatchRejected = error instanceof Error && error.message === "controller_identity_mismatch";
}
assert(mismatchRejected, "controller DID mismatch should be rejected before signing");

const missingExternalControllerMetadata = createRegistrationSubmissionFromIdentity(agentIdentity, {
  manifestUrl: "https://example.org/skills/sdk-test.json",
  packageHash: "sha256:sdk-test-package",
  metadataHash: "sha256:sdk-test-metadata",
});
missingExternalControllerMetadata.didDocument.controller = subjectIdentity.did;
delete missingExternalControllerMetadata.didDocument.oanMetadata?.controllerDid;
let missingExternalControllerRejected = false;
try {
  await finalizeRegistrationSubmissionWithProof(missingExternalControllerMetadata, {
    resourceIdentity: agentIdentity,
    controllerIdentity: subjectIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  });
} catch (error) {
  missingExternalControllerRejected = error instanceof Error && error.message === "external_controller_metadata_required";
}
assert(missingExternalControllerRejected, "external controller without controllerDid must be rejected before signing");

const multiControllerSubmission = createRegistrationSubmissionFromIdentity(agentIdentity, {
  manifestUrl: "https://example.org/skills/sdk-test.json",
  packageHash: "sha256:sdk-test-package",
  metadataHash: "sha256:sdk-test-metadata",
});
multiControllerSubmission.didDocument.controller = [subjectIdentity.did, controllerIdentity.did];
multiControllerSubmission.didDocument.oanMetadata!.controllerDid = subjectIdentity.did;
let multiControllerRejected = false;
try {
  await finalizeRegistrationSubmissionWithProof(multiControllerSubmission, {
    resourceIdentity: agentIdentity,
    controllerIdentity: subjectIdentity,
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  });
} catch (error) {
  multiControllerRejected = error instanceof Error && error.message === "invalid_controller_declaration";
}
assert(multiControllerRejected, "multiple controllers must be rejected before signing");

let routingMismatchRejected = false;
try {
  await createAgentIdentity("Mismatched routing", "skill", subjectIdentity.did, {
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    routingCode: "K7mQ9",
  });
} catch (error) {
  routingMismatchRejected = error instanceof Error && error.message === "routing_code_registrar_mismatch";
}
assert(routingMismatchRejected, "explicit routing-code must match registrar DID");

let explicitDidRoutingMismatchRejected = false;
try {
  await createAgentIdentity("Mismatched explicit DID", "skill", subjectIdentity.did, {
    registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    did: "did:oan:K7mQ9:DYpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
  });
} catch (error) {
  explicitDidRoutingMismatchRejected = error instanceof Error && error.message === "routing_code_registrar_mismatch";
}
assert(explicitDidRoutingMismatchRejected, "explicit DID routing-code must match registrar DID");

let resourceIdentityMismatchRejected = false;
try {
  await finalizeRegistrationSubmissionWithProof(
    createRegistrationSubmissionFromIdentity(agentIdentity, {
      manifestUrl: "https://example.org/skills/sdk-test.json",
      packageHash: "sha256:sdk-test-package",
      metadataHash: "sha256:sdk-test-metadata",
    }),
    {
      resourceIdentity: subjectIdentity,
      controllerIdentity: subjectIdentity,
      registrarDid: "did:oan:P9aBc:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz",
    },
  );
} catch (error) {
  resourceIdentityMismatchRejected = error instanceof Error && error.message === "resource_identity_mismatch";
}
assert(resourceIdentityMismatchRejected, "resource signing identity must match resource DID");

let identityStore = createEmptyIdentityStoreSnapshot();
identityStore = upsertIdentityRecord(identityStore, subjectIdentity);
identityStore = upsertIdentityRecord(identityStore, agentIdentity);
const exportedBundle = exportIdentityBundle(identityStore);
const importedBundle = importIdentityBundle(exportedBundle);
assert(importedBundle.subjects.length === 1, "imported bundle subject count mismatch");
assert(importedBundle.agents.length === 1, "imported bundle agent count mismatch");
const importedSingleIdentity = importIdentityMaterials(exportIdentityFile(agentIdentity));
assert(importedSingleIdentity.agents.length === 1, "single identity import agent count mismatch");
await validateIdentitySigningKey(importedSingleIdentity.agents[0]);
assert(
  importedSingleIdentity.agents[0].did === agentIdentity.did,
  "single identity import DID mismatch",
);

console.log("sdk core tests passed");

function testCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(testCanonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entryValue]) => entryValue !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries.map(([key, entryValue]) => `${JSON.stringify(key)}:${testCanonicalJson(entryValue)}`).join(",")}}`;
}

function base58MultibaseToBytes(value: string): Uint8Array {
  if (!value.startsWith("z")) throw new Error("expected multibase proof");
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const digits = [...value.slice(1)].map((char) => alphabet.indexOf(char));
  const bytes: number[] = [];
  for (const digit of digits) {
    let carry = digit;
    for (let index = 0; index < bytes.length; index += 1) {
      carry += bytes[index] * 58;
      bytes[index] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let index = 1; index < value.length && value[index] === "1"; index += 1) bytes.push(0);
  return Uint8Array.from(bytes.reverse());
}

function base64UrlToBytes(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(globalThis.atob(base64), (char) => char.charCodeAt(0));
}
