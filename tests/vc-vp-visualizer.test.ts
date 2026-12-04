// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { builtinCredentialPolicy } from "../packages/sdk-ts/src/credential-policy.js";
import {
  createVcVpViewModel,
  OAN_CREDENTIAL_TYPES,
  renderVcVpHtml,
  renderVcVpSvg,
  svgToPng,
  VC_VP_VISUALIZER_CSS,
  type JsonObject,
  type JsonValue,
  type VcVpViewModel,
  type VisualizationResult,
} from "../packages/vc-vp-visualizer/src/index.js";

const contexts = ["https://www.w3.org/ns/credentials/v2", "https://www.openagenet.xyz/ns/credentials"];
const issuer = "did:oan:issuer";
const subject = "did:oan:subject";

const subjects: Record<(typeof OAN_CREDENTIAL_TYPES)[number], JsonObject> = {
  OANInfrastructureAuthorizationCredential: {
    id: subject, role: "registrar", subjectType: "infrastructure_node", resourceType: "registrar_node",
    didDocumentHash: "sha256:did", endpoint: "https://registrar.example.com", authorizedDomains: ["example.com"],
    authorizedCredentialTypes: ["OANResourceRegistrationCredential"],
    credentialStatusEndpoint: "https://registrar.example.com/status", governancePolicyHash: "sha256:policy",
  },
  OANVCIssuerAuthorizationCredential: {
    id: subject, role: "vc_issuer", subjectType: "infrastructure_node", resourceType: "vc_issuer_node",
    endpoint: "https://issuer.example.com", authorizedDomains: [], didDocumentHash: "sha256:did",
    authorizedCredentialTypes: ["OANQualificationCredential"],
    credentialStatusEndpoint: "https://issuer.example.com/status", governancePolicyHash: "sha256:policy",
  },
  OANResourceRegistrationCredential: {
    id: subject, resourceType: "agent_service", subjectType: "agent_service", registrarDid: issuer,
    didDocumentHash: "0123456789", metadataHash: "sha256:metadata", packageHash: "sha256:package",
    packageVersion: "1.0.1", hashAlgorithm: "sha256", authorizedDomains: ["*"],
    externalIdentifiers: [{ id: "https://example.com/agent" }], lifecycleState: "active",
  },
  OANBusinessFactCredential: { id: subject, subjectType: "organization", factType: "membership", claim: { level: "gold" } },
  OANQualificationCredential: { id: subject, subjectType: "agent_service", qualificationType: "service", qualification: { grade: "A" } },
  OANAuditResultCredential: { id: subject, subjectType: "agent_service", auditType: "security", result: { passed: true }, auditedAt: "2026-11-30T00:00:00Z" },
  OANSelfClaimedCapabilityCredential: { id: subject, capability: "translation", claim: { languages: ["zh-CN", "en"] } },
};

function credential(type: (typeof OAN_CREDENTIAL_TYPES)[number], overrides: JsonObject = {}): JsonObject {
  const policy = builtinCredentialPolicy(type);
  assert.ok(policy);
  const value: JsonObject = {
    "@context": [...contexts],
    id: `urn:uuid:${type}`,
    type: ["VerifiableCredential", type],
    issuer,
    validFrom: "2026-11-30T02:52:03.680866376Z",
    credentialSubject: subjects[type],
    credentialSchema: { id: policy.schema, type: "JsonSchema" },
    proof: {
      "@context": [...contexts], type: "DataIntegrityProof", cryptosuite: "eddsa-jcs-2022",
      created: "2026-11-30T02:52:03.680866376Z", verificationMethod: `${issuer}#key-1`,
      proofPurpose: "assertionMethod", proofValue: "zProofValue",
    },
  };
  if (policy.requireStatus) {
    value.credentialStatus = {
      id: "https://issuer.example.com/status/1", type: "OANCredentialStatus",
      credentialId: value.id!, subjectDid: subject, issuerDid: issuer,
    };
  }
  return { ...value, ...overrides };
}

function presentation(credentials: JsonObject[], signed = true, cryptosuite = "eddsa-jcs-2022"): JsonObject {
  const value: JsonObject = {
    "@context": [...contexts],
    id: "urn:uuid:presentation",
    type: ["VerifiablePresentation", "OanAgentPresentation"],
    holder: subject,
    verifiableCredential: credentials,
    presentationContext: {
      profile: "oan-vp", requestId: "request-1", verifier: issuer, purpose: "protected-resource-invocation",
      sessionId: "session-1", protocol: "http", protocolVersion: "1.1", operation: "POST /invoke",
      requestBindingDigest: `sha256:${"a".repeat(64)}`, createdAt: "2026-11-30T00:00:00Z", expiresAt: "2026-11-30T00:01:00Z",
    },
  };
  if (signed) {
    value.proof = {
      "@context": [...contexts], type: "DataIntegrityProof", cryptosuite, created: "2026-11-30T00:00:00Z",
      verificationMethod: `${subject}#authentication-1`, proofPurpose: "authentication",
      challenge: "challenge-with-entropy", domain: "https://agent.example.com", proofValue: "zProofValue",
    };
  }
  return value;
}

function model(result: VisualizationResult<VcVpViewModel>): VcVpViewModel {
  if (!result.ok) assert.fail(result.error.message);
  return result.value;
}

test("all built-in OAN credential types produce compatible bilingual models", () => {
  for (const type of OAN_CREDENTIAL_TYPES) {
    const zh = model(createVcVpViewModel(credential(type), { locale: "zh-CN", showRawJson: true }));
    const en = model(createVcVpViewModel(credential(type), { locale: "en" }));
    assert.equal(zh.kind, "vc");
    assert.equal(zh.profile, "oan");
    assert.equal(zh.profileCompatible, true);
    assert.equal(en.profileCompatible, true);
    assert.match(zh.title, /凭证/u);
    assert.match(en.title, /credential/iu);
    assert.ok(zh.sections.some((section) => section.fields.some((field) => field.label === "签发者")));
    const subjectSection = zh.sections.find((section) => section.id === "subject");
    assert.ok(subjectSection);
    for (const field of subjectSection.fields) assert.notEqual(field.label, field.key);
    assert.ok(zh.rawJson?.includes("credentialSubject"));
    assert.equal(zh.rawJson?.includes("凭证主体"), false);
  }
});

test("self-claimed capability credential does not invent a missing status", () => {
  const value = model(createVcVpViewModel(credential("OANSelfClaimedCapabilityCredential"), { locale: "zh-CN" }));
  const status = value.sections.find((section) => section.id === "status");
  assert.equal(status, undefined);
  assert.equal(value.selfAsserted, true);
  assert.match(renderVcVpHtml(value), /data-self-asserted="true"/u);
  assert.match(renderVcVpHtml(value), /主体自声明/u);
  assert.match(renderVcVpSvg(value), /主体自声明/u);
});

test("OAN VP maps presentation context, proof, and multiple credentials at their real paths", () => {
  const value = model(createVcVpViewModel(presentation([
    credential("OANResourceRegistrationCredential"),
    credential("OANQualificationCredential"),
  ]), { locale: "zh-CN" }));
  assert.equal(value.kind, "vp");
  assert.equal(value.profileCompatible, true);
  assert.equal(value.credentials?.length, 2);
  const summary = value.sections.find((section) => section.id === "credentialSummary");
  assert.equal(summary?.fields.find((field) => field.key === "credentialCount")?.value, 2);
  assert.deepEqual({ ...(summary?.fields.find((field) => field.key === "credentialTypes")?.value as JsonObject) }, {
    OANResourceRegistrationCredential: 1,
    OANQualificationCredential: 1,
  });
  const context = value.sections.find((section) => section.id === "presentationContext");
  const proof = value.sections.find((section) => section.id === "proof");
  assert.ok(context?.fields.some((field) => field.key === "purpose" && field.path === "/presentationContext/purpose"));
  assert.ok(proof?.fields.some((field) => field.key === "challenge" && field.path === "/proof/challenge"));
  assert.ok(proof?.fields.some((field) => field.label === "验证域"));
});

test("unsigned and SM2 presentations remain displayable", () => {
  const unsigned = model(createVcVpViewModel(presentation([], false), { locale: "en" }));
  assert.equal(unsigned.profileCompatible, true);
  assert.equal(unsigned.warnings.some((warning) => warning.code === "proof_not_provided"), false);
  assert.equal(unsigned.sections.some((section) => section.id === "proof"), false);
  const sm2 = model(createVcVpViewModel(presentation([], true, "oan-sm2-sm3-jcs-2026")));
  assert.equal(sm2.profileCompatible, true);
});

test("ML-DSA-44 credentials and presentations use bilingual suite labels", () => {
  const mlCredential = credential("OANQualificationCredential");
  (mlCredential.proof as JsonObject).cryptosuite = "mldsa44-jcs-2024";
  (mlCredential.proof as JsonObject).verificationMethod = `${issuer}#key-mldsa44`;
  (mlCredential.proof as JsonObject).proofValue = `u${"A".repeat(3227)}`;
  const mlPresentation = presentation([mlCredential], true, "mldsa44-jcs-2024");
  (mlPresentation.proof as JsonObject).verificationMethod = `${subject}#key-mldsa44`;
  (mlPresentation.proof as JsonObject).proofValue = `u${"A".repeat(3227)}`;

  const zh = model(createVcVpViewModel(mlPresentation, { locale: "zh-CN" }));
  const en = model(createVcVpViewModel(mlPresentation, { locale: "en" }));
  assert.equal(zh.profileCompatible, true);
  assert.equal(zh.credentials?.[0]?.model?.profileCompatible, true);
  assert.ok(zh.sections.some((section) => section.fields.some((field) =>
    field.key === "cryptosuite" && field.value === "ML-DSA-44（后量子签名）")));
  assert.ok(en.sections.some((section) => section.fields.some((field) =>
    field.key === "cryptosuite" && field.value === "ML-DSA-44 (post-quantum signature)")));
});

test("a malformed embedded credential does not hide the rest of the VP", () => {
  const value = presentation([credential("OANResourceRegistrationCredential"), { id: "broken" }]);
  const result = model(createVcVpViewModel(value));
  assert.equal(result.credentials?.length, 2);
  assert.ok(result.credentials?.[0]?.model);
  assert.equal(result.credentials?.[1]?.error?.code, "unsupported_credential_representation");
});

test("generic VP accepts a single credential object and preserves non-object context and proof fields", () => {
  const embedded = {
    "@context": "https://www.w3.org/ns/credentials/v2",
    type: "VerifiableCredential",
    issuer: { id: "did:example:issuer", name: "Example issuer" },
    credentialSubject: [{ id: "did:example:one" }, { id: "did:example:two" }],
    proof: [{ type: "DataIntegrityProof" }],
  } satisfies JsonObject;
  const value = model(createVcVpViewModel({
    "@context": "https://www.w3.org/ns/credentials/v2",
    type: "VerifiablePresentation",
    verifiableCredential: embedded,
    presentationContext: ["application-defined"],
    proof: ["application-defined"],
  }, { showRawJson: true }));
  assert.equal(value.profile, "generic");
  assert.equal(value.credentials?.length, 1);
  assert.equal(value.credentials?.[0]?.model?.kind, "vc");
  assert.ok(value.sections.some((section) => section.fields.some((field) => field.key === "presentationContext")));
  assert.ok(value.sections.some((section) => section.fields.some((field) => field.key === "proof")));
  assert.match(value.rawJson ?? "", /application-defined/u);
});

test("unsupported embedded credential representations are isolated and identified", () => {
  const enveloped = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["EnvelopedVerifiableCredential"],
    id: "data:application/vc-ld+jwt,header.payload.signature",
  } satisfies JsonObject;
  const value = model(createVcVpViewModel({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiablePresentation"],
    verifiableCredential: [enveloped, "header.payload.signature", credential("OANBusinessFactCredential")],
  }));
  assert.equal(value.credentials?.length, 3);
  assert.equal(value.credentials?.[0]?.representation, "EnvelopedVerifiableCredential");
  assert.equal(value.credentials?.[1]?.representation, "string");
  assert.equal(value.credentials?.[0]?.error?.code, "unsupported_credential_representation");
  assert.ok(value.credentials?.[2]?.model);
  assert.match(renderVcVpHtml(value), /EnvelopedVerifiableCredential/u);
  assert.match(renderVcVpSvg(value), /This credential representation is not expanded/u);

  const single = model(createVcVpViewModel({
    "@context": "https://www.w3.org/ns/credentials/v2",
    type: "VerifiablePresentation",
    verifiableCredential: "header.payload.signature",
  }));
  assert.equal(single.credentials?.length, 1);
  assert.equal(single.credentials?.[0]?.representation, "string");
});

test("generic VC 2.0 uses fallback display without claiming OAN compatibility", () => {
  const value = model(createVcVpViewModel({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "ExampleCredential"],
    issuer: "did:example:issuer",
    credentialSubject: { id: "did:example:subject", extension: { enabled: true } },
  }));
  assert.equal(value.profile, "generic");
  assert.equal(value.profileCompatible, true);
  assert.ok(value.warnings.some((warning) => warning.code === "generic_template"));
  assert.ok(value.sections.some((section) => section.fields.some((field) => field.key === "extension")));
  assert.match(renderVcVpHtml(value), /No dedicated template is installed/u);
});

test("JSON text input is deterministic and locale changes only built-in display text", () => {
  const input = credential("OANResourceRegistrationCredential");
  const json = JSON.stringify(input);
  const zh = model(createVcVpViewModel(json, { locale: "zh-CN", theme: "print", showRawJson: true }));
  const en = model(createVcVpViewModel(json, { locale: "en", theme: "print", showRawJson: true }));
  assert.equal(zh.rawJson, en.rawJson);
  assert.deepEqual(zh.typeNames, en.typeNames);
  assert.equal(zh.theme, "print");
  assert.equal(en.theme, "print");
  assert.match(renderVcVpHtml(zh), /data-theme="print"/u);
  assert.match(renderVcVpHtml(zh), /签发者/u);
  assert.match(renderVcVpHtml(en), /Issuer/u);
  assert.match(renderVcVpSvg(zh), /did:oan:issuer/u);
  assert.match(renderVcVpSvg(en), /did:oan:issuer/u);

  const first = createVcVpViewModel(json, { locale: "en", theme: "dark", showRawJson: true });
  const second = createVcVpViewModel(json, { locale: "en", theme: "dark", showRawJson: true });
  assert.deepEqual(first, second);
  if (first.ok && second.ok) {
    assert.equal(renderVcVpHtml(first.value), renderVcVpHtml(second.value));
    assert.equal(renderVcVpSvg(first.value), renderVcVpSvg(second.value));
  }
});

test("context remains available for recognition and raw JSON but is omitted from every visual view", () => {
  const input = presentation([
    credential("OANResourceRegistrationCredential"),
  ]);
  const rawValue = model(createVcVpViewModel(input, { locale: "zh-CN", showRawJson: true }));
  const value = model(createVcVpViewModel(input, { locale: "zh-CN" }));
  assert.match(rawValue.rawJson ?? "", /https:\/\/www\.w3\.org\/ns\/credentials\/v2/u);
  const everyModel = [value, ...(value.credentials ?? []).flatMap((item) => item.model ? [item.model] : [])];
  for (const item of everyModel) {
    assert.equal(item.sections.some((section) => section.fields.some((field) => field.key === "@context")), false);
  }
  for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.equal(output.includes("https://www.w3.org/ns/credentials/v2"), false);
    assert.equal(output.includes("https://www.openagenet.xyz/ns/credentials"), false);
    assert.doesNotMatch(output, />上下文:?<\//u);
  }
});

test("zero and duplicate credentials remain visible without applying verification policy", () => {
  const empty = model(createVcVpViewModel(presentation([])));
  assert.deepEqual(empty.credentials, []);

  const repeated = credential("OANQualificationCredential");
  const duplicates = model(createVcVpViewModel(presentation([repeated, repeated])));
  assert.equal(duplicates.credentials?.length, 2);
  assert.ok(duplicates.credentials?.every((item) => item.model?.kind === "vc"));
  const html = renderVcVpHtml(duplicates);
  assert.match(html, /data-index="0"/u);
  assert.match(html, /data-index="1"/u);
});

test("OAN profile drift remains displayable but is never marked compatible", () => {
  const reversedContexts = credential("OANBusinessFactCredential", { "@context": [...contexts].reverse() });
  const reversedTypes = credential("OANBusinessFactCredential", {
    type: ["OANBusinessFactCredential", "VerifiableCredential"],
  });
  const wrongPresentationProfile = presentation([]);
  (wrongPresentationProfile.presentationContext as JsonObject).profile = "another-profile";
  for (const input of [reversedContexts, reversedTypes, wrongPresentationProfile]) {
    const value = model(createVcVpViewModel(input));
    assert.equal(value.profile, "oan");
    assert.equal(value.profileCompatible, false);
    assert.ok(value.warnings.some((warning) => warning.code === "oan_profile_mismatch"));
  }
});

test("incomplete OAN credentials omit absent fields instead of inventing display values", () => {
  const input = credential("OANInfrastructureAuthorizationCredential");
  delete input.issuer;
  delete input.proof;
  const value = model(createVcVpViewModel(input, { locale: "zh-CN" }));
  assert.equal(value.profileCompatible, false);
  const issuerField = value.sections.find((section) => section.id === "overview")?.fields.find((field) => field.key === "issuer");
  const proofField = value.sections.find((section) => section.id === "proof")?.fields.find((field) => field.key === "proof");
  assert.equal(issuerField, undefined);
  assert.equal(proofField, undefined);
  assert.doesNotMatch(renderVcVpHtml(value), /未提供/u);
  assert.doesNotMatch(renderVcVpHtml(value), /验证通过|可信|允许调用/u);
});

test("compact display joins types and omits schema and verification disclaimer", () => {
  const value = model(createVcVpViewModel(credential("OANInfrastructureAuthorizationCredential"), { locale: "zh-CN" }));
  const type = value.sections.find((section) => section.id === "overview")
    ?.fields.find((field) => field.key === "type");
  assert.equal(type?.value, "VerifiableCredential/OANInfrastructureAuthorizationCredential");
  assert.equal(value.sections.some((section) => section.fields.some((field) => field.key === "credentialSchema")), false);
  for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.doesNotMatch(output, /凭证模式|VC\/VP展示副本|未执行密码学验证/u);
  }
});

test("empty values are omitted recursively and scalar arrays use comma-separated text", () => {
  const input = credential("OANResourceRegistrationCredential");
  const subject = input.credentialSubject as JsonObject;
  subject.externalIdentifiers = [];
  subject.authorizedDomains = ["example.com", "api.example.com"];
  subject.emptyExtension = { child: [], nested: { value: "" } };
  subject.validExtension = { empty: [], child: "visible" };
  const value = model(createVcVpViewModel(input, { locale: "zh-CN" }));
  const subjectSection = value.sections.find((section) => section.id === "subject");
  assert.equal(subjectSection?.fields.some((field) => field.key === "externalIdentifiers"), false);
  assert.equal(subjectSection?.fields.some((field) => field.key === "emptyExtension"), false);
  const valid = subjectSection?.fields.find((field) => field.key === "validExtension")?.value as JsonObject;
  assert.deepEqual({ ...valid }, { child: "visible" });
  for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.match(output, /example\.com, api\.example\.com/u);
    assert.doesNotMatch(output, /外部标识|emptyExtension|empty:/u);
  }
  assert.doesNotMatch(renderVcVpHtml(value), /<ol[^>]*>\s*<li><span>example\.com/u);
});

test("resource and subject types merge into one display field when both are present", () => {
  const input = credential("OANResourceRegistrationCredential");
  const subject = input.credentialSubject as JsonObject;
  subject.resourceType = "controller";
  subject.subjectType = "controller";
  const value = model(createVcVpViewModel(input, { locale: "zh-CN" }));
  const fields = value.sections.find((section) => section.id === "subject")?.fields ?? [];
  const merged = fields.find((field) => field.key === "resourceSubjectType");
  assert.equal(merged?.label, "资源/主体类型");
  assert.equal(merged?.value, "controller/controller");
  assert.equal(fields.some((field) => field.key === "resourceType" || field.key === "subjectType"), false);
  for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.match(output, /资源\/主体类型/u);
    assert.match(output, /controller\/controller/u);
    assert.doesNotMatch(output, />资源类型<|>主体类型</u);
  }
});

test("generic object and array field forms render recursively", () => {
  const value = model(createVcVpViewModel({
    "@context": "https://www.w3.org/ns/credentials/v2",
    type: ["VerifiableCredential", "ExampleCredential"],
    issuer: { id: "did:example:issuer", name: "Example" },
    credentialSubject: [{ id: "did:example:one", score: 1 }, { id: "did:example:two", score: 2 }],
    proof: [{ type: "DataIntegrityProof", proofValue: "zExample" }],
  }));
  for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.match(output, /did:example:one/u);
    assert.match(output, /did:example:two/u);
    assert.match(output, /DataIntegrityProof/u);
    assert.doesNotMatch(output, /\[object Object\]/u);
  }
});

test("profile drift is shown as a warning and preserves the original timestamp", () => {
  const value = credential("OANResourceRegistrationCredential", { extraField: "new-value" });
  const result = model(createVcVpViewModel(value, { showRawJson: true }));
  assert.equal(result.profile, "oan");
  assert.equal(result.profileCompatible, false);
  assert.ok(result.warnings.some((warning) => warning.code === "oan_profile_mismatch"));
  assert.match(result.rawJson ?? "", /680866376Z/u);
  assert.ok(result.sections.some((section) => section.id === "other"));
});

test("hidden paths apply to view model, raw JSON, HTML, and SVG without mutating input", () => {
  const input = credential("OANBusinessFactCredential");
  const before = JSON.stringify(input);
  const value = model(createVcVpViewModel(input, {
    locale: "zh-CN", showRawJson: true, hiddenPaths: ["/credentialSubject/claim"],
  }));
  const html = renderVcVpHtml(value);
  const svg = renderVcVpSvg(value);
  assert.equal(JSON.stringify(input), before);
  assert.equal(html.includes("gold"), false);
  assert.equal(svg.includes("gold"), false);
  assert.equal(value.rawJson?.includes("gold"), false);
  assert.match(html, /已隐藏/u);
});

test("hiding a parent path prevents every child field from leaking", () => {
  const value = model(createVcVpViewModel(credential("OANResourceRegistrationCredential"), {
    locale: "en", showRawJson: true, hiddenPaths: ["/credentialSubject"],
  }));
  const html = renderVcVpHtml(value);
  const svg = renderVcVpSvg(value);
  for (const secret of ["agent_service", "sha256:metadata", "https://example.com/agent"]) {
    assert.equal(value.rawJson?.includes(secret), false);
    assert.equal(html.includes(secret), false);
    assert.equal(svg.includes(secret), false);
  }
  assert.match(html, /Hidden/u);
});

test("hiding one embedded credential does not leak its representation or fields", () => {
  const value = model(createVcVpViewModel(presentation([
    credential("OANBusinessFactCredential"),
    credential("OANQualificationCredential"),
  ]), {
    locale: "en",
    showRawJson: true,
    hiddenPaths: ["/verifiableCredential/0"],
  }));
  assert.equal(value.credentials?.[0]?.hidden, true);
  assert.equal(value.credentials?.[0]?.representation, undefined);
  const html = renderVcVpHtml(value);
  const svg = renderVcVpSvg(value);
  for (const secret of ["membership", "gold", "OANBusinessFactCredential"]) {
    assert.equal(value.rawJson?.includes(secret), false);
    assert.equal(html.includes(secret), false);
    assert.equal(svg.includes(secret), false);
  }
  assert.match(html, /Hidden/u);
  assert.ok(value.credentials?.[1]?.model);
  const groups = value.sections.find((section) => section.id === "credentialSummary")
    ?.fields.find((field) => field.key === "credentialTypes")?.value;
  assert.deepEqual({ ...(groups as JsonObject) }, { OANQualificationCredential: 1 });
});

test("hiding the complete credential collection hides summary values", () => {
  const value = model(createVcVpViewModel(presentation([
    credential("OANBusinessFactCredential"),
    credential("OANQualificationCredential"),
  ]), {
    locale: "en",
    showRawJson: true,
    hiddenPaths: ["/verifiableCredential"],
  }));
  const summary = value.sections.find((section) => section.id === "credentialSummary");
  assert.equal(summary?.fields.find((field) => field.key === "credentialCount")?.value, "Hidden");
  assert.equal(summary?.fields.find((field) => field.key === "credentialTypes")?.value, "Hidden");
  for (const output of [value.rawJson ?? "", renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.equal(output.includes("OANBusinessFactCredential"), false);
    assert.equal(output.includes("OANQualificationCredential"), false);
  }
});

test("renderers escape untrusted content and preserve localized labels", () => {
  const input = credential("OANBusinessFactCredential");
  (input.credentialSubject as JsonObject).claim = "<img src=x onerror=alert(1)>\u0000";
  const value = model(createVcVpViewModel(input, { locale: "zh-CN" }));
  const html = renderVcVpHtml(value);
  const svg = renderVcVpSvg(value);
  assert.equal(html.includes("<img src=x"), false);
  assert.match(html, /&lt;img/u);
  assert.equal(svg.includes("<img src=x"), false);
  assert.match(svg, /&lt;img/u);
  assert.match(html, /凭证主体/u);
  assert.match(svg, /签发者/u);
  assert.doesNotMatch(svg, /<script|foreignObject|javascript:/iu);
  assert.equal(html.includes("\u0000"), false);
  assert.equal(svg.includes("\u0000"), false);
});

test("all built-in templates render nested data without lossy string coercion", () => {
  for (const type of OAN_CREDENTIAL_TYPES) {
    const value = model(createVcVpViewModel(credential(type), { locale: "zh-CN" }));
    for (const output of [renderVcVpHtml(value), renderVcVpSvg(value)]) {
      assert.doesNotMatch(output, /\[object Object\]|undefined/u);
      assert.doesNotMatch(output, /VC\/VP展示副本|未执行密码学验证/u);
    }
  }
  assert.match(VC_VP_VISUALIZER_CSS, /\.oan-viz__credential/u);
  assert.match(renderVcVpHtml(model(createVcVpViewModel(credential("OANQualificationCredential")))), /oan-viz__credential|oan-viz__fields/u);
});

test("strict JSON parsing rejects duplicates, historical context, and ambiguous types", () => {
  const duplicate = createVcVpViewModel('{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"type":["VerifiableCredential"]}');
  assert.equal(duplicate.ok, false);
  if (!duplicate.ok) assert.equal(duplicate.error.code, "duplicate_json_key");
  const historical = createVcVpViewModel({ "@context": ["https://www.w3.org/2018/credentials/v1"], type: ["VerifiableCredential"] });
  assert.equal(historical.ok, false);
  if (!historical.ok) assert.equal(historical.error.code, "unsupported_version");
  const mixedHistorical = createVcVpViewModel({
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/2018/credentials/v1"],
    type: ["VerifiableCredential"],
  });
  assert.equal(mixedHistorical.ok, false);
  if (!mixedHistorical.ok) assert.equal(mixedHistorical.error.code, "unsupported_version");
  const ambiguous = createVcVpViewModel({ "@context": contexts, type: ["VerifiableCredential", "VerifiablePresentation"] });
  assert.equal(ambiguous.ok, false);
  if (!ambiguous.ok) assert.equal(ambiguous.error.code, "ambiguous_object_type");
});

test("hard limits and unsafe object shapes are rejected", () => {
  const tooMany = presentation(Array.from({ length: 33 }, () => credential("OANResourceRegistrationCredential")));
  const limited = createVcVpViewModel(tooMany);
  assert.equal(limited.ok, false);
  if (!limited.ok) assert.equal(limited.error.code, "container_too_large");
  const accessor = { "@context": contexts, type: ["VerifiableCredential"] } as Record<string, unknown>;
  Object.defineProperty(accessor, "issuer", { enumerable: true, get: () => issuer });
  const unsafe = createVcVpViewModel(accessor);
  assert.equal(unsafe.ok, false);
  if (!unsafe.ok) assert.equal(unsafe.error.code, "unsafe_json_value");

  const hiddenAccessor = { "@context": contexts, type: ["VerifiableCredential"] } as Record<string, unknown>;
  Object.defineProperty(hiddenAccessor, "hidden", { enumerable: false, get: () => "secret" });
  const hiddenUnsafe = createVcVpViewModel(hiddenAccessor);
  assert.equal(hiddenUnsafe.ok, false);
  if (!hiddenUnsafe.ok) assert.equal(hiddenUnsafe.error.code, "unsafe_json_value");

  const customArray = ["https://www.w3.org/ns/credentials/v2"] as string[] & { extra?: string };
  customArray.extra = "not-json-array-data";
  const arrayUnsafe = createVcVpViewModel({ "@context": customArray, type: ["VerifiableCredential"] });
  assert.equal(arrayUnsafe.ok, false);
  if (!arrayUnsafe.ok) assert.equal(arrayUnsafe.error.code, "unsafe_json_value");

  const cyclic = { "@context": contexts, type: ["VerifiableCredential"] } as Record<string, unknown>;
  cyclic.self = cyclic;
  const cyclicUnsafe = createVcVpViewModel(cyclic);
  assert.equal(cyclicUnsafe.ok, false);
  if (!cyclicUnsafe.ok) assert.equal(cyclicUnsafe.error.code, "unsafe_json_value");

  const specialPrototype = Object.create({ inherited: true }) as Record<string, unknown>;
  specialPrototype["@context"] = contexts;
  specialPrototype.type = ["VerifiableCredential"];
  const prototypeUnsafe = createVcVpViewModel(specialPrototype);
  assert.equal(prototypeUnsafe.ok, false);
  if (!prototypeUnsafe.ok) assert.equal(prototypeUnsafe.error.code, "unsafe_json_value");

  const dangerousKey = createVcVpViewModel('{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"constructor":"unsafe"}');
  assert.equal(dangerousKey.ok, false);
  if (!dangerousKey.ok) assert.equal(dangerousKey.error.code, "unsafe_json_value");
});

test("escaped JSON Pointer paths hide only the selected field", () => {
  const input = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "ExampleCredential"],
    credentialSubject: { "a/b~c": "secret", visible: "public" },
  } satisfies JsonObject;
  const value = model(createVcVpViewModel(input, {
    locale: "en",
    showRawJson: true,
    hiddenPaths: ["/credentialSubject/a~1b~0c"],
  }));
  for (const output of [value.rawJson ?? "", renderVcVpHtml(value), renderVcVpSvg(value)]) {
    assert.equal(output.includes("secret"), false);
    assert.match(output, /public/u);
  }
});

test("resource limits accept exact boundaries and reject the next value", () => {
  const genericVc = (claim: JsonValue): JsonObject => ({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential"],
    issuer,
    credentialSubject: claim,
  });

  assert.equal(createVcVpViewModel(presentation(Array.from({ length: 32 }, () => credential("OANSelfClaimedCapabilityCredential")))).ok, true);
  const overCredentials = createVcVpViewModel(presentation(Array.from({ length: 33 }, () => credential("OANSelfClaimedCapabilityCredential"))));
  assert.equal(overCredentials.ok, false);
  if (!overCredentials.ok) assert.equal(overCredentials.error.code, "container_too_large");

  assert.equal(createVcVpViewModel(genericVc("x".repeat(8_192))).ok, true);
  const overString = createVcVpViewModel(genericVc("x".repeat(8_193)));
  assert.equal(overString.ok, false);
  if (!overString.ok) assert.equal(overString.error.code, "string_too_large");

  assert.equal(createVcVpViewModel(genericVc(Array.from({ length: 256 }, (_, index) => index))).ok, true);
  const overContainer = createVcVpViewModel(genericVc(Array.from({ length: 257 }, (_, index) => index)));
  assert.equal(overContainer.ok, false);
  if (!overContainer.ok) assert.equal(overContainer.error.code, "container_too_large");

  assert.equal(createVcVpViewModel(genericVc({ one: { two: { three: "value" } } }), { limits: { maxDepth: 4 } }).ok, true);
  const overDepth = createVcVpViewModel(genericVc({ one: { two: { three: { four: "value" } } } }), { limits: { maxDepth: 4 } });
  assert.equal(overDepth.ok, false);
  if (!overDepth.ok) assert.equal(overDepth.error.code, "json_too_deep");

  const serialized = JSON.stringify(genericVc({ id: subject }));
  const bytes = new TextEncoder().encode(serialized).length;
  assert.equal(createVcVpViewModel(serialized, { limits: { maxBytes: bytes } }).ok, true);
  const overBytes = createVcVpViewModel(serialized, { limits: { maxBytes: bytes - 1 } });
  assert.equal(overBytes.ok, false);
  if (!overBytes.ok) assert.equal(overBytes.error.code, "input_too_large");
});

test("stricter caller limits and invalid hidden paths fail deterministically", () => {
  const limited = createVcVpViewModel(presentation([
    credential("OANBusinessFactCredential"),
    credential("OANQualificationCredential"),
  ]), { limits: { maxCredentials: 1 } });
  assert.equal(limited.ok, false);
  if (!limited.ok) assert.equal(limited.error.path, "/verifiableCredential");
  const hidden = createVcVpViewModel(credential("OANBusinessFactCredential"), { hiddenPaths: ["credentialSubject/claim"] });
  assert.equal(hidden.ok, false);
  if (!hidden.ok) assert.equal(hidden.error.code, "invalid_hidden_path");
});

test("unsupported locale falls back to English and PNG export fails cleanly outside a browser", async () => {
  const value = model(createVcVpViewModel(credential("OANQualificationCredential"), { locale: "fr" }));
  assert.equal(value.locale, "en");
  assert.ok(value.sections.some((section) => section.fields.some((field) => field.label === "Issuer")));
  await assert.rejects(svgToPng(renderVcVpSvg(value)), /png_export_unavailable/u);
});

test("shared Rust and TypeScript fixtures remain visualizable without reshaping", async () => {
  const vcFixture = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json", import.meta.url,
  ), "utf8")) as { securedCredential: JsonObject };
  const vpFixture = JSON.parse(await readFile(new URL(
    "../../oan-protocol-common/test-fixtures/vp/oan-vp-cross-language.json", import.meta.url,
  ), "utf8")) as { signedPresentation: JsonObject; unsignedPresentation: JsonObject };
  const vc = model(createVcVpViewModel(vcFixture.securedCredential));
  const signed = model(createVcVpViewModel(vpFixture.signedPresentation));
  const unsigned = model(createVcVpViewModel(vpFixture.unsignedPresentation));
  assert.equal(vc.kind, "vc");
  assert.equal(signed.kind, "vp");
  assert.equal(signed.profileCompatible, true);
  assert.equal(unsigned.profileCompatible, true);
  assert.equal(unsigned.warnings.some((warning) => warning.code === "proof_not_provided"), false);
  assert.equal(unsigned.sections.some((section) => section.id === "proof"), false);
});

test("third-party admission kit credentials exercise strict and drifted OAN templates", async () => {
  const issuerFixture = JSON.parse(await readFile(new URL(
    "../../oan-third-party-node-admission-test-kit/fixtures/v1-alpha/vc-issuer/valid-governance-bound.json",
    import.meta.url,
  ), "utf8")) as { authorizationCredential: JsonObject };
  const resourceFixture = JSON.parse(await readFile(new URL(
    "../../oan-third-party-node-admission-test-kit/fixtures/v1-alpha/resources/registrar-resource.valid.json",
    import.meta.url,
  ), "utf8")) as { credential: JsonObject };

  const authorization = model(createVcVpViewModel(issuerFixture.authorizationCredential, { locale: "zh-CN" }));
  assert.equal(authorization.profile, "oan");
  assert.equal(authorization.profileCompatible, true);
  assert.match(renderVcVpHtml(authorization), /VC颁发者授权凭证/u);
  assert.match(renderVcVpSvg(authorization), /治理策略摘要/u);

  const registration = model(createVcVpViewModel(resourceFixture.credential, { locale: "zh-CN" }));
  assert.equal(registration.profile, "oan");
  assert.equal(registration.profileCompatible, false);
  assert.ok(registration.warnings.some((warning) => warning.code === "oan_profile_mismatch"));
  assert.ok(registration.sections.find((section) => section.id === "subject")
    ?.fields.some((field) => field.key === "resourceDid"));
  assert.match(renderVcVpHtml(registration), /resourceDid/u);
});
