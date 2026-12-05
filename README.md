<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN SDK TypeScript

[English](README.md) | [简体中文](README.zh-CN.md)

TypeScript SDK for OpenAgenet (OAN), an open infrastructure project for the
Internet of Agents (IoA). The SDK gives applications, skills, and developer
tools a typed way to work with DID-based OAN resource registration, semantic
discovery, lifecycle checks, and verification before invocation.

The SDK is the primary application-facing protocol layer for JavaScript and
TypeScript. It translates OAN wire contracts into typed clients and composable
helpers, so browser applications, backend services, CLIs, Skills, and test
harnesses do not need to reproduce canonicalization, DID continuity, resource
package binding, VC/VP, governance, or lifecycle rules.

It combines stateless protocol functions with optional local identity storage
and HTTP clients. Applications can use only the pieces they need: create a
resource draft, sign with an injected key provider, register through a chosen
Registrar, discover through a chosen Discovery node, verify returned evidence,
render a credential, or hand stateful identity work to Identity Runtime.

The package is designed for both the official OAN network and independently
operated compatible deployments. Endpoint selection is explicit, private keys
stay under caller control, and protocol results retain the evidence needed for
the application to make its own product and business decisions.

The active SDK surface is resource-oriented and uses `did:oan` identifiers.
Client code should discover and verify Resource packages for Agent Service,
Skill, MCP Server, and Tool/API resources through the current resource routes.

Published package:

```powershell
npm install @openagenet/oan-sdk-ts
```

## Current Capabilities

- typed clients for Registrar, Root, CDN, Discovery, and Trust Indexer
- `did:oan` creation, continuity, and DID Document validation
- resource drafts and signed registration material for all four OAN resource types
- controller authorization and local identity-store helpers
- W3C VC issuance, status, revocation, reissuance, and verification helpers
- W3C VP request, creation, verification, policy, and delegation helpers
- Ed25519, SM2, and ML-DSA-44 Data Integrity support
- infrastructure authorization and VP-based node-admission protocol helpers
- governance and historical trust-state clients
- stateless English and Simplified Chinese VC/VP visualization to HTML, SVG,
  and PNG

The registration toolchain covers the full client-side preparation path. It
creates or loads an identity, generates a resource-appropriate DID Document,
normalizes metadata, computes package and proof digests, binds an optional
controller authorization, and produces the signed submission expected by the
Registrar. Draft helpers remain reviewable, while finalization helpers enforce
the current wire contract before a network write.

The discovery toolchain supports exact DID resolution, structured and semantic
queries, explanations, status reads, version inspection, and lifecycle polling.
Verification helpers check DID/resource/package bindings and expose concise
trust summaries without turning a semantic score or HTTP success into a trust
decision.

The identity toolchain implements current W3C VC/VP structures and OAN Data
Integrity profiles. It can issue and verify credentials, construct and evaluate
Presentation Requests, select complete credentials, create and verify holder
proofs, apply AND/`oneOf` requirements, validate delegation metadata, and bind
presentations to audience, purpose, operation, session, and request digest.

Governance and lifecycle helpers cover infrastructure grants, node-admission
proofs, current and historical trust reads, registration credential status,
revocation publication, reissuance, and bounded polling. The same contracts are
used by the Rust protocol workspace, enabling cross-language fixtures to detect
canonicalization and signature incompatibilities before deployment.

The visualization package accepts raw VC or VP JSON and produces a normalized
view model plus HTML, SVG, or PNG. It recognizes OAN credential types, supports
English and Simplified Chinese field labels, omits unavailable fields, and does
not fetch, mutate, sign, or verify the supplied object.

## Packages

- `packages/protocol-types`: shared TypeScript protocol types for `did:oan`
  DID Documents, Resource packages, Root proofs, and Discovery responses.
- `packages/client-ts`: HTTP client for Registrar, Root, CDN, and Discovery
  resource workflows, including registration, discovery, package lookup, and
  lifecycle observation helpers.
- `packages/sdk-ts`: SDK core helpers for DID shape checks, resource package
  binding checks, exact-version checks, lifecycle checks, and artifact reference
  extraction, plus OAN Presentation Request and complete-VC
  presentation helpers.
- `packages/governance-ts`: governance-facing SDK helpers built around current
  Trust Indexer reads and credential-revocation protocol operations.
- `packages/vc-vp-visualizer`: stateless browser-oriented VC/VP view-model,
  HTML, SVG, and PNG helpers with English and Simplified Chinese labels.

Discovery returns verified resource metadata and artifact references. It is not
treated as a download proxy for external Skill files or other artifacts.

## Typical Use Cases

Use this SDK when you need a typed client layer for OAN rather than raw HTTP
calls. Common scenarios include:

- a backend service that registers an Agent Service, Skill, MCP Server, or
  Tool/API resource through the official gateway
- a CLI or internal tool that checks whether a resource is already visible in
  Discovery before an operator publishes it downstream
- a browser or portal feature that needs to query resource summaries, status,
  or trust evidence from the same origin as the official website
- a governance or operations tool that inspects Root, Registrar, Discovery, or
  Trust Indexer read surfaces without reimplementing request shapes

The usual flow is:

1. create an `OanClient`
2. point it at the official gateway or a custom topology
3. call the resource or status method you need
4. inspect the returned DID Document, resource package, or trust summary

For example, a community app can build a resource draft with the SDK, complete
the signing and hash material required by the selected registration workflow,
then submit that prepared submission and verify discovery visibility. The
following is intentionally a draft-oriented example; a hand-written partial
DID Document is not a valid registration submission:

```ts
import { createSkillDraft } from "@openagenet/oan-sdk-ts";
import { OanClient } from "@openagenet/oan-sdk-ts/client";

const client = new OanClient(); // uses DEFAULT_OAN_OFFICIAL_ENDPOINTS
const didDocument = createSkillDraft({
  resourceDid: "did:oan:<new-resource-routing-code>",
  name: "Example Skill",
  description: "A reviewed skill description.",
  version: "1.0.0",
  serviceEndpoint: "https://example.invalid/skill",
  protocol: "skill",
});

// The complete signed submission should normally be produced by the identity
// and registration-material helpers (or oan-community-skill), not assembled by
// copying this example. It must contain the final hashes and proofs.
// Pass this draft to an identity/signing workflow (for example
// oan-community-skill), which creates the complete submission.
console.log(didDocument);

// const registration = await client.registerResource(completeSignedSubmission);

const discovery = await client.discoverResources({
  query: "I need a tool that can search code repositories and summarize the project structure.",
});
const explanation = await client.explainDiscoveryQuery({
  query: "I need a tool that can search code repositories and summarize the project structure.",
});
```

## Official endpoints and website gateway

`OanClient` uses the official API topology by default:

- API base URL: `https://api.openagenet.xyz`
- Registrar: `https://registrar.openagenet.xyz`
- Discovery: `https://discovery.openagenet.xyz`
- Root: `https://root.openagenet.xyz`
- CDN: `https://cdn.openagenet.xyz`
- Trust Indexer: `https://trust.openagenet.xyz`

The website at `https://www.openagenet.xyz` is a browser-facing gateway and
may proxy the same route family. It is the default entry point for the
community Skill, while SDK applications should normally use the API defaults
above or explicitly configure a compatible custom topology.

The public gateway exposes the route shape used by the website and community
skill:

- `POST /resources/register`
- `POST /discovery/resources/query`
- `GET /registrar/status`
- `GET /discovery/status`
- `GET /root/status`
- `GET /cdn/status`
- `GET /trust/v1/status`

For a deployment that exposes the public website gateway as its API base, pass
it explicitly:

```ts
import { OanClient } from "@openagenet/oan-sdk-ts/client";

const client = new OanClient({ baseUrl: "https://www.openagenet.xyz" });
```

Third-party operators can expose the same route shape behind their own base URL.
Advanced users and operators can still override individual Registrar,
Discovery, Root, CDN, or Trust Indexer endpoints when testing a custom topology.

## Import paths and identity material

The package exposes these stable entry points:

- `@openagenet/oan-sdk-ts` — SDK core, draft, identity, signing and verification helpers
- `@openagenet/oan-sdk-ts/client` — HTTP client and official endpoint constants
- `@openagenet/oan-sdk-ts/governance` — governance and trust-indexer helpers
- `@openagenet/oan-sdk-ts/protocol-types` — shared protocol types
- `@openagenet/oan-sdk-ts/identity-store-node` — Node.js identity-store persistence helpers
- `@openagenet/oan-sdk-ts/vc-vp-visualizer` — stateless VC/VP visualization helpers

The VP helpers expose typed Presentation Request creation, complete-credential
VP construction, signer-driven Ed25519 holder proofs, deterministic binding
checks, explicit AND/`oneOf` credential-requirement evaluation, policy metadata
and delegation-chain validation. Production callers create signed output with
`createVerifiablePresentation({ signer, ... })`; the exported
`createUnsignedPresentationPayload()` helper exists for deterministic internal
construction and tests, and its output is rejected by the production parser.
Presentation Request signing is performed through the purpose-constrained
Runtime/session boundary rather than an unrestricted SDK signing callback. The legacy
`MinimalVerifiablePresentation` remains available only as a low-level parsing
compatibility type and is not accepted as a production-verified VP. Private
keys are supplied through the existing trusted signer interface; the SDK does
not become a credential wallet. Existing credential bytes are preserved and
passed through an explicit representation adapter when reissuance or enveloping
is required; fields are never silently rewritten. The current OAN VP profile
presents complete credentials and does not implement selective disclosure.

The SDK supports `eddsa-jcs-2022`, `oan-sm2-sm3-jcs-2026`, and
`mldsa44-jcs-2024`. Cryptosuite selection is explicit: adding ML-DSA-44 does not
change existing Ed25519 or SM2 identities and credentials.

Identity creation and registration-material helpers generate the DID Document,
OAN Identity record and signed registration material locally. Private keys stay
in the local identity store and are used for local signing; only the public DID
Document, proofs and registration data required by the protocol are submitted.
For an existing controller, use its stored identity record to create the
controller authorization proof rather than rewriting its registered DID
Document. A resource still owns its own signing key even when an external
controller is declared.

## VC/VP visualization

The visualizer accepts one VC or VP as a JSON object or JSON text. It formats
the supplied data without fetching, storing, signing, or verifying it. OAN
credentials and presentations use profile-aware layouts; other recognizable
VC/VP 2.0 objects fall back to the generic layout.

```ts
import {
  createVcVpViewModel,
  renderVcVpHtml,
  renderVcVpSvg,
  svgToPng,
} from "@openagenet/oan-sdk-ts/vc-vp-visualizer";

const result = createVcVpViewModel(rawCredential, {
  locale: "zh-CN",
  showRawJson: true,
});

if (result.ok) {
  const html = renderVcVpHtml(result.value);
  const svg = renderVcVpSvg(result.value);
  const png = await svgToPng(svg);
  console.log(html, png.size);
}
```

The renderer translates built-in labels only. Original JSON property names,
DIDs, contexts, types, schema identifiers, cryptosuites, digests, and proof
values remain unchanged.

## Development and CI

GitHub Actions runs the following checks on Node.js 22 and 24 for branch pushes
and pull requests. They also run from a standalone checkout without sibling
repositories or live OAN services:

```sh
npm ci
npm run typecheck
npm run test:ci
npm run build
```

`test:ci` runs the protocol architecture check, the client workflow tests, and
the self-contained tests listed in `package.json` (signing, identity-evidence,
registration-material, DID continuity, and presentation model and format
tests). A new test that needs no sibling repository belongs in that list.

`npm test` runs both `test:ci` and `test:integration`. The latter retains the SDK
core, Node identity-store, standard Data Integrity, credential, presentation,
visualizer, and shared Rust fixture checks. These require external fixtures that
are not included in this checkout:

- `../oan-protocol-common/`, for its `schemas/` and `test-fixtures/` (DID,
  signature, identity-runtime, credential, revocation, presentation, and
  infrastructure-admission fixtures).
- `../oan-design-docs/genesis/nodes/genesis-registrar-1/`, containing `node.json`
  and `identity.json` (or set `OAN_GENESIS_REGISTRAR_DIR` to that directory).

Once those fixtures are available, run `npm test` for the full suite. Missing
fixtures remain errors; a passing CI run covers only the self-contained suite,
typechecking, and the package build.

## License

This SDK repository is licensed under `Apache-2.0` to keep developer adoption
and ecosystem integration low-friction. Brand and official OpenAgenet (OAN)
identity rights are reserved separately.

## Resource Draft Helpers

`packages/sdk-ts` exposes convenience helpers for the four current OAN resource forms:

- `createAgentServiceDraft`
- `createSkillDraft`
- `createMcpServerDraft`
- `createToolApiDraft`

These helpers generate DID Document drafts with `oanMetadata`, resource descriptions, service endpoints where appropriate, protocol bindings, package metadata, and artifact references. They enforce DID subject-code and `resourceType` consistency before returning a draft.

The helpers create drafts; they do not by themselves register a resource. A
caller must finalize hashes, proofs and controller authorization (when needed),
then call `OanClient.registerResource()` with the complete submission. For a
turnkey community workflow, use `oan-community-skill`, which wraps these SDK
operations and persists receipts and identity materials.

## Layering With Skills

`oan-sdk-ts` should remain the reusable TypeScript foundation.

It owns:

- protocol types
- endpoint clients
- verification helpers
- lifecycle observation helpers
- governance-facing read/write SDK surfaces

It now also covers current live operational inspection helpers, including:

- Registrar capability-tag suggestion
- Registrar Root-authorization inspection
- Discovery query explanation
- Discovery authorized-domain inspection
- Root resource-version inspection

It now additionally provides browser- and portal-friendly helper surfaces for:

- DID Document draft validation reports
- normalized discovery query construction
- concise trust summary derivation for packages and discovery results
- lifecycle polling until discovery visibility

This makes `oan-sdk-ts` suitable not only for developer tools and
`oan-community-skill`, but also as the preferred protocol-facing client layer
for browser products such as `oan-homepage`.

`oan-community-skill` is expected to build community-facing AI workflows on top
of this SDK layer rather than duplicating raw HTTP, type, or
trust-verification logic. Official deployment, benchmark, and governance
automation are maintained separately by official operators.
