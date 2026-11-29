// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type {
  ControllerAuthorizationProofBundle,
  DataIntegrityProof,
  DidControlChallenge,
  DidDocument,
  ExternalIdentifier,
  ResourceRegistrationSubmission,
  ResourceType,
  SubjectControlProofBundle,
} from "../../protocol-types/src/index.js";
import { encode as base58Encode } from "base58-universal";
import { decode as base64urlDecode } from "base64url-universal";
import { createResourceDidDocumentDraft } from "./index.js";
import { hashDidDocumentWithProof, hashRegistrationPackageBinding } from "./index.js";
import { signDidOanDataIntegrity } from "../../protocol-types/src/index.js";
import type { OanSigner } from "./signer.js";

export type OanIdentityKind = "subject" | "agent" | "node";

export interface DidOanIdentity {
  label: string;
  resourceType: ResourceType;
  routingCode?: string;
  ownerSubjectDid?: string;
  capabilityTags?: string[];
  authorizedDomains?: string[];
  description?: string;
  origin?: "generated" | "legacy-genesis-import";
  metadata?: Record<string, unknown>;
}

export interface OanIdentityRecord {
  id: string;
  kind: OanIdentityKind;
  createdAt: string;
  did: string;
  verificationMethodId: string;
  didDocument: DidDocument;
  privateKeyJwk: Record<string, unknown>;
  publicKeyJwk: Record<string, unknown>;
  profile: DidOanIdentity;
}

export interface OanIdentityStoreSnapshot {
  version: 1;
  updatedAt: string;
  defaultSubjectId?: string;
  defaultAgentId?: string;
  subjects: OanIdentityRecord[];
  agents: OanIdentityRecord[];
  nodes: OanIdentityRecord[];
}

export interface CreateIdentityOptions {
  label: string;
  resourceType: ResourceType;
  kind: OanIdentityKind;
  routingCode?: string;
  registrarDid?: string;
  did?: string;
  ownerSubjectDid?: string;
  capabilityTags?: string[];
  authorizedDomains?: string[];
  description?: string;
  serviceEndpoint?: string;
  serviceType?: string;
  protocol?: string;
  manifestUrl?: string;
  schemaUrl?: string;
  externalIdentifiers?: ExternalIdentifier[];
  verificationMethodType?: string;
  origin?: "generated" | "legacy-genesis-import";
  metadata?: Record<string, unknown>;
}

export interface RegistrationMaterialOptions {
  packageVersion?: string;
  metadataHash?: string;
  packageHash?: string;
  hashAlgorithm?: string;
  endpoint?: string;
  manifestUrl?: string;
  schemaUrl?: string;
  serviceType?: string;
  protocol?: string;
  capabilityTags?: string[];
  authorizedDomains?: string[];
  externalIdentifiers?: ExternalIdentifier[];
  description?: string;
  packageInfo?: Record<string, unknown>;
}

/** Ignore JWK transport hints when comparing public key material. */
export function normalizeIdentityJwk(value: Record<string, unknown>): Record<string, unknown> {
  const next = { ...value };
  delete next.alg;
  delete next.key_ops;
  delete next.ext;
  return next;
}

export function validateOanIdentityRecord(record: OanIdentityRecord): void {
  if (record.did !== record.didDocument.id) throw new Error("identity_did_document_mismatch");
  if (!record.verificationMethodId) throw new Error("identity_verification_method_missing");
  const method = record.didDocument.verificationMethod?.find(
    (item) => item.id === record.verificationMethodId,
  );
  const controllerDids =
    typeof record.didDocument.controller === "string"
      ? [record.didDocument.controller]
      : Array.isArray(record.didDocument.controller)
        ? record.didDocument.controller
        : [];
  if (
    !method ||
    controllerDids.length === 0 ||
    (method.controller !== record.did && !controllerDids.includes(method.controller))
  ) {
    throw new Error("identity_verification_method_mismatch");
  }
  if (!record.didDocument.authentication?.includes(record.verificationMethodId)) {
    throw new Error("identity_authentication_method_missing");
  }
  if (!record.didDocument.assertionMethod?.includes(record.verificationMethodId)) {
    throw new Error("identity_assertion_method_missing");
  }
  if (canonicalJson(normalizeIdentityJwk(method.publicKeyJwk ?? {})) !== canonicalJson(normalizeIdentityJwk(record.publicKeyJwk))) {
    throw new Error("identity_public_key_mismatch");
  }
  if (record.didDocument.oanMetadata?.subjectType === "controller"
    && record.didDocument.oanMetadata.resourceType !== "controller") {
    throw new Error("identity_controller_profile_mismatch");
  }
  if (
    record.didDocument.oanMetadata?.subjectType === "controller" &&
    !(
      record.didDocument.controller === record.did ||
      (Array.isArray(record.didDocument.controller) &&
        record.didDocument.controller.length === 1 &&
        record.didDocument.controller[0] === record.did)
    )
  ) {
    throw new Error("identity_controller_not_self_owned");
  }
}

export interface ControllerAuthorizationProofOptions {
  controllerIdentity: OanIdentityRecord;
  registrarDid: string;
  ttlMs?: number;
  now?: Date;
}

export interface RegistrationProofOptions extends ControllerAuthorizationProofOptions {
  resourceIdentity: OanIdentityRecord;
}

export interface CurrentRegistrationState {
  didDocument: DidDocument;
  packageVersion: string;
}

export interface RegistrationUpdateProofOptions {
  currentState: CurrentRegistrationState;
  currentAuthorityIdentity: OanIdentityRecord;
  nextResourceIdentity: OanIdentityRecord;
  registrarDid: string;
  ttlMs?: number;
  now?: Date;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export async function createOanIdentityRecord(
  options: CreateIdentityOptions,
): Promise<OanIdentityRecord> {
  const registrarRoutingCode = options.registrarDid
    ? routingCodeFromDid(options.registrarDid)
    : undefined;
  if (options.routingCode && options.registrarDid) {
    if (normalizeRoutingCode(options.routingCode) !== registrarRoutingCode) {
      throw new Error("routing_code_registrar_mismatch");
    }
  }
  const routingCode = normalizeRoutingCode(
    options.routingCode ?? registrarRoutingCode ?? "K7mQ9",
  );
  const did = options.did ?? createDidOan(options.resourceType, routingCode);
  if (registrarRoutingCode && parseRoutingCodeFromDid(did) !== registrarRoutingCode) {
    throw new Error("routing_code_registrar_mismatch");
  }
  const keyPair = await generateEd25519JwkPair();
  const verificationMethodId = `${did}#key-1`;
  const multikeyMethodId = `${did}#key-multikey`;
  const publicKey = base64urlDecode(String(keyPair.publicKeyJwk.x));
  const multicodecKey = new Uint8Array(publicKey.byteLength + 2);
  multicodecKey.set([0xed, 0x01]);
  multicodecKey.set(publicKey, 2);
  const publicKeyMultibase = `z${base58Encode(multicodecKey)}`;
  const didDocument = createResourceDidDocumentDraft({
    resourceDid: did,
    resourceType: options.resourceType,
    name: options.label,
    description: options.description,
    capabilityTags: options.capabilityTags,
    authorizedDomains: options.authorizedDomains,
    serviceEndpoint: options.serviceEndpoint,
    serviceType: options.serviceType,
    protocol: options.protocol,
    manifestUrl: options.manifestUrl,
    schemaUrl: options.schemaUrl,
    externalIdentifiers: options.externalIdentifiers,
    controllerDid: options.ownerSubjectDid,
    publisherDid: options.ownerSubjectDid,
    verificationMethodType: options.verificationMethodType,
    publicKeyMultibase: undefined,
  });
  if (Array.isArray(didDocument.verificationMethod) && didDocument.verificationMethod[0]) {
    didDocument.verificationMethod[0] = {
      ...didDocument.verificationMethod[0],
      controller: did,
      publicKeyJwk: keyPair.publicKeyJwk,
      publicKeyMultibase: undefined,
    };
    didDocument.verificationMethod.push({
      id: multikeyMethodId,
      type: "Multikey",
      controller: did,
      publicKeyMultibase,
    });
    didDocument.authentication = [...new Set([...(didDocument.authentication ?? []), multikeyMethodId])];
    didDocument.assertionMethod = [...new Set([...(didDocument.assertionMethod ?? []), multikeyMethodId])];
  }
  const createdAt = new Date().toISOString();
  const record = {
    id: buildIdentityRecordId(options.kind, options.resourceType),
    kind: options.kind,
    createdAt,
    did,
    verificationMethodId,
    didDocument,
    privateKeyJwk: keyPair.privateKeyJwk,
    publicKeyJwk: keyPair.publicKeyJwk,
    profile: {
      label: options.label,
      resourceType: options.resourceType,
      routingCode,
      ownerSubjectDid: options.ownerSubjectDid,
      capabilityTags: options.capabilityTags,
      authorizedDomains: options.authorizedDomains,
      description: options.description,
      origin: options.origin ?? "generated",
      metadata: options.metadata,
    },
  };
  validateOanIdentityRecord(record);
  return record;
}

export async function createDefaultSubjectIdentity(
  label = "Default OAN Subject",
): Promise<OanIdentityRecord> {
  return createOanIdentityRecord({
    label,
    resourceType: "developer",
    kind: "subject",
  });
}

export async function createAgentIdentity(
  label: string,
  resourceType: Extract<ResourceType, "agent_service" | "skill" | "mcp_server" | "tool_api">,
  ownerSubjectDid?: string,
  options: Partial<CreateIdentityOptions> = {},
): Promise<OanIdentityRecord> {
  return createOanIdentityRecord({
    label,
    resourceType,
    kind: "agent",
    ownerSubjectDid,
    ...options,
  });
}

export async function createControllerIdentity(
  label: string,
  options: Partial<CreateIdentityOptions> = {},
): Promise<OanIdentityRecord> {
  return createOanIdentityRecord({
    label,
    resourceType: "controller",
    kind: "subject",
    ...options,
  });
}

export function createEmptyIdentityStoreSnapshot(): OanIdentityStoreSnapshot {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    subjects: [],
    agents: [],
    nodes: [],
  };
}

export function cloneIdentityStoreSnapshot(snapshot: OanIdentityStoreSnapshot): OanIdentityStoreSnapshot {
  return JSON.parse(JSON.stringify(snapshot)) as OanIdentityStoreSnapshot;
}

export function upsertIdentityRecord(
  snapshot: OanIdentityStoreSnapshot,
  record: OanIdentityRecord,
): OanIdentityStoreSnapshot {
  const next = cloneIdentityStoreSnapshot(snapshot);
  const bucket = bucketForKind(next, record.kind);
  const existingIndex = bucket.findIndex((item) => item.id === record.id || item.did === record.did);
  if (existingIndex >= 0) {
    bucket[existingIndex] = record;
  } else {
    bucket.push(record);
  }
  if (record.kind === "subject" && !next.defaultSubjectId) next.defaultSubjectId = record.id;
  if (record.kind === "agent" && !next.defaultAgentId) next.defaultAgentId = record.id;
  next.updatedAt = new Date().toISOString();
  return next;
}

export function exportIdentityBundle(snapshot: OanIdentityStoreSnapshot): string {
  return JSON.stringify(snapshot, null, 2);
}

export function importIdentityBundle(serialized: string): OanIdentityStoreSnapshot {
  const parsed = JSON.parse(serialized) as OanIdentityStoreSnapshot;
  if (parsed.version !== 1) {
    throw new Error("unsupported_identity_bundle_version");
  }
  return parsed;
}

export function createRegistrationSubmissionFromIdentity(
  record: OanIdentityRecord,
  options: RegistrationMaterialOptions = {},
): ResourceRegistrationSubmission {
  const endpoint = options.endpoint ?? options.manifestUrl ?? options.schemaUrl;
  const description =
    options.description ??
    (record.didDocument.oanMetadata?.resourceDescription?.description as string | undefined) ??
    record.profile.description;
  const capabilityTags =
    options.capabilityTags ??
    record.profile.capabilityTags ??
    (record.didDocument.oanMetadata?.capabilityTags as string[] | undefined);
  const authorizedDomains =
    options.authorizedDomains ??
    record.profile.authorizedDomains ??
    (record.didDocument.oanMetadata?.authorizedDomains as string[] | undefined);
  const externalIdentifiers =
    options.externalIdentifiers ?? record.didDocument.oanMetadata?.externalIdentifiers;
  const declaredController = record.didDocument.controller;
  const declaredControllerDid =
    typeof declaredController === "string"
      ? declaredController
      : Array.isArray(declaredController) && declaredController.length === 1
        ? declaredController[0]
        : undefined;
  const controllerDid =
    record.didDocument.oanMetadata?.controllerDid ??
    record.profile.ownerSubjectDid ??
    declaredControllerDid ??
    record.did;
  const draft = createResourceDidDocumentDraft({
    resourceDid: record.did,
    resourceType: record.profile.resourceType,
    name:
      (record.didDocument.oanMetadata?.resourceDescription?.name as string | undefined) ??
      record.profile.label,
    description,
    capabilityTags,
    authorizedDomains,
    serviceEndpoint: endpoint,
    manifestUrl: options.manifestUrl,
    schemaUrl: options.schemaUrl,
    serviceType: options.serviceType,
    protocol: options.protocol,
    externalIdentifiers,
    controllerDid,
    publisherDid: record.profile.ownerSubjectDid,
    verificationMethodType:
      typeof record.didDocument.verificationMethod?.[0]?.type === "string"
        ? record.didDocument.verificationMethod[0].type
        : undefined,
  });
  if (Array.isArray(draft.verificationMethod) && draft.verificationMethod[0]) {
    draft.verificationMethod[0] = {
      ...draft.verificationMethod[0],
      publicKeyJwk: record.publicKeyJwk,
      publicKeyMultibase: undefined,
    };
    draft.verificationMethod.push(...(record.didDocument.verificationMethod ?? []).slice(1).map(method => structuredClone(method)));
    draft.authentication = [...(record.didDocument.authentication ?? [record.verificationMethodId])];
    draft.assertionMethod = [...(record.didDocument.assertionMethod ?? [record.verificationMethodId])];
    draft.capabilityInvocation = [...(record.didDocument.capabilityInvocation ?? [record.verificationMethodId])];
  }
  draft.oanMetadata = {
    ...(draft.oanMetadata ?? {
      subjectType: record.profile.resourceType,
      resourceType: record.profile.resourceType,
    }),
  };
  return {
    resourceDid: record.did,
    resourceType: record.profile.resourceType,
    didDocument: draft,
    packageVersion: options.packageVersion ?? "1.0.0",
    metadataHash: options.metadataHash ?? "sha256:pending-metadata-hash",
    packageHash: options.packageHash ?? "sha256:pending-package-hash",
    hashAlgorithm: options.hashAlgorithm ?? "sha256",
  } satisfies ResourceRegistrationSubmission;
}

export async function attachControllerAuthorizationProof(
  submission: ResourceRegistrationSubmission,
  options: ControllerAuthorizationProofOptions,
): Promise<ResourceRegistrationSubmission> {
  // A registered OAN resource may act as a controller.  Do not narrow this
  // to the controller resource type: the protocol permits a resource DID to
  // hold update/registration authority for another resource.
  if (parseRoutingCodeFromDid(submission.resourceDid) !== routingCodeFromDid(options.registrarDid)) {
    throw new Error("routing_code_registrar_mismatch");
  }
  if (!submission.didDocumentHash || !submission.metadataHash) {
    throw new Error("missing_hashes_for_controller_authorization");
  }
  const declaredController = submission.didDocument.controller;
  const declaredControllerDid =
    typeof declaredController === "string"
      ? declaredController
      : Array.isArray(declaredController) && declaredController.length === 1
        ? declaredController[0]
        : undefined;
  if (!declaredControllerDid) throw new Error("invalid_controller_declaration");
  const controllerDid = submission.didDocument.oanMetadata?.controllerDid;
  if (!controllerDid) throw new Error("external_controller_metadata_required");
  if (controllerDid !== options.controllerIdentity.did) throw new Error("controller_identity_mismatch");
  if (declaredControllerDid !== controllerDid) throw new Error("controller_declaration_mismatch");
  return attachControllerAuthorizationProofByAuthority(submission, options.controllerIdentity, options);
}

async function attachControllerAuthorizationProofByAuthority(
  submission: ResourceRegistrationSubmission,
  authorityIdentity: OanIdentityRecord,
  options: Pick<ControllerAuthorizationProofOptions, "registrarDid" | "ttlMs" | "now">,
): Promise<ResourceRegistrationSubmission> {
  validateOanIdentityRecord(authorityIdentity);
  if (parseRoutingCodeFromDid(submission.resourceDid) !== routingCodeFromDid(options.registrarDid)) {
    throw new Error("routing_code_registrar_mismatch");
  }
  if (!submission.didDocumentHash || !submission.metadataHash) {
    throw new Error("missing_hashes_for_controller_authorization");
  }
  const now = options.now ?? new Date();
  const verificationMethod =
    authorityIdentity.verificationMethodId || `${authorityIdentity.did}#key-1`;
  const challenge = {
    challengeId: `controller-auth-${now.getTime().toString(36)}-${randomBase58(8)}`,
    resourceDid: submission.resourceDid,
    controllerDid: authorityIdentity.did,
    publisherDid: submission.didDocument.oanMetadata?.publisherDid,
    didDocumentHash: submission.didDocumentHash,
    metadataHash: submission.metadataHash,
    registrarDid: options.registrarDid,
    purpose: "resource-registration-controller-authorization",
    verificationMethod,
    nonce: randomBase58(24),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + (options.ttlMs ?? 5 * 60 * 1000)).toISOString(),
  };
  const proof = await signDataIntegrityProof(challenge, authorityIdentity, "capabilityInvocation");
  // Registrar binds the creator as well as the verification method.
  proof.creator = verificationMethod;
  const bundle: ControllerAuthorizationProofBundle = {
    challenge,
    controllerDidDocument: sanitizeControllerDidDocument(authorityIdentity),
    proof,
  };
  submission.controllerAuthorizationProof = bundle;
  return submission;
}

export async function finalizeRegistrationUpdateSubmissionWithProof(
  submission: ResourceRegistrationSubmission,
  options: RegistrationUpdateProofOptions,
): Promise<ResourceRegistrationSubmission> {
  const { currentState, currentAuthorityIdentity, nextResourceIdentity } = options;
  validateOanIdentityRecord(currentAuthorityIdentity);
  validateOanIdentityRecord(nextResourceIdentity);
  if (currentState.didDocument.id !== submission.resourceDid) {
    throw new Error("current_state_resource_mismatch");
  }
  if (!currentState.packageVersion) throw new Error("current_state_version_missing");
  const recordedCurrentVersion = currentState.didDocument.oanMetadata?.packageInfo?.version;
  if (recordedCurrentVersion && recordedCurrentVersion !== currentState.packageVersion) {
    throw new Error("current_state_version_mismatch");
  }
  if (!submission.packageVersion) throw new Error("next_version_missing");
  if (nextResourceIdentity.did !== submission.resourceDid) {
    throw new Error("resource_identity_mismatch");
  }
  const currentControllerDid = singleControllerDid(currentState.didDocument);
  const recordedCurrentController = currentState.didDocument.oanMetadata?.controllerDid;
  if (recordedCurrentController && recordedCurrentController !== currentControllerDid) {
    throw new Error("current_state_controller_mismatch");
  }
  if (currentAuthorityIdentity.did !== currentControllerDid) {
    throw new Error("current_authority_identity_mismatch");
  }
  const nextControllerDid = singleControllerDid(submission.didDocument);
  const metadataControllerDid = submission.didDocument.oanMetadata?.controllerDid;
  if (metadataControllerDid && metadataControllerDid !== nextControllerDid) {
    throw new Error("controller_declaration_mismatch");
  }
  if (nextControllerDid !== submission.resourceDid && !metadataControllerDid) {
    throw new Error("external_controller_metadata_required");
  }
  const packageInfo = {
    ...(submission.didDocument.oanMetadata?.packageInfo ?? {}),
    version: submission.packageVersion,
    previousVersion: currentState.packageVersion,
  };
  submission.didDocument.oanMetadata = {
    ...(submission.didDocument.oanMetadata ?? {
      subjectType: submission.resourceType,
      resourceType: submission.resourceType,
    }),
    packageInfo,
  };
  const now = options.now ?? new Date();
  const { prepareRegistrationMaterial } = await import("./registration-material.js");
  submission = await prepareRegistrationMaterial(submission, now);
  const hashAlgorithm = submission.hashAlgorithm || "sha256";
  submission.didDocument = await signDidDocumentProof(
    submission.didDocument,
    nextResourceIdentity,
  );
  submission.didDocumentHash =
    `${hashAlgorithm}:${await hashDidDocumentWithProof(submission.didDocument)}`;
  const currentIsSelfControlled = currentControllerDid === submission.resourceDid;
  const subjectAuthority = currentIsSelfControlled
    ? currentAuthorityIdentity
    : nextResourceIdentity;
  const subjectVerificationMethod =
    subjectAuthority.verificationMethodId || `${subjectAuthority.did}#key-1`;
  const subjectChallenge: DidControlChallenge = {
    challengeId: `subject-control-${now.getTime().toString(36)}-${randomBase58(8)}`,
    draftId: `resource-draft-${now.getTime().toString(36)}-${randomBase58(8)}`,
    subjectDid: submission.resourceDid,
    didDocumentHash: submission.didDocumentHash,
    registrarDid: options.registrarDid,
    purpose: "resource-registration",
    verificationMethod: subjectVerificationMethod,
    nonce: randomBase58(24),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + (options.ttlMs ?? 5 * 60 * 1000)).toISOString(),
  };
  const subjectProof = await signDataIntegrityProof(
    subjectChallenge,
    subjectAuthority,
    "assertionMethod",
  );
  submission.subjectControlProof = {
    challenge: subjectChallenge,
    proof: subjectProof,
    verifiedAt: now.toISOString(),
    verifiedVerificationMethod: subjectVerificationMethod,
  };
  submission.packageHash =
    `${hashAlgorithm}:${await hashRegistrationPackageBinding(submission)}`;
  if (currentIsSelfControlled) {
    delete submission.controllerAuthorizationProof;
    return submission;
  }
  return attachControllerAuthorizationProofByAuthority(
    submission,
    currentAuthorityIdentity,
    options,
  );
}

function singleControllerDid(document: DidDocument): string {
  const controller = document.controller;
  if (typeof controller === "string") return controller;
  if (Array.isArray(controller) && controller.length === 1) return controller[0];
  throw new Error("invalid_controller_declaration");
}

export async function finalizeRegistrationSubmissionWithProof(
  submission: ResourceRegistrationSubmission,
  options: RegistrationProofOptions,
): Promise<ResourceRegistrationSubmission> {
  if (options.resourceIdentity.did !== submission.resourceDid) {
    throw new Error("resource_identity_mismatch");
  }
  const identity = options.resourceIdentity;
  const declaredController = submission.didDocument.controller;
  const declaredControllerDid =
    typeof declaredController === "string"
      ? declaredController
      : Array.isArray(declaredController) && declaredController.length === 1
        ? declaredController[0]
        : undefined;
  if (!declaredControllerDid) throw new Error("invalid_controller_declaration");
  const metadataControllerDid = submission.didDocument.oanMetadata?.controllerDid;
  const externalController = declaredControllerDid !== submission.resourceDid;
  if (externalController && !metadataControllerDid) {
    throw new Error("external_controller_metadata_required");
  }
  if (metadataControllerDid && metadataControllerDid !== declaredControllerDid) {
    throw new Error("controller_declaration_mismatch");
  }
  if (externalController && metadataControllerDid !== options.controllerIdentity.did) {
    throw new Error("controller_identity_mismatch");
  }
  const now = options.now ?? new Date();
  const { prepareRegistrationMaterial } = await import("./registration-material.js");
  submission = await prepareRegistrationMaterial(submission, now);
  const hashAlgorithm = submission.hashAlgorithm || "sha256";
  submission.didDocument = await signDidDocumentProof(submission.didDocument, identity);
  submission.didDocumentHash = `${hashAlgorithm}:${await hashDidDocumentWithProof(submission.didDocument)}`;
  const verificationMethod = identity.verificationMethodId || `${identity.did}#key-1`;
  const subjectChallenge: DidControlChallenge = {
    challengeId: `subject-control-${now.getTime().toString(36)}-${randomBase58(8)}`,
    draftId: `resource-draft-${now.getTime().toString(36)}-${randomBase58(8)}`,
    subjectDid: submission.resourceDid,
    didDocumentHash: submission.didDocumentHash,
    registrarDid: options.registrarDid,
    purpose: "resource-registration",
    verificationMethod,
    nonce: randomBase58(24),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + (options.ttlMs ?? 5 * 60 * 1000)).toISOString(),
  };
  const subjectProof = await signDataIntegrityProof(
    subjectChallenge,
    identity,
    "assertionMethod",
  );
  const subjectControlProof: SubjectControlProofBundle = {
    challenge: subjectChallenge,
    proof: subjectProof,
    verifiedAt: now.toISOString(),
    verifiedVerificationMethod: verificationMethod,
  };
  submission.subjectControlProof = subjectControlProof;
  submission.packageHash = `${hashAlgorithm}:${await hashRegistrationPackageBinding(submission)}`;
  const controllerDid = submission.didDocument.oanMetadata?.controllerDid ?? options.controllerIdentity.did;
  if (controllerDid === submission.resourceDid) {
    delete submission.controllerAuthorizationProof;
    return submission;
  }
  return attachControllerAuthorizationProof(submission, options);
}

export async function signDidDocumentProof(
  document: DidDocument,
  identity: Pick<OanIdentityRecord, "did" | "verificationMethodId" | "publicKeyJwk"> & Partial<Pick<OanIdentityRecord, "privateKeyJwk">>,
  options: { signer?: OanSigner } = {},
): Promise<DidDocument> {
  if (document.id !== identity.did) throw new Error("identity_did_document_mismatch");
  if (options.signer) {
    const publicKey = await options.signer.publicKey();
    if (publicKey.x !== identity.publicKeyJwk.x || publicKey.crv !== identity.publicKeyJwk.crv || publicKey.kty !== identity.publicKeyJwk.kty) {
      throw new Error("identity_signer_public_key_mismatch");
    }
  }
  const methodId = identity.verificationMethodId;
  const { proof: _ignoredProof, ...documentWithoutProof } = document;
  const existingMethods = document.verificationMethod ?? [];
  const primaryMethod = {
    id: methodId,
    type: "Ed25519VerificationKey2020",
    controller: identity.did,
    publicKeyJwk: identity.publicKeyJwk,
  };
  const unsigned: DidDocument = {
    ...documentWithoutProof,
    controller: document.controller ?? identity.did,
    verificationMethod: existingMethods.some(method => method.id === methodId)
      ? existingMethods.map(method => method.id === methodId ? primaryMethod : method)
      : [...existingMethods, primaryMethod],
    assertionMethod: Array.from(new Set([...(document.assertionMethod ?? []), methodId])),
  };
  return await signDidOanDataIntegrity(
    unsigned as Record<string, unknown>,
    identity.did,
    identity.privateKeyJwk,
    options,
  ) as DidDocument;
}

export function createDidOan(_resourceType: ResourceType, routingCode = "K7mQ9"): string {
  return `did:oan:${normalizeRoutingCode(routingCode)}:${randomBase58(32)}`;
}

function routingCodeFromDid(did: string): string {
  const parts = did.split(":");
  if (parts.length !== 4 || parts[0] !== "did" || parts[1] !== "oan") {
    throw new Error("invalid_registrar_did");
  }
  return parts[3].slice(0, 5);
}

function parseRoutingCodeFromDid(did: string, errorCode = "invalid_did"): string {
  const match = /^did:oan:([1-9A-HJ-NP-Za-km-z]{5}):/.exec(did);
  if (!match) throw new Error(errorCode);
  return match[1];
}

/** @deprecated Use normalizeRoutingCode. */
export function normalizeDomainCode(value = "K7mQ9"): string {
  return normalizeRoutingCode(value === "DM" ? "K7mQ9" : value);
}

/** @deprecated Use normalizeRoutingCode. */
export function normalizeRegistrarCode(value = "K7mQ9"): string {
  return normalizeRoutingCode(value);
}

export function normalizeRoutingCode(value = "K7mQ9"): string {
  if (!/^[1-9A-HJ-NP-Za-km-z]{5}$/.test(value)) {
    throw new Error("invalid_routing_code");
  }
  return value;
}

function sanitizeControllerDidDocument(record: OanIdentityRecord): DidDocument {
  if (record.didDocument.proof) {
    // A registered controller's document is immutable authorization evidence.
    validateOanIdentityRecord(record);
    return removePrivateKeyMaterial(structuredClone(record.didDocument)) as DidDocument;
  }
  const didDocument = JSON.parse(JSON.stringify(record.didDocument)) as DidDocument;
  didDocument.id = record.did;
  didDocument.verificationMethod = [
    {
      ...(didDocument.verificationMethod?.[0] ?? {
        id: record.verificationMethodId,
        type: "Ed25519VerificationKey2020",
        controller: record.did,
      }),
      id: record.verificationMethodId,
      controller: record.did,
      publicKeyJwk: record.publicKeyJwk,
      publicKeyMultibase: undefined,
    },
    ...(record.didDocument.verificationMethod ?? []).slice(1).map(method => structuredClone(method)),
  ];
  didDocument.authentication = didDocument.authentication?.length
    ? didDocument.authentication
    : [record.verificationMethodId];
  didDocument.assertionMethod = didDocument.assertionMethod?.length
    ? didDocument.assertionMethod
    : [record.verificationMethodId];
  didDocument.capabilityInvocation = didDocument.capabilityInvocation?.length
    ? didDocument.capabilityInvocation
    : [record.verificationMethodId];
  didDocument.oanMetadata = {
    ...(didDocument.oanMetadata ?? {}),
    subjectType: "controller",
    resourceType: "controller",
    controllerDid: record.did,
    authorizedDomains: didDocument.oanMetadata?.authorizedDomains ?? ["*"],
  } as DidDocument["oanMetadata"];
  return removePrivateKeyMaterial(didDocument) as DidDocument;
}

async function signDataIntegrityProof(
  payload: unknown,
  record: OanIdentityRecord,
  proofPurpose: string,
): Promise<DataIntegrityProof> {
  const privateKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    record.privateKeyJwk as JsonWebKey,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const signature = await globalThis.crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    new TextEncoder().encode(canonicalJson(payload)),
  );
  return {
    type: "Ed25519Signature2020",
    creator: record.verificationMethodId,
    created: new Date().toISOString(),
    proofPurpose,
    proofValue: `z${base58Encode(new Uint8Array(signature))}`,
    verificationMethod: record.verificationMethodId,
  };
}

function removePrivateKeyMaterial(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(removePrivateKeyMaterial);
  if (!value || typeof value !== "object") return value;
  const output: Record<string, unknown> = {};
  for (const [key, entryValue] of Object.entries(value as Record<string, unknown>)) {
    if (
      key === "privateKeyJwk" ||
      key === "privateKeyMultibase" ||
      key === "privateKeyBase58" ||
      key === "privateKeyHex" ||
      key === "d"
    ) {
      continue;
    }
    output[key] = removePrivateKeyMaterial(entryValue);
  }
  return output;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entryValue]) => entryValue !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries.map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`).join(",")}}`;
}

function bucketForKind(
  snapshot: OanIdentityStoreSnapshot,
  kind: OanIdentityKind,
): OanIdentityRecord[] {
  if (kind === "subject") return snapshot.subjects;
  if (kind === "agent") return snapshot.agents;
  return snapshot.nodes;
}

function buildIdentityRecordId(kind: OanIdentityKind, resourceType: ResourceType): string {
  return `${kind}-${resourceType}-${Date.now().toString(36)}-${randomBase58(6).toLowerCase()}`;
}

async function generateEd25519JwkPair(): Promise<{
  privateKeyJwk: Record<string, unknown>;
  publicKeyJwk: Record<string, unknown>;
}> {
  const pair = await globalThis.crypto.subtle.generateKey(
    {
      name: "Ed25519",
    },
    true,
    ["sign", "verify"],
  );
  const [privateKeyJwk, publicKeyJwk] = await Promise.all([
    globalThis.crypto.subtle.exportKey("jwk", pair.privateKey),
    globalThis.crypto.subtle.exportKey("jwk", pair.publicKey),
  ]);
  delete (privateKeyJwk as Record<string, unknown>).alg;
  delete (publicKeyJwk as Record<string, unknown>).alg;
  delete (privateKeyJwk as Record<string, unknown>).key_ops;
  delete (privateKeyJwk as Record<string, unknown>).ext;
  delete (publicKeyJwk as Record<string, unknown>).key_ops;
  delete (publicKeyJwk as Record<string, unknown>).ext;
  return {
    privateKeyJwk: privateKeyJwk as Record<string, unknown>,
    publicKeyJwk: publicKeyJwk as Record<string, unknown>,
  };
}

function randomBase58(length: number): string {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  let output = "";
  for (let index = 0; index < length; index += 1) {
    output += BASE58_ALPHABET[bytes[index] % BASE58_ALPHABET.length];
  }
  return output;
}

