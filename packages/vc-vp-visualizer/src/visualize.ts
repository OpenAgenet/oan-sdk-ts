// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import {
  OAN_VP_CONTEXTS,
  OAN_VP_PROFILE,
  OAN_VP_TYPES,
} from "../../protocol-types/src/presentation.js";
import { builtinCredentialPolicy } from "../../sdk-ts/src/credential-policy.js";
import { parseJsonWithoutDuplicateKeys } from "../../sdk-ts/src/strict-json.js";
import {
  OAN_REQUIRED_SUBJECT_FIELDS,
  OAN_SUBJECT_FIELDS,
  oanCredentialType,
  type OanCredentialType,
} from "./adapters.js";
import { fieldLabel, resolveLocale, text, typeLabel } from "./locales/index.js";
import type {
  EmbeddedCredentialView,
  JsonObject,
  JsonPrimitive,
  JsonValue,
  VcVpViewModel,
  ViewField,
  ViewSection,
  VisualizationResult,
  VisualizerError,
  VisualizerErrorCode,
  VisualizerLimits,
  VisualizerLocale,
  VisualizerOptions,
  VisualizerTheme,
  VisualizerWarning,
} from "./model.js";

const VC_CONTEXT = "https://www.w3.org/ns/credentials/v2";
const VC_CONTEXT_V1 = "https://www.w3.org/2018/credentials/v1";
const OAN_CONTEXT = "https://www.openagenet.xyz/ns/credentials";

export const VISUALIZER_HARD_LIMITS = {
  maxBytes: 1_048_576,
  maxCredentials: 32,
  maxDepth: 64,
  maxContainerEntries: 256,
  maxStringBytes: 8_192,
} as const;

const VC_OVERVIEW = ["id", "type", "issuer", "validFrom", "validUntil"] as const;
const VP_OVERVIEW = ["id", "type", "holder"] as const;
const PRESENTATION_CONTEXT_FIELDS = [
  "profile", "requestId", "verifier", "purpose", "sessionId", "protocol", "protocolVersion",
  "operation", "requestBindingDigest", "createdAt", "expiresAt",
] as const;
const VC_PROOF_FIELDS = [
  "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "proofValue",
] as const;
const VP_PROOF_FIELDS = [
  "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "challenge", "domain", "proofValue",
] as const;
const VC_TOP_LEVEL = new Set([
  "@context", "id", "type", "issuer", "validFrom", "validUntil", "credentialSubject",
  "credentialStatus", "credentialSchema", "proof",
]);
const VP_TOP_LEVEL = new Set(["@context", "id", "type", "holder", "verifiableCredential", "presentationContext", "proof"]);
const VC_PROOF_KEYS = new Set<string>(["@context", ...VC_PROOF_FIELDS]);
const VP_PROOF_KEYS = new Set<string>(["@context", ...VP_PROOF_FIELDS]);
const PRESENTATION_CONTEXT_KEYS = new Set<string>(PRESENTATION_CONTEXT_FIELDS);
const STATUS_KEYS = new Set(["id", "type", "credentialId", "subjectDid", "issuerDid"]);
const DANGEROUS_KEYS = new Set(["__proto__", "prototype", "constructor"]);

class VisualizerFailure extends Error {
  constructor(readonly detail: VisualizerError) {
    super(detail.code);
  }
}

interface ResolvedLimits {
  maxBytes: number;
  maxCredentials: number;
  maxDepth: number;
  maxContainerEntries: number;
  maxStringBytes: number;
}

interface BuildContext {
  locale: VisualizerLocale;
  theme: VisualizerTheme;
  showRawJson: boolean;
  hiddenPaths: string[];
  limits: ResolvedLimits;
}

export function createVcVpViewModel(
  input: unknown,
  options: VisualizerOptions = {},
): VisualizationResult<VcVpViewModel> {
  const locale = resolveLocale(options.locale);
  try {
    const limits = resolveLimits(options.limits, locale);
    const parsed = parseInput(input, limits, locale);
    const hiddenPaths = normalizeHiddenPaths(options.hiddenPaths ?? [], locale);
    const display = cloneJson(parsed, limits, locale) as JsonObject;
    applyHiddenPaths(display, hiddenPaths, locale);
    const context: BuildContext = {
      locale,
      theme: normalizeTheme(options.theme),
      showRawJson: options.showRawJson === true,
      hiddenPaths,
      limits,
    };
    return { ok: true, value: buildModel(parsed, display, context, true) };
  } catch (error) {
    if (error instanceof VisualizerFailure) return { ok: false, error: error.detail };
    return { ok: false, error: visualizerError(locale, "invalid_input") };
  }
}

function resolveLimits(input: VisualizerLimits | undefined, locale: VisualizerLocale): ResolvedLimits {
  const value = input ?? {};
  const pick = (key: keyof ResolvedLimits): number => {
    const requested = value[key];
    if (requested === undefined) return VISUALIZER_HARD_LIMITS[key];
    if (!Number.isSafeInteger(requested) || requested <= 0) fail(locale, "invalid_input", `/limits/${key}`);
    return Math.min(requested, VISUALIZER_HARD_LIMITS[key]);
  };
  return {
    maxBytes: pick("maxBytes"),
    maxCredentials: pick("maxCredentials"),
    maxDepth: pick("maxDepth"),
    maxContainerEntries: pick("maxContainerEntries"),
    maxStringBytes: pick("maxStringBytes"),
  };
}

function parseInput(input: unknown, limits: ResolvedLimits, locale: VisualizerLocale): JsonObject {
  let value = input;
  if (typeof input === "string") {
    if (utf8Length(input) > limits.maxBytes) fail(locale, "input_too_large");
    try {
      value = parseJsonWithoutDuplicateKeys(input);
    } catch (error) {
      const code = error instanceof Error && error.message === "duplicate_json_key"
        ? "duplicate_json_key" : "invalid_json";
      fail(locale, code);
    }
  }
  const cloned = cloneJson(value, limits, locale);
  if (!isRecord(cloned)) fail(locale, "invalid_input");
  const serialized = JSON.stringify(cloned);
  if (utf8Length(serialized) > limits.maxBytes) fail(locale, "input_too_large");
  return cloned;
}

function cloneJson(
  value: unknown,
  limits: ResolvedLimits,
  locale: VisualizerLocale,
  path = "",
  depth = 0,
  ancestors = new WeakSet<object>(),
): JsonValue {
  if (depth > limits.maxDepth) fail(locale, "json_too_deep", path);
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (utf8Length(value) > limits.maxStringBytes) fail(locale, "string_too_large", path);
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail(locale, "unsafe_json_value", path);
    return value;
  }
  if (typeof value !== "object") fail(locale, "unsafe_json_value", path);
  if (ancestors.has(value)) fail(locale, "unsafe_json_value", path);
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      if (value.length > limits.maxContainerEntries) fail(locale, "container_too_large", path);
      const descriptors = Object.getOwnPropertyDescriptors(value);
      const allowedKeys = new Set(["length", ...Array.from({ length: value.length }, (_, index) => String(index))]);
      if (Reflect.ownKeys(value).some((key) => typeof key === "symbol"
        || !allowedKeys.has(key))) fail(locale, "unsafe_json_value", path);
      const result: JsonValue[] = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = descriptors[String(index)];
        if (!descriptor || !("value" in descriptor)) fail(locale, "unsafe_json_value", `${path}/${index}`);
        result.push(cloneJson(descriptor.value, limits, locale, `${path}/${index}`, depth + 1, ancestors));
      }
      return result;
    }
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) fail(locale, "unsafe_json_value", path);
    const descriptors = Object.getOwnPropertyDescriptors(value);
    if (Reflect.ownKeys(value).some((key) => typeof key === "symbol")) fail(locale, "unsafe_json_value", path);
    const keys = Object.keys(descriptors);
    if (keys.length > limits.maxContainerEntries) fail(locale, "container_too_large", path);
    const result = Object.create(null) as JsonObject;
    for (const key of keys) {
      if (DANGEROUS_KEYS.has(key)) fail(locale, "unsafe_json_value", `${path}/${escapePointer(key)}`);
      const descriptor = descriptors[key];
      if (!descriptor || descriptor.enumerable !== true || !("value" in descriptor)) {
        fail(locale, "unsafe_json_value", `${path}/${escapePointer(key)}`);
      }
      result[key] = cloneJson(descriptor.value, limits, locale, `${path}/${escapePointer(key)}`, depth + 1, ancestors);
    }
    return result;
  } finally {
    ancestors.delete(value);
  }
}

function normalizeHiddenPaths(paths: string[], locale: VisualizerLocale): string[] {
  const result = [...new Set(paths)];
  for (const path of result) {
    if (!path.startsWith("/") || path === "/" || /~(?![01])/u.test(path)) fail(locale, "invalid_hidden_path", path);
  }
  return result;
}

function applyHiddenPaths(target: JsonObject, paths: readonly string[], locale: VisualizerLocale): void {
  for (const path of paths) {
    const segments = path.slice(1).split("/").map((value) => value.replace(/~1/gu, "/").replace(/~0/gu, "~"));
    let current: JsonValue = target;
    for (let index = 0; index < segments.length - 1; index += 1) {
      const segment = segments[index]!;
      if (Array.isArray(current)) {
        if (!/^\d+$/u.test(segment) || Number(segment) >= current.length) { current = null; break; }
        current = current[Number(segment)]!;
      } else if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, segment)) {
        current = current[segment]!;
      } else {
        current = null;
        break;
      }
    }
    if (current === null) continue;
    const leaf = segments.at(-1)!;
    if (Array.isArray(current) && /^\d+$/u.test(leaf) && Number(leaf) < current.length) {
      current[Number(leaf)] = text(locale, "ui.hidden");
    } else if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, leaf)) {
      current[leaf] = text(locale, "ui.hidden");
    }
  }
}

function buildModel(
  original: JsonObject,
  display: JsonObject,
  context: BuildContext,
  includeRaw: boolean,
): VcVpViewModel {
  const contexts = stringList(original["@context"]);
  const typeNames = stringList(original.type);
  if (contexts.includes(VC_CONTEXT_V1)) fail(context.locale, "unsupported_version", "/@context");
  if (!contexts.includes(VC_CONTEXT)) fail(context.locale, "not_vc_or_vp", "/@context");
  const isVc = typeNames.includes("VerifiableCredential");
  const isVp = typeNames.includes("VerifiablePresentation");
  if (isVc && isVp) fail(context.locale, "ambiguous_object_type", "/type");
  if (!isVc && !isVp) fail(context.locale, "not_vc_or_vp", "/type");
  return isVc
    ? buildCredentialModel(original, display, typeNames, context, includeRaw)
    : buildPresentationModel(original, display, typeNames, context, includeRaw);
}

function buildCredentialModel(
  original: JsonObject,
  display: JsonObject,
  typeNames: string[],
  context: BuildContext,
  includeRaw: boolean,
): VcVpViewModel {
  const credentialType = oanCredentialType(typeNames);
  const profile = credentialType ? "oan" : "generic";
  const profileCompatible = credentialType ? compatibleOanCredential(original, credentialType) : true;
  const warnings = credentialType
    ? profileCompatible ? [] : [warning(context.locale, "oan_profile_mismatch")]
    : [warning(context.locale, "generic_template")];
  const sections: ViewSection[] = [];
  sections.push(sectionFromKeys("overview", text(context.locale, "ui.overview"), display, VC_OVERVIEW, context.locale, "", profile === "oan"));
  const subject = display.credentialSubject;
  if (isRecord(subject)) {
    const order = credentialType ? OAN_SUBJECT_FIELDS[credentialType] : Object.keys(subject);
    sections.push(sectionFromKeys("subject", text(context.locale, "ui.subject"), subject, order, context.locale, "/credentialSubject", credentialType !== undefined, true));
  } else {
    sections.push(sectionFromKeys("subject", text(context.locale, "ui.subject"), display, ["credentialSubject"], context.locale, "", true));
  }
  sections.push(sectionFromKeys(
    "status", text(context.locale, "ui.status"), display, ["credentialStatus"], context.locale, "", false,
  ));
  const proof = display.proof;
  if (isRecord(proof)) {
    sections.push(sectionFromKeys("proof", text(context.locale, "ui.proof"), proof, VC_PROOF_FIELDS, context.locale, "/proof", profile === "oan", true));
  } else {
    sections.push(sectionFromKeys("proof", text(context.locale, "ui.proof"), display, ["proof"], context.locale, "", profile === "oan"));
  }
  const other = sectionOther(display, VC_TOP_LEVEL, context.locale);
  if (other) sections.push(other);
  return {
    schemaVersion: "1",
    kind: "vc",
    profile,
    profileCompatible,
    selfAsserted: credentialType === "OANSelfClaimedCapabilityCredential" || undefined,
    locale: context.locale,
    theme: context.theme,
    title: typeLabel(context.locale, typeNames, "vc"),
    typeNames,
    sections: sections.filter((section) => section.fields.length > 0),
    warnings,
    hiddenPaths: [...context.hiddenPaths],
    rawJson: includeRaw && context.showRawJson ? JSON.stringify(display, null, 2) : undefined,
  };
}

function buildPresentationModel(
  original: JsonObject,
  display: JsonObject,
  typeNames: string[],
  context: BuildContext,
  includeRaw: boolean,
): VcVpViewModel {
  if (Array.isArray(original.verifiableCredential)
    && original.verifiableCredential.length > context.limits.maxCredentials) {
    fail(context.locale, "container_too_large", "/verifiableCredential");
  }
  const oanIntended = typeNames.includes("OanAgentPresentation")
    || (isRecord(original.presentationContext) && original.presentationContext.profile === OAN_VP_PROFILE);
  const profileCompatible = oanIntended ? compatibleOanPresentation(original) : true;
  const warnings: VisualizerWarning[] = [];
  if (oanIntended && !profileCompatible) warnings.push(warning(context.locale, "oan_profile_mismatch"));
  const sections: ViewSection[] = [
    sectionFromKeys("overview", text(context.locale, "ui.overview"), display, VP_OVERVIEW, context.locale, "", oanIntended),
  ];
  const presentationContext = display.presentationContext;
  if (isRecord(presentationContext)) {
    sections.push(sectionFromKeys(
      "presentationContext", text(context.locale, "ui.presentationContext"), presentationContext,
      PRESENTATION_CONTEXT_FIELDS, context.locale, "/presentationContext", oanIntended, true,
    ));
  } else if (oanIntended || presentationContext !== undefined) {
    sections.push(sectionFromKeys(
      "presentationContext", text(context.locale, "ui.presentationContext"), display,
      ["presentationContext"], context.locale, "", true,
    ));
  }
  const proof = display.proof;
  if (isRecord(proof)) {
    sections.push(sectionFromKeys("proof", text(context.locale, "ui.proof"), proof, VP_PROOF_FIELDS, context.locale, "/proof", oanIntended, true));
  } else if (oanIntended || proof !== undefined) {
    sections.push(sectionFromKeys("proof", text(context.locale, "ui.proof"), display, ["proof"], context.locale, "", true));
  }
  const other = sectionOther(display, VP_TOP_LEVEL, context.locale);
  if (other) sections.push(other);
  const credentials = embeddedCredentials(original.verifiableCredential, display.verifiableCredential, context);
  sections.push(credentialSummarySection(original.verifiableCredential, display.verifiableCredential, credentials, context.locale));
  return {
    schemaVersion: "1",
    kind: "vp",
    profile: oanIntended ? "oan" : "generic",
    profileCompatible,
    locale: context.locale,
    theme: context.theme,
    title: typeLabel(context.locale, typeNames, "vp"),
    typeNames,
    sections: sections.filter((section) => section.fields.length > 0),
    warnings,
    hiddenPaths: [...context.hiddenPaths],
    credentials,
    rawJson: includeRaw && context.showRawJson ? JSON.stringify(display, null, 2) : undefined,
  };
}

function credentialSummarySection(
  original: JsonValue | undefined,
  display: JsonValue | undefined,
  credentials: EmbeddedCredentialView[],
  locale: VisualizerLocale,
): ViewSection {
  const hidden = display === text(locale, "ui.hidden");
  const groups = Object.create(null) as JsonObject;
  for (const item of credentials) {
    if (item.hidden) continue;
    const typeName = item.model?.typeNames.find((value) => value !== "VerifiableCredential")
      ?? item.representation
      ?? "VerifiableCredential";
    const count = groups[typeName];
    groups[typeName] = typeof count === "number" ? count + 1 : 1;
  }
  const count = original === undefined
    ? 0
    : hidden ? text(locale, "ui.hidden")
      : Array.isArray(original) ? original.length : 1;
  const fields: ViewField[] = [
    { key: "credentialCount", label: fieldLabel(locale, "credentialCount"), path: "/verifiableCredential", value: count },
  ];
  if (hidden || Object.keys(groups).length > 0) {
    fields.push({
      key: "credentialTypes",
      label: fieldLabel(locale, "credentialTypes"),
      path: "/verifiableCredential",
      value: hidden ? text(locale, "ui.hidden") : groups,
    });
  }
  return {
    id: "credentialSummary",
    title: text(locale, "ui.credentialSummary"),
    fields,
  };
}

function embeddedCredentials(
  original: JsonValue | undefined,
  display: JsonValue | undefined,
  context: BuildContext,
): EmbeddedCredentialView[] {
  const originalEntries = Array.isArray(original) ? original : original === undefined ? [] : [original];
  const displayEntries = Array.isArray(display) ? display : display === undefined ? [] : [display];
  if (originalEntries.length === 0 || displayEntries.length === 0) return [];
  const result: EmbeddedCredentialView[] = [];
  for (let index = 0; index < Math.min(originalEntries.length, context.limits.maxCredentials); index += 1) {
    const rawEntry = originalEntries[index];
    const displayEntry = displayEntries[index];
    if (displayEntry === text(context.locale, "ui.hidden")) {
      result.push({ index, path: `/verifiableCredential/${index}`, hidden: true });
      continue;
    }
    if (!isRecord(rawEntry) || !isRecord(displayEntry)) {
      result.push({
        index,
        path: `/verifiableCredential/${index}`,
        representation: credentialRepresentation(rawEntry),
        error: visualizerError(context.locale, "unsupported_credential_representation"),
      });
      continue;
    }
    const representation = credentialRepresentation(rawEntry);
    if (representation !== "JSON-LD Data Integrity") {
      result.push({
        index,
        path: `/verifiableCredential/${index}`,
        representation,
        error: visualizerError(context.locale, "unsupported_credential_representation"),
      });
      continue;
    }
    try {
      const model = buildModel(rawEntry, displayEntry, { ...context, showRawJson: false }, false);
      if (model.kind !== "vc") throw new VisualizerFailure(visualizerError(context.locale, "not_vc_or_vp"));
      result.push({ index, path: `/verifiableCredential/${index}`, model });
    } catch (error) {
      const detail = error instanceof VisualizerFailure ? error.detail : visualizerError(context.locale, "not_vc_or_vp");
      result.push({ index, path: `/verifiableCredential/${index}`, error: detail });
    }
  }
  return result;
}

function credentialRepresentation(value: JsonValue): string {
  if (typeof value === "string") return "string";
  if (!isRecord(value)) return Array.isArray(value) ? "array" : typeof value;
  const types = stringList(value.type);
  if (types.includes("EnvelopedVerifiableCredential")) return "EnvelopedVerifiableCredential";
  const contexts = stringList(value["@context"]);
  if (types.includes("VerifiableCredential") && contexts.includes(VC_CONTEXT)) return "JSON-LD Data Integrity";
  return types[0] ?? "JSON object";
}

function compatibleOanCredential(value: JsonObject, type: OanCredentialType): boolean {
  if (!sameStrings(stringList(value["@context"]), [VC_CONTEXT, OAN_CONTEXT])
    || !sameStrings(stringList(value.type), ["VerifiableCredential", type])
    || !nonEmptyString(value.id) || !nonEmptyString(value.issuer) || !value.issuer.startsWith("did:oan:")
    || !nonEmptyString(value.validFrom)
    || (value.validUntil !== undefined && !nonEmptyString(value.validUntil))
    || !isRecord(value.credentialSubject) || !isRecord(value.credentialSchema) || !isRecord(value.proof)
    || Object.keys(value).some((key) => !VC_TOP_LEVEL.has(key))) return false;
  const policy = builtinCredentialPolicy(type);
  if (!policy || value.credentialSchema.id !== policy.schema || value.credentialSchema.type !== "JsonSchema"
    || Object.keys(value.credentialSchema).some((key) => key !== "id" && key !== "type")) return false;
  if (policy.requireStatus && !isRecord(value.credentialStatus)) return false;
  if (value.credentialStatus !== undefined) {
    if (!isRecord(value.credentialStatus) || !nonEmptyString(value.credentialStatus.id)
      || value.credentialStatus.type !== "OANCredentialStatus"
      || Object.keys(value.credentialStatus).some((key) => !STATUS_KEYS.has(key))) return false;
  }
  const subject = value.credentialSubject;
  if (OAN_REQUIRED_SUBJECT_FIELDS[type].some((field) => !(field in subject))
    || Object.keys(subject).some((field) => !OAN_SUBJECT_FIELDS[type].includes(field))) return false;
  const proof = value.proof;
  return sameStrings(stringList(proof["@context"]), [VC_CONTEXT, OAN_CONTEXT])
    && proof.type === "DataIntegrityProof"
    && ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026", "mldsa44-jcs-2024"].includes(String(proof.cryptosuite))
    && nonEmptyString(proof.created) && nonEmptyString(proof.verificationMethod)
    && proof.verificationMethod.startsWith(`${value.issuer}#`)
    && proof.proofPurpose === "assertionMethod" && nonEmptyString(proof.proofValue)
    && Object.keys(proof).every((key) => VC_PROOF_KEYS.has(key));
}

function compatibleOanPresentation(value: JsonObject): boolean {
  if (!sameStrings(stringList(value["@context"]), [...OAN_VP_CONTEXTS])
    || !sameStrings(stringList(value.type), [...OAN_VP_TYPES])
    || !nonEmptyString(value.id) || !nonEmptyString(value.holder)
    || !Array.isArray(value.verifiableCredential) || value.verifiableCredential.length > VISUALIZER_HARD_LIMITS.maxCredentials
    || value.verifiableCredential.some((credential) => !isRecord(credential))
    || !isRecord(value.presentationContext)
    || Object.keys(value).some((key) => !VP_TOP_LEVEL.has(key))) return false;
  const presentationContext = value.presentationContext;
  if (presentationContext.profile !== OAN_VP_PROFILE
    || ["requestId", "verifier", "purpose", "sessionId", "protocol", "operation", "createdAt", "expiresAt"]
      .some((key) => !nonEmptyString(presentationContext[key]))
    || (presentationContext.protocolVersion !== undefined && !nonEmptyString(presentationContext.protocolVersion))
    || (presentationContext.requestBindingDigest !== undefined && !nonEmptyString(presentationContext.requestBindingDigest))
    || Object.keys(presentationContext).some((key) => !PRESENTATION_CONTEXT_KEYS.has(key))) return false;
  if (value.proof === undefined) return true;
  if (!isRecord(value.proof)) return false;
  const proof = value.proof;
  return sameStrings(stringList(proof["@context"]), [...OAN_VP_CONTEXTS])
    && proof.type === "DataIntegrityProof"
    && ["eddsa-jcs-2022", "oan-sm2-sm3-jcs-2026", "mldsa44-jcs-2024"].includes(String(proof.cryptosuite))
    && nonEmptyString(proof.created) && nonEmptyString(proof.verificationMethod)
    && proof.verificationMethod.startsWith(`${value.holder}#`)
    && proof.proofPurpose === "authentication" && nonEmptyString(proof.challenge)
    && nonEmptyString(proof.domain) && nonEmptyString(proof.proofValue)
    && Object.keys(proof).every((key) => VP_PROOF_KEYS.has(key));
}

function sectionFromKeys(
  id: string,
  title: string,
  value: JsonObject,
  preferredKeys: readonly string[],
  locale: VisualizerLocale,
  basePath: string,
  _includeMissing: boolean,
  includeExtras = false,
): ViewSection {
  const preferred = new Set(preferredKeys);
  const keys = includeExtras
    ? [...preferredKeys, ...Object.keys(value).filter((key) => !preferred.has(key) && key !== "@context")]
    : [...preferredKeys];
  const fields = keys
    .filter((key) => key !== "@context" && key in value && hasDisplayContent(value[key]))
    .map((key) => viewField(value, key, locale, basePath));
  return { id, title, fields: mergeResourceAndSubjectType(fields, locale) };
}

function mergeResourceAndSubjectType(fields: ViewField[], locale: VisualizerLocale): ViewField[] {
  const resourceIndex = fields.findIndex((field) => field.key === "resourceType");
  const subjectIndex = fields.findIndex((field) => field.key === "subjectType");
  if (resourceIndex < 0 || subjectIndex < 0) return fields;
  const resource = fields[resourceIndex]!;
  const subject = fields[subjectIndex]!;
  if (!isScalarDisplayValue(resource.value) || !isScalarDisplayValue(subject.value)) return fields;
  const first = Math.min(resourceIndex, subjectIndex);
  const merged: ViewField = {
    key: "resourceSubjectType",
    label: fieldLabel(locale, "resourceSubjectType"),
    path: resource.path,
    value: `${String(resource.value)}/${String(subject.value)}`,
  };
  const output = fields.filter((_, index) => index !== resourceIndex && index !== subjectIndex);
  output.splice(first, 0, merged);
  return output;
}

function isScalarDisplayValue(value: JsonValue): value is JsonPrimitive {
  return value !== null && typeof value !== "object";
}

function sectionOther(value: JsonObject, known: Set<string>, locale: VisualizerLocale): ViewSection | undefined {
  const keys = Object.keys(value).filter((key) => !known.has(key));
  if (keys.length === 0) return undefined;
  return sectionFromKeys("other", text(locale, "ui.other"), value, keys, locale, "", false);
}

function viewField(value: JsonObject, key: string, locale: VisualizerLocale, basePath: string): ViewField {
  const rawValue = compactDisplayValue(value[key]!);
  const displayValue = key === "type" && Array.isArray(rawValue) && rawValue.every((item) => typeof item === "string")
    ? rawValue.join("/")
    : key === "cryptosuite" && rawValue === "mldsa44-jcs-2024"
      ? text(locale, "value.cryptosuite.mldsa44-jcs-2024")
      : rawValue;
  return {
    key,
    label: fieldLabel(locale, key),
    path: `${basePath}/${escapePointer(key)}`,
    value: displayValue,
  };
}

function hasDisplayContent(value: JsonValue | undefined): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") return value.trim().length > 0;
  if (typeof value === "number" || typeof value === "boolean") return true;
  if (Array.isArray(value)) return value.some((item) => hasDisplayContent(item));
  return Object.entries(value).some(([key, item]) => key !== "@context" && hasDisplayContent(item));
}

function compactDisplayValue(value: JsonValue): JsonValue {
  if (Array.isArray(value)) {
    return value.filter((item) => hasDisplayContent(item)).map((item) => compactDisplayValue(item));
  }
  if (value !== null && typeof value === "object") {
    const compacted = Object.create(null) as JsonObject;
    for (const [key, item] of Object.entries(value)) {
      if (key !== "@context" && hasDisplayContent(item)) compacted[key] = compactDisplayValue(item);
    }
    return compacted;
  }
  return value;
}

function warning(
  locale: VisualizerLocale,
  code: VisualizerWarning["code"],
  path?: string,
): VisualizerWarning {
  return { code, message: text(locale, `warning.${code}`), path };
}

function normalizeTheme(theme: VisualizerTheme | undefined): VisualizerTheme {
  return theme === "dark" || theme === "print" ? theme : "light";
}

function stringList(value: JsonValue | undefined): string[] {
  if (typeof value === "string") return [value];
  return Array.isArray(value) && value.every((entry) => typeof entry === "string") ? value : [];
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function nonEmptyString(value: JsonValue | undefined): value is string {
  return typeof value === "string" && value.length > 0;
}

function isRecord(value: JsonValue | unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length;
}

function escapePointer(value: string): string {
  return value.replace(/~/gu, "~0").replace(/\//gu, "~1");
}

function visualizerError(locale: VisualizerLocale, code: VisualizerErrorCode, path?: string): VisualizerError {
  return { code, message: text(locale, `error.${code}`), path };
}

function fail(locale: VisualizerLocale, code: VisualizerErrorCode, path?: string): never {
  throw new VisualizerFailure(visualizerError(locale, code, path));
}
