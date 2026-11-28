// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { OanVpError } from "../../protocol-types/src/presentation.js";
import { MAX_PRESENTATION_BYTES } from "./presentation.js";
import { parseJsonWithoutDuplicateKeys } from "./strict-json.js";

export type CredentialRepresentation = "oan-native-json" | "vcdm-v2-json-ld" | "enveloped";

export interface PreservedCredential {
  representation: CredentialRepresentation;
  mediaType: string;
  rawJson: string;
  parsed: Record<string, unknown>;
}

export interface CredentialRepresentationAdapter {
  wrapOrReissue(credential: Readonly<PreservedCredential>): Promise<Record<string, unknown>>;
}

export function parsePreservedCredential(rawJson: string, mediaType: string): PreservedCredential {
  if (new TextEncoder().encode(rawJson).length > MAX_PRESENTATION_BYTES) throw new OanVpError("vp_too_large");
  let parsed: unknown;
  try {
    parsed = parseJsonWithoutDuplicateKeys(rawJson);
  } catch {
    throw new OanVpError("vp_malformed");
  }
  const mediaTypeBytes = typeof mediaType === "string" ? new TextEncoder().encode(mediaType).length : 0;
  if (!isRecord(parsed) || mediaTypeBytes < 1 || mediaTypeBytes > 256) {
    throw new OanVpError("vp_malformed");
  }
  return { representation: classifyCredentialRepresentation(parsed), mediaType, rawJson, parsed };
}

export async function prepareCredentialForPresentation(
  credential: Readonly<PreservedCredential>,
  adapter?: CredentialRepresentationAdapter,
): Promise<Record<string, unknown>> {
  if (credential.representation !== "oan-native-json") return structuredClone(credential.parsed);
  if (!adapter) throw new OanVpError("vp_policy_denied");
  const output = await adapter.wrapOrReissue(credential);
  if (!isRecord(output) || classifyCredentialRepresentation(output) === "oan-native-json") {
    throw new OanVpError("vp_credential_invalid");
  }
  return structuredClone(output);
}

export function classifyCredentialRepresentation(value: Record<string, unknown>): CredentialRepresentation {
  const types = Array.isArray(value.type) ? value.type : [];
  if (types.includes("EnvelopedVerifiableCredential")) return "enveloped";
  const contexts = Array.isArray(value["@context"]) ? value["@context"] : [];
  if (contexts.includes("https://www.w3.org/ns/credentials/v2")) return "vcdm-v2-json-ld";
  return "oan-native-json";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
