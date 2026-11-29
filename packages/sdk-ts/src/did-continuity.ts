// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { decode as base58Decode } from "base58-universal";
import {
  didOanDefaultDocumentLoader,
  verifyDidOanDataIntegrity,
  type DidDocument,
  type VerificationMethod,
} from "../../protocol-types/src/index.js";

export interface DidMultikeyUpdateOptions {
  publicKeyMultibase: string;
  methodId?: string;
}

export function prepareDidMultikeyContinuityUpdate(
  current: DidDocument,
  options: DidMultikeyUpdateOptions,
): DidDocument {
  const methods = current.verificationMethod ?? [];
  const signingMethod = current.proof?.verificationMethod;
  if (!signingMethod || !methods.some((method) => method.id === signingMethod)) {
    throw new Error("did_continuity_authorization_missing");
  }
  const methodId = options.methodId ?? `${current.id}#key-multikey`;
  if (!methodId.startsWith(`${current.id}#`) || methods.some((method) => method.id === methodId)) {
    throw new Error("did_multikey_method_conflict");
  }
  const key = base58Decode(options.publicKeyMultibase.slice(1));
  if (!options.publicKeyMultibase.startsWith("z") || key.length !== 34 || key[0] !== 0xed || key[1] !== 0x01) {
    throw new Error("did_multikey_invalid");
  }
  const method: VerificationMethod = {
    id: methodId,
    type: "Multikey",
    controller: current.id,
    publicKeyMultibase: options.publicKeyMultibase,
  };
  const { proof: _proof, ...unsigned } = structuredClone(current);
  return {
    ...unsigned,
    verificationMethod: [...methods.map((entry) => structuredClone(entry)), method],
    authentication: Array.from(new Set([...(current.authentication ?? []), methodId])),
    assertionMethod: Array.from(new Set([...(current.assertionMethod ?? []), methodId])),
  };
}

export async function verifyDidDocumentContinuity(
  previous: DidDocument,
  current: DidDocument,
  previousPublicKeyJwk: Record<string, unknown>,
): Promise<void> {
  if (previous.id !== current.id || !previous.proof || !current.proof
    || current.proof.verificationMethod !== previous.proof.verificationMethod) {
    throw new Error("did_continuity_binding_invalid");
  }
  const currentMethods = new Map((current.verificationMethod ?? []).map((method) => [method.id, method]));
  for (const method of previous.verificationMethod ?? []) {
    if (stableJson(currentMethods.get(method.id)) !== stableJson(method)) {
      throw new Error("did_continuity_method_removed_or_changed");
    }
  }
  for (const relationship of ["authentication", "assertionMethod", "capabilityInvocation"] as const) {
    const values = new Set(current[relationship] ?? []);
    if ((previous[relationship] ?? []).some((value) => !values.has(value))) {
      throw new Error("did_continuity_relationship_removed");
    }
  }
  const loaderFor = (document: DidDocument) => async (url: string) => url === document.id
    ? { contextUrl: null, documentUrl: url, document }
    : didOanDefaultDocumentLoader(url);
  await verifyDidOanDataIntegrity(previous as Record<string, unknown>, previousPublicKeyJwk, {
    documentLoader: loaderFor(previous),
  });
  await verifyDidOanDataIntegrity(current as Record<string, unknown>, previousPublicKeyJwk, {
    documentLoader: loaderFor(current),
  });
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, item]) => `${JSON.stringify(key)}:${stableJson(item)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
