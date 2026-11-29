// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from "node:test";
import assert from "node:assert/strict";
import {
  createOanIdentityRecord,
  ed25519PublicKeyMultibase,
  prepareDidMultikeyContinuityUpdate,
  signDidDocumentProof,
  verifyDidDocumentContinuity,
} from "../packages/sdk-ts/src/index.js";

function withoutMultikey(identity: Awaited<ReturnType<typeof createOanIdentityRecord>>) {
  const document = structuredClone(identity.didDocument);
  const methodId = `${identity.did}#key-multikey`;
  document.verificationMethod = document.verificationMethod?.filter(method => method.id !== methodId);
  document.authentication = document.authentication?.filter(value => value !== methodId);
  document.assertionMethod = document.assertionMethod?.filter(value => value !== methodId);
  return document;
}

test("DID continuity adds Multikey without replacing historical methods", async () => {
  const identity = await createOanIdentityRecord({ label: "continuity", kind: "agent", resourceType: "skill" });
  const previous = await signDidDocumentProof(withoutMultikey(identity), identity);
  const multibase = ed25519PublicKeyMultibase(identity.publicKeyJwk);
  const unsigned = prepareDidMultikeyContinuityUpdate(previous, { publicKeyMultibase: multibase });
  const current = await signDidDocumentProof(unsigned, identity);
  await verifyDidDocumentContinuity(previous, current, identity.publicKeyJwk);
  const methodId = `${identity.did}#key-multikey`;
  assert.equal(current.verificationMethod?.find((method) => method.id === methodId)?.type, "Multikey");
  assert(current.authentication?.includes(methodId));
  assert(current.assertionMethod?.includes(methodId));
  assert(current.verificationMethod?.some((method) => method.id === identity.verificationMethodId));
});

test("DID continuity rejects method replacement, relationship removal and invalid Multikey", async () => {
  const identity = await createOanIdentityRecord({ label: "continuity-negative", kind: "agent", resourceType: "skill" });
  const previous = await signDidDocumentProof(withoutMultikey(identity), identity);
  assert.throws(() => prepareDidMultikeyContinuityUpdate(previous, { publicKeyMultibase: "z111" }), /did_multikey_invalid/);
  assert.throws(() => prepareDidMultikeyContinuityUpdate(previous, {
    methodId: identity.verificationMethodId,
    publicKeyMultibase: ed25519PublicKeyMultibase(identity.publicKeyJwk),
  }), /did_multikey_method_conflict/);
  const unsigned = prepareDidMultikeyContinuityUpdate(previous, {
    publicKeyMultibase: ed25519PublicKeyMultibase(identity.publicKeyJwk),
  });
  const current = await signDidDocumentProof(unsigned, identity);
  const replaced = structuredClone(current);
  replaced.verificationMethod = replaced.verificationMethod?.filter((method) => method.id !== identity.verificationMethodId);
  await assert.rejects(verifyDidDocumentContinuity(previous, replaced, identity.publicKeyJwk), /did_continuity_method_removed_or_changed/);
  const relationshipRemoved = structuredClone(current);
  relationshipRemoved.assertionMethod = [];
  await assert.rejects(verifyDidDocumentContinuity(previous, relationshipRemoved, identity.publicKeyJwk), /did_continuity_relationship_removed/);
});
