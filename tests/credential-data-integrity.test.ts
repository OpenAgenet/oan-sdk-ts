// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import {
  canonicalJson,
  credentialSignatureInput,
  ed25519PublicKeyMultibase,
  verifyVerifiableCredential,
  verifyVerifiableCredentialWithDidDocument,
  loadOanCredentialContext,
  OAN_CREDENTIAL_CONTEXT_DIGEST,
  validateOanCredentialSchemaBindings,
} from '../packages/sdk-ts/src/index.js';

test('local OAN Credential Context is frozen and never falls back to the network', async () => {
  const source = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/schemas/vp/oan-vp-context.json', import.meta.url,
  ), 'utf8'));
  const loaded = loadOanCredentialContext('https://www.openagenet.xyz/ns/credentials');
  assert.equal(canonicalJson(loaded.document), canonicalJson(source));
  assert.equal(OAN_CREDENTIAL_CONTEXT_DIGEST, `sha256:${createHash('sha256')
    .update(canonicalJson(source), 'utf8').digest('hex')}`);
  assert.throws(() => loadOanCredentialContext('https://example.invalid/context'), /vp_context_unsupported/);
});

test('current credential fixture matches Rust bytes and verifies Data Integrity', async () => {
  const fixture = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json', import.meta.url,
  ), 'utf8'));
  const { proofValue: _proofValue, ...proofConfiguration } = fixture.securedCredential.proof;
  assert.equal(Buffer.from(await credentialSignatureInput(
    fixture.unsecuredCredential, proofConfiguration,
  )).toString('hex'), fixture.signatureInputHex);
  await verifyVerifiableCredential(fixture.securedCredential, fixture.key.publicKeyJwk);
  const publicKeyMultibase = ed25519PublicKeyMultibase(fixture.key.publicKeyJwk);
  assert.match(publicKeyMultibase, /^z6Mk/);
  const issuer = fixture.securedCredential.issuer;
  const verificationMethod = fixture.securedCredential.proof.verificationMethod;
  const didDocument = {
    '@context': ['https://www.w3.org/ns/did/v1'], id: issuer, controller: issuer,
    verificationMethod: [{ id: verificationMethod, type: 'Multikey', controller: issuer, publicKeyMultibase }],
    assertionMethod: [verificationMethod],
  };
  await verifyVerifiableCredentialWithDidDocument(fixture.securedCredential, didDocument);
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(fixture.securedCredential, {
    ...didDocument, assertionMethod: [],
  }), /vp_credential_invalid/);
  await assert.rejects(verifyVerifiableCredentialWithDidDocument(fixture.securedCredential, {
    ...didDocument, verificationMethod: [{ ...didDocument.verificationMethod[0], controller: 'did:oan:attacker' }],
  }), /vp_credential_invalid/);
  for (const invalidDocument of [
    { ...didDocument, id: 'did:oan:attacker' },
    { ...didDocument, verificationMethod: [{ ...didDocument.verificationMethod[0], type: 'JsonWebKey2020' }] },
    { ...didDocument, verificationMethod: [{ ...didDocument.verificationMethod[0], publicKeyMultibase: 'z1111' }] },
    { ...didDocument, verificationMethod: [{ ...didDocument.verificationMethod[0], publicKeyJwk: fixture.key.publicKeyJwk }] },
  ]) await assert.rejects(
    verifyVerifiableCredentialWithDidDocument(fixture.securedCredential, invalidDocument),
    /vp_credential_invalid/,
  );
  await assert.rejects(verifyVerifiableCredential({
    ...fixture.securedCredential,
    credentialSubject: { ...fixture.securedCredential.credentialSubject, role: 'attacker' },
  }, fixture.key.publicKeyJwk), /vp_credential_invalid/);
});

test('historical dates, contexts and proof suites are rejected before verification', async () => {
  const fixture = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json', import.meta.url,
  ), 'utf8'));
  for (const credential of [
    { ...fixture.securedCredential, '@context': ['https://www.w3.org/2018/credentials/v1'] },
    { ...fixture.securedCredential, '@context': [...fixture.securedCredential['@context'], 'https://example.invalid/context'] },
    { ...fixture.securedCredential, type: ['ExampleCredential', 'VerifiableCredential'] },
    { ...fixture.securedCredential, issuanceDate: fixture.created },
    { ...fixture.securedCredential, validUntil: fixture.securedCredential.validFrom },
    { ...fixture.securedCredential, proof: { ...fixture.securedCredential.proof, created: 'not-a-time' } },
    { ...fixture.securedCredential, proof: { ...fixture.securedCredential.proof, unexpected: true } },
    { ...fixture.securedCredential, proof: { ...fixture.securedCredential.proof, cryptosuite: 'Ed25519Signature2020' } },
  ]) await assert.rejects(verifyVerifiableCredential(credential, fixture.key.publicKeyJwk), /vp_credential_invalid/);
});

test('OAN credential types require the frozen Schema and status bindings', async () => {
  const fixture = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json', import.meta.url,
  ), 'utf8'));
  const credential = {
    ...fixture.securedCredential,
    type: ['VerifiableCredential', 'OANResourceRegistrationCredential'],
    credentialStatus: { id: 'https://registrar.example/status/1', type: 'OANCredentialStatus' },
    credentialSchema: {
      id: 'https://www.openagenet.xyz/schemas/credentials/OANResourceRegistrationCredential.json',
      type: 'JsonSchema',
    },
    credentialSubject: {
      id: 'did:oan:TEST:resource', resourceType: 'agent_service', subjectType: 'agent_service',
      registrarDid: 'did:oan:TEST:registrar', didDocumentHash: `sha256:${'1'.repeat(64)}`,
      metadataHash: `sha256:${'2'.repeat(64)}`, packageHash: `sha256:${'3'.repeat(64)}`,
      packageVersion: '1.0.0', hashAlgorithm: 'sha256', authorizedDomains: [],
      externalIdentifiers: [], lifecycleState: 'active',
    },
  };
  assert.doesNotThrow(() => validateOanCredentialSchemaBindings(credential));
  assert.throws(() => validateOanCredentialSchemaBindings({
    ...credential, credentialSchema: { ...credential.credentialSchema, id: 'https://example.invalid/schema' },
  }), /vp_credential_invalid/);
  assert.throws(() => validateOanCredentialSchemaBindings({ ...credential, credentialStatus: undefined }), /vp_credential_invalid/);
  assert.throws(() => validateOanCredentialSchemaBindings({ ...credential, unknownTerm: true }), /vp_credential_invalid/);
  assert.throws(() => validateOanCredentialSchemaBindings({
    ...credential, credentialSubject: { ...credential.credentialSubject, unknownClaim: true },
  }), /vp_credential_invalid/);
  assert.throws(() => validateOanCredentialSchemaBindings({
    ...credential, credentialStatus: { ...credential.credentialStatus, status: 'active' },
  }), /vp_credential_invalid/);

  const capability = {
    ...fixture.securedCredential,
    type: ['VerifiableCredential', 'OANSelfClaimedCapabilityCredential'],
    credentialSubject: { id: 'did:oan:TEST:resource', capability: 'summarize', claim: { languages: ['zh'] } },
    credentialSchema: {
      id: 'https://www.openagenet.xyz/schemas/credentials/OANSelfClaimedCapabilityCredential.json',
      type: 'JsonSchema',
    },
  };
  assert.doesNotThrow(() => validateOanCredentialSchemaBindings(capability));
  assert.throws(() => validateOanCredentialSchemaBindings({
    ...capability, credentialStatus: { id: 'urn:status:1', type: 'UnknownStatus' },
  }), /vp_credential_invalid/);
});
