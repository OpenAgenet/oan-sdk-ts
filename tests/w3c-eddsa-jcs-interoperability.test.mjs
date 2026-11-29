// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { decode, encode } from 'base58-universal';
import {
  createSignCryptosuite,
  createVerifyCryptosuite,
} from '@digitalbazaar/eddsa-jcs-2022-cryptosuite';
import * as Ed25519Multikey from '@digitalbazaar/ed25519-multikey';
import {
  createJwkOanSigner,
  ed25519PublicKeyMultibase,
  signVerifiableCredential,
  signVerifiablePresentation,
  verifyVerifiableCredentialWithDidDocument,
  verifyVerifiablePresentationProof,
} from '../packages/sdk-ts/src/index.js';

async function fixture() {
  return JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vc/oan-vc-cross-language.json', import.meta.url,
  ), 'utf8'));
}

async function externalKeyPair(value) {
  return Ed25519Multikey.fromJwk({
    jwk: value.key.privateKeyJwk,
    secretKey: true,
    id: value.key.id,
    controller: value.unsecuredCredential.issuer,
  });
}

function didDocument(value) {
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: value.unsecuredCredential.issuer,
    controller: value.unsecuredCredential.issuer,
    verificationMethod: [{
      id: value.key.id,
      type: 'Multikey',
      controller: value.unsecuredCredential.issuer,
      publicKeyMultibase: ed25519PublicKeyMultibase(value.key.publicKeyJwk),
    }],
    assertionMethod: [value.key.id],
  };
}

test('Digital Bazaar verifies a credential signed by OAN', async () => {
  const value = await fixture();
  const signer = await createJwkOanSigner(value.key.id, value.key.privateKeyJwk);
  const credential = await signVerifiableCredential(
    value.unsecuredCredential, signer, value.created,
  );
  const { proofValue, ...proof } = credential.proof;
  const { proof: _proof, ...unsecuredCredential } = credential;
  const suite = createVerifyCryptosuite();
  const verifyData = await suite.createVerifyData({
    cryptosuite: suite,
    document: structuredClone(unsecuredCredential),
    proof: structuredClone(proof),
  });
  const keyPair = await externalKeyPair(value);
  assert.equal(await keyPair.verifier().verify({
    data: verifyData,
    signature: decode(proofValue.slice(1)),
  }), true);
});

test('OAN verifies a credential signed by Digital Bazaar', async () => {
  const value = await fixture();
  const proof = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: value.created,
    verificationMethod: value.key.id,
    proofPurpose: 'assertionMethod',
  };
  const suite = createSignCryptosuite();
  const verifyData = await suite.createVerifyData({
    cryptosuite: suite,
    document: structuredClone(value.unsecuredCredential),
    proof,
  });
  const keyPair = await externalKeyPair(value);
  const signature = await keyPair.signer().sign({ data: verifyData });
  const credential = {
    ...structuredClone(value.unsecuredCredential),
    proof: { ...proof, proofValue: `z${encode(signature)}` },
  };
  await verifyVerifiableCredentialWithDidDocument(credential, didDocument(value));
});

test('Digital Bazaar verifies a presentation signed by OAN', async () => {
  const value = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vp/oan-vp-cross-language.json', import.meta.url,
  ), 'utf8'));
  const credentialFixture = await fixture();
  const signer = await createJwkOanSigner(value.key.id, credentialFixture.key.privateKeyJwk);
  const presentation = await signVerifiablePresentation({
    presentation: value.unsignedPresentation,
    request: value.request,
    signer,
    created: value.unsignedPresentation.presentationContext.createdAt,
  });
  const { proofValue, ...proof } = presentation.proof;
  const { proof: _proof, ...unsignedPresentation } = presentation;
  const suite = createVerifyCryptosuite();
  const verifyData = await suite.createVerifyData({
    cryptosuite: suite,
    document: structuredClone(unsignedPresentation),
    proof: structuredClone(proof),
  });
  const keyPair = await externalKeyPair({
    ...credentialFixture,
    key: { ...credentialFixture.key, id: value.key.id },
    unsecuredCredential: { issuer: value.unsignedPresentation.holder },
  });
  assert.equal(await keyPair.verifier().verify({
    data: verifyData,
    signature: decode(proofValue.slice(1)),
  }), true);
});

test('OAN verifies a presentation signed by Digital Bazaar', async () => {
  const value = JSON.parse(await readFile(new URL(
    '../../oan-protocol-common/test-fixtures/vp/oan-vp-cross-language.json', import.meta.url,
  ), 'utf8'));
  const credentialFixture = await fixture();
  const proof = structuredClone(value.proofOptions);
  const suite = createSignCryptosuite();
  const verifyData = await suite.createVerifyData({
    cryptosuite: suite,
    document: structuredClone(value.unsignedPresentation),
    proof,
  });
  const keyPair = await externalKeyPair({
    ...credentialFixture,
    key: { ...credentialFixture.key, id: value.key.id },
    unsecuredCredential: { issuer: value.unsignedPresentation.holder },
  });
  const signature = await keyPair.signer().sign({ data: verifyData });
  await verifyVerifiablePresentationProof({
    ...structuredClone(value.unsignedPresentation),
    proof: { ...proof, proofValue: `z${encode(signature)}` },
  }, credentialFixture.key.publicKeyJwk);
});
