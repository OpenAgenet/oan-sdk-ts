// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { readdir, readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";

const roots = ["packages"];
try {
  if ((await stat(resolve("dist", "packages"))).isDirectory()) roots.push("dist/packages");
} catch {}

const forbidden = [
  /\bCredentialV[12]\b/,
  /\bPresentationV[12]\b/,
  /\bLegacyCredential\b/,
  /\bvcV2[A-Z]\w*/,
  /\bvpV2[A-Z]\w*/,
  /oan-vp-v[12]/,
  /oan-vp-request-v[12]/,
  /CredentialRepresentationAdapter/,
  /oanNativeCredentialEnvelopeAdapter/,
  /unwrapCredentialForVerification/,
  /verifiable-presentation-v1/,
  /presentation-request-v1/,
  /verification-result-v1/,
  /\bVCDM_V[12]_CONTEXT\b/,
  /\bvcdm-v[12]-json-ld\b/,
];

async function files(directory) {
  const result = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) result.push(...await files(path));
    else if (/\.(?:ts|js|d\.ts)$/.test(entry.name)) result.push(path);
  }
  return result;
}

const violations = [];
const credentialPolicy = await readFile(resolve("packages/sdk-ts/src/credential-policy.ts"), "utf8");
if (/schemaVersion/.test(credentialPolicy)) {
  violations.push("packages/sdk-ts/src/credential-policy.ts:credential_schema_version_branch");
}

for (const root of roots) {
  for (const path of await files(resolve(root))) {
    const source = await readFile(path, "utf8");
    for (const pattern of forbidden) {
      const match = source.match(pattern);
      if (match) violations.push(`${path}:${match.index}:${match[0]}`);
    }
  }
}

if (violations.length) {
  throw new Error(`versioned_or_legacy_protocol_entry_detected\n${violations.join("\n")}`);
}

console.log("protocol architecture gate passed");
