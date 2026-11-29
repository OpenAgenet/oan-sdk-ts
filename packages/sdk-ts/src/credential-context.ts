// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import contextDocument from './oan-credential-context.json' with { type: 'json' };
import { OAN_CREDENTIAL_CONTEXT } from './credential-representation.js';

export const OAN_CREDENTIAL_CONTEXT_DIGEST = 'sha256:1ecec7df262c587751aa97dc4fd4085d411f897039ff11f8445fb54a8d0609cb';

export function loadOanCredentialContext(url: string): {
  contextUrl: null;
  documentUrl: string;
  document: Record<string, unknown>;
} {
  if (url !== OAN_CREDENTIAL_CONTEXT) throw new Error('vp_context_unsupported');
  return { contextUrl: null, documentUrl: url, document: structuredClone(contextDocument) };
}
