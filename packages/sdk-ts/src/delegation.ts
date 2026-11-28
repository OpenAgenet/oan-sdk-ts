// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

export const OAN_DELEGATION_CREDENTIAL = "OANDelegationCredential" as const;
export const DEFAULT_MAX_DELEGATION_DEPTH = 8;

export interface DelegationCredentialSubject {
  id: string;
  delegator: string;
  delegatee: string;
  resourceScopes: string[];
  operations: string[];
  purposeDigest: string;
  validFrom: string;
  validUntil: string;
  mayDelegate: boolean;
  maxDepth: number;
  upstreamCredentialDigest?: string;
}

export interface ResolvedDelegationLink {
  credentialDigest: string;
  subject: DelegationCredentialSubject;
  active: boolean;
}

export type DelegationErrorCode =
  | "delegation_chain_empty"
  | "delegation_chain_too_deep"
  | "delegation_chain_broken"
  | "delegation_chain_cycle"
  | "delegation_expired_or_inactive"
  | "delegation_scope_expanded"
  | "delegation_operation_expanded"
  | "delegation_not_permitted";

export class DelegationError extends Error {
  constructor(public readonly code: DelegationErrorCode) {
    super(code);
    this.name = "DelegationError";
  }
}

export function validateDelegationChain(options: {
  chain: ResolvedDelegationLink[];
  expectedDelegator: string;
  expectedHolder: string;
  operation: string;
  resourceScope: string;
  now: string;
}): void {
  const { chain } = options;
  if (chain.length === 0) throw new DelegationError("delegation_chain_empty");
  if (chain.length > DEFAULT_MAX_DELEGATION_DEPTH) throw new DelegationError("delegation_chain_too_deep");
  const principals = new Set<string>();
  const digests = new Set<string>();
  const now = Date.parse(options.now);
  if (!Number.isFinite(now)) throw new DelegationError("delegation_expired_or_inactive");
  for (let index = 0; index < chain.length; index += 1) {
    const link = chain[index]!;
    const subject = link.subject;
    const validFrom = Date.parse(subject.validFrom);
    const validUntil = Date.parse(subject.validUntil);
    if (!link.active || !Number.isFinite(validFrom) || !Number.isFinite(validUntil)
      || validFrom >= validUntil || now < validFrom || now >= validUntil) {
      throw new DelegationError("delegation_expired_or_inactive");
    }
    if (subject.maxDepth < chain.length || subject.maxDepth > DEFAULT_MAX_DELEGATION_DEPTH || subject.maxDepth < 1) {
      throw new DelegationError("delegation_chain_too_deep");
    }
    if (digests.has(link.credentialDigest) || principals.has(subject.delegator) || subject.delegator === subject.delegatee) {
      throw new DelegationError("delegation_chain_cycle");
    }
    digests.add(link.credentialDigest);
    principals.add(subject.delegator);
    if (index === 0) {
      if (subject.delegator !== options.expectedDelegator || subject.upstreamCredentialDigest !== undefined) {
        throw new DelegationError("delegation_chain_broken");
      }
      continue;
    }
    const parent = chain[index - 1]!;
    if (parent.subject.delegatee !== subject.delegator || subject.upstreamCredentialDigest !== parent.credentialDigest) {
      throw new DelegationError("delegation_chain_broken");
    }
    if (!parent.subject.mayDelegate) throw new DelegationError("delegation_not_permitted");
    if (!isSubset(subject.operations, parent.subject.operations)) throw new DelegationError("delegation_operation_expanded");
    if (!isSubset(subject.resourceScopes, parent.subject.resourceScopes)) throw new DelegationError("delegation_scope_expanded");
  }
  const last = chain.at(-1)!.subject;
  if (last.delegatee !== options.expectedHolder) throw new DelegationError("delegation_chain_broken");
  if (!last.operations.includes(options.operation) || !last.resourceScopes.includes(options.resourceScope)) {
    throw new DelegationError("delegation_not_permitted");
  }
}

function isSubset(child: string[], parent: string[]): boolean {
  return child.every(value => parent.includes(value));
}
