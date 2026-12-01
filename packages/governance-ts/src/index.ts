// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

export type GovernanceSubjectRole = "registrar" | "discovery" | "vc_issuer" | "unknown";

export const CREDENTIAL_REVOCATION_ACTIONS = {
  rootAddressSet: 61,
  rootAddressDisable: 62,
  rootIssuerStateCreate: 63,
  issuerRootProxy: 71,
  issuerRootOrIssuer: 72,
  issuerDirect: 73,
  issuerDisable: 74,
} as const;

export type CredentialRevocationPublishMode = "root_proxy" | "root_or_issuer" | "issuer_direct";
export type CredentialRevocationDeliveryStatus = "ready" | "leased" | "confirmed" | "retry" | "dead_letter";

export interface CredentialRevocationConfigPayload {
  actionType: number;
  subjectType: number;
  targetDid: string;
  issuerAuthorizationVersion: number;
  expectedConfigVersion: number;
}

export interface CredentialRevokedEvent {
  issuerStateId: string;
  credentialIdDigest: string;
  issuerSequence: number;
}

export interface CredentialRevocationPublishPayload {
  issuerDid: string;
  issuerStateId: string;
  credentialIdDigest: string;
  idempotencyKey: string;
  publishConfigVersion: number;
}

export function credentialRevocationConfigBcsBytes(payload: CredentialRevocationConfigPayload): Uint8Array {
  validateRevocationConfigPayload(payload);
  const did = new TextEncoder().encode(payload.targetDid);
  const length = encodeUleb128(did.length);
  const output = new Uint8Array(2 + length.length + did.length + 16);
  output[0] = payload.actionType;
  output[1] = payload.subjectType;
  output.set(length, 2);
  output.set(did, 2 + length.length);
  const view = new DataView(output.buffer);
  let offset = 2 + length.length + did.length;
  view.setBigUint64(offset, BigInt(payload.issuerAuthorizationVersion), true);
  offset += 8;
  view.setBigUint64(offset, BigInt(payload.expectedConfigVersion), true);
  return output;
}

export async function credentialRevocationConfigParamsHash(
  payload: CredentialRevocationConfigPayload,
): Promise<string> {
  return sha256Hex(credentialRevocationConfigBcsBytes(payload));
}

export async function credentialIdDigest(issuerDid: string, credentialId: string): Promise<string> {
  const encoder = new TextEncoder();
  const issuer = encoder.encode(issuerDid);
  const id = encoder.encode(credentialId);
  const payload = new Uint8Array(issuer.length + 1 + id.length);
  payload.set(issuer);
  payload.set(id, issuer.length + 1);
  return sha256Hex(payload);
}

export async function credentialRevocationIssuerKey(issuerDid: string): Promise<string> {
  return sha256Hex(new TextEncoder().encode(issuerDid));
}

export function canonicalCredentialRevocationHex32(value: string): string {
  const normalized = value.startsWith("0x") ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]{64}$/.test(normalized)) {
    throw new Error("credential_revocation_hex_32_invalid");
  }
  return normalized.toLowerCase();
}

export function validateCredentialRevocationPublishPayload(
  payload: CredentialRevocationPublishPayload,
): void {
  const issuerLength = new TextEncoder().encode(payload.issuerDid).length;
  if (issuerLength === 0 || issuerLength > 256) {
    throw new Error("credential_revocation_issuer_invalid");
  }
  try {
    canonicalCredentialRevocationHex32(payload.issuerStateId);
  } catch {
    throw new Error("credential_revocation_state_id_invalid");
  }
  try {
    canonicalCredentialRevocationHex32(payload.credentialIdDigest);
  } catch {
    throw new Error("credential_revocation_digest_invalid");
  }
  const idempotencyLength = new TextEncoder().encode(payload.idempotencyKey).length;
  if (
    idempotencyLength < 16
    || idempotencyLength > 256
    || payload.idempotencyKey.trim() !== payload.idempotencyKey
  ) {
    throw new Error("credential_revocation_idempotency_key_invalid");
  }
  if (!Number.isSafeInteger(payload.publishConfigVersion) || payload.publishConfigVersion <= 0) {
    throw new Error("credential_revocation_config_version_invalid");
  }
}

function validateRevocationConfigPayload(payload: CredentialRevocationConfigPayload): void {
  const actions = Object.values(CREDENTIAL_REVOCATION_ACTIONS) as number[];
  if (!actions.includes(payload.actionType)) throw new Error("credential_revocation_action_invalid");
  if (payload.subjectType < 0 || payload.subjectType > 255 || !Number.isInteger(payload.subjectType)) {
    throw new Error("credential_revocation_subject_type_invalid");
  }
  if (payload.targetDid.length === 0 || new TextEncoder().encode(payload.targetDid).length > 256) {
    throw new Error("credential_revocation_target_did_invalid");
  }
  for (const value of [payload.issuerAuthorizationVersion, payload.expectedConfigVersion]) {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error("credential_revocation_version_invalid");
  }
  if (payload.issuerAuthorizationVersion === 0) throw new Error("credential_revocation_authorization_version_invalid");
}

function encodeUleb128(input: number): Uint8Array {
  const bytes: number[] = [];
  let value = input;
  do {
    let byte = value & 0x7f;
    value = Math.floor(value / 128);
    if (value !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (value !== 0);
  return Uint8Array.from(bytes);
}

async function sha256Hex(payload: Uint8Array): Promise<string> {
  const bytes = new Uint8Array(payload);
  const digest = await crypto.subtle.digest("SHA-256", bytes.buffer);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

export interface GovernanceDecision {
  governanceActive: boolean;
  authorized: boolean;
  reason?: string;
  subjectType?: string;
  subjectTypeCode?: number;
  subjectDid: string;
  status?: string | null;
  effectiveFromMs?: number | null;
  expiresAtMs?: number | null;
  scope?: string;
  note?: string;
  interpretation?: string;
}

export interface GovernanceSummary {
  [key: string]: unknown;
}

export interface GovernanceSubjectListResponse {
  subjects?: Array<Record<string, unknown>>;
}

export interface GovernanceClientOptions {
  trustIndexerEndpoint?: string;
  fetchImpl?: typeof fetch;
}

export class GovernanceHttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly url: string,
    public readonly body: unknown,
  ) {
    super(`OAN governance HTTP ${status} ${url}`);
    this.name = "GovernanceHttpError";
  }
}

export class GovernanceClient {
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly options: GovernanceClientOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async getSummary(): Promise<GovernanceSummary> {
    return this.getJson(this.requireEndpoint("/v1/summary"));
  }

  async getStatus(): Promise<Record<string, unknown>> {
    return this.getJson(this.requireEndpoint("/v1/status"));
  }

  async listRegistrars(params: { status?: string; domain?: string } = {}): Promise<GovernanceSubjectListResponse> {
    return this.getJson(this.requireEndpoint(`/v1/registrars${buildQuery(params)}`));
  }

  async listDiscoveries(params: { status?: string; domain?: string } = {}): Promise<GovernanceSubjectListResponse> {
    return this.getJson(this.requireEndpoint(`/v1/discoveries${buildQuery(params)}`));
  }

  async listVcIssuers(params: { status?: string; domain?: string } = {}): Promise<GovernanceSubjectListResponse> {
    return this.getJson(this.requireEndpoint(`/v1/vc-issuers${buildQuery(params)}`));
  }

  async getGovernanceDecision(subjectType: number, subjectDid: string): Promise<GovernanceDecision> {
    const value = await this.getJson<Record<string, unknown>>(
      this.requireEndpoint(
        `/v1/subjects/${encodeURIComponent(String(subjectType))}/${encodeURIComponent(subjectDid)}/governance-active`,
      ),
    );
    return {
      governanceActive: Boolean(value.governance_active),
      authorized: Boolean(value.authorized),
      reason: stringOrUndefined(value.reason),
      subjectType: stringOrUndefined(value.subject_type),
      subjectTypeCode: numberOrUndefined(value.subject_type_code),
      subjectDid: String(value.subject_did ?? subjectDid),
      status: stringOrUndefined(value.status) ?? null,
      effectiveFromMs: numberOrUndefined(value.effective_from_ms) ?? null,
      expiresAtMs: numberOrUndefined(value.expires_at_ms) ?? null,
      scope: stringOrUndefined(value.scope),
      note: stringOrUndefined(value.note),
      interpretation:
        "Governance-visible chain state only. This does not by itself prove current Root-issued operational authorization.",
    };
  }

  private requireEndpoint(path: string): string {
    const endpoint = this.options.trustIndexerEndpoint;
    if (typeof endpoint !== "string" || endpoint.trim() === "") {
      throw new Error("missing_trustIndexerEndpoint");
    }
    return `${endpoint.replace(/\/+$/, "")}${path}`;
  }

  private async getJson<T>(url: string): Promise<T> {
    const response = await this.fetchImpl(url);
    const body = await response.json();
    if (!response.ok) {
      throw new GovernanceHttpError(response.status, url, body);
    }
    return body as T;
  }
}

export function subjectTypeCodeForRole(role: GovernanceSubjectRole): number | undefined {
  if (role === "registrar") return 1;
  if (role === "discovery") return 2;
  if (role === "vc_issuer") return 3;
  return undefined;
}

function buildQuery(params: Record<string, string | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (typeof value === "string" && value.length > 0) {
      search.set(key, value);
    }
  }
  const rendered = search.toString();
  return rendered ? `?${rendered}` : "";
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function numberOrUndefined(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}
