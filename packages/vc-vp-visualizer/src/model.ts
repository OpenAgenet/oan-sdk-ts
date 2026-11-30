// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

export type VisualizerLocale = "zh-CN" | "en";
export type VisualizerTheme = "light" | "dark" | "print";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export interface VisualizerLimits {
  maxBytes?: number;
  maxCredentials?: number;
  maxDepth?: number;
  maxContainerEntries?: number;
  maxStringBytes?: number;
}

export interface VisualizerOptions {
  locale?: VisualizerLocale | string;
  theme?: VisualizerTheme;
  hiddenPaths?: string[];
  showRawJson?: boolean;
  limits?: VisualizerLimits;
}

export type VisualizerErrorCode =
  | "invalid_input"
  | "invalid_json"
  | "duplicate_json_key"
  | "unsafe_json_value"
  | "input_too_large"
  | "container_too_large"
  | "string_too_large"
  | "json_too_deep"
  | "unsupported_version"
  | "unsupported_credential_representation"
  | "not_vc_or_vp"
  | "ambiguous_object_type"
  | "invalid_hidden_path"
  | "png_export_unavailable"
  | "png_export_failed";

export interface VisualizerError {
  code: VisualizerErrorCode;
  message: string;
  path?: string;
}

export type VisualizationResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: VisualizerError };

export interface VisualizerWarning {
  code: "oan_profile_mismatch" | "proof_not_provided" | "content_not_expanded" | "generic_template";
  message: string;
  path?: string;
}

export interface ViewField {
  key: string;
  label: string;
  path: string;
  value: JsonValue;
  missing?: boolean;
}

export interface ViewSection {
  id: string;
  title: string;
  fields: ViewField[];
}

export interface EmbeddedCredentialView {
  index: number;
  path: string;
  representation?: string;
  hidden?: boolean;
  model?: VcVpViewModel;
  error?: VisualizerError;
}

export interface VcVpViewModel {
  schemaVersion: "1";
  kind: "vc" | "vp";
  profile: "oan" | "generic";
  profileCompatible: boolean;
  selfAsserted?: boolean;
  locale: VisualizerLocale;
  theme: VisualizerTheme;
  title: string;
  typeNames: string[];
  sections: ViewSection[];
  warnings: VisualizerWarning[];
  hiddenPaths: string[];
  credentials?: EmbeddedCredentialView[];
  rawJson?: string;
}

export interface BrowserPngOptions {
  scale?: number;
  background?: string;
}
