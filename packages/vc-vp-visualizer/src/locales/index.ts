// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { VisualizerLocale } from "../model.js";
import { en } from "./en.js";
import { zhCN } from "./zh-CN.js";

const resources: Record<VisualizerLocale, Record<string, string>> = { en, "zh-CN": zhCN };

export function resolveLocale(locale: string | undefined): VisualizerLocale {
  return locale === "zh-CN" ? "zh-CN" : "en";
}

export function text(locale: VisualizerLocale, key: string): string {
  return resources[locale][key] ?? resources.en[key] ?? key.replace(/^[^.]+\./, "");
}

export function fieldLabel(locale: VisualizerLocale, key: string): string {
  return text(locale, `field.${key}`);
}

export function typeLabel(locale: VisualizerLocale, typeNames: readonly string[], kind: "vc" | "vp"): string {
  const oanType = typeNames.find((value) => resources[locale][`type.${value}`] !== undefined);
  return oanType ? text(locale, `type.${oanType}`) : text(locale, `ui.${kind}`);
}
