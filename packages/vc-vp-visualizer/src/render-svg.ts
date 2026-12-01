// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { fieldLabel, text } from "./locales/index.js";
import type { JsonValue, VcVpViewModel } from "./model.js";

interface SvgLine {
  text: string;
  level: number;
  kind: "title" | "section" | "field" | "warning" | "footer";
}

export function renderVcVpSvg(model: VcVpViewModel): string {
  const lines = modelLines(model);
  const width = 1200;
  const padding = 36;
  const rowHeight = 28;
  const height = Math.max(220, padding * 2 + lines.reduce((sum, line) => sum + (line.kind === "title" ? 42 : rowHeight), 0));
  const dark = model.theme === "dark";
  const background = dark ? "#111827" : "#ffffff";
  const foreground = dark ? "#e5e7eb" : "#172033";
  const secondary = dark ? "#94a3b8" : "#64748b";
  const accent = dark ? "#93c5fd" : "#174ea6";
  const warning = dark ? "#fbbf24" : "#b45309";
  let y = padding;
  const content = lines.map((line) => {
    const title = line.kind === "title";
    const section = line.kind === "section";
    const color = line.kind === "warning" ? warning : line.kind === "footer" ? secondary : section ? accent : foreground;
    const size = title ? 26 : section ? 18 : line.kind === "footer" ? 13 : 15;
    const weight = title || section ? 700 : 400;
    y += title ? 30 : rowHeight;
    return `<text x="${padding + line.level * 24}" y="${y}" fill="${color}" font-size="${size}" font-weight="${weight}">${escapeXml(line.text)}</text>`;
  }).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="oan-viz-title"><title id="oan-viz-title">${escapeXml(model.title)}</title><rect width="${width}" height="${height}" rx="18" fill="${background}" stroke="${dark ? "#374151" : "#d6dbe5"}"/><g font-family="system-ui,-apple-system,Segoe UI,Noto Sans SC,Microsoft YaHei,sans-serif">${content}</g></svg>`;
}

function modelLines(model: VcVpViewModel): SvgLine[] {
  const lines: SvgLine[] = [{ text: model.title, level: 0, kind: "title" }];
  if (model.selfAsserted) lines.push({ text: text(model.locale, "ui.selfAsserted"), level: 0, kind: "section" });
  for (const item of model.warnings) lines.push(...wrapped(item.message, 0, "warning"));
  for (const section of model.sections) {
    lines.push({ text: section.title, level: 0, kind: "section" });
    for (const field of section.fields) lines.push(...valueLines(model, field.label, field.value, 1));
  }
  if (model.credentials && model.credentials.length > 0) {
    lines.push({ text: text(model.locale, "ui.credentials"), level: 0, kind: "section" });
    for (const item of model.credentials) {
      if (item.model) {
        lines.push({ text: `${item.index + 1}. ${item.model.title}`, level: 1, kind: "section" });
        for (const section of item.model.sections) {
          lines.push({ text: section.title, level: 2, kind: "field" });
          for (const field of section.fields) lines.push(...valueLines(item.model, field.label, field.value, 3));
        }
      } else if (item.hidden) {
        lines.push(...wrapped(`${item.index + 1}. ${text(model.locale, "ui.hidden")}`, 1, "field"));
      } else {
        const representation = item.representation ? `${item.representation}: ` : "";
        lines.push(...wrapped(`${item.index + 1}. ${representation}${item.error?.message ?? text(model.locale, "ui.unsupportedCredential")}`, 1, "warning"));
      }
    }
  }
  return lines;
}

function valueLines(model: VcVpViewModel, label: string, value: JsonValue, level: number): SvgLine[] {
  if (Array.isArray(value)) {
    if (value.every((item) => item === null || typeof item !== "object")) {
      return wrapped(`${label}: ${value.map((item) => item === null ? "null" : String(item)).join(", ")}`, level, "field");
    }
    const lines: SvgLine[] = [{ text: `${label}:`, level, kind: "field" }];
    value.forEach((item, index) => lines.push(...valueLines(model, String(index + 1), item, level + 1)));
    return lines;
  }
  if (value !== null && typeof value === "object") {
    const lines: SvgLine[] = [{ text: `${label}:`, level, kind: "field" }];
    Object.entries(value).filter(([key]) => key !== "@context")
      .forEach(([key, item]) => lines.push(...valueLines(model, fieldLabel(model.locale, key), item, level + 1)));
    return lines;
  }
  return wrapped(`${label}: ${value === null ? "null" : String(value)}`, level, "field");
}

function wrapped(value: string, level: number, kind: SvgLine["kind"]): SvgLine[] {
  const limit = Math.max(34, 106 - level * 5);
  const output: string[] = [];
  let current = "";
  let width = 0;
  for (const character of Array.from(value)) {
    const size = /[\u2E80-\u9FFF\uF900-\uFAFF]/u.test(character) ? 2 : 1;
    if (width + size > limit && current) {
      output.push(current);
      current = "";
      width = 0;
    }
    current += character;
    width += size;
  }
  if (current || output.length === 0) output.push(current);
  return output.map((textValue) => ({ text: textValue, level, kind }));
}

function escapeXml(value: string): string {
  return safeText(value).replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;").replace(/"/gu, "&quot;").replace(/'/gu, "&apos;");
}

function safeText(value: string): string {
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu, "�");
}
