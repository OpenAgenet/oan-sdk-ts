// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { fieldLabel, text } from "./locales/index.js";
import type { JsonValue, VcVpViewModel, ViewField } from "./model.js";

export const VC_VP_VISUALIZER_CSS = `
.oan-viz{box-sizing:border-box;border:1px solid #d6dbe5;border-radius:14px;background:#fff;color:#172033;font:14px/1.55 system-ui,-apple-system,"Segoe UI","Noto Sans SC","Microsoft YaHei",sans-serif;max-width:960px;padding:20px}.oan-viz[data-theme="dark"]{background:#111827;color:#e5e7eb;border-color:#374151}.oan-viz *{box-sizing:border-box}.oan-viz__header{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;border-bottom:1px solid #e5e7eb;padding-bottom:14px}.oan-viz[data-theme="dark"] .oan-viz__header{border-color:#374151}.oan-viz__title{font-size:22px;line-height:1.3;margin:0}.oan-viz__badge{border-radius:999px;background:#e8f0ff;color:#174ea6;padding:3px 10px;white-space:nowrap}.oan-viz[data-self-asserted="true"]>.oan-viz__header .oan-viz__badge{background:#f3e8ff;color:#7e22ce}.oan-viz[data-theme="dark"] .oan-viz__badge{background:#1e3a5f;color:#bfdbfe}.oan-viz[data-theme="dark"][data-self-asserted="true"]>.oan-viz__header .oan-viz__badge{background:#3b1d5a;color:#e9d5ff}.oan-viz__notice{background:#fff8e6;border-left:4px solid #d97706;margin:14px 0;padding:9px 12px}.oan-viz__section{margin-top:18px}.oan-viz__section h3{font-size:16px;margin:0 0 8px}.oan-viz__fields{display:grid;grid-template-columns:minmax(150px,220px) minmax(0,1fr);gap:0;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden}.oan-viz[data-theme="dark"] .oan-viz__fields{border-color:#374151}.oan-viz__key,.oan-viz__value{border-bottom:1px solid #e5e7eb;padding:8px 10px;min-width:0}.oan-viz[data-theme="dark"] .oan-viz__key,.oan-viz[data-theme="dark"] .oan-viz__value{border-color:#374151}.oan-viz__key{background:#f8fafc;font-weight:600}.oan-viz[data-theme="dark"] .oan-viz__key{background:#1f2937}.oan-viz__value{overflow-wrap:anywhere}.oan-viz__fields>:nth-last-child(-n+2){border-bottom:0}.oan-viz__nested{margin:0;padding-left:18px}.oan-viz__object{display:grid;gap:6px}.oan-viz__object-row{display:grid;grid-template-columns:minmax(120px,180px) minmax(0,1fr);gap:8px}.oan-viz__object-key{font-weight:600}.oan-viz__credential{border:1px solid #cbd5e1;border-radius:10px;margin-top:10px;padding:12px}.oan-viz[data-theme="dark"] .oan-viz__credential{border-color:#475569}.oan-viz__raw{white-space:pre-wrap;overflow-wrap:anywhere;background:#0f172a;color:#e2e8f0;border-radius:8px;padding:12px}.oan-viz__footer{color:#64748b;font-size:12px;margin-top:16px}.oan-viz[data-theme="dark"] .oan-viz__footer{color:#94a3b8}@media(max-width:640px){.oan-viz__fields{grid-template-columns:1fr}.oan-viz__key{border-bottom:0}.oan-viz__fields>:nth-last-child(-n+2){border-bottom:1px solid #e5e7eb}.oan-viz__fields>:last-child{border-bottom:0}}
`.trim();

export function renderVcVpHtml(model: VcVpViewModel): string {
  return renderModel(model, false);
}

function renderModel(model: VcVpViewModel, embedded: boolean): string {
  const sections = model.sections.map((section) => {
    const fields = section.fields.map((field) => renderField(model, field)).join("");
    return `<section class="oan-viz__section" data-section="${escapeHtml(section.id)}"><h3>${escapeHtml(section.title)}</h3><div class="oan-viz__fields">${fields}</div></section>`;
  }).join("");
  const warnings = model.warnings.length === 0 ? "" : `<div class="oan-viz__notice">${model.warnings.map((item) => `<div>${escapeHtml(item.message)}</div>`).join("")}</div>`;
  const credentials = !model.credentials || model.credentials.length === 0 ? "" : `<section class="oan-viz__section"><h3>${escapeHtml(text(model.locale, "ui.credentials"))}</h3>${model.credentials.map((item) => {
    if (item.model) return `<div class="oan-viz__credential" data-index="${item.index}">${renderModel(item.model, true)}</div>`;
    if (item.hidden) return `<div class="oan-viz__credential" data-index="${item.index}">${escapeHtml(text(model.locale, "ui.hidden"))}</div>`;
    const representation = item.representation ? `${item.representation}: ` : "";
    return `<div class="oan-viz__credential" data-index="${item.index}">${escapeHtml(`${representation}${item.error?.message ?? text(model.locale, "ui.unsupportedCredential")}`)}</div>`;
  }).join("")}</section>`;
  const raw = model.rawJson === undefined ? "" : `<details class="oan-viz__section"><summary>${escapeHtml(text(model.locale, "ui.rawJson"))}</summary><pre class="oan-viz__raw">${escapeHtml(model.rawJson)}</pre></details>`;
  const tag = embedded ? "div" : "article";
  const badge = model.selfAsserted ? text(model.locale, "ui.selfAsserted") : model.profile === "oan" ? "OAN" : model.kind.toUpperCase();
  return `<${tag} class="oan-viz" data-kind="${model.kind}" data-profile="${model.profile}" data-theme="${model.theme}" data-self-asserted="${model.selfAsserted === true}" lang="${model.locale}"><header class="oan-viz__header"><h2 class="oan-viz__title">${escapeHtml(model.title)}</h2><span class="oan-viz__badge">${escapeHtml(badge)}</span></header>${warnings}${sections}${credentials}${raw}</${tag}>`;
}

function renderField(model: VcVpViewModel, field: ViewField): string {
  return `<div class="oan-viz__key" data-path="${escapeHtml(field.path)}">${escapeHtml(field.label)}</div><div class="oan-viz__value">${renderValue(model, field.value, field.path)}</div>`;
}

function renderValue(model: VcVpViewModel, value: JsonValue, path: string): string {
  if (Array.isArray(value)) {
    if (value.every((item) => item === null || typeof item !== "object")) {
      return `<span>${escapeHtml(value.map((item) => item === null ? "null" : String(item)).join(", "))}</span>`;
    }
    return `<ol class="oan-viz__nested">${value.map((item, index) => `<li>${renderValue(model, item, `${path}/${index}`)}</li>`).join("")}</ol>`;
  }
  if (value !== null && typeof value === "object") {
    return `<div class="oan-viz__object">${Object.entries(value).filter(([key]) => key !== "@context").map(([key, item]) => `<div class="oan-viz__object-row"><span class="oan-viz__object-key">${escapeHtml(fieldLabel(model.locale, key))}</span><span>${renderValue(model, item, `${path}/${escapePointer(key)}`)}</span></div>`).join("")}</div>`;
  }
  return `<span>${escapeHtml(value === null ? "null" : String(value))}</span>`;
}

function escapeHtml(value: string): string {
  return safeText(value).replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;").replace(/"/gu, "&quot;").replace(/'/gu, "&#39;");
}

function safeText(value: string): string {
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu, "�");
}

function escapePointer(value: string): string {
  return value.replace(/~/gu, "~0").replace(/\//gu, "~1");
}
