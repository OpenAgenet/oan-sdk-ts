// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { BrowserPngOptions } from "./model.js";

export async function svgToPng(svg: string, options: BrowserPngOptions = {}): Promise<Blob> {
  if (typeof document === "undefined" || typeof Image === "undefined" || typeof URL === "undefined") {
    throw new Error("png_export_unavailable");
  }
  const dimensions = svg.match(/<svg[^>]*\bwidth="(\d+)"[^>]*\bheight="(\d+)"/u);
  if (!dimensions) throw new Error("png_export_failed");
  const width = Number(dimensions[1]);
  const height = Number(dimensions[2]);
  const scale = options.scale ?? 1;
  if (!Number.isFinite(scale) || scale <= 0 || scale > 4) throw new Error("png_export_failed");
  const source = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(source);
  try {
    const image = await loadImage(url);
    const canvas = document.createElement("canvas");
    canvas.width = Math.ceil(width * scale);
    canvas.height = Math.ceil(height * scale);
    const context = canvas.getContext("2d");
    if (!context) throw new Error("png_export_failed");
    context.fillStyle = options.background ?? "#ffffff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    return await canvasBlob(canvas);
  } finally {
    URL.revokeObjectURL(url);
  }
}

function loadImage(url: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("png_export_failed"));
    image.src = url;
  });
}

function canvasBlob(canvas: HTMLCanvasElement): Promise<Blob> {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => blob ? resolve(blob) : reject(new Error("png_export_failed")), "image/png");
  });
}
