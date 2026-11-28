// Copyright (c) 2026 OpenAgenet contributors

/** Parse JSON while rejecting duplicate object keys before JSON.parse can erase them. */
export function parseJsonWithoutDuplicateKeys(input: string): unknown {
  const parser = new DuplicateKeyParser(input);
  parser.parseValue();
  parser.skipWhitespace();
  if (!parser.atEnd()) throw new Error("invalid_json");
  return JSON.parse(input) as unknown;
}

class DuplicateKeyParser {
  private static readonly maxDepth = 64;
  private position = 0;
  private depth = 0;
  constructor(private readonly input: string) {}

  atEnd(): boolean { return this.position === this.input.length; }

  skipWhitespace(): void {
    while (this.position < this.input.length && /\s/.test(this.input[this.position]!)) this.position += 1;
  }

  parseValue(): void {
    this.skipWhitespace();
    const token = this.input[this.position];
    if (token === "{" || token === "[") {
      if (this.depth >= DuplicateKeyParser.maxDepth) throw new Error("json_too_deep");
      this.depth += 1;
      try {
        if (token === "{") return this.parseObject();
        return this.parseArray();
      } finally {
        this.depth -= 1;
      }
    }
    if (token === '"') { this.parseString(); return; }
    if (token === "t") return this.consumeLiteral("true");
    if (token === "f") return this.consumeLiteral("false");
    if (token === "n") return this.consumeLiteral("null");
    if (token === "-" || (token !== undefined && /[0-9]/.test(token))) return this.parseNumber();
    throw new Error("invalid_json");
  }

  private parseObject(): void {
    this.position += 1;
    this.skipWhitespace();
    if (this.consumeIf("}")) return;
    const keys = new Set<string>();
    while (true) {
      this.skipWhitespace();
      const key = this.parseString();
      if (keys.has(key)) throw new Error("duplicate_json_key");
      keys.add(key);
      this.skipWhitespace();
      this.consumeExact(":");
      this.parseValue();
      this.skipWhitespace();
      if (this.consumeIf("}")) return;
      this.consumeExact(",");
    }
  }

  private parseArray(): void {
    this.position += 1;
    this.skipWhitespace();
    if (this.consumeIf("]")) return;
    while (true) {
      this.parseValue();
      this.skipWhitespace();
      if (this.consumeIf("]")) return;
      this.consumeExact(",");
    }
  }

  private parseString(): string {
    const start = this.position;
    this.consumeExact('"');
    let escaped = false;
    while (this.position < this.input.length) {
      const token = this.input[this.position++]!;
      if (escaped) { escaped = false; continue; }
      if (token === "\\") { escaped = true; continue; }
      if (token === '"') return JSON.parse(this.input.slice(start, this.position)) as string;
      if (token.charCodeAt(0) <= 0x1f) throw new Error("invalid_json");
    }
    throw new Error("invalid_json");
  }

  private parseNumber(): void {
    const start = this.position;
    while (this.position < this.input.length && !/[\s,\]}]/.test(this.input[this.position]!)) this.position += 1;
    const value = this.input.slice(start, this.position);
    if (typeof JSON.parse(value) !== "number") throw new Error("invalid_json");
  }

  private consumeLiteral(literal: string): void {
    if (!this.input.startsWith(literal, this.position)) throw new Error("invalid_json");
    this.position += literal.length;
  }

  private consumeIf(expected: string): boolean {
    if (this.input[this.position] !== expected) return false;
    this.position += 1;
    return true;
  }

  private consumeExact(expected: string): void {
    if (!this.consumeIf(expected)) throw new Error("invalid_json");
  }
}
