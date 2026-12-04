declare module "jsonld-signatures" {
  const value: any;
  export default value;
}
declare module "@digitalbazaar/ed25519-signature-2020" {
  export const Ed25519Signature2020: any;
}

declare module "@digitalbazaar/ed25519-verification-key-2020" {
  export const Ed25519VerificationKey2020: any;
}

declare module "ed25519-signature-2020-context" {
  export const documentLoader: (url: string) => Promise<any>;
}

declare module "base58-universal" {
  export function encode(input: Uint8Array): string;
  export function decode(input: string): Uint8Array;
}

declare module "base64url-universal" {
  export function decode(input: string): Uint8Array;
  export function encode(input: Uint8Array): string;
}

declare module "@digitalbazaar/mldsa-multikey" {
  export function fromRaw(options: {
    algorithm: "ML-DSA-44";
    secretKey?: Uint8Array;
    publicKey: Uint8Array;
  }): Promise<any>;
  export function from(options: {key: Record<string, unknown>}): Promise<any>;
  export function generate(options: {
    nistSecurityLevel: 2;
    id?: string;
    controller?: string;
  }): Promise<any>;
}
