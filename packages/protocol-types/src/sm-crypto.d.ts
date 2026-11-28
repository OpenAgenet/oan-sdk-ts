// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

declare module "sm-crypto" {
  export const sm2: {
    doSignature(
      message: number[] | string,
      privateKey: string,
      options: {
        hash: boolean;
        der: boolean;
        publicKey: string;
        userId: string;
      },
    ): string;
    doVerifySignature(
      message: number[] | string,
      signature: string,
      publicKey: string,
      options: { hash: boolean; der: boolean; userId: string },
    ): boolean;
  };
}
