// Testnet deployment the page talks to. Update after each deployment (deployments/testnet.toml).
export const RPC_URL = "https://soroban-testnet.stellar.org";
export const NETWORK_PASSPHRASE = "Test SDF Network ; September 2015";
export const HORIZON_URL = "https://horizon-testnet.stellar.org";
export const EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";

/** Test scripts under node can point at another deployment with the BOUNTY env var; the browser always uses the default. */
export const BOUNTY_CONTRACT: string = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.BOUNTY ?? "CCX3DETT6GFB3LETKVGPUJ6HLMLXVLQVEBYMFRWLOAWIR6U7KA6PJUW5";
/** Used only to simulate read-only calls; it just has to be an existing account. */
export const READ_ACCOUNT = "GARBZVYOIUVUUQLTEZ7CEJYFZJCBOZD7ZY6X24DGBKR4JQACHVH4F75A";

export const NATIVE_XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
/** zkVM program the vault accepts proofs from (exploit guest, as built in the prover container). */
export const EXPLOIT_IMAGE_ID = "c83a67f39dd6823f94560175400c3c28e4672d0c55903625a5572a3346032e5d";

export const DEMO = {
  vault: "CAAT3UWS7XFTZ6Q5UQKB6J7TAF6X4D3LVKXURPXHYOJXY7Q6XBOBADOJ",
  token: "CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO",
};
