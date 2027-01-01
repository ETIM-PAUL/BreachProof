// Testnet deployment the page talks to. Update after each deployment (deployments/testnet.toml).
export const RPC_URL = "https://soroban-testnet.stellar.org";
export const NETWORK_PASSPHRASE = "Test SDF Network ; September 2015";
export const HORIZON_URL = "https://horizon-testnet.stellar.org";
export const EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";

/** Test scripts under node can point at another deployment with the BOUNTY env var; the browser always uses the default. */
export const BOUNTY_CONTRACT: string = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.BOUNTY ?? "CAFIMSPOBTUOT7XPRSQ2DEEEPXNTVH5FQ6W7M3DML633SYEC6RESP7BJ";
/** Used only to simulate read-only calls; it just has to be an existing account. */
export const READ_ACCOUNT = "GARBZVYOIUVUUQLTEZ7CEJYFZJCBOZD7ZY6X24DGBKR4JQACHVH4F75A";

export const NATIVE_XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
/** zkVM program the vault accepts proofs from (exploit guest, as built in the prover container). */
export const EXPLOIT_IMAGE_ID = "06581282bcce9fad71e13ca3e1e643b7238eda5ce4314152c21af0a1dc2a161d";

export const DEMO = {
  vault: "CBFQN47QWUM3IRB5MRPPHJOEG3BR5VFU6PQWUEOOCHISCGI7DKERET4D",
  token: "CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO",
};
