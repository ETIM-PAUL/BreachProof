// Testnet deployment the page talks to. Update after each deployment (deployments/testnet.toml).
export const RPC_URL = "https://soroban-testnet.stellar.org";
export const NETWORK_PASSPHRASE = "Test SDF Network ; September 2015";
export const EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";

export const BOUNTY_CONTRACT = "CDR6ONPP6VZVIYCRJDNHP2NWPAIGNQLNHJX6LR5ATTRG6XCRCXR6GENR";
/** Used only to simulate read-only calls; it just has to be an existing account. */
export const READ_ACCOUNT = "GARBZVYOIUVUUQLTEZ7CEJYFZJCBOZD7ZY6X24DGBKR4JQACHVH4F75A";

export const NATIVE_XLM_CONTRACT = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
/** zkVM program the vault accepts proofs from (exploit guest, as built in the prover container). */
export const EXPLOIT_IMAGE_ID = "0d429d3aaee72a296452c8a7d46b3eee0a08071d33ba0f280163a315bd9bef86";

export const DEMO = {
  vault: "CDWSDCCCCECVE7WPID2BRKPXPP67WLCZNSWRN2SUIRGX6XJB7RBPQLKP",
  token: "CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO",
};
