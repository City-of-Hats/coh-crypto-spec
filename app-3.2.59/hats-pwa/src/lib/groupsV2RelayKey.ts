// E01-e: the Groups v2 notification relay public key this app build trusts (P-256, uncompressed,
// hex). Set at release time from the key generated on the server; wake handles are sealed only to
// this key, and a service serving another key gets none. Empty: no Groups v2 notices.
// Production key generated on the API host 11 Nov 2026 11:35 UTC; SHA-256 1ee899ce5e8f5f8121d3400742fd6d6f362bff49078dd91089df33c40c0e60b4.
export const GROUPS_V2_RELAY_PUBLIC_KEY =
  '04e550bbd7223e4414c0e68581f58452d50925ae7c4a1ca545cbdd51e74dd94660c0b148ea06e75a19e976a506c49c1dd3d270d1addc74dcc1bb8ceefeaa8f30db'
