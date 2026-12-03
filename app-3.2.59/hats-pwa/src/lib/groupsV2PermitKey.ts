// E01-f: the Groups v2 ownership permit public key this app build trusts (hex). Set at release time
// from the key generated on the server; one key for every account, so permit spends cannot be tied
// to accounts. Empty: this build creates groups without permits (refused once the service needs them).
// Production key generated on the API host 11 Nov 2026 13:08 UTC; SHA-256 c7f7ab0b130b57f6cb645aab667133f51d08ddf4c53aea76a39076639adfc94e.
export const GROUPS_V2_PERMIT_PUBLIC_KEY =
  '019a788bf55b499bda758cf3cb89ef0bc3ad112d8ab016dd3dbe52385ca880eb3501a483a15864a6b1c44cb4844630bf537435ce31e8fda42119b5efa0d8bc08d94b0146bc837108b2b0638c4922a8dd1fee5d74f9e7c60ebfffdb235a3612866aab4f'
