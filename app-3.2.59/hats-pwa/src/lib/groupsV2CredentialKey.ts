// E01-c2: the Groups v2 eligibility credential issuer public key this app build trusts (hex).
// Set at release time from the key generated on the server (coh-groups-credential-keygen prints
// it); the app refuses a service that serves any other key. Empty: Groups v2 is unavailable.
// Production key generated 11 Nov 2026 09:17 UTC; SHA-256 b4ad42f092cf8bb69b59317ffbb853690e72fe2a365c5257f7b6df1688b2c25d.
export const GROUPS_V2_CREDENTIAL_PUBLIC_KEY =
  '019859824c492989b89cb65aeffaf5a4d7dfbecbfa436ef7ef2ea7028dafabae5c015211038fb013026747c6f3775f469ed5891f863971f592bae9a896cd5b4f893e030656c203d73aa678051279696797c92f1775faca3fe56e18c93ec47811cb7f4a7c1a0aaba551d16d661d6735e3932268f915eb249b2ba78c27569d50a99bde59b4348dddb6165bd7b5c58008d1198984fa1291d604e99ac03520fec987f63221'
