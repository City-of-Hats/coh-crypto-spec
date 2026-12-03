# Groups v2 eligibility credential — protocol description for review (E01-a, 11 Nov 2026)

Spike crate `coh-groups-credential` (`src/lib.rs`), built on `cmz` 0.4.1 (µCMZ keyed-verification
anonymous credentials, Ristretto255, MIT). Not deployed. Design context:
`E01-PRIVATE-MEMBERSHIP-DESIGN.md`.

## Parties and keys

- **Issuer/verifier (CoH):** one µCMZ key pair for credential type `Elig`. The account service
  issues; the group service verifies (keyed verification: both hold the secret key).
- **Client (device):** holds its current credential, including the hidden attribute `k`, in
  protected storage.

## Credential `Elig { k, expires, tier }` (all scalars, all hidden in every presentation)

| Attribute | Set by | Meaning |
|---|---|---|
| `k` | joint (J) at first issue, then carried | account's private group secret; issuer never learns it |
| `expires` | issuer (S) | minute (since Unix epoch) after which the credential is invalid: issue minute + 5 |
| `tier` | issuer (S) | 0 free, 1 premium (unused until allowances) |

## Protocols (`muCMZProtocol!` statements, exactly as in the code)

1. `issue_first`: issue `N: Elig { k: J, expires: S, tier: S }`. Run once per account by the
   account service after its normal authentication (it records that the account has a `k`).
2. `renew`: show `O: Elig { k: H, expires: H, tier: H }`, issue `N: Elig { k: H, expires: S,
   tier: S }` with `N.k = O.k`. Run by the account service after normal authentication; `O` may be
   expired. Keeps `k` (so pseudonyms, one-membership and bans survive renewal).
3. `present<now, limit>`: show `C: Elig { all H }` with `(now..limit).contains(C.expires)`.
4. `present_nym<now, limit, @Base, @Nym>`: as 3, plus `Base = C.k * Nym`, where
   `Base = hash_to_ristretto("COH_GROUPS_V2_NYM_RISTRETTO_XMD:SHA-512_RO_V1_", group_id)` and the
   client sends `Nym = k^{-1} * Base` (Dodis–Yampolskiy-style VRF output, as in the `cmz`
   rate-limiting example).

Session ids (Fiat–Shamir domain separation): fixed labels per protocol; presentations append the
length-prefixed caller context (method, path, server nonce, group id...), so a presentation
verifies only for that context.

## Wire format of a presentation

`claimed_minute (8 bytes BE) || [Nym (32 bytes) ||] cmz Request bytes`

The verifier accepts `claimed_minute` only within ±1 minute of its own clock, then checks the proof
with `now = claimed − 1`, `limit = claimed + 5 + 1 + 1` (i.e. expires ∈ [claimed − 1, claimed + 6]).
The claimed minute is coarse and identical for all presentations in that minute.

## Intended properties (to confirm in review)

1. **Unforgeability:** without the issuer key, no valid presentation; MAC binds all attributes.
2. **Unlinkability:** presentations of one credential, and of successive credentials of one
   account, are unlinkable to each other and to issuance (except through `Nym` in the same group,
   by design, and the coarse minute).
3. **Pseudonym:** `Nym` is fixed for (account `k`, group) and unlinkable across groups (DDH-based,
   as for the DY VRF); a client cannot present another account's `Nym` (needs its `k`).
4. **Renewal continuity:** a renewed credential has the same `k`; a client cannot switch to a
   different `k` (would need a valid credential with that `k`).
5. **Revocation (P05):** a revoked account receives no renewal; its last credential fails within
   5 minutes (+1 minute clock margin).

## Questions for the reviewer

1. Is the DY-VRF pseudonym inside a µCMZ presentation sound as used (k ≠ 0 with overwhelming
   probability from joint creation; `Nym` revealed before the proof)?
2. Range proof `(now..limit).contains(expires)` with public bounds: any leakage beyond membership?
3. Revealing the coarse claimed minute: acceptable anonymity-set cost?
4. Same key for issuance (account service) and verification (group service): what must be kept
   apart operationally (logs, timing) so the two cannot be joined? (P01 combined records.)
5. Lost-device re-issue: a new `k` lets a banned account return; proposed rule is a rate-limited
   reset (e.g. once per 30 days, logged at the account service only). Better options?
6. `cmz` 0.4.1 maturity and the `sigma-proofs`/`bls12_381` dependency pin (0.9.0, as in cmz's
   own lock file; 0.9.1 does not compile with these features).

## Measured (50 runs each, µs; presentation ≈ 0.8 KB)

| Operation | Mac (M-series) | Android emulator (arm64) | iPhone 14 simulator |
|---|---|---|---|
| client: build presentation | 732 | 802 | 765 |
| server: verify presentation | 546 | 616 | 584 |
| client: presentation with pseudonym | 812 | 870 | 830 |
| server: verify with pseudonym | 582 | 651 | 616 |
| server: renew | 649 | 697 | 653 |
| client: renew (request + finish) | 658 | 717 | 659 |

Emulator and simulator run on the Mac's processor; a real low-end phone will be slower (to measure
on a device). WebAssembly: the library compiles for `wasm32-unknown-unknown`; browser timing waits
for JavaScript bindings (E01-c).
