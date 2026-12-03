# Changelog

This records public repository changes. It is not a changelog for the complete deployed City of Hats application.

## 2026-12-03 — Source Files of App Version 3.2.59

Added the folder [`app-3.2.59`](app-3.2.59/README.md) with encryption source files copied from the source of app version 3.2.59: the group encryption (MLS, RFC 9420, through OpenMLS) and the anonymous group credential, both in Rust with their tests; the app's group engine; the signed device-key list; the sealed-sender message body; and key derivation for one-to-one calls. A manifest lists the SHA-256 of every file.

Not included: the current one-to-one message ratchet, device key storage, and the rest of the application. The maintainers copied the files; this has not been independently verified, and no build or test run was done from this repository.

The April 2026 files in `src/` are unchanged. The README and section 9 of the protocol specification now say that the Sender Keys group design they describe is no longer offered by the app. The first sentence of the README, which still named the MIT license, was corrected.

The repository with these additions and the license change is tagged as release [v0.2.0](https://github.com/City-of-Hats/coh-crypto-spec/releases/tag/v0.2.0). Release v0.1.0 remains the April 2026 state.

## 2026-12-03 — License Change to AGPL-3.0

From this revision, the files in this repository are licensed under the GNU Affero General Public License, version 3 (AGPL-3.0-only), in place of the MIT License. Revisions up to and including commit `2158581` remain available under MIT. The change was made by the copyright holder, City of Hats Inc., the sole author of all earlier revisions.

No cryptographic source, wire format or protocol documentation changed in this update, apart from a license header added to each source file.

## 2026-12-03 — Data Minimization Review

City of Hats completed an internal review of what its servers, and the outside companies it uses, can see and keep about a person. The maintainers consider its target reached as of December 3, 2026: the service keeps the account creation date, the date of the last connection, payment records and open reports; everything else is working data with a stated deletion period. Of 49 findings, 38 are resolved, 1 is partly resolved and 10 were closed by decision. The new public record lists what changed, what is still held and for how long, and the limits, including what provider backups can still hold. [Data minimization record](DATA-MINIMIZATION.md).

No cryptographic source, wire format or protocol documentation changed in this update. The review was internal and has not been independently verified.

## 2026-11-04 — Closure of the Three High Findings

City of Hats verified closure of all three High findings from the September AI-assisted internal review for the affected production API operations and client version 3.1.129. The public record now includes the verification method and scope for each finding, the six Medium and Low findings still open, and the proposed independent retesting. [Security progress](SECURITY-PROGRESS.md) · [Independent audit plan](AUDIT.md).

## 2026-10-07 — Audit Preparation and Documentation Update

- Added Apple App Store and Google Play listings, the dated TechBeat Canada founder interview, company/founder LinkedIn links, and Reddit/Facebook pages.

- Added the company business address and D-U-N-S number supplied by the project owner.

- Added the sponsorship launch date (October 7, 2026), the start of approved public supporter acknowledgments (November 1, 2026), and an invitation to be among the first featured supporters.

- Added company sponsorship tiers with no employee seat cap: US$1,000–2,499 includes 12 months of Premium for all employees; US$2,500 or more includes lifetime Premium for all current and future employees. Activation is arranged directly, and lifetime lasts as long as City of Hats offers the Premium service.

- Added opt-in supporter acknowledgment guidance and a link to the support page's supporter section; no supporter identities or payment amounts published without permission.
- Added the internal AI-assisted review progress record: 9 original findings (3 High, 4 Medium, 2 Low), with delivered remediation distinguished from outstanding work and verified closure.
- Added dated evidence summaries for delivered High remediations while withholding technical details of unresolved findings.
- Added current audit funding status and the sponsorship link.
- Configured the repository Sponsor button to link to `support.cityofhats.com`.
- Added a plain-language explanation of independent review and its limits.
- Clarified that the published cryptographic modules remain the April 2026 snapshot; current application correspondence is not verified by this update.
- Clarified limitations around metadata, Hat identity correlation, local storage protection and recipient message controls.
- Added a proposed audit scope and open preparation checklist in `AUDIT.md`.
- Added private vulnerability reporting and contribution guidance.
- Added the October documentation status and review boundaries to `PROTOCOL.md`, preserving the version 1.0 technical description.

No cryptographic source, wire format or deployed application behavior changed in this update. It is not a new cryptographic release or a completed audit.

## 2026-04-11 — Initial Publication (`v0.1.0`)

- Published `src/crypto.ts` and `src/groupCrypto.ts` with sanitized API URLs.
- Published protocol specification version 1.0, architecture documentation and the MIT license.
- Expanded the README with identity, metadata and threat-model discussion.
