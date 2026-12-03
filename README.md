# City of Hats – Cryptographic Architecture

> Public cryptographic source and protocol documentation for City of Hats.
> Independent review is our next priority.

City of Hats is a communication platform built around **Hat IDs**: identities for different contexts, without using a phone number or email as the messaging identity. This repository publishes cryptographic source files and protocol documentation under the AGPL-3.0 license.

## Current Status · December 3, 2026

We are seeking sponsorship to support open-source maintenance and fund an **independent security audit**. The proposed review scope and preparation checklist are in [AUDIT.md](AUDIT.md).

| Item | Status |
|------|--------|
| Public cryptographic modules | Published under AGPL-3.0 since December 3, 2026 (earlier revisions under MIT); April 2026 source snapshot |
| Source files of app version 3.2.59 | Published December 3, 2026: group encryption, device-key list, sealed-sender body and call key derivation. See [app-3.2.59](app-3.2.59/README.md) |
| Documentation | Published the closure record for the three High findings on November 4, 2026, and the data-minimization record on December 3, 2026 |
| AI-assisted internal review | **All 3 High findings verified closed** for the affected production APIs and supported client release |
| Data-minimization review | **Target reached December 3, 2026.** 49 findings: 38 resolved, 1 partly resolved, 10 closed by decision with their limits stated |
| Independent security audit | Not completed; seeking funding |
| Auditor, agreed scope, budget and schedule | Not announced |
| Current application/source correspondence | The files in [app-3.2.59](app-3.2.59/README.md) were copied from the source of app version 3.2.59 by the maintainers; not independently verified. The April snapshot in `src/` is not the current code |

**[Sponsor the open-source work and audit →](https://support.cityofhats.com)**

[Protocol specification](PROTOCOL.md) · [Security progress](SECURITY-PROGRESS.md) · [Data minimization](DATA-MINIMIZATION.md) · [Proposed audit scope](AUDIT.md) · [Report a vulnerability](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Security Review Progress

As of **November 4, 2026**, we have remediated and verified closure of **all three High findings** from our September internal review. We verified who can access a Hat’s channels and manage its device keys, confirmed that the affected legacy payout routes are retired, and tested the consent required before a supported client sends message text for external translation.

| Original severity | Findings | Verified closed | Open |
|-------------------|---------:|----------------:|-----:|
| High | 3 | 3 | 0 |
| Medium | 4 | 0 | 4 |
| Low | 2 | 0 | 2 |
| **Total** | **9** | **3** | **6** |

One Medium fix has been delivered and awaits validation. The November closure record identifies the release tested, the checks performed for each High finding and the limits of those checks. [Read the closure record](SECURITY-PROGRESS.md#november-4-closure-record).

## Data Minimization Review

Encryption protects what a message says. It does not decide how much the service knows about who uses it, when, and with whom. Between November 23 and December 3, 2026 we reviewed what our servers, and the outside companies we use, can see and keep about a person, and reduced it to a stated target: the account creation date, the date of the last connection, payment records and open reports.

| Before the review | Now |
|-------------------|-----|
| Encrypted messages stayed on the server until a timer or burn removed them | Deleted once delivered; 14 days at most |
| Call records were kept | Deleted within one day |
| Request logs held IP addresses for 14 days | No IP addresses in our logs; request logs kept 3 days |
| Sign-in history was kept, with the country of each sign-in | No sign-in history; no IP address is looked up for its location |
| A deleted account was only marked as deleted | Erased, normally within minutes |
| The server stored which two Hats shared each conversation | Not stored for new conversations (Android and iPhone apps, version 3.2.59) |

The maintainers consider the target reached as of December 3, 2026. Of 49 findings, 38 are resolved, 1 is partly resolved and 10 were closed by decision, with their limits stated. The review was internal and has not been independently verified. [Read the full record, including what is still held and for how long](DATA-MINIMIZATION.md).

## Why an Independent Audit Matters

“How do I know my messages aren't being copied to the FBI—or anyone else?”

Think of an encrypted message as a locked parcel. A delivery service can carry the parcel without having the key. But that promise depends on the locks working, the keys staying with the right people, and the application not making another readable copy before locking the parcel.

An independent auditor checks the code and how the application uses it: how keys are created and stored, who can decrypt a message, and whether logs, backups or other paths could expose readable content. Publishing code lets people inspect it; a funded audit gives experienced reviewers dedicated time to investigate and report their findings.

An audit provides evidence about a **specific version and agreed scope**. It cannot guarantee that a service will always be secure, rule out every possible attack, or protect messages on an already compromised device. We have not completed an independent audit and do not present this repository as proof that the whole service is secure.

## What Is Published

| File | Contents |
|------|----------|
| [src/crypto.ts](src/crypto.ts) | Classical and hybrid key exchange, Double Ratchet with header encryption, AES-GCM helpers, padding, safety numbers, optional PIN storage helpers, encrypted state backup helpers, and additional cryptographic utilities |
| [src/groupCrypto.ts](src/groupCrypto.ts) | Group Sender Keys: HMAC chain ratchet, AES-GCM message encryption and ECDSA P-256 sender signatures |
| [PROTOCOL.md](PROTOCOL.md) | Version 1.0 description of the published design, with an October documentation status update |
| [app-3.2.59/](app-3.2.59/README.md) | Source files copied from app version 3.2.59: group encryption on the MLS standard, anonymous group credentials, the signed device-key list, the sealed-sender body and one-to-one call key derivation. Its README lists what is and is not included |

The modules were published on April 11, 2026, with API URLs sanitized. Their original publication commit is [`40b03a5`](https://github.com/City-of-Hats/coh-crypto-spec/commit/40b03a5ded6db3571bcc0eb2ddec6682a9bbb891). Those two source files are unchanged since then, apart from a license header. They are the April 2026 code, not the code of the current application.

This is a **partial source publication**, not the complete City of Hats application. Backend infrastructure, frontend integration, native clients and call/media integration are not included. The two Rust crates in `app-3.2.59` come with their dependency lockfiles and tests; the TypeScript files have no standalone package manifest or test suite here. Those are preparation gaps to address before a reproducible audit; see [AUDIT.md](AUDIT.md#preparation-before-the-audit).

## Cryptographic Design in the Published Snapshot

### One-to-One Messaging

- **Classical key agreement:** X25519, with a P-256 fallback.
- **Hybrid key agreement:** ML-KEM-768 shared secret combined with the classical secret through HKDF. Peers without a post-quantum public key use classical-only agreement; hybrid protection is conditional on its use and correct integration.
- **Message encryption:** AES-256-GCM with a 12-byte random IV.
- **Session evolution:** Double Ratchet with HKDF-SHA-256 root derivation and HMAC-SHA-256 chain derivation; maximum skipped-message allowance of 200.
- **Header encryption:** Separate keys encrypt ratchet public keys and message counters. This does not hide all routing metadata.
- **Padding:** Buckets of 64–4096 bytes, with larger payloads rounded to a multiple of 4096. Padding reduces length precision; it does not eliminate length or traffic analysis.
- **Key verification:** 30-digit safety numbers and peer key-change detection helpers. Effective verification depends on application behavior and users comparing numbers through a trusted channel.

The design aims to provide forward secrecy and recovery after some key compromises. The guarantees depend on correct session establishment, state persistence, key deletion and integration, which need review alongside the algorithms.

### Group Messaging

**This section describes the April 2026 snapshot.** App version 3.2.59 no longer offers these Sender Keys groups; its groups use the MLS standard (RFC 9420). That code is in [app-3.2.59](app-3.2.59/README.md) and is not yet described in the protocol specification.

Each sender uses a 32-byte chain key and an ECDSA P-256 signing key pair. Messages use an HMAC-derived AES-GCM key and a sender signature. Sender key distribution is described through existing one-to-one channels. Membership changes, key rotation and application-level authorization need review beyond these two files.

### Storage and Additional Utilities

The snapshot includes PIN-derived storage helpers using PBKDF2-SHA-256 (600,000 iterations), encrypted state backup helpers, a local hash-chain log, passphrase-based encryption, time-lock key derivation, LSB steganography and XOR splitting.

**Local storage needs particular review:** optional `secureSet`/`secureGet` helpers coexist with persistence functions that directly write keys and state to `localStorage`. The PIN-derived key is cached in `sessionStorage`. These files alone do not demonstrate that all sensitive data is protected at rest, and a hash-chain log is not an independent security audit.

## Privacy Goals and Limits

Hat IDs allow separate identities for different contexts. They do not guarantee anonymity or prevent correlation through network activity, infrastructure records, device compromise or information a user shares.

For an end-to-end encrypted message, the intended design is that the relay carries ciphertext while the endpoints hold the decryption keys. Confirming this across the deployed system requires review of clients, servers, logs, backups and key distribution. The published modules alone cannot establish server logging practices or the security of voice and video calls.

Operational metadata may include Hat codes, pair/group identifiers, timestamps, delivery status and push notification tokens. Encrypted headers and padding do not hide all of it. As of December 2026, [DATA-MINIMIZATION.md](DATA-MINIMIZATION.md) records which of these the service still holds and for how long. Infrastructure privacy statements are described separately on the [transparency page](https://cityofhats.com/transparency); they have not been independently validated by this repository update.

Message expiration, recall and view-once controls depend on recipient application behavior. They cannot prevent a recipient from photographing, recording or copying content after decryption.

## Review and Help

Security researchers can start with the [protocol](PROTOCOL.md) and [audit questions](AUDIT.md). Use [GitHub issues](https://github.com/City-of-Hats/coh-crypto-spec/issues) for public documentation questions. For a suspected vulnerability, follow [SECURITY.md](SECURITY.md) and contact us privately before posting exploit details.

Sponsorship supports the open-source work and planned independent review. No completed audit, booked auditor or security certification is implied by contributing. [Support the work](https://support.cityofhats.com), or contact [admin@cityofhats.com](mailto:admin@cityofhats.com) about audit proposals and sponsorship.

## Company Sponsorship

Company sponsorship includes City of Hats Premium membership for employees, with no employee seat cap:

| One-time sponsorship (USD) | Employee benefit |
| --- | --- |
| US$1,000–2,499 | 12 months of Premium for all employees, sharing one term from the agreed company activation date. |
| US$2,500 or more | Lifetime Premium for all current and future employees. New employees can be added without another sponsorship payment. |

The lifetime benefit lasts for as long as City of Hats offers the Premium service. Contact [admin@cityofhats.com](mailto:admin@cityofhats.com), [call +1 473 475 9594](tel:+14734759594), or [send an SMS](sms:+14734759594) to arrange activation. Employee Premium membership is distinct from Business / Team administration and Enterprise deployments, which have separate terms. Public recognition remains optional. Neither tier automatically renews or charges another sponsorship payment.

See the [company sponsorship offer](https://support.cityofhats.com/#company-sponsorship).

## Supporters

Our sponsorship initiative launched **October 7, 2026**. We’re just getting started: public supporter acknowledgments will begin appearing from **November 1, 2026**, as contributions are confirmed and supporters approve their display details. [Be among our first featured supporters](https://support.cityofhats.com/#support). After successful payment, we will contact supporters privately to arrange optional recognition: a display name or GitHub handle, picture or company logo, and any website link. Nothing is published until the supporter approves it. Anonymous support is welcome, and amounts stay private unless separately approved for publication.

See [supporter acknowledgments](https://support.cityofhats.com/#supporters). Contact [admin@cityofhats.com](mailto:admin@cityofhats.com), [call +1 473 475 9594](tel:+14734759594), or [send an SMS](sms:+14734759594) with any questions. One-time contributors are recognized as supporters; ongoing sponsors will be identified separately.

## Find Us and Read About Us

- [City of Hats on the Apple App Store](https://apps.apple.com/us/app/city-of-hats/id6760218054)
- [City of Hats on Google Play](https://play.google.com/store/apps/details?id=com.cityofhats.securechannels)
- [TechBeat Canada founder interview: City of Hats — Redefining messaging with location-controlled encryption](https://techbeat.ca/founders/city-of-hats-redefining-messaging-with-location-controlled-encryption/) — April 29, 2026
- [City of Hats on LinkedIn](https://www.linkedin.com/company/cityofhats/)
- [Founder Stéphane Vaillancourt on LinkedIn](https://www.linkedin.com/in/stephane2020/)
- [City of Hats community on Reddit](https://www.reddit.com/r/CityoHats/)
- [City of Hats on Facebook](https://www.facebook.com/cityofhats/)

## Company Details

**City Of Hats Inc.**<br>
2967 Dundas Street W, Unit 1689<br>
Toronto, ON M6P 1Z2<br>
Canada

**D-U-N-S Number:** 245274907

## License

The published files are licensed under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only). Copyright (C) 2026 City of Hats Inc.

Anyone may read, run, modify and share these files. A product that includes them, including a service offered over a network, must make its complete corresponding source available under the same license.

Revisions of this repository up to and including commit `2158581` (December 3, 2026) were published under the MIT License, and that grant remains valid for those revisions. Later revisions are available under AGPL-3.0 only.

This license applies to this repository, not unpublished platform components. The names "City of Hats" and "Hat ID" and the City of Hats logos are not licensed for use by others.

**City of Hats Inc.** · Toronto, Canada
