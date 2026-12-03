# Source files of City of Hats app version 3.2.59

This folder holds encryption source files copied from the source of City of Hats app version 3.2.59
(December 2026; private source commit `097eee08e`). The paths under this folder are the paths the files have
in the app's source.

It replaces nothing in [`../src`](../src): those two files are the April 2026 snapshot and stay as published.

## What is here

| Folder | Contents | Used for |
|---|---|---|
| `packages/crypto-core/src/` | `primitives.ts`, `sealedSend.ts`, `callFsV2.ts`, `branchBtlv.ts`, `branchBMerkle.ts`, `branchBSthRotate.ts` | Base encoding and AES-GCM helpers; the sealed-sender message body; key derivation for one-to-one calls; the signed list of a Hat's device keys and its append-only log |
| `packages/groups-mls/` | Rust source, TypeScript wrapper, tests | Group encryption. Groups in version 3.2.59 use the MLS standard (RFC 9420) through the OpenMLS library; this crate is City of Hats' code on top of it (roles, group policy, password groups, the checks members and the delivery service both run) |
| `packages/groups-credential/` | Rust source, TypeScript wrapper, tests, `PROTOCOL.md` | Lets a member act in a group without the service learning which account it is (anonymous eligibility credential and per-group pseudonyms) |
| `hats-pwa/src/lib/groupsV2*.ts` | 13 files | The app's group engine that drives the two crates: transport, invitations, permits, Hat ownership proofs, notices, encrypted local store. The three `*Key.ts` files hold public keys of the service that the app pins |

## What is not here

- **The one-to-one message ratchet of version 3.2.59.** The current file also holds unrelated app code and has not been
  separated yet. The April 2026 version is in [`../src/crypto.ts`](../src/crypto.ts).
- **Key storage on the device, and the code that publishes and checks device keys.** Not published yet.
- **The rest of the app**: screens, the message store, the server, and product features.
- **Older group code.** The app's source also contains the earlier Sender Keys group encryption (the design in
  [`../src/groupCrypto.ts`](../src/groupCrypto.ts) and section 9 of [`../PROTOCOL.md`](../PROTOCOL.md)). Version 3.2.59
  does not offer those groups any more, so that code is not copied here.
- From the two crates: local test servers, benchmark results, and one test that needs the private server.

## How to check a file

[`MANIFEST.sha256`](MANIFEST.sha256) lists the SHA-256 of every file in this folder. All files are byte-for-byte the
files of the app's source, with one exception: in `packages/groups-credential/Cargo.toml` the line
`license = "UNLICENSED"` was changed to `license = "AGPL-3.0-only"`.

## Limits

- The maintainers copied these files. Nobody independent has checked that they are the files in the released app,
  and the app's builds are not reproducible from this repository.
- The files are not a standalone project. The TypeScript files import other parts of the app that are not published,
  and no build or test run was done from this folder.
- Some comments use internal labels ("Phase 5", "E01-b", "Gate 0b", "Branch B") that refer to internal documents.
  The descriptions in the two `Cargo.toml` files ("prototype", "spike", "not deployed") were written before release
  and are out of date; the code is what version 3.2.59 runs.
- None of this code has had an independent security audit.

## License

GNU Affero General Public License, version 3 only; see [`../LICENSE`](../LICENSE). Copyright (C) 2026 City of Hats Inc.
