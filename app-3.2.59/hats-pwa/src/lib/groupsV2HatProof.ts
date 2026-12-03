// Groups v2 E01-b3: Hat ownership proof for the names members announce inside a group.
//
// A member who appears under its Hat code signs (group id, its member id, the Hat code) with that
// Hat's existing device signing key (the Ed25519 key of its signed 1:1 bundle, coh-bundle-v1). The
// proof travels only inside encrypted group messages; the service never sees it.
//
// Another member treats the name as verified only when the signature is valid AND the key is the
// one it has already pinned for that Hat through its own 1:1 channel. Nothing is looked up on the
// server (a lookup would tell the server who is curious about which Hat). A valid signature by a
// key the reader has not pinned proves nothing (anyone can make a key), so it counts as unverified.
// Binding the member id stops a proof being copied to another member; binding the group stops it
// being replayed into another group.
import { ed25519Verify } from '@cityofhats/crypto-core/branchBtlv'

export const HAT_PROOF_LABEL = 'coh-gv2-hat-proof/v1'
/** Signing key (32 bytes) and signature (64 bytes), hex. */
export type HatProof = { pub: string; sig: string }
/** Signs a proof message with the selected Hat's device key; null if this device has no key. */
export type HatSigner = (message: Uint8Array) => Promise<HatProof | null>
/** Signing keys (hex) this device has pinned for a Hat through its 1:1 channels. */
export type PinnedHatKeys = (hatCode: string) => string[]

const enc = (s: string) => new TextEncoder().encode(s)
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))

/** label || (u32 BE length || part)* over group id, member id and Hat code. */
export function hatProofMessage(group: Uint8Array, memberId: string, hatCode: string): Uint8Array {
  const out: number[] = [...enc(HAT_PROOF_LABEL)]
  for (const p of [group, enc(memberId), enc(hatCode)]) out.push(p.length >>> 24, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p)
  return Uint8Array.from(out)
}

export function isHatProof(v: unknown): v is HatProof {
  if (!v || typeof v !== 'object') return false
  const p = v as Record<string, unknown>
  return typeof p.pub === 'string' && /^[0-9a-f]{64}$/.test(p.pub) && typeof p.sig === 'string' && /^[0-9a-f]{128}$/.test(p.sig)
}

/** The signature is valid for this group, member id and Hat code (says nothing about the key). */
export function hatProofSignatureValid(group: Uint8Array, memberId: string, hatCode: string, proof: unknown): proof is HatProof {
  return isHatProof(proof) && ed25519Verify(hatProofMessage(group, memberId, hatCode), unhex(proof.sig), unhex(proof.pub))
}

/** Verified: valid signature by a key this device pinned for that Hat through a 1:1 channel. */
export function hatProofVerified(group: Uint8Array, memberId: string, hatCode: string, proof: unknown, pinned: PinnedHatKeys): boolean {
  if (!hatProofSignatureValid(group, memberId, hatCode, proof)) return false
  return pinned(hatCode).some(k => k.toLowerCase() === proof.pub)
}
