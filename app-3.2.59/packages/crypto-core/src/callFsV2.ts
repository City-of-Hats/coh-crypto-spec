/**
 * Phase 5 call forward-secrecy v2 — normative encoding + TLV info builder.
 * Single source of truth for TS; native ports must match Gate 0b golden vectors.
 */
import { bufferToBase64, base64ToBuffer } from './primitives'

export const CALL_FS_V2_DOMAIN = 'coh-call-fs-v2'
export const CALL_FS_V2_HKDF_SALT = new Uint8Array(32) // RFC 5869 empty salt (all zero)

/** RFC 4648 §4 standard alphabet, with padding — all FS v2 base64 on the wire. */
export function encodeCallFsV2Base64(bytes: Uint8Array): string {
  return bufferToBase64(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer)
}

/** RFC 4648 §4 standard alphabet, with padding — rejects URL-safe variants. */
export function decodeCallFsV2Base64(b64: string): Uint8Array {
  if (/[-_]/.test(b64)) {
    throw new Error('CALL_FS_V2_BASE64_URL_SAFE_REJECTED')
  }
  return base64ToBuffer(b64)
}

/** Byte-wise unsigned lex compare. Returns negative if a < b, 0 if equal, positive if a > b. */
export function compareBytesUnsigned(a: Uint8Array, b: Uint8Array): number {
  const n = Math.max(a.length, b.length)
  for (let i = 0; i < n; i++) {
    const av = i < a.length ? a[i]! : 0
    const bv = i < b.length ? b[i]! : 0
    if (av !== bv) return av - bv
  }
  return a.length - b.length
}

/** UTF-8 byte-wise unsigned lex compare for hat_code strings. */
export function compareUtf8Lex(a: string, b: string): number {
  const ab = new TextEncoder().encode(a)
  const bb = new TextEncoder().encode(b)
  return compareBytesUnsigned(ab, bb)
}

function sortRawEphPubs(ephPubA: Uint8Array, ephPubB: Uint8Array): { lo: Uint8Array; hi: Uint8Array } {
  if (ephPubA.length !== 32 || ephPubB.length !== 32) {
    throw new Error('CALL_FS_V2_EPH_PUB_LEN')
  }
  return compareBytesUnsigned(ephPubA, ephPubB) <= 0
    ? { lo: ephPubA, hi: ephPubB }
    : { lo: ephPubB, hi: ephPubA }
}

function sortHatCodes(hatA: string, hatB: string): { lo: string; hi: string } {
  return compareUtf8Lex(hatA, hatB) <= 0
    ? { lo: hatA, hi: hatB }
    : { lo: hatB, hi: hatA }
}

function u16Be(n: number): Uint8Array {
  if (n < 0 || n > 0xffff) throw new Error('CALL_FS_V2_U16_RANGE')
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff])
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

export interface BuildCallFsV2InfoArgs {
  callId: string
  ephPubSelf: Uint8Array
  ephPubPeer: Uint8Array
  hatSelf: string
  hatPeer: string
}

/** Normative HKDF info TLV for call FS v2. */
export function buildCallFsV2Info(args: BuildCallFsV2InfoArgs): Uint8Array {
  const domainBytes = new TextEncoder().encode(CALL_FS_V2_DOMAIN)
  if (domainBytes.length > 255) throw new Error('CALL_FS_V2_DOMAIN_LEN')

  const callIdBytes = new TextEncoder().encode(args.callId)
  if (callIdBytes.length > 0xffff) throw new Error('CALL_FS_V2_CALL_ID_LEN')

  const { lo: ephLo, hi: ephHi } = sortRawEphPubs(args.ephPubSelf, args.ephPubPeer)
  const { lo: hatLo, hi: hatHi } = sortHatCodes(args.hatSelf, args.hatPeer)
  const hatLoBytes = new TextEncoder().encode(hatLo)
  const hatHiBytes = new TextEncoder().encode(hatHi)
  if (hatLoBytes.length > 0xffff || hatHiBytes.length > 0xffff) {
    throw new Error('CALL_FS_V2_HAT_LEN')
  }

  return concatBytes(
    new Uint8Array([domainBytes.length]),
    domainBytes,
    u16Be(callIdBytes.length),
    callIdBytes,
    ephLo,
    ephHi,
    u16Be(hatLoBytes.length),
    hatLoBytes,
    u16Be(hatHiBytes.length),
    hatHiBytes,
  )
}

export function assertEcdheNotAllZero(ecdhe: Uint8Array): void {
  if (ecdhe.length !== 32) throw new Error('CALL_FS_V2_ECDHE_LEN')
  for (let i = 0; i < 32; i++) {
    if (ecdhe[i] !== 0) return
  }
  throw new Error('CALL_FS_V2_ECDHE_ALL_ZERO')
}

/** Reject all-zero and low-order Montgomery u (RFC 7748). */
export function validateCallFsPeerEphPub(raw: Uint8Array): void {
  if (raw.length !== 32) throw new Error('CALL_FS_V2_EPH_PUB_LEN')
  assertEcdheNotAllZero(raw)
  // X25519 clamped pub: bit 0..2 of last byte cleared by generateKey; reject obvious bad patterns.
  const low = raw[0]! & 0x07
  if (raw.every((b, i) => (i === 0 ? (b & 0xf8) === 0 : b === 0)) && low <= 7) {
    throw new Error('CALL_FS_V2_EPH_PUB_LOW_ORDER')
  }
}

export async function generateCallFsEphemeralKeypair(): Promise<{
  privateKey: CryptoKey
  publicKeyRaw: Uint8Array
}> {
  const kp = (await crypto.subtle.generateKey(
    'X25519',
    false,
    ['deriveBits'],
  )) as CryptoKeyPair
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))
  validateCallFsPeerEphPub(pubRaw)
  return { privateKey: kp.privateKey, publicKeyRaw: pubRaw }
}

export async function deriveCallFsEcdhe(
  privateKey: CryptoKey,
  peerPubRaw: Uint8Array,
): Promise<Uint8Array> {
  validateCallFsPeerEphPub(peerPubRaw)
  const peerBytes = new Uint8Array(peerPubRaw)
  const peerKey = await crypto.subtle.importKey('raw', peerBytes, 'X25519', false, [])
  const bits = await crypto.subtle.deriveBits(
    { name: 'X25519', public: peerKey },
    privateKey,
    256,
  )
  const ecdhe = new Uint8Array(bits)
  assertEcdheNotAllZero(ecdhe)
  return ecdhe
}

export function buildCallFsV2Ikm(ecdhe: Uint8Array, pairSecret: Uint8Array): Uint8Array {
  if (ecdhe.length !== 32) throw new Error('CALL_FS_V2_ECDHE_LEN')
  assertEcdheNotAllZero(ecdhe)
  return concatBytes(ecdhe, pairSecret)
}

export async function hkdfCallFsV2(ikm: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  const ikmBuf = new Uint8Array(ikm)
  const infoBuf = new Uint8Array(info)
  const hkdfKey = await crypto.subtle.importKey('raw', ikmBuf, 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: CALL_FS_V2_HKDF_SALT, info: infoBuf },
    hkdfKey,
    256,
  )
  return new Uint8Array(bits)
}

export interface DeriveCallFsPassphraseV2Args {
  ecdhe: Uint8Array
  pairSecret: Uint8Array
  callId: string
  ephPubSelf: Uint8Array
  ephPubPeer: Uint8Array
  hatSelf: string
  hatPeer: string
}

export async function deriveCallFsPassphraseV2(args: DeriveCallFsPassphraseV2Args): Promise<string> {
  const info = buildCallFsV2Info({
    callId: args.callId,
    ephPubSelf: args.ephPubSelf,
    ephPubPeer: args.ephPubPeer,
    hatSelf: args.hatSelf,
    hatPeer: args.hatPeer,
  })
  const ikm = buildCallFsV2Ikm(args.ecdhe, args.pairSecret)
  const okm = await hkdfCallFsV2(ikm, info)
  return encodeCallFsV2Base64(okm)
}

/** HKDF with ecdhe-only IKM (for 0b-4 negative control). */
export async function deriveCallFsPassphraseV2EcdhOnly(args: Omit<DeriveCallFsPassphraseV2Args, 'pairSecret'> & { ecdheOnly: Uint8Array }): Promise<string> {
  const info = buildCallFsV2Info({
    callId: args.callId,
    ephPubSelf: args.ephPubSelf,
    ephPubPeer: args.ephPubPeer,
    hatSelf: args.hatSelf,
    hatPeer: args.hatPeer,
  })
  assertEcdheNotAllZero(args.ecdheOnly)
  const okm = await hkdfCallFsV2(args.ecdheOnly, info)
  return encodeCallFsV2Base64(okm)
}
