/**
 * Branch B canonical TLV encoding + Ed25519 sign/verify (B0 step-2).
 */
import * as ed from '@noble/ed25519'
import { sha256 } from '@noble/hashes/sha2'
import { sha512 } from '@noble/hashes/sha2'

ed.etc.sha512Sync = (...msgs: Uint8Array[]) => sha512(ed.etc.concatBytes(...msgs))

export const P256_KEY_LEN = 65
export const PQ_KEY_LEN = 1184
export const GENESIS_HASH = new Uint8Array(32)
export const PARSE_ERRORS = [
  'DUPLICATE_TAG',
  'UNKNOWN_TAG',
  'MISSING_REQUIRED_TAG',
  'OUT_OF_ORDER',
  'TRAILING_BYTES',
  'BODY_HASH_GENESIS_COLLISION',
  'FIELD_LENGTH',
  'INVALID_POLICY_TAG',
] as const
export type ParseError = (typeof PARSE_ERRORS)[number]

/** Bundle TLV: tags 1–10 required; optional tag 11 = hardened policy (value must be 1). */
export const BUNDLE_REQUIRED_TAG_COUNT = 10
export const BUNDLE_MAX_TAG_COUNT = 11

export const DOMAIN_BUNDLE = 'coh-bundle-v1'
export const DOMAIN_KEM = 'coh-kem-v1'
export const DOMAIN_EPH = 'coh-eph-v1'
export const DOMAIN_DELEGATION = 'coh-delegation-v1'
export const DOMAIN_REVOKE = 'coh-revoke-v1'
export const DOMAIN_STH = 'coh-sth-v1'
export const DOMAIN_ROOT_SUCCESSION = 'coh-root-succession-v1'
export const DOMAIN_RECOVERY = 'coh-recovery-v1'
export const DOMAIN_RECOVERY_ROTATE = 'coh-recovery-rotate-v1'

const RECOVERY_TAG_COUNT = 7
export const RECOVERY_ROTATE_TAG_COUNT = 5

const enc = new TextEncoder()

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('HEX_LEN')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((s, p) => s + p.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

export function tlvField(tag: number, value: Uint8Array): Uint8Array {
  if (tag < 0 || tag > 255) throw new Error('TAG_RANGE')
  if (value.length > 0xffff) throw new Error('TLV_LEN')
  return concatBytes(
    new Uint8Array([tag]),
    new Uint8Array([(value.length >> 8) & 0xff, value.length & 0xff]),
    value,
  )
}

export function tlvUtf8(tag: number, s: string): Uint8Array {
  return tlvField(tag, enc.encode(s))
}

export function tlvU8(tag: number, n: number): Uint8Array {
  if (n < 0 || n > 255) throw new Error('U8_RANGE')
  return tlvField(tag, new Uint8Array([n]))
}

export function tlvU32(tag: number, n: number): Uint8Array {
  if (n < 0 || n > 0xffffffff) throw new Error('U32_RANGE')
  return tlvField(tag, new Uint8Array([(n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]))
}

export function tlvU64(tag: number, n: bigint | number): Uint8Array {
  let v = BigInt(n)
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error('U64_RANGE')
  const b = new Uint8Array(8)
  for (let i = 7; i >= 0; i--) {
    b[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return tlvField(tag, b)
}

export function tlvBytes(tag: number, value: Uint8Array): Uint8Array {
  return tlvField(tag, value)
}

export function buildSignInput(domain: string, body: Uint8Array): Uint8Array {
  const d = enc.encode(domain)
  if (d.length > 255) throw new Error('DOMAIN_LEN')
  return concatBytes(new Uint8Array([d.length]), d, body)
}

export function bodyHash(body: Uint8Array): Uint8Array {
  const h = sha256(body)
  if (bytesToHex(h) === bytesToHex(GENESIS_HASH)) {
    throw new Error('BODY_HASH_GENESIS_COLLISION')
  }
  return h
}

export function ed25519KeypairFromSeed(seed32: Uint8Array): { priv: Uint8Array; pub: Uint8Array } {
  if (seed32.length !== 32) throw new Error('SEED_LEN')
  const priv = seed32.slice()
  const pub = ed.getPublicKey(priv)
  return { priv, pub }
}

export function ed25519Sign(message: Uint8Array, priv: Uint8Array): Uint8Array {
  return ed.sign(message, priv)
}

export function ed25519Verify(message: Uint8Array, sig: Uint8Array, pub: Uint8Array): boolean {
  try {
    return ed.verify(sig, message, pub)
  } catch {
    return false
  }
}

export interface BundleV1Fields {
  hatCode: string
  deviceId: string
  signPub: Uint8Array
  ecdhPub: Uint8Array
  p256Pub: Uint8Array
  pqPub: Uint8Array
  deviceRole: number
  delegationEntryHash: Uint8Array
  bundleSeq: bigint | number
  prevBundleHash: Uint8Array
  /**
   * Optional TLV tag 11. Absent = standard (byte-identical to pre-tag-11 bundles).
   * Present only when true; builders must not emit explicit 0.
   */
  hardenedSingleDevice?: boolean
}

export function buildBundleV1Body(f: BundleV1Fields): Uint8Array {
  if (f.signPub.length !== 32) throw new Error('SIGN_PUB_LEN')
  if (f.ecdhPub.length === 0) throw new Error('ECDH_PUB_EMPTY')
  if (f.p256Pub.length !== 0 && f.p256Pub.length !== P256_KEY_LEN) throw new Error('P256_PUB_LEN')
  if (f.pqPub.length !== 0 && f.pqPub.length !== PQ_KEY_LEN) throw new Error('PQ_PUB_LEN')
  if (f.delegationEntryHash.length !== 0 && f.delegationEntryHash.length !== 32) {
    throw new Error('DELEGATION_HASH_LEN')
  }
  if (f.prevBundleHash.length !== 32) throw new Error('PREV_HASH_LEN')
  const parts = [
    tlvUtf8(1, f.hatCode),
    tlvUtf8(2, f.deviceId),
    tlvBytes(3, f.signPub),
    tlvBytes(4, f.ecdhPub),
    tlvBytes(5, f.p256Pub),
    tlvBytes(6, f.pqPub),
    tlvU8(7, f.deviceRole),
    tlvBytes(8, f.delegationEntryHash),
    tlvU64(9, f.bundleSeq),
    tlvBytes(10, f.prevBundleHash),
  ]
  if (f.hardenedSingleDevice) {
    parts.push(tlvU8(11, 1))
  }
  return concatBytes(...parts)
}

export function parseBundleV1Body(body: Uint8Array): { ok: true; fields: BundleV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<BundleV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > BUNDLE_MAX_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        fields.deviceId = new TextDecoder().decode(value)
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.signPub = value
        break
      case 4:
        if (value.length === 0) return { ok: false, error: 'FIELD_LENGTH' }
        fields.ecdhPub = value
        break
      case 5:
        if (value.length !== 0 && value.length !== P256_KEY_LEN) return { ok: false, error: 'FIELD_LENGTH' }
        fields.p256Pub = value
        break
      case 6:
        if (value.length !== 0 && value.length !== PQ_KEY_LEN) return { ok: false, error: 'FIELD_LENGTH' }
        fields.pqPub = value
        break
      case 7:
        if (value.length !== 1) return { ok: false, error: 'FIELD_LENGTH' }
        fields.deviceRole = value[0]!
        break
      case 8:
        if (value.length !== 0 && value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.delegationEntryHash = value
        break
      case 9:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.bundleSeq = decodeU64(value)
        break
      case 10:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.prevBundleHash = value
        break
      case 11:
        // Canonical: value must be exactly u8=1. Explicit 0 / wrong length = error.
        if (value.length !== 1 || value[0] !== 1) return { ok: false, error: 'INVALID_POLICY_TAG' }
        fields.hardenedSingleDevice = true
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= BUNDLE_REQUIRED_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }

  return { ok: true, fields: fields as BundleV1Fields }
}

function decodeU64(b: Uint8Array): bigint {
  let v = 0n
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[i]!)
  return v
}

export interface KemV1Fields {
  pairId: number
  kemKind: number
  kemCiphertext: Uint8Array
  kemProvenanceFp: Uint8Array
  kemPublishCounter: bigint | number
  publisherDeviceId: string
  peerHatCode: string
  peerBundleHash: Uint8Array
}

export function buildKemV1Body(f: KemV1Fields): Uint8Array {
  if (f.kemCiphertext.length === 0) throw new Error('KEM_CT_EMPTY')
  if (f.kemProvenanceFp.length !== 32) throw new Error('KEM_FP_LEN')
  if (f.peerBundleHash.length !== 32) throw new Error('PEER_BUNDLE_HASH_LEN')
  return concatBytes(
    tlvU32(1, f.pairId),
    tlvU8(2, f.kemKind),
    tlvBytes(3, f.kemCiphertext),
    tlvBytes(4, f.kemProvenanceFp),
    tlvU64(5, f.kemPublishCounter),
    tlvUtf8(6, f.publisherDeviceId),
    tlvUtf8(7, f.peerHatCode),
    tlvBytes(8, f.peerBundleHash),
  )
}

const KEM_TAG_COUNT = 8

export function parseKemV1Body(body: Uint8Array): { ok: true; fields: KemV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<KemV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > KEM_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        if (len !== 4) return { ok: false, error: 'FIELD_LENGTH' }
        fields.pairId = (value[0]! << 24) | (value[1]! << 16) | (value[2]! << 8) | value[3]!
        break
      case 2:
        if (len !== 1) return { ok: false, error: 'FIELD_LENGTH' }
        fields.kemKind = value[0]!
        break
      case 3:
        if (len === 0) return { ok: false, error: 'FIELD_LENGTH' }
        fields.kemCiphertext = value
        break
      case 4:
        if (len !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.kemProvenanceFp = value
        break
      case 5:
        if (len !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.kemPublishCounter = BigInt(
          (BigInt(value[0]!) << 56n)
          | (BigInt(value[1]!) << 48n)
          | (BigInt(value[2]!) << 40n)
          | (BigInt(value[3]!) << 32n)
          | (BigInt(value[4]!) << 24n)
          | (BigInt(value[5]!) << 16n)
          | (BigInt(value[6]!) << 8n)
          | BigInt(value[7]!),
        )
        break
      case 6:
        fields.publisherDeviceId = new TextDecoder().decode(value)
        break
      case 7:
        fields.peerHatCode = new TextDecoder().decode(value)
        break
      case 8:
        if (len !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.peerBundleHash = value
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= KEM_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }

  return {
    ok: true,
    fields: fields as KemV1Fields,
  }
}

/** Identity tuple hash for kem tag-4 (TLV §5). */
export function computeKemProvenanceFp(args: {
  publisherDeviceId: string
  peerHatCode: string
  signPub: Uint8Array
}): Uint8Array {
  if (args.signPub.length !== 32) throw new Error('SIGN_PUB_LEN')
  return sha256(
    concatBytes(
      enc.encode(args.publisherDeviceId),
      enc.encode(args.peerHatCode.trim().toUpperCase()),
      args.signPub,
    ),
  )
}

export interface EphV1Fields {
  callId: string
  hatCode: string
  deviceId: string
  ephPub: Uint8Array
  peerHatCode: string
}

export function buildEphV1Body(f: EphV1Fields): Uint8Array {
  if (f.ephPub.length !== 32) throw new Error('EPH_PUB_LEN')
  return concatBytes(
    tlvUtf8(1, f.callId),
    tlvUtf8(2, f.hatCode),
    tlvUtf8(3, f.deviceId),
    tlvBytes(4, f.ephPub),
    tlvUtf8(5, f.peerHatCode.trim().toUpperCase()),
  )
}

const EPH_TAG_COUNT = 5

export function parseEphV1Body(body: Uint8Array): { ok: true; fields: EphV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<EphV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > EPH_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.callId = new TextDecoder().decode(value)
        break
      case 2:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 3:
        fields.deviceId = new TextDecoder().decode(value)
        break
      case 4:
        if (len !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.ephPub = value
        break
      case 5:
        fields.peerHatCode = new TextDecoder().decode(value)
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= EPH_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }

  return {
    ok: true,
    fields: fields as EphV1Fields,
  }
}

export function verifyEphPublish(
  body: Uint8Array,
  sig: Uint8Array,
  publisherSignPub: Uint8Array,
  expected: {
    callId: string
    hatCode: string
    deviceId: string
    peerHatCode: string
  },
): { ok: true; fields: EphV1Fields } | { ok: false; reason: string } {
  if (sig.length !== 64 || publisherSignPub.length !== 32) {
    return { ok: false, reason: 'SIG_LEN' }
  }
  if (!ed25519Verify(buildSignInput(DOMAIN_EPH, body), sig, publisherSignPub)) {
    return { ok: false, reason: 'EPH_SIG_FAIL' }
  }
  const parsed = parseEphV1Body(body)
  if (!parsed.ok) return { ok: false, reason: 'EPH_PARSE_FAIL' }
  const normHat = (s: string) => s.trim().toUpperCase()
  if (parsed.fields.callId !== expected.callId) return { ok: false, reason: 'CALL_ID_MISMATCH' }
  if (normHat(parsed.fields.hatCode) !== normHat(expected.hatCode)) {
    return { ok: false, reason: 'HAT_CODE_MISMATCH' }
  }
  if (parsed.fields.deviceId !== expected.deviceId) return { ok: false, reason: 'DEVICE_ID_MISMATCH' }
  if (normHat(parsed.fields.peerHatCode) !== normHat(expected.peerHatCode)) {
    return { ok: false, reason: 'PEER_HAT_MISMATCH' }
  }
  return { ok: true, fields: parsed.fields }
}

export interface DelegationV1Fields {
  hatCode: string
  linkedDeviceId: string
  linkedSignPub: Uint8Array
  delegationSeq: bigint | number
  expiresAtUnix: bigint | number | null
}

export function buildDelegationV1Body(f: DelegationV1Fields): Uint8Array {
  if (f.linkedSignPub.length !== 32) throw new Error('LINKED_SIGN_PUB_LEN')
  const exp =
    f.expiresAtUnix == null
      ? new Uint8Array(0)
      : (() => {
          const b = new Uint8Array(8)
          let v = BigInt(f.expiresAtUnix)
          for (let i = 7; i >= 0; i--) {
            b[i] = Number(v & 0xffn)
            v >>= 8n
          }
          return b
        })()
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvUtf8(2, f.linkedDeviceId),
    tlvBytes(3, f.linkedSignPub),
    tlvU64(4, f.delegationSeq),
    tlvBytes(5, exp),
  )
}

const DELEGATION_TAG_COUNT = 5

export function parseDelegationV1Body(
  body: Uint8Array,
): { ok: true; fields: DelegationV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<DelegationV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > DELEGATION_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        fields.linkedDeviceId = new TextDecoder().decode(value)
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.linkedSignPub = value
        break
      case 4:
        if (len !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.delegationSeq = decodeU64(value)
        break
      case 5:
        if (len !== 0 && len !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        if (len === 8) {
          fields.expiresAtUnix = decodeU64(value)
        } else {
          fields.expiresAtUnix = null
        }
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= DELEGATION_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }

  return { ok: true, fields: fields as DelegationV1Fields }
}

export interface RevokeV1Fields {
  hatCode: string
  revokeKind: number
  targetDeviceId: string
  delegationEntryHash: Uint8Array
  revokeSeq: bigint | number
  authorizingKey: Uint8Array
}

export function buildRevokeV1Body(f: RevokeV1Fields): Uint8Array {
  if (f.authorizingKey.length !== 32) throw new Error('AUTH_KEY_LEN')
  if (f.delegationEntryHash.length !== 0 && f.delegationEntryHash.length !== 32) {
    throw new Error('DELEGATION_HASH_LEN')
  }
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvU8(2, f.revokeKind),
    tlvUtf8(3, f.targetDeviceId),
    tlvBytes(4, f.delegationEntryHash),
    tlvU64(5, f.revokeSeq),
    tlvBytes(6, f.authorizingKey),
  )
}

const REVOKE_TAG_COUNT = 6

export function parseRevokeV1Body(
  body: Uint8Array,
): { ok: true; fields: RevokeV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<RevokeV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > REVOKE_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (len !== 1) return { ok: false, error: 'FIELD_LENGTH' }
        fields.revokeKind = value[0]!
        break
      case 3:
        fields.targetDeviceId = new TextDecoder().decode(value)
        break
      case 4:
        if (len !== 0 && len !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.delegationEntryHash = value
        break
      case 5:
        if (len !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.revokeSeq = decodeU64(value)
        break
      case 6:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.authorizingKey = value
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= REVOKE_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }

  return { ok: true, fields: fields as RevokeV1Fields }
}

export function verifyRevokeSig(
  body: Uint8Array,
  sig: Uint8Array,
  authorizingPub: Uint8Array,
): boolean {
  if (sig.length !== 64 || authorizingPub.length !== 32) return false
  const parsed = parseRevokeV1Body(body)
  if (!parsed.ok) return false
  if (bytesToHex(parsed.fields.authorizingKey) !== bytesToHex(authorizingPub)) return false
  return ed25519Verify(buildSignInput(DOMAIN_REVOKE, body), sig, authorizingPub)
}

export interface RevokeRegisterResult {
  revokeSeq: number
  revokeKind: number
  targetDeviceId: string
  bodyHash: string
}

export function verifyRevokeRegister(
  body: Uint8Array,
  sig: Uint8Array,
  args: {
    expectedHatCode: string
    rootSignPubHex: string
    storedLastSeq: number
  },
): { ok: true; result: RevokeRegisterResult } | { ok: false; reason: string } {
  if (sig.length !== 64) return { ok: false, reason: 'SIG_LEN' }
  const parsed = parseRevokeV1Body(body)
  if (!parsed.ok) return { ok: false, reason: parsed.error }
  const f = parsed.fields
  if (f.hatCode.trim().toUpperCase() !== args.expectedHatCode.trim().toUpperCase()) {
    return { ok: false, reason: 'HAT_MISMATCH' }
  }
  const rootHex = args.rootSignPubHex.toLowerCase()
  if (bytesToHex(f.authorizingKey).toLowerCase() !== rootHex) {
    return { ok: false, reason: 'AUTHORIZING_KEY_MISMATCH' }
  }
  if (f.revokeKind === 0 && f.delegationEntryHash.length !== 0) {
    return { ok: false, reason: 'KIND0_DELEG_HASH' }
  }
  if (f.revokeKind === 1 && f.delegationEntryHash.length !== 32) {
    return { ok: false, reason: 'KIND1_DELEG_HASH' }
  }
  const seq = Number(f.revokeSeq)
  if (seq <= args.storedLastSeq) return { ok: false, reason: 'REVOKE_SEQ_REGRESSION' }
  if (!verifyRevokeSig(body, sig, hexToBytes(rootHex))) {
    return { ok: false, reason: 'SIG_FAIL' }
  }
  return {
    ok: true,
    result: {
      revokeSeq: seq,
      revokeKind: f.revokeKind,
      targetDeviceId: f.targetDeviceId,
      bodyHash: bytesToHex(bodyHash(body)),
    },
  }
}

export interface SthV1Fields {
  hatCode: string
  logSeq: bigint | number
  entryHash: Uint8Array
  prevEntryHash: Uint8Array
  issuedAtUnix: bigint | number
  merkleRoot?: Uint8Array
}

export function buildSthV1Body(f: SthV1Fields): Uint8Array {
  if (f.entryHash.length !== 32) throw new Error('ENTRY_HASH_LEN')
  if (f.prevEntryHash.length !== 32) throw new Error('PREV_ENTRY_HASH_LEN')
  const parts = [
    tlvUtf8(1, f.hatCode),
    tlvU64(2, f.logSeq),
    tlvBytes(3, f.entryHash),
    tlvBytes(4, f.prevEntryHash),
    tlvU64(5, f.issuedAtUnix),
  ]
  if (f.merkleRoot != null) {
    if (f.merkleRoot.length !== 32) throw new Error('MERKLE_ROOT_LEN')
    parts.push(tlvBytes(6, f.merkleRoot))
  }
  return concatBytes(...parts)
}

/** Edit (a): tag 6 length→0, value removed; all tags remain. */
export function tamperBundlePqStripLengthZero(body: Uint8Array): Uint8Array {
  const parsed = parseBundleV1Body(body)
  if (!parsed.ok) throw new Error(`PARSE:${parsed.error}`)
  return buildBundleV1Body({ ...parsed.fields, pqPub: new Uint8Array(0) })
}

export interface RootSuccessionV1Fields {
  hatCode: string
  oldRootPub: Uint8Array
  newRootPub: Uint8Array
  newDeviceId: string
  newBundleHash: Uint8Array
  successionSeq: bigint | number
  prevSuccessionHash: Uint8Array
}

export function buildRootSuccessionV1Body(f: RootSuccessionV1Fields): Uint8Array {
  if (f.oldRootPub.length !== 32 || f.newRootPub.length !== 32) throw new Error('ROOT_PUB_LEN')
  if (f.newBundleHash.length !== 32 || f.prevSuccessionHash.length !== 32) throw new Error('HASH_LEN')
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvBytes(2, f.oldRootPub),
    tlvBytes(3, f.newRootPub),
    tlvUtf8(4, f.newDeviceId),
    tlvBytes(5, f.newBundleHash),
    tlvU64(6, f.successionSeq),
    tlvBytes(7, f.prevSuccessionHash),
  )
}

const ROOT_SUCCESSION_TAG_COUNT = 7

/** Strict parser for the signed succession body.
 *
 * Callers must derive sequence numbers, roots and predecessor hashes from
 * these authenticated fields rather than trusting parallel database columns.
 */
export function parseRootSuccessionV1Body(
  body: Uint8Array,
): { ok: true; fields: RootSuccessionV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<RootSuccessionV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > ROOT_SUCCESSION_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.oldRootPub = value
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.newRootPub = value
        break
      case 4:
        fields.newDeviceId = new TextDecoder().decode(value)
        break
      case 5:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.newBundleHash = value
        break
      case 6:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.successionSeq = decodeU64(value)
        break
      case 7:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.prevSuccessionHash = value
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let tag = 1; tag <= ROOT_SUCCESSION_TAG_COUNT; tag += 1) {
    if (!seen.has(tag)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }
  return { ok: true, fields: fields as RootSuccessionV1Fields }
}

export interface RecoveryV1Fields {
  hatCode: string
  recoveryPub: Uint8Array
  recoveryCommitment: Uint8Array
  newRootPub: Uint8Array
  newDeviceId: string
  newBundleHash: Uint8Array
  recoverySeq: bigint | number
}

export function buildRecoveryV1Body(f: RecoveryV1Fields): Uint8Array {
  if (f.recoveryPub.length !== 32 || f.newRootPub.length !== 32) throw new Error('PUB_LEN')
  if (f.recoveryCommitment.length !== 32 || f.newBundleHash.length !== 32) throw new Error('HASH_LEN')
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvBytes(2, f.recoveryPub),
    tlvBytes(3, f.recoveryCommitment),
    tlvBytes(4, f.newRootPub),
    tlvUtf8(5, f.newDeviceId),
    tlvBytes(6, f.newBundleHash),
    tlvU64(7, f.recoverySeq),
  )
}

export function recoveryCommitmentFromPub(recoveryPub: Uint8Array): Uint8Array {
  if (recoveryPub.length !== 32) throw new Error('RECOVERY_PUB_LEN')
  return sha256(recoveryPub)
}

export interface RecoveryRotateV1Fields {
  hatCode: string
  oldRecoveryCommitment: Uint8Array
  newRecoveryPub: Uint8Array
  newRecoveryCommitment: Uint8Array
  rotateSeq: bigint | number
}

export function buildRecoveryRotateV1Body(f: RecoveryRotateV1Fields): Uint8Array {
  if (f.oldRecoveryCommitment.length !== 32 || f.newRecoveryPub.length !== 32) {
    throw new Error('COMMITMENT_PUB_LEN')
  }
  if (f.newRecoveryCommitment.length !== 32) throw new Error('NEW_COMMITMENT_LEN')
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvBytes(2, f.oldRecoveryCommitment),
    tlvBytes(3, f.newRecoveryPub),
    tlvBytes(4, f.newRecoveryCommitment),
    tlvU64(5, f.rotateSeq),
  )
}

export function verifyRecoveryRotateRootSig(
  body: Uint8Array,
  rootSig: Uint8Array,
  rootSignPub: Uint8Array,
): boolean {
  if (rootSig.length !== 64 || rootSignPub.length !== 32) return false
  const signInput = buildSignInput(DOMAIN_RECOVERY_ROTATE, body)
  return ed25519Verify(signInput, rootSig, rootSignPub)
}

export function verifyRootSuccessionDualSig(
  body: Uint8Array,
  oldRootSig: Uint8Array,
  newRootSig: Uint8Array,
  oldRootPub: Uint8Array,
  newRootPub: Uint8Array,
): { oldRootSigVerify: boolean; newRootSigVerify: boolean; dualVerify: boolean } {
  const signInput = buildSignInput(DOMAIN_ROOT_SUCCESSION, body)
  const oldRootSigVerify = ed25519Verify(signInput, oldRootSig, oldRootPub)
  const newRootSigVerify = ed25519Verify(signInput, newRootSig, newRootPub)
  return { oldRootSigVerify, newRootSigVerify, dualVerify: oldRootSigVerify && newRootSigVerify }
}

export function verifyRecoveryDualSig(
  body: Uint8Array,
  recoverySig: Uint8Array,
  newRootSig: Uint8Array,
  recoveryPub: Uint8Array,
  newRootPub: Uint8Array,
): {
  commitmentMatch: boolean
  recoverySigVerify: boolean
  newRootSigVerify: boolean
  dualVerify: boolean
} {
  const parsed = parseRecoveryV1Body(body)
  if (!parsed.ok) {
    return {
      commitmentMatch: false,
      recoverySigVerify: false,
      newRootSigVerify: false,
      dualVerify: false,
    }
  }
  const commitmentMatch =
    bytesToHex(parsed.fields.recoveryCommitment) ===
    bytesToHex(recoveryCommitmentFromPub(parsed.fields.recoveryPub))
  const signInput = buildSignInput(DOMAIN_RECOVERY, body)
  const recoverySigVerify = ed25519Verify(signInput, recoverySig, recoveryPub)
  const newRootSigVerify = ed25519Verify(signInput, newRootSig, newRootPub)
  const dualVerify = commitmentMatch && recoverySigVerify && newRootSigVerify
  return { commitmentMatch, recoverySigVerify, newRootSigVerify, dualVerify }
}

export interface SuccessionChainEntry {
  successionSeq: number
  bodyHash: string
  prevSuccessionHash: string
  oldRootSigVerify: boolean
  newRootSigVerify: boolean
}

/** Lifecycle §3.3 — contiguous chain from pinned head; fail-closed on gap. */
export function verifySuccessionChainContiguous(
  pinnedSeq: number,
  pinnedHash: string,
  presented: SuccessionChainEntry[],
): { ok: boolean; reason?: 'gap' | 'regressed' | 'hash_break' | 'sig' | 'empty' } {
  if (presented.length === 0) return { ok: false, reason: 'empty' }
  const maxSeq = Math.max(...presented.map((e) => e.successionSeq))
  if (maxSeq <= pinnedSeq) return { ok: false, reason: 'regressed' }
  const bySeq = new Map(presented.map((e) => [e.successionSeq, e]))
  let expectedPrev = pinnedHash.toLowerCase()
  for (let seq = pinnedSeq + 1; seq <= maxSeq; seq++) {
    const entry = bySeq.get(seq)
    if (!entry) return { ok: false, reason: 'gap' }
    if (!entry.oldRootSigVerify || !entry.newRootSigVerify) return { ok: false, reason: 'sig' }
    if (entry.prevSuccessionHash.toLowerCase() !== expectedPrev) return { ok: false, reason: 'hash_break' }
    expectedPrev = entry.bodyHash.toLowerCase()
  }
  return { ok: true }
}

function parseRecoveryV1Body(
  body: Uint8Array,
): { ok: true; fields: RecoveryV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<RecoveryV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > RECOVERY_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.recoveryPub = value
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.recoveryCommitment = value
        break
      case 4:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.newRootPub = value
        break
      case 5:
        fields.newDeviceId = new TextDecoder().decode(value)
        break
      case 6:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.newBundleHash = value
        break
      case 7:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.recoverySeq = decodeU64(value)
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= RECOVERY_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }
  return { ok: true, fields: fields as RecoveryV1Fields }
}

export const DOMAIN_LOG_ENTRY = 'coh-log-entry-v1'

export const LOG_EVENT_DEVICE_REGISTER = 0
export const LOG_EVENT_KEM_CHAT = 1
export const LOG_EVENT_KEM_CALL = 2
export const LOG_EVENT_ROOT_SUCCESSION = 3
export const LOG_EVENT_RECOVERY_MINT = 4
export const LOG_EVENT_RECOVERY_ROTATE = 5
export const LOG_EVENT_DEVICE_REVOKE = 6
export const LOG_EVENT_DELEGATION_REVOKE = 7

export interface LogEntryV1Fields {
  hatCode: string
  logSeq: bigint | number
  eventType: number
  payloadHash: Uint8Array
  prevEntryHash: Uint8Array
}

const LOG_ENTRY_TAG_COUNT = 5
const STH_REQUIRED_TAG_COUNT = 5
const STH_MAX_TAG_COUNT = 6

export function buildLogEntryV1Body(f: LogEntryV1Fields): Uint8Array {
  if (f.payloadHash.length !== 32) throw new Error('PAYLOAD_HASH_LEN')
  if (f.prevEntryHash.length !== 32) throw new Error('PREV_ENTRY_HASH_LEN')
  if (f.eventType < 0 || f.eventType > 255) throw new Error('EVENT_TYPE_RANGE')
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvU64(2, f.logSeq),
    tlvU8(3, f.eventType),
    tlvBytes(4, f.payloadHash),
    tlvBytes(5, f.prevEntryHash),
  )
}

export function parseLogEntryV1Body(
  body: Uint8Array,
): { ok: true; fields: LogEntryV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<LogEntryV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > LOG_ENTRY_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.logSeq = decodeU64(value)
        break
      case 3:
        if (value.length !== 1) return { ok: false, error: 'FIELD_LENGTH' }
        fields.eventType = value[0]!
        break
      case 4:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.payloadHash = value
        break
      case 5:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.prevEntryHash = value
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= LOG_ENTRY_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }
  return { ok: true, fields: fields as LogEntryV1Fields }
}

export function parseSthV1Body(
  body: Uint8Array,
): { ok: true; fields: SthV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<SthV1Fields> = {}

  while (off < body.length) {
    if (off + 3 > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const tag = body[off]!
    off += 1
    const len = (body[off]! << 8) | body[off + 1]!
    off += 2
    if (off + len > body.length) return { ok: false, error: 'TRAILING_BYTES' }
    const value = body.slice(off, off + len)
    off += len

    if (tag <= lastTag) return { ok: false, error: tag === lastTag ? 'DUPLICATE_TAG' : 'OUT_OF_ORDER' }
    if (tag > STH_MAX_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.logSeq = decodeU64(value)
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.entryHash = value
        break
      case 4:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.prevEntryHash = value
        break
      case 5:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.issuedAtUnix = decodeU64(value)
        break
      case 6:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.merkleRoot = value
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= STH_REQUIRED_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }
  return { ok: true, fields: fields as SthV1Fields }
}

export function verifySthSig(body: Uint8Array, sig: Uint8Array, operatorPub: Uint8Array): boolean {
  const parsed = parseSthV1Body(body)
  if (!parsed.ok) return false
  return ed25519Verify(buildSignInput(DOMAIN_STH, body), sig, operatorPub)
}

export interface ServerVerifiedLogEntry {
  logSeq: number
  entryHash: string
  prevEntryHash: string
}

export interface LogTip {
  logSeq: number
  entryHash: string
}

/** Operator-verified contiguous slice — caller must fetch from server GET /log, not peer relay. */
export function verifyLogChainContiguous(
  entries: ServerVerifiedLogEntry[],
): { ok: boolean; reason?: 'empty' | 'gap' | 'hash_break' | 'regressed' | 'genesis' } {
  if (entries.length === 0) return { ok: false, reason: 'empty' }
  const sorted = [...entries].sort((a, b) => a.logSeq - b.logSeq)
  const minSeq = sorted[0]!.logSeq
  const maxSeq = sorted[sorted.length - 1]!.logSeq
  if (minSeq < 0) return { ok: false, reason: 'regressed' }
  const bySeq = new Map(sorted.map((e) => [e.logSeq, e]))
  for (let seq = minSeq; seq <= maxSeq; seq++) {
    if (!bySeq.has(seq)) return { ok: false, reason: 'gap' }
  }
  let expectedPrev = bytesToHex(GENESIS_HASH).toLowerCase()
  for (let seq = minSeq; seq <= maxSeq; seq++) {
    const entry = bySeq.get(seq)!
    if (entry.prevEntryHash.toLowerCase() !== expectedPrev) return { ok: false, reason: 'hash_break' }
    if (seq === 0 && entry.prevEntryHash.toLowerCase() !== bytesToHex(GENESIS_HASH).toLowerCase()) {
      return { ok: false, reason: 'genesis' }
    }
    expectedPrev = entry.entryHash.toLowerCase()
  }
  return { ok: true }
}

export function verifySthMatchesLogHead(
  sth: SthV1Fields,
  tipEntryBody: Uint8Array,
): { ok: boolean; reason?: 'parse' | 'seq' | 'entry_hash' | 'prev_hash' | 'genesis_collision' } {
  const parsed = parseLogEntryV1Body(tipEntryBody)
  if (!parsed.ok) return { ok: false, reason: 'parse' }
  let tipHash: Uint8Array
  try {
    tipHash = bodyHash(tipEntryBody)
  } catch {
    return { ok: false, reason: 'genesis_collision' }
  }
  const tip = parsed.fields
  if (Number(sth.logSeq) !== Number(tip.logSeq)) return { ok: false, reason: 'seq' }
  if (bytesToHex(sth.entryHash).toLowerCase() !== bytesToHex(tipHash).toLowerCase()) {
    return { ok: false, reason: 'entry_hash' }
  }
  if (bytesToHex(sth.prevEntryHash).toLowerCase() !== bytesToHex(tip.prevEntryHash).toLowerCase()) {
    return { ok: false, reason: 'prev_hash' }
  }
  return { ok: true }
}

/** True when olderTip appears in newerTip's operator-verified chain (equal tips OK). */
export function isLogTipAncestorOf(
  olderTip: LogTip,
  newerTip: LogTip,
  serverVerifiedEntries: ServerVerifiedLogEntry[],
): boolean {
  if (olderTip.logSeq > newerTip.logSeq) return false
  if (olderTip.logSeq === newerTip.logSeq) {
    return olderTip.entryHash.toLowerCase() === newerTip.entryHash.toLowerCase()
  }
  const chain = verifyLogChainContiguous(serverVerifiedEntries)
  if (!chain.ok) return false
  const bySeq = new Map(serverVerifiedEntries.map((e) => [e.logSeq, e]))
  const olderEntry = bySeq.get(olderTip.logSeq)
  const newerEntry = bySeq.get(newerTip.logSeq)
  if (!olderEntry || !newerEntry) return false
  if (olderEntry.entryHash.toLowerCase() !== olderTip.entryHash.toLowerCase()) return false
  if (newerEntry.entryHash.toLowerCase() !== newerTip.entryHash.toLowerCase()) return false
  let expectedPrev = olderEntry.entryHash.toLowerCase()
  for (let seq = olderTip.logSeq + 1; seq <= newerTip.logSeq; seq++) {
    const entry = bySeq.get(seq)
    if (!entry) return false
    if (entry.prevEntryHash.toLowerCase() !== expectedPrev) return false
    expectedPrev = entry.entryHash.toLowerCase()
  }
  return true
}

/** Gossip ancestry OK when one verified tip descends from the other (stale-but-consistent). */
export function areLogTipsAncestryConsistent(
  tipA: LogTip,
  tipB: LogTip,
  serverVerifiedEntries: ServerVerifiedLogEntry[],
): boolean {
  return (
    isLogTipAncestorOf(tipA, tipB, serverVerifiedEntries) ||
    isLogTipAncestorOf(tipB, tipA, serverVerifiedEntries)
  )
}

/** B4 OOB anchor fingerprint — explicit-tag TLV (not a signed domain). */
export const B4_ANCHOR_FP_TAG_COUNT = 6

export interface B4AnchorFpV1Fields {
  pairId: number
  ecdhPub: Uint8Array
  pqPub: Uint8Array
  chatKemFp: Uint8Array
  callKemFp: Uint8Array
  signPub: Uint8Array
}

export function buildB4AnchorFpV1Body(f: B4AnchorFpV1Fields): Uint8Array {
  if (f.pairId < 0 || f.pairId > 0xffffffff) throw new Error('PAIR_ID_RANGE')
  if (f.ecdhPub.length === 0) throw new Error('ECDH_PUB_EMPTY')
  if (f.pqPub.length !== 0 && f.pqPub.length !== PQ_KEY_LEN) throw new Error('PQ_PUB_LEN')
  if (f.chatKemFp.length !== 16) throw new Error('CHAT_KEM_FP_LEN')
  if (f.callKemFp.length !== 0 && f.callKemFp.length !== 16) throw new Error('CALL_KEM_FP_LEN')
  if (f.signPub.length !== 32) throw new Error('SIGN_PUB_LEN')
  return concatBytes(
    tlvU32(1, f.pairId),
    tlvBytes(2, f.ecdhPub),
    tlvBytes(3, f.pqPub),
    tlvBytes(4, f.chatKemFp),
    tlvBytes(5, f.callKemFp),
    tlvBytes(6, f.signPub),
  )
}

/** SHA-256(body) truncated to 16 bytes hex — matches kemMaterialFingerprint convention. */
export function b4AnchorFpHex(body: Uint8Array): string {
  return bytesToHex(sha256(body).slice(0, 16))
}

export function b4AnchorFpHexFromFields(f: B4AnchorFpV1Fields): string {
  return b4AnchorFpHex(buildB4AnchorFpV1Body(f))
}
