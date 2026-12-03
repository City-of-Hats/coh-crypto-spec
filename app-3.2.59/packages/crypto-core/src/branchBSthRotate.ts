import {
  buildSignInput,
  ed25519Verify,
  tlvBytes,
  tlvUtf8,
  tlvU64,
  concatBytes,
  type ParseError,
} from './branchBtlv'

export const DOMAIN_STH_ROTATE = 'coh-sth-rotate-v1'

const OPERATOR_ROTATE_TAG_COUNT = 7

export interface OperatorRotateV1Fields {
  hatCode: string
  oldOperatorPub: Uint8Array
  newOperatorPub: Uint8Array
  rotateSeq: bigint | number
  prevRotateHash: Uint8Array
  effectiveAtUnix: bigint | number
  reason: string
}

export function buildOperatorRotateV1Body(f: OperatorRotateV1Fields): Uint8Array {
  if (f.oldOperatorPub.length !== 32 || f.newOperatorPub.length !== 32) throw new Error('PUB_LEN')
  if (f.prevRotateHash.length !== 32) throw new Error('PREV_HASH_LEN')
  return concatBytes(
    tlvUtf8(1, f.hatCode),
    tlvBytes(2, f.oldOperatorPub),
    tlvBytes(3, f.newOperatorPub),
    tlvU64(4, f.rotateSeq),
    tlvBytes(5, f.prevRotateHash),
    tlvU64(6, f.effectiveAtUnix),
    tlvUtf8(7, f.reason),
  )
}

function decodeU64(b: Uint8Array): bigint {
  let v = 0n
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[i]!)
  return v
}

export function parseOperatorRotateV1Body(
  body: Uint8Array,
): { ok: true; fields: OperatorRotateV1Fields } | { ok: false; error: ParseError } {
  let off = 0
  let lastTag = 0
  const seen = new Set<number>()
  const fields: Partial<OperatorRotateV1Fields> = {}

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
    if (tag > OPERATOR_ROTATE_TAG_COUNT) return { ok: false, error: 'UNKNOWN_TAG' }
    if (seen.has(tag)) return { ok: false, error: 'DUPLICATE_TAG' }
    seen.add(tag)
    lastTag = tag

    switch (tag) {
      case 1:
        fields.hatCode = new TextDecoder().decode(value)
        break
      case 2:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.oldOperatorPub = value
        break
      case 3:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.newOperatorPub = value
        break
      case 4:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.rotateSeq = decodeU64(value)
        break
      case 5:
        if (value.length !== 32) return { ok: false, error: 'FIELD_LENGTH' }
        fields.prevRotateHash = value
        break
      case 6:
        if (value.length !== 8) return { ok: false, error: 'FIELD_LENGTH' }
        fields.effectiveAtUnix = decodeU64(value)
        break
      case 7:
        fields.reason = new TextDecoder().decode(value)
        break
    }
  }

  if (off !== body.length) return { ok: false, error: 'TRAILING_BYTES' }
  for (let t = 1; t <= OPERATOR_ROTATE_TAG_COUNT; t++) {
    if (!seen.has(t)) return { ok: false, error: 'MISSING_REQUIRED_TAG' }
  }
  return { ok: true, fields: fields as OperatorRotateV1Fields }
}

export function verifyOperatorRotateDualSig(
  body: Uint8Array,
  oldSig: Uint8Array,
  newSig: Uint8Array,
  oldPub: Uint8Array,
  newPub: Uint8Array,
): { oldSigVerify: boolean; newSigVerify: boolean; dualVerify: boolean } {
  const signInput = buildSignInput(DOMAIN_STH_ROTATE, body)
  const oldSigVerify = ed25519Verify(signInput, oldSig, oldPub)
  const newSigVerify = ed25519Verify(signInput, newSig, newPub)
  return { oldSigVerify, newSigVerify, dualVerify: oldSigVerify && newSigVerify }
}

export interface OperatorRotateChainEntry {
  rotateSeq: number
  bodyHash: string
  prevRotateHash: string
  oldSigVerify: boolean
  newSigVerify: boolean
}

export function verifyOperatorRotateChainContiguous(
  pinnedSeq: number,
  pinnedHash: string,
  presented: OperatorRotateChainEntry[],
): { ok: boolean; reason?: 'gap' | 'regressed' | 'hash_break' | 'sig' | 'empty' } {
  if (presented.length === 0) return { ok: false, reason: 'empty' }
  const maxSeq = Math.max(...presented.map((e) => e.rotateSeq))
  if (maxSeq <= pinnedSeq) return { ok: false, reason: 'regressed' }
  const bySeq = new Map(presented.map((e) => [e.rotateSeq, e]))
  let expectedPrev = pinnedHash.toLowerCase()
  for (let seq = pinnedSeq + 1; seq <= maxSeq; seq++) {
    const entry = bySeq.get(seq)
    if (!entry) return { ok: false, reason: 'gap' }
    if (!entry.oldSigVerify || !entry.newSigVerify) return { ok: false, reason: 'sig' }
    if (entry.prevRotateHash.toLowerCase() !== expectedPrev) return { ok: false, reason: 'hash_break' }
    expectedPrev = entry.bodyHash.toLowerCase()
  }
  return { ok: true }
}
