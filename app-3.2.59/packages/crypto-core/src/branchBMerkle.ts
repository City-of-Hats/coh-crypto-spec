/**
 * Branch B Merkle accumulator — leaf = log entry body_hash (no second hash).
 * parent = SHA-256(0x01 || left || right)
 */
import { sha256 } from '@noble/hashes/sha2'
import { bytesToHex, concatBytes } from './branchBtlv'

export function merkleParent(left: Uint8Array, right: Uint8Array): Uint8Array {
  if (left.length !== 32 || right.length !== 32) throw new Error('HASH_LEN')
  return sha256(concatBytes(new Uint8Array([0x01]), left, right))
}

/** Leaf at log_seq = body_hash column — identical to chain entry_hash. */
export function merkleLeafFromEntryHash(entryHash: Uint8Array): Uint8Array {
  if (entryHash.length !== 32) throw new Error('HASH_LEN')
  return entryHash
}

export function buildRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error('EMPTY')
  let level: Uint8Array[] = leaves.map((l) => new Uint8Array(l))
  while (level.length > 1) {
    const next: Uint8Array[] = []
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleParent(level[i]!, level[i + 1]!))
      } else {
        next.push(level[i]!)
      }
    }
    level = next
  }
  return level[0]!
}

export function getProof(leaves: Uint8Array[], index: number): Uint8Array[] {
  if (leaves.length === 0) throw new Error('EMPTY')
  if (index < 0 || index >= leaves.length) throw new Error('INDEX')
  const proof: Uint8Array[] = []
  let level: Uint8Array[] = leaves.map((l) => new Uint8Array(l))
  let idx = index
  while (level.length > 1) {
    const isRight = idx % 2 === 1
    const siblingIdx = isRight ? idx - 1 : idx + 1
    if (siblingIdx < level.length) {
      proof.push(level[siblingIdx]!)
    }
    const next: Uint8Array[] = []
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleParent(level[i]!, level[i + 1]!))
      } else {
        next.push(level[i]!)
      }
    }
    idx = Math.floor(idx / 2)
    level = next
  }
  return proof
}

export function verifyProof(
  leaf: Uint8Array,
  proof: Uint8Array[],
  root: Uint8Array,
  index: number,
): boolean {
  if (leaf.length !== 32 || root.length !== 32) return false
  let hash: Uint8Array = new Uint8Array(leaf)
  let idx = index
  for (const sibling of proof) {
    if (sibling.length !== 32) return false
    hash = idx % 2 === 0 ? merkleParent(hash, sibling) : merkleParent(sibling, hash)
    idx = Math.floor(idx / 2)
  }
  return bytesToHex(hash) === bytesToHex(root)
}
