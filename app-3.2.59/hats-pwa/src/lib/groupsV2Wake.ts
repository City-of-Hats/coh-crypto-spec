// Groups v2 E01-e: wake handles (docs/operations/2026-11-11-groups-v2-e01e/DESIGN.md).
//
// The app gets a relay token for its Hat (signed in; the service keeps only its hash with the Hat,
// no group) and gives each group, and each invitation mailbox, a handle: the token sealed to the
// relay's P-256 public key with a fresh ephemeral key, so handles in different places cannot be
// linked. Only the relay opens them, to queue one generic notice for the Hat.
//   handle = 0x01 || ephemeral public key (65) || IV (12) || AES-GCM(key, {"v":1,"t":token})
//   key    = HKDF-SHA256(ECDH, no salt, info "coh-gv2/wake/v1" || ephemeral public key)
//   additional data "coh-gv2/wake/v1"

const LABEL = new TextEncoder().encode('coh-gv2/wake/v1')
const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}

export async function sealWakeHandle(relayPublicKey: string, token: string): Promise<string> {
  if (!/^04[0-9a-f]{128}$/.test(relayPublicKey) || !/^[0-9a-f]{64}$/.test(token)) throw new Error('groups_v2_wake_input')
  const relay = await crypto.subtle.importKey('raw', unhex(relayPublicKey) as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']) as CryptoKeyPair
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: relay }, eph.privateKey, 256)
  const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: concat(LABEL, ephPub) as BufferSource },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: LABEL as BufferSource }, key,
    new TextEncoder().encode(JSON.stringify({ v: 1, t: token })) as BufferSource))
  return hex(concat(Uint8Array.of(1), ephPub, iv, ct))
}

/** What the engine needs: an id for the current token (to notice a new one) and fresh handles. */
export type GroupsV2Wake = { id: string; handle: () => Promise<string> }

export async function wakeFor(relayPublicKey: string, token: string): Promise<GroupsV2Wake> {
  const id = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', unhex(token) as BufferSource))).slice(0, 32)
  return { id, handle: () => sealWakeHandle(relayPublicKey, token) }
}
