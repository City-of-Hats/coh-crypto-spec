// Groups v2 E01-d: private invitations (docs/operations/2026-11-11-groups-v2-e01d/DESIGN.md).
//
// An invite is a fresh 32-byte secret plus the group id and name. It travels inside an ordinary
// 1:1 chat message (content type `groups_v2_invite`) or a shareable link (in the URL fragment,
// never sent to a server). From the secret:
//   fetch key  F = SHA256("coh-gv2/invite-fetch/v1" || s)   (only the inviter reads the replies)
//   address    A = SHA256("coh-gv2/mailbox/v1" || F)        (where invitees leave their reply)
//   reply key  K = SHA256("coh-gv2/invite-key/v1" || s)     (AES-GCM; the service cannot read it)
// An invitee's Welcome mailbox is derived the same way from its own secret, with
// "coh-gv2/welcome-fetch/v1". The service gets addresses and opaque bytes, never an account.

export const INVITE_TYPE = 'groups_v2_invite'
export const INVITE_LINK_KEY = 'gv2i'
const MAX_NAME = 60
const HEX32 = /^[0-9a-f]{64}$/
const GID = /^(?:[0-9a-f]{2}){1,64}$/

export type GroupsV2Invite = { type: typeof INVITE_TYPE; v: 1; g: string; s: string; n: string }
export type InviteReply = { kp: string; mb: string }

const enc = (s: string) => new TextEncoder().encode(s)
const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource))

export const randomSecret = () => hex(crypto.getRandomValues(new Uint8Array(32)))

/** Fetch key and address of a mailbox whose secret is `secret`, under `label`. */
async function mailbox(label: string, secret: string): Promise<{ fetchKey: string; address: string }> {
  const fetchKey = await sha256(concat(enc(label), unhex(secret)))
  return { fetchKey: hex(fetchKey), address: hex(await sha256(concat(enc('coh-gv2/mailbox/v1'), fetchKey))) }
}
export const inviteMailbox = (s: string) => mailbox('coh-gv2/invite-fetch/v1', s)
export const welcomeMailbox = (w: string) => mailbox('coh-gv2/welcome-fetch/v1', w)

/** Accepts only a well-formed invite (from a chat message or link); otherwise null. */
export function parseInvite(value: unknown): GroupsV2Invite | null {
  let o: any = value
  if (typeof value === 'string') { try { o = JSON.parse(value) } catch { return null } }
  if (!o || typeof o !== 'object' || o.type !== INVITE_TYPE || o.v !== 1) return null
  if (typeof o.g !== 'string' || !GID.test(o.g) || typeof o.s !== 'string' || !HEX32.test(o.s)) return null
  const n = typeof o.n === 'string' ? o.n.trim().slice(0, MAX_NAME) : ''
  return { type: INVITE_TYPE, v: 1, g: o.g, s: o.s, n }
}

export const makeInvite = (group: string, name: string): GroupsV2Invite =>
  ({ type: INVITE_TYPE, v: 1, g: group, s: randomSecret(), n: name.trim().slice(0, MAX_NAME) })

const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const unb64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), c => c.charCodeAt(0))

/** The shareable form: `<origin>/g/#gv2i=<base64url JSON>`. /g/ is an App Link / Universal Link, so
 * the City of Hats app opens it (with this device's keys); the fragment never reaches a server. */
export function inviteLink(origin: string, invite: GroupsV2Invite): string {
  return `${origin.replace(/\/+$/, '')}/g/#${INVITE_LINK_KEY}=${b64url(enc(JSON.stringify(invite)))}`
}

/** The same invitation for the app's custom scheme (the /g/ page's "Open in the app" button). */
export function inviteAppLink(invite: GroupsV2Invite): string {
  return `com.cityofhats.app://groups-invite#${INVITE_LINK_KEY}=${b64url(enc(JSON.stringify(invite)))}`
}

/** An invite from a pasted link or code (`gv2i=...` anywhere in it, or the bare base64url). */
export function inviteFromText(text: string): GroupsV2Invite | null {
  const t = text.trim()
  const m = t.match(new RegExp(`${INVITE_LINK_KEY}=([A-Za-z0-9_-]+)`)) ?? (/^[A-Za-z0-9_-]{40,}$/.test(t) ? [t, t] : null)
  if (!m) return null
  try { return parseInvite(new TextDecoder().decode(unb64url(m[1]))) } catch { return null }
}

async function replyKey(s: string, usage: KeyUsage) {
  return crypto.subtle.importKey('raw', await sha256(concat(enc('coh-gv2/invite-key/v1'), unhex(s))) as BufferSource, 'AES-GCM', false, [usage])
}
const replyAad = (group: string) => concat(enc('coh-gv2/invite-reply/v1'), unhex(group))

/** The invitee's reply: its key package and its Welcome mailbox address, encrypted for the inviter. */
export async function sealReply(invite: GroupsV2Invite, reply: InviteReply): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: replyAad(invite.g) as BufferSource },
    await replyKey(invite.s, 'encrypt'), enc(JSON.stringify({ v: 1, kp: reply.kp, mb: reply.mb })) as BufferSource))
  return hex(concat(iv, ct))
}

/** Opens a reply left in the invite's mailbox; null if it is not a valid reply to this invite. */
export async function openReply(invite: { g: string; s: string }, wire: string): Promise<InviteReply | null> {
  try {
    const b = unhex(wire)
    if (b.length < 12 + 16) return null
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) as BufferSource, additionalData: replyAad(invite.g) as BufferSource },
      await replyKey(invite.s, 'decrypt'), b.slice(12) as BufferSource)
    const o = JSON.parse(new TextDecoder().decode(pt))
    if (!o || o.v !== 1 || typeof o.kp !== 'string' || !/^(?:[0-9a-f]{2})+$/.test(o.kp) || o.kp.length > 2 * 64 * 1024
      || typeof o.mb !== 'string' || !HEX32.test(o.mb)) return null
    return { kp: o.kp, mb: o.mb }
  } catch {
    return null
  }
}
