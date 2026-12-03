// Groups v2 (MLS) client engine: the MLS core (WebAssembly), the transport and the encrypted
// local store. Every operation runs in one queue and state is saved before the result is reported.
// The delivery service and every member check every commit; when a commit the service accepted
// cannot be applied, this member rejoins with its own key.
//
// E01-b (pseudonymous roster): each membership has its own MLS identity, a random 16-byte member
// id (hex), with its own signing key; no Hat code or account identifier appears in MLS
// credentials, group info or commits, so the service sees only per-group pseudonyms. Each pending
// key package also has its own fresh id. Names travel only inside encrypted group messages:
//   - every member announces its own display name ({t:'profile'}) when it joins;
//   - after any commit that brings in new members, the current member with the lowest leaf index
//     sends one roster message ({t:'roster'}: group name + every member's name) so newcomers learn
//     who is who without one message per member.
// E01-c2 (anonymous group requests): the transport sends every request about a group without the
// account sign-in (with an eligibility presentation). Since the E01 clean-up nothing about a group
// is sent signed in: notices use wake handles (E01-e), invitations anonymous mailboxes (E01-d).
//
// E01-c3 (pseudonyms): creating, self-joining and rejoining present the account's pseudonym for
// the group; after joining from a Welcome a member binds its member id to it. The service keeps
// one current membership per account per group and the group's bans; a moderator removes and bans
// in one commit, an admin lifts a ban with a later commit. Ban ids are opaque: this device keeps,
// locally, the names of the members it banned.
//
// E01-b3 (Hat ownership proof): a member signs (group, member id, Hat code) with its Hat's
// existing device signing key and sends the proof with its name; relayed names carry their
// proofs. A name is shown as verified only when the proof's key is the one this device pinned for
// that Hat through its own 1:1 channel (see groupsV2HatProof.ts). Nothing is looked up on the
// server, which never sees names or proofs.
//
// E01-d (private invitations): no key-package directory, claims or account inbox. An admin makes
// an invite (a secret) and sends it in a 1:1 chat or as a link; the invitee's app leaves a fresh key
// package and its own Welcome mailbox address, encrypted, at the invite's anonymous mailbox; the
// inviter's app adds it with an anonymous commit whose Welcome goes to that mailbox. See
// groupsV2Invite.ts. Invites are single use and expire after 7 days.
//
// E01-e (private notifications): instead of registering for notices with the account, each
// membership gives the group an encrypted wake handle (groupsV2Wake.ts), and each invitation mailbox
// this device waits on gets one too. Only the relay opens them. Without a relay key, no notices.
//
// E01-f (ownership permits): creating a group spends one ownership permit (groupsV2Permits.ts); the
// group keeps the owner's member id and the hash of a return secret this device keeps (`ret`). After
// handing ownership over, the new owner claims the group with a permit of its own, and this device
// trades `ret` for a fresh permit; closing a group returns it too. Groups created before permits
// (no return) give nothing back.
//
// E01-b2 (group access keys): the service lets only current members read and write a group's log.
// Every member of an epoch derives the same access key from MLS; one member registers it (signed
// with its MLS key) and every log read, message and member commit is signed with it. The member
// who makes a commit registers the next epoch's key right away; anyone else does when the service
// answers access_key_unknown.
import { GroupsV2Error, type GroupsV2Access, type GroupsV2CommitExtra, type GroupsV2Password, type GroupsV2PasswordProof, type GroupsV2Remove, type GroupsV2Transport } from './groupsV2Transport'
import { expiryMs, retentionLabel } from './groupsV2Retention'
import type { GroupsV2StateStore } from './groupsV2Store'
import { hatSuffixFromCode, normalizeHatCodeForApi } from './clinicHatCode'
import { hatProofMessage, hatProofSignatureValid, hatProofVerified, type HatProof, type HatSigner, type PinnedHatKeys } from './groupsV2HatProof'
import type { GroupsV2Wake } from './groupsV2Wake'
import { framed, newReturn, permitContext, type GroupsV2Permits } from './groupsV2Permits'
import { inviteMailbox, makeInvite, openReply, randomSecret, sealReply, welcomeMailbox, type GroupsV2Invite } from './groupsV2Invite'
import { GroupsMlsClient, groupInfoPolicy, groupPassword, MAX_MEMBERS, MIN_MAX_MEMBERS, MODE_CLOSED, MODE_OPEN, MODE_PASSWORD, ROLE, roleOf, type Outgoing, type Policy, type WasmBinding } from '../vendor/groups-mls/groupsMls'

export { MAX_MEMBERS, MODE_CLOSED, MODE_OPEN, MODE_PASSWORD, ROLE }
const roleOfMe = (p: Policy, me: string) => roleOf(p, new TextEncoder().encode(me))
/** `who` is the sender's member id ('' for system lines); the screen resolves it to a name. */
/** `unsure` (E04): the reply to sending it was lost; it may or may not have reached the group. */
/** Stage 4: `seq` the message's place in the group log (removal refers to it), `exp` its expiry
 * (ms; removed from this device then), `rs` our unsend secret for our own message, `gone` a removed
 * message's placeholder ('unsent' by its sender, 'moderator' by a moderator, admin or the owner). */
export type V2Line = { who: string; text: string; at: number; mine?: boolean; system?: boolean; unsure?: boolean
  seq?: number; exp?: number; rs?: string; gone?: 'unsent' | 'moderator' }
export type V2Group = {
  id: string; name: string; mode: number; after: number; own: number[]; lines: V2Line[]
  removed?: boolean; leaving?: boolean; owner?: boolean
  /** A change could not be applied and the automatic rejoin failed: waits for `rejoin`. */
  stuck?: boolean
  /** E03: a public group's joining name (shown to members; others join by typing it). */
  joinName?: string
  /** E03: counts changes of how people join; outstanding invitations from an earlier one are void. */
  modeVer?: number
  /** E04: our commit whose outcome is unknown (lost reply); reconciled at the next sync. */
  unsent?: UnsentCommit
  /** E02: when this member next replaces its own leaf key (post-compromise security). */
  keyDue?: number
  /** This membership's member id (hex) and MLS state. */
  me: string; client: string
  /** Display names by member id, as announced inside the group. */
  names: Record<string, string>
  /** E01-f: the return secret of this group's ownership permit, while this device holds it. */
  ret?: string
  /** E01-f: this owner cannot claim the group (created before permits). */
  noClaim?: boolean
  /** E01-f: a claim failed for lack of a permit; said once. */
  claimWait?: boolean
  /** The relay token id this membership's wake handle was made with (E01-e). */
  wakeFor?: string
  /** This member id is bound to the account's pseudonym (E01-c3). */
  bound?: boolean
  /** Member ids whose messages this device does not show ("Hide this member"; local only, they are not told). */
  hidden?: string[]
  /** Names of members this device banned, by ban id (local only). */
  bans?: Record<string, string>
  /** Hat ownership proofs by member id (signature checked when stored; the key is checked against
   * this device's pins whenever a name is shown, as pins can appear later). */
  proofs?: Record<string, HatProof>
  /** Stage 4: the retention code last seen in the policy (to tell members when it changes). */
  retention?: number
  /** Stage 4: the ownership offer last seen (member id, '' none), to tell members when it changes. */
  offerSeen?: string
  /** When this device first saw another member's leave request still waiting for a commit. */
  leaveSeen?: number
  /** Stage 6: messages for our current epoch that could not be opened since the last readable one. */
  splitSeen?: number
  /** Stage 6: our copy of the group appears to differ from other members' (offer a rejoin). */
  diverged?: boolean
  /** D-6: City of Hats removed this group; its messages were deleted from this device. */
  adminRemoved?: boolean
  /** The group picture (a small image as a data URL), set by an owner or admin inside the group. */
  avatar?: { img: string; by: string; at: number }
}
export type V2Member = { leaf: number; identity: string; name: string; role: number; me: boolean; verified: boolean }
/** An invite this device made (E01-d), until a reply is added or it expires. */
/** `m` (E03): the group's mode version when the invite was made; a mode change revokes it. */
type OutInvite = { g: string; s: string; created: number; m?: number }
/** An invite this device accepted: its fresh membership waits for the Welcome at mailbox `w`. */
type Accepted = { g: string; s: string; n: string; me: string; client: string; w: string; sent: boolean; created: number
  /** Joined; kept until the Welcome mailbox is cleared. */
  joined?: boolean }
/** A return secret of a group this device handed over or closed, until traded for a permit. */
type PendingReturn = { s: string; at: number }
/** E04: a self-join whose reply was lost. The joined client state and the exact commit are kept
 * so the same bytes can be sent again (the service answers an identical commit idempotently). */
type PendingJoin = { id: string; me: string; client: string; commit: string; info: string; mode: number; displayName?: string; joinName?: string; at: number }
/** E04: a member's commit whose reply was lost (resent byte for byte at the next sync). */
type UnsentCommit = { commit: string; info: string; welcome?: { wire: string; mailboxes: string[] }; extra?: GroupsV2CommitExtra; at: number }
type Saved = { v: 2; name: string; groups: V2Group[]; invites?: OutInvite[]; accepts?: Accepted[]; returns?: PendingReturn[]; joining?: PendingJoin[] }

const enc = (s: string) => new TextEncoder().encode(s)
const dec = (b: Uint8Array) => new TextDecoder().decode(b)
const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))
const MEMBER_ID = /^[0-9a-f]{32}$/
const MAX_LINES = 500
const MAX_OWN = 400
const PAGE = 200
const INVITE_TTL_MS = 7 * 24 * 3600 * 1000
const MAX_INVITES = 20
const MAX_ACCEPTS = 20
const MAX_TEXT = 4000
const MAX_NAME = 60
/** Group picture (16 Nov 2026): a small image travelling as an encrypted group message, like the name.
 * Only the owner and admins may set the name or the picture; every member checks the sender's role in
 * the group's signed policy when the message is read. The service never sees either. */
export const MAX_GROUP_AVATAR_CHARS = 120_000
const AVATAR_DATA_URL = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/
/** '' removes the picture; null means not acceptable. */
export const cleanGroupAvatar = (v: unknown): string | null =>
  v === '' ? '' : typeof v === 'string' && v.length <= MAX_GROUP_AVATAR_CHARS && AVATAR_DATA_URL.test(v) ? v : null
const RETURN_TTL_MS = 90 * 24 * 3600 * 1000
/** E02: each member replaces its leaf key at least this often (plus up to a day of spread, so a
 * group's members do not all commit at once). A stolen copy of a member's state reads new
 * messages only until that member's next update. */
export const KEY_UPDATE_MS = 7 * 24 * 3600 * 1000
const KEY_SPREAD_MS = 24 * 3600 * 1000
const nextKeyDue = (now: number) => now + KEY_UPDATE_MS + Math.floor(Math.random() * KEY_SPREAD_MS)
/** A leave request is applied by the remaining member with the lowest leaf at its next sync; if
 * that member does not, any remaining member applies it after this long. */
export const LEAVE_APPLY_AFTER_MS = 2 * 60_000
/** Stage 6: unreadable messages for our current epoch before the member is told its copy differs. */
export const SPLIT_WARN_AFTER = 2

/** Loads the WebAssembly MLS core (about 1.7 MB, 530 KB compressed) on first use. */
export async function loadGroupsMlsWasm(): Promise<WasmBinding> {
  const m = await import('../vendor/groups-mls/coh_groups_mls.js')
  await m.default()
  return m as unknown as WasmBinding
}

const isCode = (e: unknown, code: string) => e instanceof GroupsV2Error && e.code === code
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e))
const newMemberId = () => hex(crypto.getRandomValues(new Uint8Array(16)))
const cleanName = (v: unknown) => (typeof v === 'string' ? v.trim().slice(0, MAX_NAME) : '')
/** What a request signature covers besides the group id, framed as the service does:
 * "coh-gv2-op/<name>" || (u32 BE length || part)*. */
export const accessOperation = (name: string, ...parts: Uint8Array[]) => {
  const out: number[] = [...enc('coh-gv2-op/' + name)]
  for (const p of parts) out.push(p.length >>> 24, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p)
  return Uint8Array.from(out)
}
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource))
/** Stage 4: the unsend commitment sent with a message (the service keeps only this). */
const unsendCommitment = async (secret: Uint8Array) => hex(await sha256(Uint8Array.from([...enc('coh-gv2/unsend/v1'), ...secret])))
/** A service time in the future is not trusted beyond this (it would extend retention). */
const CLOCK_SLACK_MS = 5 * 60_000
export const REMOVED_TEXT = { unsent: 'Message removed', moderator: 'Removed by a moderator' } as const
/** D-6: shown in place of a group City of Hats removed (its messages were deleted from this device). */
export const GROUP_REMOVED_TEXT = 'This group was removed by City of Hats. Its messages were deleted from this device.'

// ---- E03 password groups ----
/** Minimum password length (plan §5.2). */
export const MIN_PASSWORD_CHARS = 12
/** Normal form of a joining name for the password salt (same on every device; the service has its
 * own stricter check for names). */
export const normaliseJoinName = (s: string) => s.normalize('NFKC').toLowerCase().split(/\s+/).filter(Boolean).join(' ')
const u64 = (n: number) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b }
const minuteNow = () => Math.floor(Date.now() / 60000)
const JOIN_ATTEMPTS = 4
/** E04: an unknown join or commit outcome is resolved within this time, or given up. */
const UNKNOWN_TTL_MS = 24 * 3600 * 1000
const transient = (e: unknown) => isCode(e, 'groups_v2_network') || (e instanceof GroupsV2Error && e.status >= 502)
const MODE_TEXT: Record<number, string> = { [MODE_OPEN]: 'public, anyone with the joining name can join', [MODE_CLOSED]: 'invitation only', [MODE_PASSWORD]: 'joining name and password' }
const passwordLength = (p: string) => [...p].length
async function previewCipher(raw: Uint8Array) {
  return crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt'])
}
/** Preview sealed for people who know the password: iv || AES-256-GCM(JSON), bound to the group. */
async function sealPreview(w: WasmBinding, k: Uint8Array, gid: Uint8Array, preview: { n: string }): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: gid as BufferSource }, await previewCipher(groupPassword.previewKey(w, k)), enc(JSON.stringify(preview)) as BufferSource))
  return hex(Uint8Array.from([...iv, ...ct]))
}
async function openPreview(w: WasmBinding, k: Uint8Array, gid: Uint8Array, sealed: string): Promise<{ n?: string } | null> {
  try {
    const b = unhex(sealed)
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12), additionalData: gid as BufferSource }, await previewCipher(groupPassword.previewKey(w, k)), b.slice(12) as BufferSource)
    return JSON.parse(new TextDecoder().decode(pt))
  } catch { return null }
}
function passwordProof(w: WasmBinding, k: Uint8Array, label: string, part: Uint8Array): GroupsV2PasswordProof {
  const minute = minuteNow()
  return { minute, sig: hex(groupPassword.sign(w, k, framed(label, [part, u64(minute)]))) }
}


export class GroupsV2Engine {
  private queue: Promise<unknown> = Promise.resolve()
  private listeners = new Set<() => void>()
  /** Live MLS clients by group id (restored lazily from `V2Group.client`). */
  private clients = new Map<string, GroupsMlsClient>()
  /** Epoch whose access key this device registered (or saw accepted) per group, this session. */
  private registered = new Map<string, number>()
  private invites: OutInvite[] = []
  private joining: PendingJoin[] = []
  private lastSaved: string | null = null
  private accepts: Accepted[] = []
  private returns: PendingReturn[] = []

  private constructor(
    private readonly w: WasmBinding,
    private readonly t: GroupsV2Transport,
    private readonly store: GroupsV2StateStore,
    /** The display name announced in groups (the selected Hat code). */
    readonly identity: string,
    private groupsById: Map<string, V2Group>,
    private readonly hatSigner: HatSigner,
    private readonly pinned: PinnedHatKeys,
    private readonly wake: GroupsV2Wake | null,
    private readonly permits: GroupsV2Permits | null,
  ) {}

  /** Opens saved state (earlier prototype state is set aside: its groups used Hat codes as MLS
   * identities and are not carried over). */
  /** `hatSigner` signs with the selected Hat's device key; `pinnedKeys` gives the keys this
   * device pinned for a Hat through its 1:1 channels. Without them, names stay unverified. */
  static async open(deps: { wasm: WasmBinding; transport: GroupsV2Transport; store: GroupsV2StateStore; identity: string
    hatSigner?: HatSigner; pinnedKeys?: PinnedHatKeys; wake?: GroupsV2Wake | null; permits?: GroupsV2Permits | null }): Promise<GroupsV2Engine> {
    // Wire form (HAT-XXXX) inside groups, for proofs and pins; the screen shows the bare ID.
    const name = normalizeHatCodeForApi(deps.identity)
    if (!/^[A-Z0-9-]{3,40}$/.test(name)) throw new Error('groups_v2_identity')
    const raw = await deps.store.load()
    let s: Saved | null = null
    if (raw) { const p = JSON.parse(raw); if (p && p.v === 2) s = p as Saved }
    const e = new GroupsV2Engine(deps.wasm, deps.transport, deps.store, name,
      new Map((s?.groups ?? []).map(g => [g.id, g])), deps.hatSigner ?? (async () => null), deps.pinnedKeys ?? (() => []), deps.wake ?? null, deps.permits ?? null)
    e.invites = s?.invites ?? []
    e.accepts = s?.accepts ?? []
    e.returns = s?.returns ?? []
    e.joining = s?.joining ?? []
    return e
  }

  onChange(f: () => void): () => void { this.listeners.add(f); return () => this.listeners.delete(f) }
  private changed() { for (const f of this.listeners) f() }

  groups(): V2Group[] {
    const last = (g: V2Group) => g.lines[g.lines.length - 1]?.at ?? 0
    return [...this.groupsById.values()].sort((a, b) => last(b) - last(a))
  }
  group(id: string): V2Group | undefined { return this.groupsById.get(id) }

  private client(g: V2Group): GroupsMlsClient {
    let c = this.clients.get(g.id)
    if (!c) { c = GroupsMlsClient.restore(this.w, unhex(g.client)); this.clients.set(g.id, c) }
    return c
  }

  /** A member's display name in a group (as announced), else a short form of the member id. */
  displayName(id: string, memberId: string): string {
    const g = this.groupsById.get(id)
    if (!g || !memberId) return ''
    if (memberId === g.me) return this.displayId
    const name = g.names[memberId]
    return name ? hatSuffixFromCode(name) : 'Member ' + memberId.slice(0, 6)
  }

  /** Our ID as shown on screen (no HAT- prefix). */
  get displayId(): string {
    return hatSuffixFromCode(this.identity)
  }

  /** The member's name is proven by the Hat key this device pinned for that Hat (1:1 channel). */
  nameVerified(id: string, memberId: string): boolean {
    const g = this.groupsById.get(id)
    if (!g || !memberId || memberId === g.me) return false
    const name = g.names[memberId]
    return !!name && hatProofVerified(unhex(id), memberId, name, g.proofs?.[memberId], this.pinned)
  }

  members(id: string): V2Member[] {
    const g = this.groupsById.get(id)
    if (!g || g.removed) return []
    const c = this.client(g)
    const gid = unhex(id)
    const roles = new Map(c.policy(gid).roles.map(r => [dec(r.identity), r.role]))
    return c.members(gid).map(m => {
      const identity = dec(m.identity)
      return { leaf: m.leaf, identity, name: this.displayName(id, identity), role: roles.get(identity) ?? ROLE.member, me: identity === g.me,
        verified: this.nameVerified(id, identity) }
    })
  }
  myRole(id: string): number { return this.members(id).find(m => m.me)?.role ?? 0 }
  epoch(id: string): number { const g = this.groupsById.get(id); return g ? this.client(g).epoch(unhex(id)) : 0 }

  /** Serializes every operation; state is saved before the result is returned. */
  private run<T>(f: () => Promise<T>): Promise<T> {
    const next = this.queue.then(f, f)
    this.queue = next.catch(() => undefined)
    return next.finally(() => this.changed())
  }

  private async save() {
    for (const g of this.groupsById.values()) {
      const c = this.clients.get(g.id)
      if (c) g.client = hex(c.exportState())
    }
    const s: Saved = { v: 2, name: this.identity, groups: [...this.groupsById.values()], invites: this.invites, accepts: this.accepts, returns: this.returns, joining: this.joining }
    const text = JSON.stringify(s)
    // E05: a poll that changed nothing does not re-encrypt and rewrite the whole record (several
    // MB per 1,000-member group). The full record is compared, so no change can be missed.
    if (text === this.lastSaved) return
    await this.store.save(text)
    this.lastSaved = text
  }

  private line(g: V2Group, l: V2Line) {
    g.lines.push(l)
    if (g.lines.length > MAX_LINES) g.lines.splice(0, g.lines.length - MAX_LINES)
  }
  private own(g: V2Group, seq: number) {
    g.own.push(seq)
    if (g.own.length > MAX_OWN) g.own.splice(0, g.own.length - MAX_OWN)
  }

  /** Registers the current epoch's access key (once per epoch per session). */
  private async registerAccess(g: V2Group, force = false) {
    const c = this.client(g)
    const gid = unhex(g.id)
    const epoch = c.epoch(gid)
    if (!force && this.registered.get(g.id) === epoch) return
    const r = c.accessRegistration(gid)
    await this.t.registerAccess(g.id, { member: g.me, epoch: r.epoch, key: hex(r.key), signature: hex(r.signature) })
    this.registered.set(g.id, r.epoch)
  }

  /** Content-free notices for this membership: its wake handle (best effort; retried at the next
   * sync, and again when the relay token changes). */
  private async ensurePush(g: V2Group) {
    if (!this.wake || g.wakeFor === this.wake.id || g.removed) return
    try {
      const r = this.client(g).accessRegistration(unhex(g.id))
      await this.t.registerWake(g.id, { member: g.me, epoch: r.epoch, key: hex(r.key), signature: hex(r.signature), handle: await this.wake.handle() })
      g.wakeFor = this.wake.id
    } catch { /* next sync */ }
  }

  /** A notice when something arrives at this mailbox (best effort). */
  private async wakeMailbox(fetchKey: string) {
    if (!this.wake) return
    try { await this.t.mailboxWake(fetchKey, await this.wake.handle()) } catch { /* the app's own checks still find it */ }
  }

  /** E01-c3: binds this member id to the account's pseudonym once. If the account is already in
   * the group with another membership, or is banned, this membership is left. */
  private async ensureBound(g: V2Group) {
    if (g.bound || g.removed) return
    try {
      const r = this.client(g).accessRegistration(unhex(g.id))
      await this.t.bindMember(g.id, { member: g.me, epoch: r.epoch, key: hex(r.key), signature: hex(r.signature) })
      g.bound = true
    } catch (e) {
      const banned = isCode(e, 'groups_v2_banned'), duplicate = isCode(e, 'groups_v2_already_member')
      if (!banned && !duplicate) return // next sync
      try { await this.post(g, () => this.client(g).leave(unhex(g.id))) } catch { /* the others' next commit may still remove it */ }
      g.removed = true
      this.line(g, { who: '', text: banned ? 'You are banned from this group' : 'You are already in this group from another membership', at: Date.now(), system: true })
      this.client(g).forget(unhex(g.id))
    }
  }

  private access(g: V2Group, op: Uint8Array): GroupsV2Access {
    const c = this.client(g)
    const gid = unhex(g.id)
    return { epoch: c.epoch(gid), sig: hex(c.accessSign(gid, op)) }
  }

  /** Runs a signed request; if the service does not know this epoch's key yet, registers it and
   * tries once more. */
  private async signed<T>(g: V2Group, request: () => Promise<T>): Promise<T> {
    try {
      return await request()
    } catch (e) {
      if (!isCode(e, 'groups_v2_access_key_unknown')) throw e
      await this.registerAccess(g, true)
      return request()
    }
  }

  private newGroup(id: string, me: string, c: GroupsMlsClient, fields: Partial<V2Group>): V2Group {
    let mode = MODE_CLOSED
    try { mode = c.policy(unhex(id)).mode } catch { /* not joined yet */ }
    const g: V2Group = { id, name: 'New group', mode, after: -1, own: [], lines: [], me, client: hex(c.exportState()), names: {}, ...fields }
    this.groupsById.set(id, g)
    this.clients.set(id, c)
    return g
  }

  /** Stage → submit → confirm. A lost reply is resubmitted byte-identically (the service answers
   * idempotently); a lost race is discarded, the winner applied, and the change made again. */
  private async commit(g: V2Group, make: () => Outgoing, welcomeMailboxes: string[] = [], extra?: GroupsV2CommitExtra):
    Promise<Outgoing & { seq: number; bans?: { member: string; ban: string | null }[]; unbanned?: number; claimed?: boolean }> {
    const gid = unhex(g.id)
    const c = this.client(g)
    for (let attempt = 0; attempt < 4; attempt++) {
      const out = make()
      let r: { seq: number; bans?: { member: string; ban: string | null }[]; unbanned?: number; claimed?: boolean } | null = null
      for (let send = 0; send < 2 && !r; send++) {
        const welcome = welcomeMailboxes.length && out.welcome ? { wire: hex(out.welcome), mailboxes: welcomeMailboxes } : undefined
        const op = accessOperation('commit', await sha256(out.commit))
        try { r = await this.signed(g, () => this.t.commit(g.id, hex(out.commit), hex(out.groupInfo), welcome, this.access(g, op), extra)) } catch (e) {
          if (isCode(e, 'groups_v2_stale_epoch')) break
          if (send === 0 && transient(e)) continue
          if (transient(e)) {
            // E04: the service may have accepted it. Keep the staged commit and its exact bytes;
            // the next sync sends them again and learns the outcome (never a different commit).
            g.unsent = { commit: hex(out.commit), info: hex(out.groupInfo), ...(welcome ? { welcome } : {}), ...(extra ? { extra } : {}), at: Date.now() }
            await this.save()
            throw new GroupsV2Error('groups_v2_outcome_unknown')
          }
          c.discard(gid)
          throw e
        }
      }
      if (r) {
        this.own(g, r.seq)
        c.confirm(gid)
        await this.save()
        try { await this.registerAccess(g) } catch { /* the other members register it when needed */ }
        return { ...out, seq: r.seq, bans: r.bans, unbanned: r.unbanned, claimed: r.claimed }
      }
      c.discard(gid)
      await this.syncGroup(g)
    }
    throw new GroupsV2Error('groups_v2_busy')
  }

  /** A policy change computed from the policy current at each attempt: if another commit wins the
   * epoch first (a member declining an offer, another setting), the retry applies this change to
   * the new policy instead of re-applying a stale copy that would undo the other change.
   * `change` may throw (the change no longer applies) or return null (nothing left to do). */
  private changePolicy(g: V2Group, change: (current: Policy) => Policy | null, extra?: GroupsV2CommitExtra) {
    const gid = unhex(g.id)
    const c = this.client(g)
    return this.commit(g, () => {
      const next = change(c.policy(gid))
      if (!next) throw new GroupsV2Error('groups_v2_nothing_to_apply')
      return c.setPolicy(gid, next)
    }, [], extra)
  }

  private async post(g: V2Group, wire: () => Uint8Array, extra: { rm?: string; remove?: () => GroupsV2Remove } = {}): Promise<{ seq: number; at: number }> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const w = wire()
      const op = accessOperation('message', await sha256(w))
      // E04: a lost reply is answered by sending the same encrypted bytes again; Stage 4: the
      // service returns the original entry for the same bytes, so it is stored once.
      for (let send = 0; send < 2; send++) {
        try {
          const r = await this.signed(g, () => this.t.message(g.id, hex(w), this.access(g, op), extra.rm, extra.remove?.()))
          this.own(g, r.seq)
          return { seq: r.seq, at: this.trustedAt(r.at) }
        } catch (e) {
          if (send === 0 && transient(e)) continue
          if (transient(e)) throw new GroupsV2Error('groups_v2_outcome_unknown')
          if (!isCode(e, 'groups_v2_stale_epoch')) throw e
          break
        }
      }
      await this.syncGroup(g) // someone committed first: catch up, send again at the new epoch
    }
    throw new GroupsV2Error('groups_v2_busy')
  }

  private async say(g: V2Group, body: Record<string, unknown>, extra: { rm?: string; remove?: () => GroupsV2Remove } = {}) {
    return this.post(g, () => this.client(g).send(unhex(g.id), enc(JSON.stringify(body))), extra)
  }

  /** Stage 4: the service's acceptance time, never later than this device's clock allows (a later
   * one would extend retention); missing (older service) means now. */
  private trustedAt(at: number | null | undefined): number {
    const now = Date.now()
    return typeof at === 'number' && Number.isFinite(at) && at > 0 ? Math.min(at, now + CLOCK_SLACK_MS) : now
  }

  /** Stage 4: expiry of a message accepted at `at` under the policy in force now (members read the
   * log in order, so this is the policy the service applied when it accepted the message). */
  private expiryFor(g: V2Group, at: number): number | undefined {
    try { return expiryMs(at, this.client(g).policy(unhex(g.id)).retention) ?? undefined } catch { return undefined }
  }

  /** Stage 4: removes expired messages from this device (also in closed or left groups). */
  private expireLines(now = Date.now()): boolean {
    let changed = false
    for (const g of this.groupsById.values()) {
      const keep = g.lines.filter(l => l.exp === undefined || l.exp > now)
      if (keep.length !== g.lines.length) { g.lines = keep; changed = true }
    }
    return changed
  }

  /** Stage 4: drops expired messages now (the screen calls this every minute). */
  expire(): Promise<void> {
    return this.run(async () => { if (this.expireLines()) await this.save() })
  }

  /** Our Hat ownership proof for this membership (made once, kept with the group). */
  private async ownProof(g: V2Group): Promise<HatProof | null> {
    const have = g.proofs?.[g.me]
    if (have) return have
    let p: HatProof | null = null
    try { p = await this.hatSigner(hatProofMessage(unhex(g.id), g.me, this.identity)) } catch { p = null }
    if (!p || !hatProofSignatureValid(unhex(g.id), g.me, this.identity, p)) return null
    g.proofs = { ...(g.proofs ?? {}), [g.me]: p }
    return p
  }

  /** Our own name, announced to the group with its Hat proof. */
  private async announce(g: V2Group) {
    const proof = await this.ownProof(g)
    await this.say(g, { t: 'profile', v: this.identity, ...(proof ? { proof } : {}) })
  }

  /** Group name and every current member's name, for members who joined since. */
  private async sendRoster(g: V2Group) {
    const names: Record<string, string> = {}, proofs: Record<string, HatProof> = {}
    const mine = await this.ownProof(g)
    for (const m of this.members(g.id)) {
      names[m.identity] = m.me ? this.identity : (g.names[m.identity] ?? '')
      const p = m.me ? mine : g.proofs?.[m.identity]
      if (p) proofs[m.identity] = p
    }
    await this.say(g, { t: 'roster', name: g.name, names, proofs })
  }

  /** Newcomers cannot read earlier messages: the group picture is sent again by the owner or admin
   * with the lowest leaf (or by the admin who just added someone, `adder`). Others never send it. */
  private async resendAvatar(g: V2Group, adder = false) {
    if (!g.avatar?.img) return
    const gid = unhex(g.id)
    const c = this.client(g)
    let p: Policy
    try { p = c.policy(gid) } catch { return }
    if (roleOfMe(p, g.me) < ROLE.admin) return
    if (!adder) {
      const managers = c.members(gid).filter(m => roleOf(p, m.identity) >= ROLE.admin)
      const first = managers.reduce((a, b) => (b.leaf < a.leaf ? b : a), managers[0])
      if (!first || dec(first.identity) !== g.me) return
    }
    try { await this.say(g, { t: 'avatar', v: g.avatar.img }) } catch { /* sent again at the next newcomer */ }
  }

  /** Owner or admin: set the group picture (a small image as a data URL), or remove it with ''. */
  setAvatar(id: string, img: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const clean = cleanGroupAvatar(img)
      if (clean === null) throw new GroupsV2Error('groups_v2_avatar_invalid')
      if (roleOfMe(this.client(g).policy(unhex(g.id)), g.me) < ROLE.admin) throw new GroupsV2Error('groups_v2_not_admin')
      await this.say(g, { t: 'avatar', v: clean })
      if (clean) g.avatar = { img: clean, by: g.me, at: Date.now() }
      else delete g.avatar
      this.line(g, { who: '', text: clean ? 'You changed the group picture' : 'You removed the group picture', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** `joinName` (E03): required for a public group created from the app; others type it to join. */
  /** `retention` (code 1..9): the group's starting message retention, set by the owner right after
   * creation (D-5: the app offers 1 year by default). If that step fails the group keeps Off and
   * the owner is told to set it in Members. */
  createGroup(name: string, open: boolean, joinName?: string, password?: string, retention?: number): Promise<string> {
    return this.run(async () => {
      if (retention !== undefined && (!Number.isInteger(retention) || retention < 0 || retention > 9)) throw new GroupsV2Error('groups_v2_bad_request')
      const clean = name.trim().slice(0, MAX_NAME)
      if (!clean) throw new Error('groups_v2_name_required')
      const jn = joinName?.trim()
      if (password !== undefined && (open || !jn)) throw new GroupsV2Error('groups_v2_bad_request')
      if (password !== undefined && passwordLength(password) < MIN_PASSWORD_CHARS) throw new GroupsV2Error('groups_v2_password_short')
      if (jn !== undefined && password === undefined && (!open || !jn)) throw new GroupsV2Error('groups_v2_bad_name')
      const gid = crypto.getRandomValues(new Uint8Array(16))
      const id = hex(gid)
      const me = newMemberId()
      const c = GroupsMlsClient.create(this.w, enc(me))
      let pw: GroupsV2Password | undefined
      if (password !== undefined) {
        const k = groupPassword.key(this.w, password, normaliseJoinName(jn!))
        const key = groupPassword.publicKey(this.w, k)
        c.createGroupPassword(gid, key)
        pw = { key: hex(key), sealed: await sealPreview(this.w, k, gid, { n: clean }) }
      } else {
        c.createGroup(gid, open ? MODE_OPEN : MODE_CLOSED)
      }
      const naming = jn ? { name: jn, preview: { n: clean }, ...(pw ? { password: pw } : {}) } : undefined
      const info = hex(c.groupInfo(gid))
      let ret: string | undefined
      if (this.permits) {
        await this.permits.ensure()
        const r = await newReturn()
        const context = permitContext('create', gid, unhex(r.hash))
        // A lost reply is sent again with the same permit (the service answers created).
        for (let send = 0; ; send++) {
          try { await this.t.create(id, info, { spend: this.permits.spend(context), ret: r.hash }, naming); break } catch (e) {
            if (isCode(e, 'groups_v2_permit_spent')) { await this.permits.spent(); throw e } // used elsewhere: drop it
            if (send === 0 && (isCode(e, 'groups_v2_network') || (e instanceof GroupsV2Error && e.status >= 502))) continue
            throw e
          }
        }
        await this.permits.spent()
        ret = r.secret
      } else {
        await this.t.create(id, info, undefined, naming)
      }
      const g = this.newGroup(id, me, c, { name: clean, mode: pw ? MODE_PASSWORD : open ? MODE_OPEN : MODE_CLOSED, owner: true, bound: true, ...(ret ? { ret } : {}), ...(jn ? { joinName: jn } : {}) })
      await this.registerAccess(g)
      await this.ensurePush(g)
      this.line(g, { who: '', text: `You created ${clean}`, at: Date.now(), system: true })
      await this.save()
      await this.say(g, { t: 'name', v: clean })
      await this.announce(g)
      if (retention) {
        try {
          await this.changePolicy(g, cur => ((cur.retention ?? 0) === retention ? null : { ...cur, retention }))
          this.policyNotices(g, c.policy(gid))
        } catch (e) {
          if (!isCode(e, 'groups_v2_nothing_to_apply')) this.line(g, { who: '', text: 'Message retention could not be set yet. Set it under Members.', at: Date.now(), system: true })
        }
      }
      await this.save()
      return id
    })
  }

  /** E01-d: a new single-use invite for group `id` (admins), to send in a 1:1 chat or as a link. */
  createInvite(id: string): Promise<GroupsV2Invite> {
    return this.run(async () => {
      const g = this.live(id)
      if (this.myRole(id) < ROLE.admin) throw new Error('groups_v2_only_admins_add')
      const now = Date.now()
      this.invites = this.invites.filter(i => now - i.created < INVITE_TTL_MS)
      if (this.invites.filter(i => i.g === id).length >= MAX_INVITES) throw new GroupsV2Error('groups_v2_too_many_invites')
      const invite = makeInvite(id, g.name)
      this.invites.push({ g: id, s: invite.s, created: now, m: g.modeVer ?? 0 })
      await this.save() // before it can be sent: a reply must find it
      await this.wakeMailbox((await inviteMailbox(invite.s)).fetchKey) // tell this device when someone accepts
      return invite
    })
  }

  /** Open invites this device made for a group. */
  openInvites(id: string): number {
    const now = Date.now()
    return this.invites.filter(i => i.g === id && now - i.created < INVITE_TTL_MS).length
  }

  /** Invites this device accepted that wait to be added (group name as the invite gave it). */
  pendingJoins(): { group: string; name: string; at: number }[] {
    const now = Date.now()
    return this.accepts.filter(a => !a.joined && now - a.created < INVITE_TTL_MS).map(a => ({ group: a.g, name: a.n, at: a.created }))
  }

  /** Accepts an invite: a fresh membership leaves its key package and Welcome mailbox for the
   * inviter; the group appears once the inviter's app has added it (`takeInvites`). */
  acceptInvite(invite: GroupsV2Invite): Promise<void> {
    return this.run(async () => {
      const have = this.groupsById.get(invite.g)
      if (have && !have.removed) throw new GroupsV2Error('groups_v2_already_member')
      let a = this.accepts.find(x => x.g === invite.g && x.s === invite.s)
      if (!a) {
        if (this.accepts.length >= MAX_ACCEPTS) throw new GroupsV2Error('groups_v2_too_many_invites')
        const me = newMemberId()
        const c = GroupsMlsClient.create(this.w, enc(me))
        a = { g: invite.g, s: invite.s, n: invite.n, me, client: hex(c.exportState()), w: randomSecret(), sent: false, created: Date.now() }
        this.accepts.push(a)
        await this.save() // the membership's private keys exist before its key package leaves
      }
      if (!a.sent) await this.sendAccept(a)
    })
  }

  private async sendAccept(a: Accepted) {
    const c = GroupsMlsClient.restore(this.w, unhex(a.client))
    const reply = await sealReply({ type: 'groups_v2_invite', v: 1, g: a.g, s: a.s, n: a.n },
      { kp: hex(c.keyPackage()), mb: (await welcomeMailbox(a.w)).address })
    a.client = hex(c.exportState()) // keyPackage() may extend the state
    await this.save()
    await this.wakeMailbox((await welcomeMailbox(a.w)).fetchKey) // tell this device when it is added
    await this.t.mailboxDeposit((await inviteMailbox(a.s)).address, reply)
    a.sent = true
    await this.save()
  }

  /** Answers replies to this device's invites (adds the first valid one), then joins groups whose
   * Welcome arrived for invites this device accepted. Returns the joined group ids. */
  takeInvites(): Promise<string[]> {
    return this.run(async () => {
      const now = Date.now()
      this.invites = this.invites.filter(i => now - i.created < INVITE_TTL_MS && !!this.groupsById.get(i.g) && !this.groupsById.get(i.g)!.removed)
      for (const inv of [...this.invites]) {
        try { await this.answerInvite(inv) } catch { /* next check */ }
      }
      const joined: string[] = []
      this.accepts = this.accepts.filter(a => a.joined || now - a.created < INVITE_TTL_MS)
      for (const a of [...this.accepts]) {
        try {
          if (!a.sent) { await this.sendAccept(a); continue }
          const id = await this.joinAccepted(a)
          if (id) joined.push(id)
        } catch { /* next check */ }
      }
      await this.redeemReturns()
      await this.save()
      for (const id of joined) { try { await this.announce(this.live(id)) } catch { /* next sync */ } }
      if (joined.length) await this.save()
      return joined
    })
  }

  private async answerInvite(inv: OutInvite) {
    const box = await inviteMailbox(inv.s)
    const got = await this.t.mailboxFetch(box.fetchKey)
    if (!got.items.length) return
    const g = this.live(inv.g)
    await this.syncGroup(g) // a mode change since the invite was made revokes it
    if (this.myRole(inv.g) < ROLE.admin || this.revoked(inv)) { // can no longer add: the invite is void
      this.invites = this.invites.filter(i => i !== inv)
      await this.save()
      await this.t.mailboxAck(box.fetchKey, got.items.map(i => i.id), [])
      return
    }
    const done: number[] = []
    let added = false
    for (const item of got.items) {
      if (added) { done.push(item.id); continue } // single use: later replies are dropped
      const reply = await openReply(inv, item.wire)
      if (reply) {
        try {
          await this.commit(g, () => {
            if (this.revoked(inv)) throw new GroupsV2Error('groups_v2_invite_revoked') // mode changed while retrying
            return this.client(g).add(unhex(g.id), [unhex(reply.kp)])
          }, [reply.mb])
          added = true
        } catch (e) {
          // A key package the core or the service refuses: drop this reply, keep the invite.
          if (isCode(e, 'groups_v2_invite_revoked')) { this.invites = this.invites.filter(i => i !== inv); break }
          if (e instanceof GroupsV2Error && !(e.status === 400 || e.status === 422)) throw e
        }
      }
      done.push(item.id)
    }
    if (added) {
      this.invites = this.invites.filter(i => i !== inv)
      this.line(g, { who: '', text: 'A member joined with your invite', at: Date.now(), system: true })
    }
    await this.save() // before acknowledging, so a reply is never lost between the two
    await this.t.mailboxAck(box.fetchKey, done, [])
    if (added) await this.sendRoster(g) // the newcomer cannot read earlier messages
    if (added) await this.resendAvatar(g, true)
  }

  private async joinAccepted(a: Accepted): Promise<string | null> {
    const box = await welcomeMailbox(a.w)
    const got = await this.t.mailboxFetch(box.fetchKey)
    let joinedNow = false
    if (!a.joined && got.welcomes.length) {
      let after = -1
      const c = GroupsMlsClient.restore(this.w, unhex(a.client))
      for (const w of got.welcomes) {
        if (joinedNow || w.group !== a.g) continue
        try { if (hex(c.joinWelcome(unhex(w.wire))) === a.g) { joinedNow = true; after = w.after } } catch { /* not a Welcome for this membership */ }
      }
      if (joinedNow) {
        a.joined = true
        const have = this.groupsById.get(a.g)
        if (!have || have.removed) {
          // Read from just after the commit that added us (messages from the epoch we joined).
          const g = this.newGroup(a.g, a.me, c, { name: a.n || 'New group', after })
          this.line(g, { who: '', text: 'You joined with an invite', at: Date.now(), system: true })
        } else joinedNow = false
      }
      await this.save() // before acknowledging
    }
    if (got.welcomes.length) {
      try { await this.t.mailboxAck(box.fetchKey, [], got.welcomes.map(w => w.id)) } catch { return joinedNow ? a.g : null } // cleared at the next check
    }
    if (a.joined) { this.accepts = this.accepts.filter(x => x !== a); await this.save() }
    return joinedNow ? a.g : null
  }

  /** E03: looks up a public group by its exact joining name. Returns its id and the public preview
   * only (display name, retention); nothing is joined and no member list is fetched. */
  async lookupName(name: string): Promise<{ id: string; name: string; retention?: string }> {
    const r = await this.t.lookupName(name.trim())
    if (!/^[0-9a-f]{32}$/.test(r.group)) throw new GroupsV2Error('groups_v2_group_not_found')
    const retention = await this.previewRetention(r.group)
    return { id: r.group, name: (r.preview?.n ?? '').slice(0, MAX_NAME) || 'Group', ...(retention ? { retention } : {}) }
  }

  /** Stage 4 (§10.1): the retention shown before joining, read from the signed group state (the
   * same the join itself verifies), not from a preview the owner would have to keep up to date. */
  private async previewRetention(id: string, pw?: GroupsV2PasswordProof): Promise<string | undefined> {
    try { return retentionLabel(groupInfoPolicy(this.w, unhex((await this.t.info(id, undefined, pw)).info)).retention) } catch { return undefined }
  }

  /** E03: verifies a password group's exact joining name and password together (one form, plan
   * §3.2). On success returns the group and its preview (decrypted here; the service cannot read
   * it) and the password key for the explicit Join. Any failure is the same "unable to verify". */
  async lookupPassword(name: string, password: string): Promise<{ id: string; name: string; key: string; retention?: string }> {
    const jn = name.trim()
    if (!jn || passwordLength(password) < MIN_PASSWORD_CHARS) throw new GroupsV2Error('groups_v2_verify_failed')
    const k = groupPassword.key(this.w, password, normaliseJoinName(jn))
    const r = await this.t.lookupName(jn, passwordProof(this.w, k, 'coh-gv2/pw-lookup/v1', enc(jn)))
    if (!/^[0-9a-f]{32}$/.test(r.group) || !r.sealed) throw new GroupsV2Error('groups_v2_verify_failed')
    const p = await openPreview(this.w, k, unhex(r.group), r.sealed)
    if (!p) throw new GroupsV2Error('groups_v2_verify_failed')
    const retention = await this.previewRetention(r.group, passwordProof(this.w, k, 'coh-gv2/pw-info/v1', unhex(r.group)))
    return { id: r.group, name: (p.n ?? '').slice(0, MAX_NAME) || 'Group', key: hex(k), ...(retention ? { retention } : {}) }
  }

  /** E03: explicit Join after `lookupPassword` (key from it). */
  joinPassword(id: string, key: string, displayName?: string, joinName?: string): Promise<string> {
    return this.joinExternalGroup(id, { k: unhex(key), displayName, joinName })
  }

  /** Owner only (E03): replaces the password of a password group. The old password stops working
   * for new joins; members stay. (To enter password mode use `setMode`.) */
  setPassword(id: string, password: string): Promise<void> {
    const g = this.live(id)
    if (g.mode !== MODE_PASSWORD) return Promise.reject(new GroupsV2Error('groups_v2_bad_request'))
    return this.setMode(id, MODE_PASSWORD, { password })
  }

  /** Owner only (E03 step 4, plan §5.3): changes how people join. Members stay. Public and
   * password modes need a joining name (given once, kept for good); password mode needs a new
   * password. Any change of mode revokes outstanding invitations and invalidates the old password. */
  setMode(id: string, mode: number, o: { joinName?: string; password?: string } = {}): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (roleOfMe(p, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
      if (![MODE_OPEN, MODE_CLOSED, MODE_PASSWORD].includes(mode)) throw new GroupsV2Error('groups_v2_bad_request')
      const newName = g.joinName ? undefined : o.joinName?.trim()
      const jn = g.joinName ?? newName
      if (mode !== MODE_CLOSED && !jn) throw new GroupsV2Error('groups_v2_join_name_required')
      const extra: GroupsV2CommitExtra = newName && mode !== MODE_CLOSED ? { name: newName } : {}
      let next: (cur: Policy) => Policy
      if (mode === MODE_PASSWORD) {
        if (o.password === undefined || passwordLength(o.password) < MIN_PASSWORD_CHARS) throw new GroupsV2Error('groups_v2_password_short')
        const k = groupPassword.key(this.w, o.password, normaliseJoinName(jn!))
        const key = groupPassword.publicKey(this.w, k)
        extra.password = { key: hex(key), sealed: await sealPreview(this.w, k, gid, { n: g.name }) }
        next = (cur: Policy) => ({ ...cur, mode: MODE_PASSWORD, passwordKey: key })
      } else {
        if (mode === p.mode) return
        next = (cur: Policy) => { const n: Policy = { ...cur, mode }; delete n.passwordKey; return n }
        if (mode === MODE_OPEN) extra.preview = { n: g.name }
      }
      await this.changePolicy(g, cur => { if (roleOfMe(cur, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner'); return next(cur) }, extra)
      if (newName && mode !== MODE_CLOSED) g.joinName = newName
      if (mode !== g.mode) this.modeChanged(g, mode)
      await this.save()
    })
  }

  private modeChanged(g: V2Group, mode: number) {
    const before = g.mode
    g.mode = mode
    g.modeVer = (g.modeVer ?? 0) + 1
    this.invites = this.invites.filter(i => i.g !== g.id) // outstanding invitations are revoked
    if (before !== undefined) this.line(g, { who: '', text: `Joining changed: ${MODE_TEXT[mode] ?? 'updated'}.`, at: Date.now(), system: true })
  }

  private revoked(inv: OutInvite): boolean {
    const g = this.groupsById.get(inv.g)
    return !g || (inv.m ?? 0) !== (g.modeVer ?? 0)
  }

  /** E03: explicit Join after `lookupName`. The group state (with its member list) is fetched
   * only now, for the MLS join itself. */
  async joinByName(name: string): Promise<string> {
    const p = await this.lookupName(name)
    return this.joinByCode(p.id, p.name, name.trim())
  }

  /** Self-join an open group from its code (the group id), with a fresh member id. */
  joinByCode(code: string, displayName?: string, joinName?: string): Promise<string> {
    return this.joinExternalGroup(code, { displayName, joinName })
  }

  /** E04: resend joins whose reply was lost (same bytes). Accepted: the group appears with the
   * state kept at the time. Refused or another change won: dropped (the person can join again).
   * Unreachable: kept until UNKNOWN_TTL_MS. Returns the groups joined now. */
  private async reconcileJoins(only?: string): Promise<string[]> {
    const done: string[] = []
    for (const p of [...this.joining]) {
      if (only && p.id !== only) continue
      if (this.groupsById.get(p.id) && !this.groupsById.get(p.id)!.removed) { this.joining = this.joining.filter(x => x !== p); continue }
      let r: { seq: number } | null = null
      try { r = await this.t.commit(p.id, p.commit, p.info, undefined, undefined, { joining: true }) } catch (e) {
        if (transient(e) && Date.now() - p.at < UNKNOWN_TTL_MS) continue
        this.joining = this.joining.filter(x => x !== p)
        continue
      }
      this.joining = this.joining.filter(x => x !== p)
      const c = GroupsMlsClient.restore(this.w, unhex(p.client))
      const g = this.newGroup(p.id, p.me, c, { name: p.displayName || 'Group ' + p.id.slice(0, 6), mode: p.mode, after: r.seq, bound: true, ...(p.joinName ? { joinName: p.joinName } : {}) })
      this.line(g, { who: '', text: 'You joined', at: Date.now(), system: true })
      await this.save()
      try { await this.registerAccess(g) } catch { /* registered when first needed */ }
      try { await this.ensurePush(g); await this.announce(g) } catch { /* next sync */ }
      done.push(p.id)
    }
    await this.save()
    return done
  }

  private joinExternalGroup(code: string, o: { k?: Uint8Array; displayName?: string; joinName?: string }): Promise<string> {
    return this.run(async () => {
      const id = code.trim().toLowerCase()
      if (!/^[0-9a-f]{32}$/.test(id)) throw new GroupsV2Error('groups_v2_bad_code')
      if (this.joining.some(p => p.id === id) && (await this.reconcileJoins(id)).includes(id)) return id
      if (this.groupsById.get(id) && !this.groupsById.get(id)!.removed) return id
      const gid = unhex(id)
      // E03: someone else's change won the epoch (another joiner, a commit): refresh and try again,
      // a bounded number of times. The fresh attempt rechecks the current rules (full, mode).
      let me = '', c: GroupsMlsClient | null = null, r: { seq: number } | null = null
      for (let attempt = 0; attempt < JOIN_ATTEMPTS && !r; attempt++) {
        const info = await this.t.info(id, undefined, o.k ? passwordProof(this.w, o.k, 'coh-gv2/pw-info/v1', gid) : undefined)
        me = newMemberId()
        c = GroupsMlsClient.create(this.w, enc(me))
        const j = o.k ? c.joinExternalPassword(unhex(info.info), o.k) : c.joinExternal(unhex(info.info))
        // E04: kept before sending, so a lost reply or a restart can resend the same join.
        const pending: PendingJoin = { id, me, client: hex(c.exportState()), commit: hex(j.out.commit), info: hex(j.out.groupInfo),
          mode: o.k ? MODE_PASSWORD : MODE_OPEN, ...(o.displayName ? { displayName: o.displayName } : {}), ...(o.joinName ? { joinName: o.joinName } : {}), at: Date.now() }
        this.joining = [...this.joining.filter(p => p.id !== id), pending]
        await this.save()
        for (let send = 0; send < 2 && !r; send++) {
          try { r = await this.t.commit(id, pending.commit, pending.info, undefined, undefined, { joining: true }) } catch (e) {
            if (send === 0 && transient(e)) continue
            if (transient(e)) throw new GroupsV2Error('groups_v2_outcome_unknown') // resolved by `reconcileJoins`
            this.joining = this.joining.filter(p => p !== pending)
            await this.save()
            if (!isCode(e, 'groups_v2_stale_epoch')) throw e
            break
          }
        }
        if (r) this.joining = this.joining.filter(p => p !== pending)
      }
      if (!r || !c) throw new GroupsV2Error('groups_v2_join_busy')
      const { displayName, joinName } = o
      const g = this.newGroup(id, me, c, { name: displayName || 'Group ' + id.slice(0, 6), mode: o.k ? MODE_PASSWORD : MODE_OPEN, after: r.seq, bound: true, ...(joinName ? { joinName } : {}) })
      this.line(g, { who: '', text: 'You joined', at: Date.now(), system: true })
      await this.save()
      try { await this.registerAccess(g) } catch { /* registered when first needed */ }
      await this.ensurePush(g)
      await this.announce(g)
      await this.save()
      return id
    })
  }

  send(id: string, text: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const v = text.trim().slice(0, MAX_TEXT)
      if (!v) return
      // Stage 4: a secret only this device keeps lets its sender unsend the message later; the
      // service gets only a commitment to it.
      const secret = crypto.getRandomValues(new Uint8Array(32))
      let r: { seq: number; at: number }
      try { r = await this.ifRemoved(g, async () => this.say(g, { t: 'text', v }, { rm: await unsendCommitment(secret) })) } catch (e) {
        // Unknown outcome: show it with a note instead of losing it (the person decides to resend).
        // Its expiry counts from now (never later than the service's).
        if (!isCode(e, 'groups_v2_outcome_unknown')) throw e
        const at = Date.now()
        this.line(g, { who: g.me, text: v, at, mine: true, unsure: true, ...this.expField(g, at) })
        await this.save()
        throw e
      }
      this.line(g, { who: g.me, text: v, at: r.at, mine: true, seq: r.seq, rs: hex(secret), ...this.expField(g, r.at) })
      await this.save()
    })
  }

  sync(id?: string): Promise<void> {
    return this.run(async () => {
      this.expireLines()
      if (!id && this.joining.length) await this.reconcileJoins()
      // One group's error does not stop the others from being read; the first error is reported
      // after all groups were tried and the state was saved.
      let failed: unknown = null
      for (const g of id ? [this.live(id)] : [...this.groupsById.values()].filter(g => !g.removed)) {
        if (g.stuck) continue
        try { await this.syncGroup(g) } catch (e) {
          if (isCode(e, 'groups_v2_group_removed')) { this.adminRemoved(g); continue }
          if (!isCode(e, 'groups_v2_unknown_group')) { failed ??= e; continue }
          this.closed(g, 'This group was closed')
        }
        if (!g.removed) await this.checkOwnership(g)
      }
      await this.redeemReturns()
      await this.save()
      if (failed) throw failed
    })
  }

  private expField(g: V2Group, at: number): { exp?: number } {
    const exp = this.expiryFor(g, at)
    return exp === undefined ? {} : { exp }
  }

  private live(id: string): V2Group {
    const g = this.groupsById.get(id)
    if (!g || g.removed) throw new GroupsV2Error('groups_v2_unknown_group')
    return g
  }

  private memberIds(g: V2Group): Set<string> {
    return new Set(this.client(g).members(unhex(g.id)).map(m => dec(m.identity)))
  }

  /** E04: resend a commit whose reply was lost, byte for byte. Accepted (now or before): confirm.
   * Another commit won the epoch: drop ours (the log then applies the winner). Still unreachable:
   * keep it for the next sync, until UNKNOWN_TTL_MS. */
  private async reconcileUnsent(g: V2Group) {
    const u = g.unsent
    if (!u) return
    const gid = unhex(g.id)
    const c = this.client(g)
    const op = accessOperation('commit', await sha256(unhex(u.commit)))
    try {
      const r = await this.signed(g, () => this.t.commit(g.id, u.commit, u.info, u.welcome, this.access(g, op), u.extra))
      this.own(g, r.seq)
      c.confirm(gid)
      delete g.unsent
      await this.save()
    } catch (e) {
      if (transient(e) && Date.now() - u.at < UNKNOWN_TTL_MS) throw e
      if (c.hasPending(gid)) c.discard(gid)
      delete g.unsent
      await this.save()
      if (transient(e)) throw e
    }
  }

  private async syncGroup(g: V2Group) {
    const gid = unhex(g.id)
    const c = this.client(g)
    let newcomers = false
    await this.ensureBound(g)
    if (g.removed) return
    await this.reconcileUnsent(g)
    await this.ensurePush(g)
    for (;;) {
      // The service returns entries only up to the epoch of the key we sign with; after applying
      // a commit in this page, read on with the next epoch's key.
      const epochAtRead = c.epoch(gid)
      const op = accessOperation('log', enc(String(Math.max(-1, Math.floor(g.after)))))
      let entries
      try {
        ({ entries } = await this.signed(g, () => this.t.log(g.id, g.after, this.access(g, op))))
      } catch (e) {
        // Too far behind for the service to check our registration: rejoin with our own key.
        if (!isCode(e, 'groups_v2_access_epoch_unavailable')) throw e
        await this.rejoinGroup(g)
        continue
      }
      for (const e of entries) {
        g.after = e.seq
        if (g.own.includes(e.seq)) continue
        if (e.gone || !e.wire) continue // Stage 4: removed or expired on the service
        try {
          const before = this.memberIds(g)
          const r = c.receive(gid, unhex(e.wire))
          if (r.kind === 'message') {
            if (g.splitSeen) delete g.splitSeen
            const who = dec(r.senderIdentity)
            let body: { t?: string; v?: unknown; s?: unknown; name?: unknown; names?: unknown; proof?: unknown; proofs?: unknown } = {}
            try { body = JSON.parse(dec(r.plaintext)) } catch { body = {} }
            const senderMayManage = () => {
              try { return roleOf(c.policy(gid), r.senderIdentity) >= ROLE.admin } catch { return false }
            }
            if (body.t === 'name' && cleanName(body.v)) {
              // Owner and admins only (16 Nov 2026); a name from anyone else is ignored.
              if (senderMayManage()) g.name = cleanName(body.v)
            }
            else if (body.t === 'avatar') {
              const img = cleanGroupAvatar(body.v)
              if (img !== null && senderMayManage()) {
                const changed = (g.avatar?.img ?? '') !== img
                if (img) g.avatar = { img, by: who, at: this.trustedAt(e.at) }
                else delete g.avatar
                if (changed) this.line(g, { who: '', text: img ? 'The group picture was changed' : 'The group picture was removed', at: this.trustedAt(e.at), system: true })
              }
            }
            else if (body.t === 'text' && typeof body.v === 'string') {
              const at = this.trustedAt(e.at)
              this.line(g, { who, text: body.v.slice(0, MAX_TEXT), at, seq: e.seq, ...this.expField(g, at) })
            }
            else if (body.t === 'remove' && Number.isInteger(body.s)) this.applyRemoval(g, who, body.s as number)
            else if (body.t === 'profile' && cleanName(body.v)) {
              // A member names only itself; its proof is kept only if it signs exactly that name.
              const name = cleanName(body.v)
              g.names[who] = name
              const proofs = { ...(g.proofs ?? {}) }
              if (hatProofSignatureValid(gid, who, name, body.proof)) proofs[who] = body.proof
              else delete proofs[who]
              g.proofs = proofs
            }
            else if (body.t === 'roster') {
              // A roster comes from whichever member has the lowest leaf. It may give the group's name
              // only to a member that has none yet; changing a name is for the owner and admins.
              if (cleanName(body.name) && (!g.name || senderMayManage())) g.name = cleanName(body.name)
              // Names relayed for others never override what a member announced itself.
              // A relayed proof is checked against the name it comes with, like a member's own.
              if (body.names && typeof body.names === 'object') {
                const current = this.memberIds(g)
                const relayed = body.proofs && typeof body.proofs === 'object' ? body.proofs as Record<string, unknown> : {}
                for (const [mid, n] of Object.entries(body.names as Record<string, unknown>)) {
                  const name = cleanName(n)
                  if (!MEMBER_ID.test(mid) || !current.has(mid) || mid === g.me || !name) continue
                  const proof = relayed[mid]
                  if (!g.names[mid]) {
                    g.names[mid] = name
                    if (hatProofSignatureValid(gid, mid, name, proof)) g.proofs = { ...(g.proofs ?? {}), [mid]: proof }
                  } else if (g.names[mid] === name && !g.proofs?.[mid] && hatProofSignatureValid(gid, mid, name, proof)) {
                    g.proofs = { ...(g.proofs ?? {}), [mid]: proof }
                  }
                }
              }
            }
          } else if (r.kind === 'ownCommit' && r.pending) {
            c.confirm(gid) // our commit was accepted although its reply was lost
          } else if (r.kind === 'ownCommit') {
            throw new Error('stuck: our accepted commit is not in local state')
          } else if (r.kind === 'commit' && r.removedSelf) {
            g.removed = true
            this.line(g, { who: '', text: 'You are no longer in this group', at: Date.now(), system: true })
            c.forget(gid)
            return
          } else if (r.kind === 'commit') {
            const after = this.memberIds(g)
            if ([...after].some(m => !before.has(m))) newcomers = true
            for (const m of Object.keys(g.names)) if (!after.has(m)) { delete g.names[m]; if (g.proofs) delete g.proofs[m] } // left or removed
          }
        } catch (err) {
          const m = errText(err)
          if (m.includes('stuck:')) {
            try {
              await this.rejoinGroup(g)
              this.line(g, { who: '', text: 'A change could not be applied; rejoined the group', at: Date.now(), system: true })
            } catch {
              // No retry loop: the group waits until the member taps Rejoin.
              g.stuck = true
              this.line(g, { who: '', text: 'A change could not be applied. Tap Rejoin to continue.', at: Date.now(), system: true })
              await this.save()
            }
            return
          }
          // Stage 6: a message for our current epoch that cannot be opened may mean our history
          // split from other members' (the service gave us a different commit). One can be a
          // damaged message; from the second on, the member is told and offered a rejoin.
          if (m.includes('split:')) {
            g.splitSeen = (g.splitSeen ?? 0) + 1
            if (g.splitSeen >= SPLIT_WARN_AFTER && !g.diverged) {
              g.diverged = true
              this.line(g, { who: '', text: 'Your copy of this group differs from other members. Tap Rejoin to continue.', at: Date.now(), system: true })
            }
            continue
          }
          // "skip:" (an unreadable message or leave request) changes nothing: continue. The
          // reason (never content) goes to the console for testers.
          console.warn('groups-v2: skipped log entry', e.seq, m.slice(0, 300))
        }
      }
      if (g.removed || g.stuck) return
      if (entries.length < PAGE && c.epoch(gid) === epochAtRead) break
    }
    if (g.removed) return
    try { // follows the owner's changes of how people join (E03 step 4)
      const p = c.policy(gid)
      if (p.mode !== g.mode) this.modeChanged(g, p.mode)
      this.policyNotices(g, p)
    } catch { /* keep the last known mode */ }
    const now = Date.now()
    if (c.needsUpdate(gid)) { // tree healing after a join
      await this.commit(g, () => c.update(gid))
      g.keyDue = nextKeyDue(now)
      await this.save()
    } else if (g.keyDue === undefined) {
      g.keyDue = nextKeyDue(now)
      await this.save()
    } else if (now >= g.keyDue) { // periodic key update (E02)
      await this.commit(g, () => c.update(gid))
      g.keyDue = nextKeyDue(now)
      await this.save()
    }
    await this.applyLeaves(g)
    if (g.removed) return
    // One roster message per join, from the current member with the lowest leaf index.
    if (newcomers) {
      const ms = this.client(g).members(gid)
      const first = ms.reduce((a, b) => (b.leaf < a.leaf ? b : a), ms[0])
      if (first && dec(first.identity) === g.me) await this.sendRoster(g)
      await this.resendAvatar(g)
    }
  }

  /** Leaving takes effect with the next commit by any other member. Without this, a leave request
   * waited until someone happened to commit (a key update or a change), so "Leaving…" could stay for
   * days. The remaining member with the lowest leaf applies it at once; any other remaining member
   * after LEAVE_APPLY_AFTER_MS (if that member is offline). One commit per epoch: a member that
   * loses the race finds nothing left to apply. */
  private async applyLeaves(g: V2Group) {
    if (g.leaving || g.removed) return
    const gid = unhex(g.id)
    const c = this.client(g)
    let leaving: number[] = []
    try { leaving = c.pendingLeaves(gid) } catch { return }
    if (!leaving.length) { if (g.leaveSeen !== undefined) { delete g.leaveSeen; await this.save() } return }
    const now = Date.now()
    if (g.leaveSeen === undefined) { g.leaveSeen = now; await this.save() }
    const staying = c.members(gid).filter(m => !leaving.includes(m.leaf))
    const first = staying.reduce<typeof staying[number] | undefined>((a, b) => (!a || b.leaf < a.leaf ? b : a), undefined)
    if (!first || (dec(first.identity) !== g.me && now - g.leaveSeen < LEAVE_APPLY_AFTER_MS)) return
    try {
      await this.commit(g, () => {
        if (!c.pendingLeaves(gid).length) throw new GroupsV2Error('groups_v2_nothing_to_apply')
        return c.update(gid)
      })
      g.keyDue = nextKeyDue(Date.now())
    } catch (e) {
      if (!isCode(e, 'groups_v2_nothing_to_apply')) throw e
    }
    delete g.leaveSeen
    await this.save()
  }

  /** D-6: City of Hats removed the group. Its messages, names and local settings are deleted from
   * this device (copies elsewhere, screenshots and devices that never reconnect are not reached);
   * only a notice remains. The ownership permit is not returned by the service. */
  private adminRemoved(g: V2Group) {
    g.removed = true
    g.adminRemoved = true
    g.lines = [{ who: '', text: GROUP_REMOVED_TEXT, at: Date.now(), system: true }]
    g.names = {}
    for (const k of ['hidden', 'bans', 'proofs', 'ret', 'owner', 'unsent', 'stuck', 'diverged', 'splitSeen', 'leaveSeen', 'joinName'] as const) delete g[k]
    try { this.client(g).forget(unhex(g.id)) } catch { /* no state */ }
    this.clients.delete(g.id)
  }

  /** Runs `f` for a live group; if City of Hats removed it meanwhile, deletes it here and rethrows. */
  private async ifRemoved<T>(g: V2Group, f: () => Promise<T>): Promise<T> {
    try { return await f() } catch (e) {
      if (isCode(e, 'groups_v2_group_removed') && !g.adminRemoved) { this.adminRemoved(g); await this.save() }
      throw e
    }
  }

  /** The group no longer exists on the service (closed by its owner). */
  private closed(g: V2Group, text: string) {
    g.removed = true
    this.line(g, { who: '', text, at: Date.now(), system: true })
    try { this.client(g).forget(unhex(g.id)) } catch { /* no state */ }
    this.clients.delete(g.id)
  }

  /** E01-f, after each sync: hand back our return once we are no longer the owner; claim the group
   * with our own permit when ownership was handed to us. Best effort (retried next sync). */
  private async checkOwnership(g: V2Group) {
    if (!this.permits || g.removed || g.stuck) return
    let role: number
    try { role = this.myRole(g.id) } catch { return }
    if (role !== ROLE.owner) {
      if (g.ret) { this.returns.push({ s: g.ret, at: Date.now() }); delete g.ret; await this.save() }
      if (g.owner) { delete g.owner; await this.save() }
      return
    }
    // Created on this device before permits: nothing to claim (a handover back to us clears `owner`).
    if (g.owner && !g.ret && !g.noClaim) { g.noClaim = true; await this.save() }
    if (g.ret || g.noClaim) return
    try {
      await this.permits.ensure()
      const r = await newReturn()
      const gid = unhex(g.id)
      const context = permitContext('claim', gid, unhex(r.hash))
      const reg = this.client(g).accessRegistration(gid)
      await this.t.claimOwnership(g.id, { member: g.me, epoch: reg.epoch, key: hex(reg.key), signature: hex(reg.signature),
        permit: this.permits.spend(context), return: r.hash })
      await this.permits.spent()
      g.ret = r.secret
      g.claimWait = false
      this.line(g, { who: '', text: 'You are now the owner of this group', at: Date.now(), system: true })
      await this.save()
    } catch (e) {
      if (isCode(e, 'groups_v2_ownership_not_permit_backed') || isCode(e, 'groups_v2_ownership_already_claimed')) { g.noClaim = true; await this.save(); return }
      if (isCode(e, 'groups_v2_permit_spent') && this.permits.count()) { await this.permits.spent(); return }
      if (isCode(e, 'groups_v2_permit_allowance_used') && !g.claimWait) {
        g.claimWait = true
        this.line(g, { who: '', text: 'You own this group, but your plan has no free group slot. Hand it over or close another group you own.', at: Date.now(), system: true })
        await this.save()
      }
    }
  }

  /** Trades the return secrets of handed-over or closed groups for fresh permits. */
  private async redeemReturns() {
    if (!this.permits || !this.returns.length) return
    const now = Date.now()
    for (const r of [...this.returns]) {
      let done = now - r.at > RETURN_TTL_MS
      if (!done) {
        try { done = await this.permits.returnPermit(r.s) } catch (e) { done = isCode(e, 'groups_v2_return_used') }
      }
      if (done) { this.returns = this.returns.filter(x => x !== r); await this.save() }
    }
  }

  private async rejoinGroup(g: V2Group) {
    // Closed groups serve their info and accept a rejoin only from an access-key holder; both
    // signatures are made with the state before the rejoin replaces it.
    const info = await this.signed(g, () => this.t.info(g.id, this.access(g, accessOperation('info'))))
    const rejoinAccess = this.access(g, accessOperation('rejoin'))
    const j = this.client(g).rejoin(unhex(info.info))
    const r = await this.t.commit(g.id, hex(j.out.commit), hex(j.out.groupInfo), undefined, rejoinAccess, { joining: true })
    g.bound = true
    g.after = r.seq
    g.stuck = false
    delete g.diverged
    delete g.splitSeen
    await this.save()
    try { await this.registerAccess(g) } catch { /* registered when first needed */ }
  }

  rejoin(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      await this.ifRemoved(g, () => this.rejoinGroup(g))
      this.line(g, { who: '', text: 'You rejoined the group', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Leave request; the next commit by any member applies it. The owner hands over ownership first. */
  leave(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      if (this.myRole(id) === ROLE.owner) throw new Error('groups_v2_owner_must_transfer')
      await this.post(g, () => this.client(g).leave(unhex(id)))
      g.leaving = true
      this.line(g, { who: '', text: 'You asked to leave', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Stage 4 (§8.2): a removal notice from `who` for the message at `seq`. Only its original sender
   * (same member id) or a moderator, admin or the owner (in this device's copy of the policy) can
   * remove it; anything else is ignored. The placeholder shows no name. */
  private applyRemoval(g: V2Group, who: string, seq: number) {
    const l = g.lines.find(x => x.seq === seq && !x.system && !x.gone)
    if (!l) return // not received here (before joining, already expired or deleted for me)
    let by: 'unsent' | 'moderator' | null = null
    if (l.who && l.who === who) by = 'unsent'
    else {
      try { if (roleOfMe(this.client(g).policy(unhex(g.id)), who) >= ROLE.moderator) by = 'moderator' } catch { by = null }
    }
    if (!by) return
    this.gone(l, by)
  }

  private gone(l: V2Line, by: 'unsent' | 'moderator') {
    l.text = ''
    l.who = ''
    l.gone = by
    delete l.rs
    delete l.mine
  }

  /** Stage 4: notices when the owner changes retention or offers ownership (and when it moves). */
  private policyNotices(g: V2Group, p: Policy) {
    const r = p.retention ?? 0
    if (g.retention === undefined) g.retention = r
    else if (g.retention !== r) {
      g.retention = r
      this.line(g, { who: '', text: r ? `Message retention changed to ${retentionLabel(r)}. Applies to new messages.` : 'Message retention turned off. Applies to new messages.', at: Date.now(), system: true })
    }
    const offer = p.offer ? dec(p.offer) : ''
    if ((g.offerSeen ?? '') !== offer) {
      g.offerSeen = offer
      if (offer === g.me) this.line(g, { who: '', text: 'The owner offered you ownership of this group', at: Date.now(), system: true })
    }
  }

  /** Stage 4: a line can be unsent by this device (our own, confirmed, not already removed). */
  canUnsend(l: V2Line): boolean { return !!(l.mine && l.rs && l.seq !== undefined && !l.gone) }

  /** Stage 4 (§8.2): unsends our own message for everyone. The service checks only the secret's
   * commitment (it does not learn who sent it); members check it came from the same member. */
  unsend(id: string, seq: number): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const l = g.lines.find(x => x.seq === seq && x.mine && x.rs && !x.gone)
      if (!l) throw new GroupsV2Error('groups_v2_not_your_message')
      await this.say(g, { t: 'remove', s: seq }, { remove: () => ({ seq, secret: l.rs! }) })
      this.gone(l, 'unsent')
      await this.save()
    })
  }

  /** Stage 4 (§7, §8.2): a moderator, admin or the owner removes someone's message for everyone,
   * without editing it or speaking as its sender. Our own message is unsent instead. */
  removeMessage(id: string, seq: number): Promise<void> {
    const g = this.groupsById.get(id)
    const l = g?.lines.find(x => x.seq === seq && !x.system && !x.gone)
    if (g && l && this.canUnsend(l)) return this.unsend(id, seq)
    return this.run(async () => {
      const g = this.live(id)
      const l = g.lines.find(x => x.seq === seq && !x.system && !x.gone)
      if (!l) throw new GroupsV2Error('groups_v2_no_such_message')
      if (this.myRole(id) < ROLE.moderator) throw new GroupsV2Error('groups_v2_only_moderators_remove')
      await this.say(g, { t: 'remove', s: seq }, { remove: () => {
        const r = this.client(g).accessRegistration(unhex(id))
        return { seq, member: g.me, epoch: r.epoch, key: hex(r.key), signature: hex(r.signature) }
      } })
      this.gone(l, 'moderator')
      await this.save()
    })
  }

  /** Stage 4 (§8.2): Delete for me: only this device's copy. */
  deleteForMe(id: string, line: V2Line): Promise<void> {
    return this.run(async () => {
      const g = this.groupsById.get(id)
      if (!g) return
      const i = g.lines.indexOf(line)
      if (i >= 0) { g.lines.splice(i, 1); await this.save() }
    })
  }

  /** Hide (or show again) a member's messages on this device only. Nothing is sent: the member, the
   * group and the service are not told. Works for any member, whatever their role. */
  hideMember(id: string, who: string, hide = true): Promise<void> {
    return this.run(async () => {
      const g = this.groupsById.get(id)
      if (!g) return
      if (who === g.me || !/^[0-9a-f]{32}$/.test(who)) throw new GroupsV2Error('groups_v2_bad_request')
      const s = new Set(g.hidden ?? [])
      if (hide) s.add(who); else s.delete(who)
      g.hidden = s.size ? [...s] : undefined
      await this.save()
    })
  }
  isHidden(id: string, who: string): boolean { return !!this.groupsById.get(id)?.hidden?.includes(who) }
  /** The lines to show: everything except messages from members this device hid. */
  visibleLines(id: string): V2Line[] {
    const g = this.groupsById.get(id)
    if (!g) return []
    return g.hidden ? g.lines.filter(l => l.system || l.mine || !g.hidden!.includes(l.who)) : g.lines
  }

  /** Stage 4: the group's retention code (0 Off … 9 one year). */
  retention(id: string): number {
    const g = this.groupsById.get(id)
    if (!g || g.removed) return g?.retention ?? 0
    try { return this.client(g).policy(unhex(id)).retention ?? 0 } catch { return 0 }
  }

  /** Stage 4 (§10): owner only; applies to messages sent afterwards. */
  setRetention(id: string, code: number): Promise<void> {
    return this.run(async () => {
      if (!Number.isInteger(code) || code < 0 || code > 9) throw new GroupsV2Error('groups_v2_bad_request')
      const g = this.live(id)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (roleOfMe(p, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
      if ((p.retention ?? 0) === code) return
      try {
        await this.changePolicy(g, cur => {
          if (roleOfMe(cur, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
          return (cur.retention ?? 0) === code ? null : { ...cur, retention: code }
        })
      } catch (e) { if (!isCode(e, 'groups_v2_nothing_to_apply')) throw e }
      this.policyNotices(g, c.policy(gid))
      await this.save()
    })
  }

  /** Stage 4: the current ownership offer, if any (member id; `me` when it is for us). */
  ownershipOffer(id: string): { to: string; name: string; me: boolean } | null {
    const g = this.groupsById.get(id)
    if (!g || g.removed) return null
    try {
      const o = this.client(g).policy(unhex(id)).offer
      if (!o) return null
      const to = dec(o)
      if (!this.memberIds(g).has(to)) return null // the offered member left
      return { to, name: this.displayName(id, to), me: to === g.me }
    } catch { return null }
  }

  /** Stage 4 (§7): owner only: offers ownership to a member (null withdraws the offer). The owner
   * stays owner until the member accepts. */
  offerOwnership(id: string, identity: string | null): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (roleOfMe(p, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
      if (identity !== null && (identity === g.me || !this.memberIds(g).has(identity))) throw new GroupsV2Error('groups_v2_not_a_member')
      await this.changePolicy(g, cur => {
        if (roleOfMe(cur, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
        const next: Policy = { ...cur }
        if (identity === null) delete next.offer
        else next.offer = enc(identity)
        return next
      })
      g.offerSeen = identity ?? ''
      this.line(g, { who: '', text: identity === null ? 'You withdrew the ownership offer' : `You offered ownership to ${this.displayName(id, identity)}`, at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Stage 4 (§7, P06): accepts an ownership offer made to us. With ownership permits the new
   * owner's permit is spent with the same commit (no free group slot: refused, nothing changes);
   * the previous owner becomes an ordinary member. */
  acceptOwnership(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      await this.syncGroup(g)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (!p.offer || dec(p.offer) !== g.me) throw new GroupsV2Error('groups_v2_no_offer')
      // Built from the policy current at each attempt; a withdrawn offer ends it ("no offer").
      const accepted = (cur: Policy): Policy => {
        if (!cur.offer || dec(cur.offer) !== g.me) throw new GroupsV2Error('groups_v2_no_offer')
        const a: Policy = { ...cur, roles: [...cur.roles.filter(r => r.role !== ROLE.owner && dec(r.identity) !== g.me), { identity: enc(g.me), role: ROLE.owner }] }
        delete a.offer
        return a
      }
      let r: Awaited<ReturnType<GroupsV2Engine['changePolicy']>> | null = null, ret: { secret: string; hash: string } | null = null
      // A permit the service already recorded as spent (kept here after an earlier acceptance whose
      // reply was lost) is dropped and replaced by a fresh one, once.
      for (let attempt = 0; attempt < 2 && !r; attempt++) {
        let extra: GroupsV2CommitExtra | undefined
        if (this.permits) {
          await this.permits.ensure()
          ret = await newReturn()
          extra = { claim: { permit: this.permits.spend(permitContext('claim', gid, unhex(ret.hash))), return: ret.hash } }
        }
        try { r = await this.changePolicy(g, accepted, extra) } catch (e) {
          if (!this.permits || attempt > 0 || !isCode(e, 'groups_v2_permit_spent')) throw e
          await this.permits.spent()
        }
      }
      if (!r) throw new GroupsV2Error('groups_v2_permit_spent')
      if (this.permits && r.claimed && ret) { await this.permits.spent(); g.ret = ret.secret }
      g.offerSeen = ''
      this.line(g, { who: '', text: 'You are now the owner of this group', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Stage 4 (§7): declines an ownership offer made to us. */
  declineOwnership(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (!p.offer || dec(p.offer) !== g.me) throw new GroupsV2Error('groups_v2_no_offer')
      await this.changePolicy(g, cur => {
        if (!cur.offer || dec(cur.offer) !== g.me) throw new GroupsV2Error('groups_v2_no_offer')
        const next: Policy = { ...cur }
        delete next.offer
        return next
      })
      g.offerSeen = ''
      this.line(g, { who: '', text: 'You declined the ownership offer', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Owner only: closes the group for everyone. The service deletes it; members see it closed at
   * their next sync. The ownership permit comes back to this device. */
  close(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      await this.syncGroup(g) // at the current epoch
      if (g.removed) return
      if (this.myRole(id) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
      const reg = this.client(g).accessRegistration(unhex(id))
      await this.t.closeGroup(id, { member: g.me, epoch: reg.epoch, key: hex(reg.key), signature: hex(reg.signature) })
      if (g.ret) { this.returns.push({ s: g.ret, at: Date.now() }); delete g.ret }
      this.closed(g, 'You closed this group')
      await this.save()
      await this.redeemReturns()
    })
  }

  /** `identity` is the member id. */
  /** Removes a member; with `ban`, the member's account cannot come back (self-join, rejoin or
   * a new invitation's membership) until an admin lifts the ban. */
  remove(id: string, identity: string, ban = false): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      const m = this.members(id).find(x => x.identity === identity)
      if (!m) throw new GroupsV2Error('groups_v2_not_a_member')
      const r = await this.commit(g, () => this.client(g).remove(unhex(id), [m.leaf]), [], ban ? { ban: true } : undefined)
      const banId = r.bans?.find(b => b.member === identity)?.ban
      if (banId) g.bans = { ...(g.bans ?? {}), [banId]: m.name }
      this.line(g, { who: '', text: ban ? (banId ? `You removed and banned ${m.name}` : `You removed ${m.name} (no ban: their membership predates bans)`) : `You removed ${m.name}`, at: Date.now(), system: true })
      await this.save()
    })
  }

  /** The group's bans, with the names this device knows (it banned them itself). */
  bans(id: string): Promise<{ ban: string; since: string; name: string }[]> {
    return this.run(async () => {
      const g = this.live(id)
      const { bans } = await this.signed(g, () => this.t.bans(g.id, this.access(g, accessOperation('bans'))))
      return bans.map(b => ({ ...b, name: g.bans?.[b.ban] ?? 'Banned member' }))
    })
  }

  /** Admins: lifts a ban (with a key-update commit). */
  unban(id: string, banId: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      if (this.myRole(id) < ROLE.admin) throw new GroupsV2Error('groups_v2_only_admins_unban')
      const r = await this.commit(g, () => this.client(g).update(unhex(id)), [], { unban: [banId] })
      const name = g.bans?.[banId] ?? 'a banned member'
      if (g.bans) delete g.bans[banId]
      this.line(g, { who: '', text: r.unbanned ? `You lifted the ban on ${name}` : 'That ban was already lifted', at: Date.now(), system: true })
      await this.save()
    })
  }

  /** Owner only: give member `identity` a role below owner. Ownership moves only by offer and
   * acceptance (Stage 4: `offerOwnership`). */
  setRole(id: string, identity: string, role: number): Promise<void> {
    return this.run(async () => {
      if (role === ROLE.owner) throw new GroupsV2Error('groups_v2_use_ownership_offer')
      const g = this.live(id)
      await this.changePolicy(g, cur => {
        const roles = cur.roles.filter(r => dec(r.identity) !== identity)
        if (role > ROLE.member) roles.push({ identity: enc(identity), role })
        return { ...cur, roles }
      })
      await this.save()
    })
  }

  /** The group's member maximum (owner sets it; the current count is never shown). */
  maxMembers(id: string): number {
    const g = this.groupsById.get(id)
    return g ? this.client(g).policy(unhex(id)).max : MAX_MEMBERS
  }

  /** Owner only: sets the member maximum (2 to 1,000). Lowering it below the current members is
   * refused by members and the service without revealing the count. */
  setMaxMembers(id: string, max: number): Promise<void> {
    return this.run(async () => {
      if (!Number.isInteger(max) || max < MIN_MAX_MEMBERS || max > MAX_MEMBERS) throw new GroupsV2Error('groups_v2_bad_max')
      const g = this.live(id)
      const gid = unhex(id)
      const c = this.client(g)
      const p = c.policy(gid)
      if (roleOfMe(p, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner')
      if (p.max === max) return
      try { await this.changePolicy(g, cur => { if (roleOfMe(cur, g.me) !== ROLE.owner) throw new GroupsV2Error('groups_v2_only_owner'); return { ...cur, max } }) } catch (e) {
        if (String((e as Error).message).includes('maximum below the current members')) throw new GroupsV2Error('groups_v2_max_below_members')
        throw e
      }
      await this.save()
    })
  }

  keyUpdate(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.live(id)
      await this.commit(g, () => this.client(g).update(unhex(id)))
      g.keyDue = nextKeyDue(Date.now())
      await this.save()
    })
  }

  /** Removes a group this member is no longer in from the list. */
  dismiss(id: string): Promise<void> {
    return this.run(async () => {
      const g = this.groupsById.get(id)
      if (!g) return
      this.groupsById.delete(id)
      this.clients.delete(id)
      await this.save()
    })
  }

  get wasm() { return this.w }
}
