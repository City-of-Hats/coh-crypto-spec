// Groups v2 (MLS) client transport. E01-c2: requests about one group go to /anon/... without the
// sign-in, each carrying an eligibility presentation bound to its method, path, a fresh random
// request id and the exact payload string; account requests (credential, relay token, ownership
// permits) keep the sign-in. E01-d: invitations travel through anonymous mailboxes. Own small allowlist like Live Topics; never routed through
// ordinaryPrivateFetch. Bearer token from the current session, bounded JSON replies, fixed
// error codes. Payloads are MLS bytes as hex: signed public commits/leave requests, encrypted
// application messages, signed group info. Nothing here is logged.
import { API_BASE } from './config'
import { sameResponseUrl } from './liveTopicsTransport'

export const GROUPS_V2_PREFIX = '/api/v2/hats/groups-v2'
const MAX_REPLY_BYTES = 24 * 1024 * 1024
const TIMEOUT_MS = 20_000
const READ_RETRIES = 2
const GID = /^(?:[0-9a-f]{2}){1,64}$/

export class GroupsV2Error extends Error {
  constructor(readonly code: string, readonly status = 0) { super(code) }
}

/** Stage 4: `at` is the service's acceptance time (ms) of an application message; `gone` marks a
 * removed or expired message (no `wire`; readers move past it). */
export type LogEntry = { seq: number; epoch: number; kind: number; wire?: string; at?: number; gone?: boolean }
/** Stage 4: removes an earlier message with the removal notice: the original sender's unsend
 * secret, or a moderator's own member registration (the service checks its role). */
export type GroupsV2Remove = { seq: number; secret: string } | ({ seq: number } & GroupsV2AccessRegistration)
/** Stage 4: accepting an ownership offer spends the new owner's permit with the commit. */
export type GroupsV2Claim = { permit: string; return: string }
/** E01-b2: a request signature made with a group's access key of `epoch` (hex). */
export type GroupsV2Access = { epoch: number; sig: string }
export type GroupsV2AccessRegistration = { member: string; epoch: number; key: string; signature: string }
/** Makes the eligibility presentation for one anonymous request (E01-c1 credential); with
 * `group`, it also carries the account's pseudonym for that group (E01-c3). */
export type GroupsV2Present = (context: Uint8Array, group?: Uint8Array) => Promise<Uint8Array>
/** E01-c3 extras on an anonymous commit. */
/** `password` (E03, owner only): the new policy password key and the sealed preview. */
export type GroupsV2CommitExtra = { joining?: boolean; ban?: boolean; unban?: string[]; password?: GroupsV2Password; name?: string; preview?: GroupsV2Preview; claim?: GroupsV2Claim }
/** E03 password groups: policy password public key (hex) and the preview encrypted by the app. */
export interface GroupsV2Password { key: string; sealed: string }
/** A request signed with the key derived from the group password (lookups, group info). */
export interface GroupsV2PasswordProof { minute: number; sig: string }
/** E01-d: what waits at an anonymous mailbox: invite replies and Welcomes. */
export type GroupsV2Mailbox = { items: { id: number; wire: string }[]; welcomes: { id: number; group: string; wire: string; after: number }[] }

const hexOf = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
/** framed("coh-gv2-anon/v1", [method, path, request id, sha256(payload)]), as the service. */
export async function eligibilityContext(method: string, path: string, requestId: Uint8Array, payload: string): Promise<Uint8Array> {
  const enc = new TextEncoder()
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(payload) as BufferSource))
  const out: number[] = [...enc.encode('coh-gv2-anon/v1')]
  for (const p of [enc.encode(method), enc.encode(path), requestId, digest]) out.push(p.length >>> 24, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p)
  return Uint8Array.from(out)
}

/** E03 public pre-join preview: display name and (later) retention. Nothing else before joining. */
export interface GroupsV2Preview { n: string; r?: string }
export interface GroupsV2Naming { name: string; preview: GroupsV2Preview; password?: GroupsV2Password }

export interface GroupsV2Transport {
  /** `permit` (E01-f): an ownership permit spend and the hash of the creator's return secret. */
  /** `naming` (E03): a public group's joining name and the public pre-join preview. */
  create(group: string, info: string, permit?: { spend: string; ret: string }, naming?: GroupsV2Naming): Promise<{ created: true }>
  /** E03: exact joining name -> public group and its preview (anonymous, no sign-in). */
  lookupName(name: string, proof?: GroupsV2PasswordProof): Promise<{ group: string; preview?: GroupsV2Preview | null; sealed?: string }>
  /** `welcome` goes to `mailboxes` (anonymous addresses the added members gave), stored with the
   * commit. `access` is required for a member's commit, absent for a self-join or rejoin. */
  commit(group: string, wire: string, info: string, welcome?: { wire: string; mailboxes: string[] }, access?: GroupsV2Access, extra?: GroupsV2CommitExtra):
    Promise<{ seq: number; epoch: number; bans?: { member: string; ban: string | null }[]; unbanned?: number; claimed?: boolean }>
  /** `rm`: the unsend commitment (hex); `remove`: Stage 4 removal of an earlier message. */
  message(group: string, wire: string, access: GroupsV2Access, rm?: string, remove?: GroupsV2Remove): Promise<{ seq: number; at?: number | null; duplicate?: boolean; removed?: boolean }>
  log(group: string, after: number, access: GroupsV2Access): Promise<{ entries: LogEntry[] }>
  registerAccess(group: string, r: GroupsV2AccessRegistration): Promise<{ registered: true }>
  /** E01-c3: binds this member id to the account's pseudonym (after joining from a Welcome). */
  bindMember(group: string, r: GroupsV2AccessRegistration): Promise<{ bound: true }>
  /** E01-c3: the group's bans (ids and times; members only). */
  bans(group: string, access: GroupsV2Access): Promise<{ bans: { ban: string; since: string }[] }>
  /** E01-e: a relay token for one of the account's Hats (signed in; no group). */
  wakeToken(hatCode: string): Promise<{ token: string; relay_key: string | null }>
  /** E01-e: this member's wake handle for a group (anonymous; proven by its own registration). */
  registerWake(group: string, r: GroupsV2AccessRegistration & { handle: string }): Promise<{ registered: true }>
  /** E01-e: a wake handle for a mailbox, by its fetch key (anonymous). */
  mailboxWake(fetchKey: string, handle: string): Promise<{ registered: true }>
  /** E01-c1 eligibility credential (signed-in account; no group information). */
  credentialPublicKey(): Promise<{ public_key: string }>
  credentialIssue(request: string): Promise<{ reply: string }>
  credentialRenew(request: string): Promise<{ reply: string }>
  /** `access` needed for a closed group (members only). */
  info(group: string, access?: GroupsV2Access, pw?: GroupsV2PasswordProof): Promise<{ epoch: number; info: string; next: number }>
  /** E01-d anonymous mailboxes (no sign-in): deposit by address, read and clear by fetch key. */
  mailboxDeposit(address: string, wire: string): Promise<{ id: number }>
  mailboxFetch(fetchKey: string): Promise<GroupsV2Mailbox>
  mailboxAck(fetchKey: string, items: number[], welcomes: number[]): Promise<{ items: number; welcomes: number }>
  /** E01-f ownership permits: public key and blind issue (signed in, against the allowance). */
  permitPublicKey(): Promise<{ public_key: string }>
  permitIssue(request: string): Promise<{ reply: string; remaining: number }>
  /** After a handover the new owner claims the group with its own permit (anonymous). */
  claimOwnership(group: string, r: GroupsV2AccessRegistration & { permit: string; return: string }): Promise<{ claimed: true }>
  /** The owner closes the group (anonymous; proven by its own registration). */
  closeGroup(group: string, r: GroupsV2AccessRegistration): Promise<{ closed: true }>
  /** A fresh permit for the return secret of a handed-over or closed group (anonymous). */
  permitReturn(secret: string, request: string): Promise<{ reply: string }>
}

export function createGroupsV2Transport(deps: {
  getToken: () => Promise<string | null>
  base?: string
  fetch?: typeof fetch
  signal?: AbortSignal
  /** Required for group requests; without it they fail with groups_v2_eligibility_unavailable. */
  present?: GroupsV2Present
}): GroupsV2Transport {
  const base = new URL(deps.base ?? API_BASE)
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(base.hostname))) {
    throw new GroupsV2Error('groups_v2_origin')
  }
  if (base.pathname !== '/' || base.username || base.password || base.search || base.hash) throw new GroupsV2Error('groups_v2_origin')
  const origin = base.origin
  const doFetch = deps.fetch ?? fetch
  const gid = (g: string) => { if (!GID.test(g)) throw new GroupsV2Error('groups_v2_bad_request'); return g }

  // Reads are retried after a brief blip; writes never are (the caller decides, because a lost
  // reply may mean the write was applied: commits are resubmitted byte-identically). An anonymous
  // request is rebuilt for each attempt (new request id and presentation).
  type Mode = 'account' | 'anonRead' | 'anonWrite'
  async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown, mode: Mode = 'account', nymGroup?: string): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await once<T>(method, path, body, mode, nymGroup)
      } catch (e) {
        const transient = e instanceof GroupsV2Error && (e.code === 'groups_v2_network' || [502, 503, 504].includes(e.status))
        const read = method === 'GET' || mode === 'anonRead'
        if (!read || !transient || attempt >= READ_RETRIES || deps.signal?.aborted) throw e
        await new Promise(r => setTimeout(r, 400 * (attempt + 1)))
      }
    }
  }
  const anonRead = <T>(path: string, payload: unknown) => request<T>('POST', '/anon' + path, payload, 'anonRead')
  const anonWrite = <T>(path: string, payload: unknown, nymGroup?: string) => request<T>('POST', '/anon' + path, payload, 'anonWrite', nymGroup)
  const unhexOf = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))

  async function envelope(path: string, payload: unknown, nymGroup?: string): Promise<string> {
    if (!deps.present) throw new GroupsV2Error('groups_v2_eligibility_unavailable')
    const text = JSON.stringify(payload)
    const rid = crypto.getRandomValues(new Uint8Array(16))
    const context = await eligibilityContext('POST', GROUPS_V2_PREFIX + path, rid, text)
    const presentation = await deps.present(context, nymGroup ? unhexOf(nymGroup) : undefined)
    return JSON.stringify({ payload: text, eligibility: { request: hexOf(rid), presentation: hexOf(presentation), ...(nymGroup ? { nym: true } : {}) } })
  }

  async function once<T>(method: 'GET' | 'POST', path: string, body: unknown, mode: Mode, nymGroup?: string): Promise<T> {
    const url = `${origin}${GROUPS_V2_PREFIX}${path}`
    const controller = new AbortController()
    const stop = () => controller.abort()
    const timer = setTimeout(stop, TIMEOUT_MS)
    deps.signal?.addEventListener('abort', stop, { once: true })
    if (deps.signal?.aborted) stop()
    try {
      const headers: Record<string, string> = { Accept: 'application/json' }
      let payload: string | undefined
      if (mode === 'account') {
        const token = await deps.getToken()
        if (!token) throw new GroupsV2Error('groups_v2_current_session_required', 401)
        headers.Authorization = `Bearer ${token}` // never sent with group requests
        if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body) }
      } else {
        headers['Content-Type'] = 'application/json'
        payload = await envelope(path, body, nymGroup)
      }
      let response: Response
      try {
        response = await doFetch(url, { method, headers, body: payload, credentials: 'omit', redirect: 'error',
          referrerPolicy: 'no-referrer', cache: 'no-store', signal: controller.signal })
      } catch {
        throw new GroupsV2Error(controller.signal.aborted ? 'groups_v2_cancelled' : 'groups_v2_network')
      }
      if (response.redirected || !sameResponseUrl(response.url, url)) throw new GroupsV2Error('groups_v2_response')
      const declared = response.headers.get('content-length')
      if (declared !== null && /^\d+$/.test(declared) && Number(declared) > MAX_REPLY_BYTES) throw new GroupsV2Error('groups_v2_response')
      const text = await response.text()
      if (text.length > MAX_REPLY_BYTES) throw new GroupsV2Error('groups_v2_response')
      let parsed: any = null
      try { parsed = text ? JSON.parse(text) : null } catch { parsed = null }
      if (!response.ok) {
        const detail = typeof parsed?.detail === 'string' && /^groups_v2_[a-z_]+$/.test(parsed.detail) ? parsed.detail
          : response.status === 401 ? 'groups_v2_current_session_required' : 'groups_v2_unavailable'
        throw new GroupsV2Error(detail, response.status)
      }
      if (parsed === null || typeof parsed !== 'object') throw new GroupsV2Error('groups_v2_response')
      return parsed as T
    } finally {
      clearTimeout(timer)
      deps.signal?.removeEventListener('abort', stop)
    }
  }

  return Object.freeze({
    create: (group: string, info: string, permit?: { spend: string; ret: string }, naming?: GroupsV2Naming) =>
      anonWrite<{ created: true }>('/groups', { group: gid(group), info, ...(permit ? { permit: permit.spend, return: permit.ret } : {}),
        ...(naming ? (naming.password ? { name: naming.name, password: naming.password } : { name: naming.name, preview: naming.preview }) : {}) }, group),
    lookupName: (name: string, proof?: GroupsV2PasswordProof) =>
      anonRead<{ group: string; preview?: GroupsV2Preview | null; sealed?: string }>('/names/lookup', { name: String(name).slice(0, 160), ...(proof ? { proof } : {}) }),
    // Every commit is anonymous; an add carries its Welcome for the invitees' mailboxes (E01-d).
    commit: (group: string, wire: string, info: string, welcome?: { wire: string; mailboxes: string[] }, access?: GroupsV2Access, extra?: GroupsV2CommitExtra) =>
      anonWrite<{ seq: number; epoch: number; bans?: { member: string; ban: string | null }[]; unbanned?: number; claimed?: boolean }>(`/groups/${gid(group)}/commit`, { wire, info, ...(access ? { access } : {}), ...(extra?.ban ? { ban: true } : {}),
        ...(extra?.claim ? { claim: extra.claim } : {}),
        ...(extra?.unban?.length ? { unban: extra.unban } : {}), ...(extra?.password ? { password: extra.password } : {}),
        ...(extra?.name ? { name: extra.name } : {}), ...(extra?.preview ? { preview: extra.preview } : {}),
        ...(welcome ? { welcome: welcome.wire, welcome_mailboxes: welcome.mailboxes } : {}) },
      extra?.joining ? group : undefined),
    message: (group: string, wire: string, access: GroupsV2Access, rm?: string, remove?: GroupsV2Remove) =>
      anonWrite<{ seq: number; at?: number | null; duplicate?: boolean; removed?: boolean }>(`/groups/${gid(group)}/message`, { wire, access, ...(rm ? { rm } : {}), ...(remove ? { remove } : {}) }),
    log: (group: string, after: number, access: GroupsV2Access) => anonRead<{ entries: LogEntry[] }>(`/groups/${gid(group)}/log`, { after: Math.max(-1, Math.floor(after)), access }),
    registerAccess: (group: string, r: GroupsV2AccessRegistration) => anonWrite<{ registered: true }>(`/groups/${gid(group)}/access-key`, r),
    bindMember: (group: string, r: GroupsV2AccessRegistration) => anonWrite<{ bound: true }>(`/groups/${gid(group)}/member`, r, group),
    bans: (group: string, access: GroupsV2Access) => anonRead<{ bans: { ban: string; since: string }[] }>(`/groups/${gid(group)}/bans`, { access }),
    wakeToken: (hatCode: string) => request<{ token: string; relay_key: string | null }>('POST', '/wake/token', { hat_code: hatCode }),
    registerWake: (group: string, r: GroupsV2AccessRegistration & { handle: string }) => anonWrite<{ registered: true }>(`/groups/${gid(group)}/wake`, r),
    mailboxWake: (fetchKey: string, handle: string) => anonWrite<{ registered: true }>('/mailbox/wake', { fetch_key: fetchKey, handle }),
    credentialPublicKey: () => request<{ public_key: string }>('GET', '/credential/public-key'),
    credentialIssue: (req: string) => request<{ reply: string }>('POST', '/credential/issue', { request: req }),
    credentialRenew: (req: string) => request<{ reply: string }>('POST', '/credential/renew', { request: req }),
    info: (group: string, access?: GroupsV2Access, pw?: GroupsV2PasswordProof) =>
      anonRead<{ epoch: number; info: string; next: number }>(`/groups/${gid(group)}/info`, { ...(access ? { access } : {}), ...(pw ? { pw } : {}) }),
    mailboxDeposit: (address: string, wire: string) => anonWrite<{ id: number }>('/mailbox/deposit', { address, wire }),
    mailboxFetch: (fetchKey: string) => anonRead<GroupsV2Mailbox>('/mailbox/fetch', { fetch_key: fetchKey }),
    mailboxAck: (fetchKey: string, items: number[], welcomes: number[]) => anonWrite<{ items: number; welcomes: number }>('/mailbox/ack', { fetch_key: fetchKey, items, welcomes }),
    permitPublicKey: () => request<{ public_key: string }>('GET', '/permit/public-key'),
    permitIssue: (req: string) => request<{ reply: string; remaining: number }>('POST', '/permit/issue', { request: req }),
    claimOwnership: (group: string, r: GroupsV2AccessRegistration & { permit: string; return: string }) =>
      anonWrite<{ claimed: true }>(`/groups/${gid(group)}/ownership`, r),
    closeGroup: (group: string, r: GroupsV2AccessRegistration) => anonWrite<{ closed: true }>(`/groups/${gid(group)}/close`, r),
    permitReturn: (secret: string, req: string) => anonWrite<{ reply: string }>('/permit/return', { secret, request: req }),
  })
}
