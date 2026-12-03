// Typed wrapper over the coh-groups-mls WebAssembly binding. Prototype: not imported by the app.

export interface WasmBinding {
  MlsClient: {
    new (identity: Uint8Array, suite: number): RawClient
    importState(state: Uint8Array): RawClient
  }
  messageHeader(bytes: Uint8Array): string
  passwordKey(password: Uint8Array, name: Uint8Array): Uint8Array
  passwordPublic(k: Uint8Array): Uint8Array
  passwordSign(k: Uint8Array, message: Uint8Array): Uint8Array
  passwordPreviewKey(k: Uint8Array): Uint8Array
  groupInfoPolicy(info: Uint8Array): Uint8Array
}

interface RawClient {
  exportState(): Uint8Array
  signatureKey(): Uint8Array
  keyPackage(): Uint8Array
  createGroup(gid: Uint8Array, mode: number): void
  createGroupPassword(gid: Uint8Array, passwordKey: Uint8Array): void
  policy(gid: Uint8Array): Uint8Array
  setPolicy(gid: Uint8Array, policy: Uint8Array): string
  leave(gid: Uint8Array): Uint8Array
  add(gid: Uint8Array, keyPackages: Uint8Array): string
  remove(gid: Uint8Array, leaves: Uint32Array): string
  update(gid: Uint8Array): string
  confirm(gid: Uint8Array): bigint
  discard(gid: Uint8Array): void
  hasPending(gid: Uint8Array): boolean
  joinWelcome(welcome: Uint8Array): Uint8Array
  joinExternal(groupInfo: Uint8Array): string
  joinExternalPassword(groupInfo: Uint8Array, k: Uint8Array): string
  rejoin(groupInfo: Uint8Array): string
  receive(gid: Uint8Array, bytes: Uint8Array): string
  send(gid: Uint8Array, plaintext: Uint8Array): Uint8Array
  groupInfo(gid: Uint8Array): Uint8Array
  epoch(gid: Uint8Array): bigint
  ownLeaf(gid: Uint8Array): number
  members(gid: Uint8Array): string
  needsUpdate(gid: Uint8Array): boolean
  pendingLeaves(gid: Uint8Array): Uint32Array
  accessPublic(gid: Uint8Array): Uint8Array
  accessSign(gid: Uint8Array, message: Uint8Array): Uint8Array
  accessRegistration(gid: Uint8Array): Uint8Array
  forget(gid: Uint8Array): void
  free(): void
}

export interface Outgoing { commit: Uint8Array; welcome: Uint8Array | null; groupInfo: Uint8Array; epoch: number }
export type Received =
  | { kind: 'message'; senderLeaf: number; senderIdentity: Uint8Array; plaintext: Uint8Array }
  | { kind: 'commit'; epoch: number; removedSelf: boolean }
  | { kind: 'proposal' }
  | { kind: 'own' }
  /** Our own commit read back from the log: confirm if pending and the service accepted it. */
  | { kind: 'ownCommit'; epoch: number; pending: boolean }

export const SUITE_CLASSICAL = 0x0001
export const MODE_OPEN = 1
export const MODE_CLOSED = 2
/** E03: self-join with a proof from the group password. */
export const MODE_PASSWORD = 3
export const ROLE = { member: 1, moderator: 2, admin: 3, owner: 4 } as const

/** Roles, joining mode and member maximum, mirrored from the group's signed policy extension. */
/** Stage 4: `retention` is the message retention code (0 Off … 9 one year, see RETENTION) and
 * `offer` the member the owner offered ownership to. */
export interface Policy { mode: number; roles: { identity: Uint8Array; role: number }[]; max: number; passwordKey?: Uint8Array
  retention?: number; offer?: Uint8Array }

/** Stage 4 retention codes (plan §10.1). */
export const RETENTION = { off: 0, hour1: 1, hours12: 2, hours24: 3, days7: 4, days14: 5, month1: 6, months3: 7, months6: 8, year1: 9 } as const
export const RETENTION_MAX = 9

/** Most members a group can have, and the default maximum (plan §11.1). */
export const MAX_MEMBERS = 1000
export const MIN_MAX_MEMBERS = 2

const cmp = (a: Uint8Array, b: Uint8Array) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!
  return a.length - b.length
}

/** v1 at the default maximum (read by earlier clients), v2 with an explicit smaller maximum, v3 for
 * password groups, v4 (Stage 4) only when retention is set or ownership is offered. */
export const encodePolicy = (p: Policy): Uint8Array => {
  if (!Number.isInteger(p.max) || p.max < MIN_MAX_MEMBERS || p.max > MAX_MEMBERS) throw Error('GROUP_V2_MLS_POLICY')
  const roles = p.roles.filter(r => r.role > ROLE.member).sort((x, y) => cmp(x.identity, y.identity))
  if ((p.mode === MODE_PASSWORD) !== (p.passwordKey?.length === 32)) throw Error('GROUP_V2_MLS_POLICY')
  const retention = p.retention ?? 0
  if (!Number.isInteger(retention) || retention < 0 || retention > RETENTION_MAX) throw Error('GROUP_V2_MLS_POLICY')
  if (p.offer && (p.offer.length < 1 || p.offer.length > 255)) throw Error('GROUP_V2_MLS_POLICY')
  let out: number[]
  if (retention || p.offer) {
    out = [4, p.mode, p.max >> 8, p.max & 255, retention, (p.passwordKey ? 1 : 0) | (p.offer ? 2 : 0)]
    if (p.passwordKey) out.push(...p.passwordKey)
    if (p.offer) out.push(p.offer.length, ...p.offer)
  } else {
    out = p.mode === MODE_PASSWORD ? [3, p.mode, p.max >> 8, p.max & 255, ...p.passwordKey!]
      : p.max === MAX_MEMBERS ? [1, p.mode] : [2, p.mode, p.max >> 8, p.max & 255]
  }
  out.push(roles.length >> 8, roles.length & 255)
  for (const r of roles) out.push(r.role, r.identity.length, ...r.identity)
  return Uint8Array.from(out)
}

export const decodePolicy = (b: Uint8Array): Policy => {
  let head = b[0] === 1 ? 2 : b[0] === 2 ? 4 : b[0] === 3 ? 36 : 0
  let passwordKey = head === 36 ? b.slice(4, 36) : undefined
  let retention = 0, offer: Uint8Array | undefined
  if (b[0] === 4 && b.length >= 6) {
    const flags = b[5]!
    if (flags & ~3) throw Error('GROUP_V2_MLS_POLICY')
    retention = b[4]!
    head = 6
    if (flags & 1) { passwordKey = b.slice(6, 38); head = 38 }
    if (flags & 2) { const n = b[head]!; offer = b.slice(head + 1, head + 1 + n); head += 1 + n }
  }
  if (!head || b.length < head + 2) throw Error('GROUP_V2_MLS_POLICY')
  const max = head === 2 ? MAX_MEMBERS : (b[2]! << 8) | b[3]!
  const n = (b[head]! << 8) | b[head + 1]!
  const roles: Policy['roles'] = []
  let at = head + 2
  for (let i = 0; i < n; i++) {
    const role = b[at]!, len = b[at + 1]!
    roles.push({ role, identity: b.slice(at + 2, at + 2 + len) })
    at += 2 + len
  }
  if (at !== b.length) throw Error('GROUP_V2_MLS_POLICY')
  return { mode: b[1]!, roles, max, ...(passwordKey ? { passwordKey } : {}), retention, ...(offer ? { offer } : {}) }
}

export const roleOf = (p: Policy, identity: Uint8Array): number =>
  p.roles.find(r => cmp(r.identity, identity) === 0)?.role ?? ROLE.member

export const withRole = (p: Policy, identity: Uint8Array, role: number): Policy => ({
  ...p,
  roles: [...p.roles.filter(r => cmp(r.identity, identity) !== 0), ...(role > ROLE.member ? [{ identity, role }] : [])],
})

const unhex = (s: string): Uint8Array => {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw Error('GROUP_V2_MLS_ENCODING')
  const out = new Uint8Array(s.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16)
  return out
}

const outgoing = (j: { commit: string; welcome: string | null; groupInfo: string | null; epoch: number }): Outgoing => ({
  commit: unhex(j.commit),
  welcome: j.welcome === null ? null : unhex(j.welcome),
  groupInfo: unhex(j.groupInfo ?? ''),
  epoch: j.epoch,
})

const call = <T>(f: () => T): T => {
  try {
    return f()
  } catch (e) {
    throw Error(`GROUP_V2_MLS: ${typeof e === 'string' ? e : String(e)}`)
  }
}

export class GroupsMlsClient {
  private constructor(private readonly raw: RawClient) {}

  static create(w: WasmBinding, identity: Uint8Array, suite = SUITE_CLASSICAL): GroupsMlsClient {
    return new GroupsMlsClient(call(() => new w.MlsClient(identity, suite)))
  }
  static restore(w: WasmBinding, state: Uint8Array): GroupsMlsClient {
    return new GroupsMlsClient(call(() => w.MlsClient.importState(state)))
  }

  exportState(): Uint8Array { return this.raw.exportState() }
  keyPackage(): Uint8Array { return call(() => this.raw.keyPackage()) }
  createGroup(gid: Uint8Array, mode = MODE_OPEN): void { call(() => this.raw.createGroup(gid, mode)) }
  /** E03: a new password group (`passwordKey` = `groupPassword.publicKey(K)`). */
  createGroupPassword(gid: Uint8Array, passwordKey: Uint8Array): void { call(() => this.raw.createGroupPassword(gid, passwordKey)) }
  policy(gid: Uint8Array): Policy { return decodePolicy(call(() => this.raw.policy(gid))) }
  setPolicy(gid: Uint8Array, p: Policy): Outgoing { return outgoing(JSON.parse(call(() => this.raw.setPolicy(gid, encodePolicy(p))))) }
  /** Leave request (a proposal). Post it as a group message; any member's next commit applies it. */
  leave(gid: Uint8Array): Uint8Array { return call(() => this.raw.leave(gid)) }
  add(gid: Uint8Array, keyPackages: Uint8Array[]): Outgoing {
    const size = keyPackages.reduce((n, k) => n + 4 + k.length, 0)
    const packed = new Uint8Array(size)
    const view = new DataView(packed.buffer)
    let at = 0
    for (const k of keyPackages) { view.setUint32(at, k.length); packed.set(k, at + 4); at += 4 + k.length }
    return outgoing(JSON.parse(call(() => this.raw.add(gid, packed))))
  }
  remove(gid: Uint8Array, leaves: number[]): Outgoing {
    return outgoing(JSON.parse(call(() => this.raw.remove(gid, Uint32Array.from(leaves)))))
  }
  update(gid: Uint8Array): Outgoing { return outgoing(JSON.parse(call(() => this.raw.update(gid)))) }
  confirm(gid: Uint8Array): number { return Number(call(() => this.raw.confirm(gid))) }
  discard(gid: Uint8Array): void { call(() => this.raw.discard(gid)) }
  /** A staged commit is waiting for the service's answer. */
  hasPending(gid: Uint8Array): boolean { return call(() => this.raw.hasPending(gid)) }
  joinWelcome(welcome: Uint8Array): Uint8Array { return call(() => this.raw.joinWelcome(welcome)) }
  joinExternal(groupInfo: Uint8Array): { group: Uint8Array; out: Outgoing } {
    const j = JSON.parse(call(() => this.raw.joinExternal(groupInfo)))
    return { group: unhex(j.group), out: outgoing(j.out) }
  }
  /** E03: self-join a password group with the group password key K (see `passwordKey`). */
  joinExternalPassword(groupInfo: Uint8Array, k: Uint8Array): { group: Uint8Array; out: Outgoing } {
    const j = JSON.parse(call(() => this.raw.joinExternalPassword(groupInfo, k)))
    return { group: unhex(j.group), out: outgoing(j.out) }
  }
  /** Recovery when `receive` throws an error whose message starts with "stuck:": replaces this
   * member's own leaf from the latest group info (same identity, key and role). Submit `out` like
   * an external join. */
  rejoin(groupInfo: Uint8Array): { group: Uint8Array; out: Outgoing } {
    const j = JSON.parse(call(() => this.raw.rejoin(groupInfo)))
    return { group: unhex(j.group), out: outgoing(j.out) }
  }
  receive(gid: Uint8Array, bytes: Uint8Array): Received {
    const j = JSON.parse(call(() => this.raw.receive(gid, bytes)))
    if (j.kind === 'message') return { kind: 'message', senderLeaf: j.senderLeaf, senderIdentity: unhex(j.senderIdentity), plaintext: unhex(j.plaintext) }
    return j
  }
  send(gid: Uint8Array, plaintext: Uint8Array): Uint8Array { return call(() => this.raw.send(gid, plaintext)) }
  groupInfo(gid: Uint8Array): Uint8Array { return call(() => this.raw.groupInfo(gid)) }
  epoch(gid: Uint8Array): number { return Number(call(() => this.raw.epoch(gid))) }
  ownLeaf(gid: Uint8Array): number { return call(() => this.raw.ownLeaf(gid)) }
  members(gid: Uint8Array): { leaf: number; identity: Uint8Array }[] {
    return JSON.parse(call(() => this.raw.members(gid))).map((m: { leaf: number; identity: string }) => ({ leaf: m.leaf, identity: unhex(m.identity) }))
  }
  /** Joined from a Welcome and not committed since: send `update` soon (spread out). */
  needsUpdate(gid: Uint8Array): boolean { return this.raw.needsUpdate(gid) }
  /** Leaves of members whose leave requests wait for a commit. */
  pendingLeaves(gid: Uint8Array): number[] { return [...call(() => this.raw.pendingLeaves(gid))] }
  /** E01-b2: the group access key every member derives for the current epoch (Ed25519, 32 bytes). */
  accessPublic(gid: Uint8Array): Uint8Array { return call(() => this.raw.accessPublic(gid)) }
  /** Signs a request description with the current epoch's access key (64 bytes). */
  accessSign(gid: Uint8Array, message: Uint8Array): Uint8Array { return call(() => this.raw.accessSign(gid, message)) }
  /** This member's registration of the current access key, signed with its MLS key. */
  accessRegistration(gid: Uint8Array): { epoch: number; key: Uint8Array; signature: Uint8Array } {
    const b = call(() => this.raw.accessRegistration(gid))
    const epoch = Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0))
    return { epoch, key: b.slice(8, 40), signature: b.slice(40) }
  }
  forget(gid: Uint8Array): void { call(() => this.raw.forget(gid)) }
  dispose(): void { this.raw.free() }
}

export const messageHeader = (w: WasmBinding, bytes: Uint8Array): { group: Uint8Array; epoch: number } => {
  const j = JSON.parse(call(() => w.messageHeader(bytes)))
  return { group: unhex(j.group), epoch: j.epoch }
}

/** E03 password groups. K = Argon2id(password, salt from the normalised joining name): slow by
 * design (64 MiB, about a second); call it once per attempt, off the main input path. */
/** Stage 4: the policy in a signed group info (verified), e.g. the retention before joining. */
export const groupInfoPolicy = (w: WasmBinding, info: Uint8Array): Policy => decodePolicy(call(() => w.groupInfoPolicy(info)))

export const groupPassword = {
  key: (w: WasmBinding, password: string, normalisedName: string): Uint8Array =>
    call(() => w.passwordKey(new TextEncoder().encode(password), new TextEncoder().encode(normalisedName))),
  publicKey: (w: WasmBinding, k: Uint8Array): Uint8Array => call(() => w.passwordPublic(k)),
  sign: (w: WasmBinding, k: Uint8Array, message: Uint8Array): Uint8Array => call(() => w.passwordSign(k, message)),
  previewKey: (w: WasmBinding, k: Uint8Array): Uint8Array => call(() => w.passwordPreviewKey(k)),
}
