// Writes real MLS wire bytes for the Python delivery-service tests (tests/fixtures/ds-fixture.json).
import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { GroupsMlsClient, type WasmBinding } from '../ts/groupsMls'

const w: WasmBinding = createRequire(import.meta.url)('../pkg/node/coh_groups_mls.js')
const enc = (s: string) => new TextEncoder().encode(s)
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')
// E01-b: MLS identities are random per-membership member ids (32 hex characters), never Hat codes.
const ID = { alice: 'aa'.repeat(16), bob: 'bb'.repeat(16), dave: 'dd'.repeat(16), mallory: 'ee'.repeat(16), carol: 'cc'.repeat(16), erin: 'ef'.repeat(16) }
const gid = enc('ds-fixture-group')
const sha = (b: Uint8Array) => new Uint8Array(createHash('sha256').update(b).digest())
// E01-b2 request descriptions, as the service frames them: label || (u32 BE length || part)*.
const framed = (label: string, parts: Uint8Array[]) => {
  const out: number[] = [...enc(label)]
  for (const p of parts) out.push(p.length >>> 24, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p)
  return Uint8Array.from(out)
}
const op = (name: string, ...parts: Uint8Array[]) => framed('coh-gv2-op/' + name, parts)
// Per epoch: one member's registration of the access key, and request signatures by key `op` hex.
const access: Record<number, { member: string; key: string; signature: string; sigs: Record<string, string> }> = {}
const register = (c: GroupsMlsClient, member: string) => {
  const r = c.accessRegistration(gid)
  access[r.epoch] = { member, key: hex(r.key), signature: hex(r.signature), sigs: {} }
  return r.epoch
}
const sign = (c: GroupsMlsClient, epoch: number, o: Uint8Array) => { access[epoch]!.sigs[hex(o)] = hex(c.accessSign(gid, o)) }
const a = GroupsMlsClient.create(w, enc(ID.alice))
const b = GroupsMlsClient.create(w, enc(ID.bob))
const d = GroupsMlsClient.create(w, enc(ID.dave))
a.createGroup(gid)
const info0 = a.groupInfo(gid)
register(a, ID.alice)
sign(a, 0, op('log', enc('-1')))
const bobKeyPackage = b.keyPackage() // the key package bob publishes and alice claims
const add = a.add(gid, [bobKeyPackage])
sign(a, 0, op('commit', sha(add.commit)))
a.confirm(gid)
b.joinWelcome(add.welcome!)
const info1 = a.groupInfo(gid)
const msg1 = a.send(gid, enc('hello at epoch 1'))
b.receive(gid, msg1)
register(b, ID.bob)
sign(b, 1, op('log', enc('-1')))
sign(b, 1, op('message', sha(msg1)))
const big = new Uint8Array(msg1.length + 70 * 1024); big.set(msg1)
sign(b, 1, op('message', sha(big)))
const ext = d.joinExternal(info1)
a.receive(gid, ext.out.commit)
b.receive(gid, ext.out.commit)
const info2 = d.groupInfo(gid)
register(d, ID.dave)
sign(d, 2, op('log', enc('-1')))
const upA = a.update(gid)
sign(a, 2, op('commit', sha(upA.commit)))
const tampered = upA.commit.slice(); const mid = Math.floor(tampered.length / 2); tampered[mid] = tampered[mid]! ^ 1
sign(a, 2, op('commit', sha(tampered)))
const upB = b.update(gid) // same epoch: must lose
sign(b, 2, op('commit', sha(upB.commit)))
a.confirm(gid)
b.discard(gid)
b.receive(gid, upA.commit)
d.receive(gid, upA.commit)
const info3 = a.groupInfo(gid)
const msg3 = d.send(gid, enc('hello at epoch 3'))
register(a, ID.alice)
sign(d, 3, op('message', sha(msg3)))
// Bob asks to leave at epoch 3 (a signed leave request); dave's next commit applies it.
const leave = b.leave(gid)
sign(b, 3, op('message', sha(leave)))
a.receive(gid, leave)
d.receive(gid, leave)
const upD = d.update(gid)
sign(d, 3, op('commit', sha(upD.commit)))
d.confirm(gid)
a.receive(gid, upD.commit)
const info4 = d.groupInfo(gid)
// E01-c3: the owner (alice) removes dave (a removal by the committer: bannable); dave's account
// then tries to come back by self-join with a fresh member id (refused while banned); alice's
// next commit lifts the ban; a later self-join is accepted.
register(a, ID.alice)
const daveLeaf = a.members(gid).find(m => new TextDecoder().decode(m.identity) === ID.dave)!.leaf
const rmD = a.remove(gid, [daveLeaf])
sign(a, 4, op('commit', sha(rmD.commit)))
a.confirm(gid)
const info5 = a.groupInfo(gid)
register(a, ID.alice)
const d2 = GroupsMlsClient.create(w, enc('d2'.repeat(16)))
const ext2 = d2.joinExternal(info5)
const upA5 = a.update(gid)
sign(a, 5, op('commit', sha(upA5.commit)))
sign(a, 5, op('bans'))
a.confirm(gid)
const info6 = a.groupInfo(gid)
register(a, ID.alice)
sign(a, 6, op('bans'))
const d3 = GroupsMlsClient.create(w, enc('d3'.repeat(16)))
const ext3 = d3.joinExternal(info6)
const other = GroupsMlsClient.create(w, enc(ID.mallory))
other.createGroup(enc('other-group'))
const foreign = other.send(enc('other-group'), enc('x'))
// A closed group (owner carol): its public info must not be served to non-members.
const carol = GroupsMlsClient.create(w, enc(ID.carol))
carol.createGroup(enc('ds-closed-group'), 2)
const closedInfo = carol.groupInfo(enc('ds-closed-group'))
const hatOwner = GroupsMlsClient.create(w, enc('HAT-ALICE'))
hatOwner.createGroup(enc('ds-hat-group'))
const hatGroupInfo = hatOwner.groupInfo(enc('ds-hat-group'))
const fixture = {
  ids: ID,
  access,
  group: hex(gid),
  keyPackage: hex(GroupsMlsClient.create(w, enc(ID.erin)).keyPackage()),
  bobKeyPackage: hex(bobKeyPackage),
  // Identities that are Hat codes (the pre-E01-b format): the service must refuse them.
  hatKeyPackage: hex(GroupsMlsClient.create(w, enc('HAT-ERIN')).keyPackage()),
  hatGroup: hex(enc('ds-hat-group')),
  hatInfo: hex(hatGroupInfo),
  steps: [
    { op: 'create', info: hex(info0), epoch: 0 },
    { op: 'commit', wire: hex(add.commit), info: hex(info1), welcome: hex(add.welcome!), expect: 'ok', epoch: 0 },
    { op: 'message', wire: hex(msg1), expect: 'ok', epoch: 1 },
    { op: 'commit', wire: hex(ext.out.commit), info: hex(info2), expect: 'ok', epoch: 1, external: true },
    { op: 'message', wire: hex(msg1), expect: 'stale', epoch: 1 },
    { op: 'commit', wire: hex(upA.commit), info: hex(info3), expect: 'ok', epoch: 2 },
    { op: 'commit', wire: hex(upB.commit), info: hex(upB.groupInfo), expect: 'stale', epoch: 2 },
    { op: 'message', wire: hex(msg3), expect: 'ok', epoch: 3 },
    { op: 'message', wire: hex(foreign), expect: 'wrong_group', epoch: 0 },
    { op: 'commit', wire: hex(msg3), info: hex(info3), expect: 'not_commit', epoch: 3 },
    { op: 'message', wire: hex(upA.commit), expect: 'not_application', epoch: 2 },
    { op: 'message', wire: hex(leave), expect: 'ok', epoch: 3 },
    { op: 'commit', wire: hex(upD.commit), info: hex(info4), expect: 'ok', epoch: 3 },
  ],
  // E01-c3 ban scenes (after the 13 steps): removal of dave by alice at epoch 4, a self-join at 5
  // (refused while banned), alice's update at 5 (carries the unban), a self-join at 6.
  ban: {
    remove: { wire: hex(rmD.commit), info: hex(info5), epoch: 4 },
    rejoinBanned: { wire: hex(ext2.out.commit), info: hex(ext2.out.groupInfo), epoch: 5, member: 'd2'.repeat(16) },
    unbanCommit: { wire: hex(upA5.commit), info: hex(info6), epoch: 5 },
    rejoinAfter: { wire: hex(ext3.out.commit), info: hex(ext3.out.groupInfo), epoch: 6, member: 'd3'.repeat(16) },
  },
  // Group info for epoch 3 from the losing commit: valid and signed, but not the state upA creates.
  mismatchInfo: hex(upB.groupInfo),
  closedGroup: hex(enc('ds-closed-group')),
  closedInfo: hex(closedInfo),
}
writeFileSync(new URL('./fixtures/ds-fixture.json', import.meta.url), JSON.stringify(fixture, null, 1) + '\n')
console.log('fixture written', fixture.steps.length, 'steps')
