// End-to-end through the actual WebAssembly build (Node, V8). Run from hats-pwa:
//   npx tsx ../packages/groups-mls/tests/wasm-e2e.ts
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { GroupsMlsClient, messageHeader, type WasmBinding } from '../ts/groupsMls'

const w: WasmBinding = createRequire(import.meta.url)('../pkg/node/coh_groups_mls.js')
const enc = (s: string) => new TextEncoder().encode(s)
const dec = (b: Uint8Array) => new TextDecoder().decode(b)
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')

class Ds {
  epoch = 0
  log: Uint8Array[] = []
  info: Uint8Array = new Uint8Array()
  constructor(readonly gid: Uint8Array) {}
  commit(b: Uint8Array): number {
    const h = messageHeader(w, b)
    assert.equal(hex(h.group), hex(this.gid))
    if (h.epoch !== this.epoch) throw Error('STALE_EPOCH')
    this.epoch++
    return this.log.push(b) - 1
  }
  message(b: Uint8Array): number {
    const h = messageHeader(w, b)
    if (h.epoch !== this.epoch) throw Error('STALE_EPOCH')
    return this.log.push(b) - 1
  }
}

class Member {
  c: GroupsMlsClient
  cursor = 0
  own = new Set<number>()
  constructor(readonly name: string, readonly ds: Ds) { this.c = GroupsMlsClient.create(w, enc(name)) }
  get gid() { return this.ds.gid }
  sync(): { texts: string[]; removed: boolean } {
    const texts: string[] = []
    let removed = false
    while (this.cursor < this.ds.log.length) {
      const i = this.cursor++
      if (this.own.has(i) || removed) continue
      const r = this.c.receive(this.gid, this.ds.log[i]!)
      if (r.kind === 'message') texts.push(`${dec(r.senderIdentity)}: ${dec(r.plaintext)}`)
      if (r.kind === 'commit') removed ||= r.removedSelf
    }
    return { texts, removed }
  }
  say(t: string) { this.own.add(this.ds.message(this.c.send(this.gid, enc(t)))) }
  submit(commit: Uint8Array): boolean {
    try {
      this.own.add(this.ds.commit(commit))
    } catch (e) {
      if ((e as Error).message !== 'STALE_EPOCH') throw e
      this.c.discard(this.gid)
      return false
    }
    this.c.confirm(this.gid)
    this.ds.info = this.c.groupInfo(this.gid)
    return true
  }
}

const results: string[] = []
const test = (name: string, f: () => void) => { f(); results.push(`PASS ${name}`) }

const gid = enc('wasm-group-1')
const ds = new Ds(gid)
const alice = new Member('alice', ds)
alice.c.createGroup(gid)
ds.info = alice.c.groupInfo(gid)
const bob = new Member('bob', ds)
const carol = new Member('carol', ds)

test('admin adds two members by key package; both join from the Welcome', () => {
  const out = alice.c.add(gid, [bob.c.keyPackage(), carol.c.keyPackage()])
  assert.ok(alice.submit(out.commit))
  for (const m of [bob, carol]) {
    assert.equal(hex(m.c.joinWelcome(out.welcome!)), hex(gid))
    m.cursor = ds.log.length
  }
  assert.equal(alice.c.members(gid).length, 3)
})

test('messages decrypt for every other member with the sender identity', () => {
  alice.say('hello')
  bob.say('hi')
  assert.deepEqual(carol.sync().texts, ['alice: hello', 'bob: hi'])
  assert.deepEqual(bob.sync().texts, ['alice: hello'])
  assert.deepEqual(alice.sync().texts, ['bob: hi'])
})

const dave = new Member('dave', ds)
test('self-service join from group info; earlier messages stay unreadable', () => {
  const j = dave.c.joinExternal(ds.info)
  assert.equal(hex(j.group), hex(gid))
  dave.cursor = ds.log.length
  dave.own.add(ds.commit(j.out.commit))
  ds.info = dave.c.groupInfo(gid)
  for (const m of [alice, bob, carol]) m.sync()
  carol.say('welcome dave')
  assert.deepEqual(dave.sync().texts, ['carol: welcome dave'])
})

test('one commit per epoch: the loser discards, catches up and retries', () => {
  const a = alice.c.update(gid)
  const b = bob.c.update(gid)
  assert.ok(alice.submit(a.commit))
  assert.equal(bob.submit(b.commit), false)
  bob.sync()
  assert.ok(bob.submit(bob.c.update(gid).commit))
  for (const m of [alice, carol, dave]) m.sync()
  const e = alice.c.epoch(gid)
  for (const m of [bob, carol, dave]) assert.equal(m.c.epoch(gid), e)
})

test('removed member is told and cannot read the next message', () => {
  const out = alice.c.remove(gid, [carol.c.ownLeaf(gid)])
  assert.ok(alice.submit(out.commit))
  assert.equal(carol.sync().removed, true)
  for (const m of [bob, dave]) m.sync()
  alice.say('carol is gone')
  assert.throws(() => carol.c.receive(gid, ds.log[ds.log.length - 1]!))
  assert.deepEqual(dave.sync().texts, ['alice: carol is gone'])
})

test('state export/import keeps the conversation working', () => {
  const state = bob.c.exportState()
  bob.c.dispose()
  bob.c = GroupsMlsClient.restore(w, state)
  assert.deepEqual(bob.sync().texts, ['alice: carol is gone'])
  bob.say('restored')
  assert.deepEqual(alice.sync().texts, ['bob: restored'])
  assert.throws(() => GroupsMlsClient.restore(w, state.slice(0, -1)))
})

console.log(results.join('\n'))
console.log(`${results.length} PASS`)
