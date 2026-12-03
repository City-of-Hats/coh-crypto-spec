// Groups v2 E01-f: ownership permits (design E01-PRIVATE-MEMBERSHIP §3.5, P06).
//
// Creating a group spends one permit. The account service issues permits blindly against the
// account's allowance (free: one owned group), so it never learns which group a permit created;
// the group service sees a permit's serial once, when it is spent, and cannot link it to the
// account. When an owner hands a group over (and the new owner claims it with its own permit) or
// closes it, the owner's device trades the group's return secret for a fresh permit.
//
// The permit public key is pinned in the app like the credential key: a service that gave each
// account its own key could link spends to accounts. Unspent permits live only in the encrypted
// store. A spend is kept until the service has accepted it, so a lost reply does not lose it.
import type { GroupsV2StateStore } from './groupsV2Store'
import type { CredentialWasm, RawPermitWallet } from '../vendor/groups-credential/groupsCredential'

const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))
const enc = (s: string) => new TextEncoder().encode(s)

export interface PermitTransport {
  permitPublicKey(): Promise<{ public_key: string }>
  permitIssue(request: string): Promise<{ reply: string; remaining: number }>
  permitReturn(secret: string, request: string): Promise<{ reply: string }>
}

export class PermitError extends Error {
  constructor(readonly code: string) { super(code) }
}

/** framed(label, parts) = label || (u32 BE length || part)*, as the service. */
export function framed(label: string, parts: Uint8Array[]): Uint8Array {
  const out: number[] = [...enc(label)]
  for (const p of parts) out.push(p.length >>> 24, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p)
  return Uint8Array.from(out)
}

/** What a permit spend is bound to: the operation, the group and the new return commitment. */
export const permitContext = (op: 'create' | 'claim', group: Uint8Array, returnHash: Uint8Array) =>
  framed('coh-gv2-permit/v1', [enc(op), group, returnHash])

/** A fresh return secret and its commitment (the group keeps only the commitment). */
export async function newReturn(): Promise<{ secret: string; hash: string }> {
  const secret = crypto.getRandomValues(new Uint8Array(32))
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', Uint8Array.from([...enc('coh-gv2/permit-return/v1'), ...secret]) as BufferSource))
  return { secret: hex(secret), hash: hex(h) }
}

export class GroupsV2Permits {
  private queue: Promise<unknown> = Promise.resolve()
  /** The blinded request in flight (its blinding state lives in the wallet's memory): a lost reply
   * is retried with the same request, which the service answers again. Not kept across restarts. */
  private pending: { purpose: string; req: string } | null = null

  private constructor(private readonly t: PermitTransport, private readonly store: GroupsV2StateStore, private wallet: RawPermitWallet) {}

  static async open(deps: { wasm: CredentialWasm; transport: PermitTransport; store: GroupsV2StateStore; pinnedPublicKey: string }): Promise<GroupsV2Permits> {
    const pin = deps.pinnedPublicKey.toLowerCase()
    if (!/^(?:[0-9a-f]{2})+$/.test(pin)) throw new PermitError('groups_v2_permit_pin')
    const served = (await deps.transport.permitPublicKey()).public_key
    if (typeof served !== 'string' || served.toLowerCase() !== pin) throw new PermitError('groups_v2_permit_key_mismatch')
    const saved = await deps.store.load()
    let wallet: RawPermitWallet
    if (saved) {
      wallet = deps.wasm.PermitWalletClient.importState(unhex(JSON.parse(saved).state))
      if (hex(wallet.publicKey()) !== pin) throw new PermitError('groups_v2_permit_key_changed')
    } else {
      wallet = new deps.wasm.PermitWalletClient(unhex(pin))
    }
    return new GroupsV2Permits(deps.transport, deps.store, wallet)
  }

  private run<T>(f: () => Promise<T>): Promise<T> {
    const next = this.queue.then(f, f)
    this.queue = next.catch(() => undefined)
    return next
  }

  private async save() {
    await this.store.save(JSON.stringify({ v: 1, state: hex(this.wallet.exportState()) }))
  }

  count(): number { return this.wallet.count() }

  private requestFor(purpose: string): string {
    if (this.pending?.purpose !== purpose) this.pending = { purpose, req: hex(this.wallet.request()) }
    return this.pending.req
  }

  private finish(reply: string) {
    this.wallet.finish(unhex(reply))
    this.pending = null
  }

  /** Makes sure one permit is held (asks the account service for one against the allowance). */
  ensure(): Promise<void> {
    return this.run(async () => {
      if (this.wallet.count() > 0) return
      const { reply } = await this.t.permitIssue(this.requestFor('issue'))
      this.finish(reply)
      await this.save()
    })
  }

  /** A spend of the held permit for `context` (the permit stays until `spent`). */
  spend(context: Uint8Array): string {
    if (this.wallet.count() === 0) throw new PermitError('groups_v2_ownership_permit_required')
    return hex(this.wallet.spendFirst(context))
  }

  /** The service accepted the spend: forget that permit. */
  spent(): Promise<void> {
    return this.run(async () => { this.wallet.discardFirst(); await this.save() })
  }

  /** Trades a return secret for a fresh permit. True when one was received; false when the return
   * is not available yet (the new owner has not claimed the group). */
  returnPermit(secret: string): Promise<boolean> {
    return this.run(async () => {
      let reply: string
      try { reply = (await this.t.permitReturn(secret, this.requestFor('return:' + secret))).reply } catch (e) {
        if ((e as { code?: string }).code === 'groups_v2_return_not_available') return false
        throw e
      }
      this.finish(reply)
      await this.save()
      return true
    })
  }
}
