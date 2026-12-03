// Groups v2 E01-c1: the device's eligibility credential (anonymous; design E01-PRIVATE-MEMBERSHIP).
//
// The account service issues it to a signed-in account: the first time with a fresh hidden secret
// `k` that the service never learns, then renewed (same `k`) shortly before each 2-minute expiry.
// Group requests will present it instead of the account sign-in (E01-c2), so the group service
// learns "an eligible account" and, for joins, a per-group pseudonym, never which account.
//
// The issuer public key is pinned in the app. The service's key must equal the pin: a service
// that gave each account its own key could recognise presentations, so a mismatch stops here.
// The state (public key + credential, including `k`) is kept only in the encrypted store.
import type { GroupsV2StateStore } from './groupsV2Store'
import type { CredentialWasm, RawCredentialClient } from '../vendor/groups-credential/groupsCredential'

/** Renew when this many minutes or fewer remain. Credentials last 2 minutes (E04: service access
 * stops within 5 minutes of account revocation), so an active app renews about once a minute. */
export const RENEW_BEFORE_MIN = 1

export interface CredentialTransport {
  credentialPublicKey(): Promise<{ public_key: string }>
  credentialIssue(request: string): Promise<{ reply: string }>
  credentialRenew(request: string): Promise<{ reply: string }>
}

const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], h => parseInt(h, 16))
const minuteNow = () => Math.floor(Date.now() / 60_000)

export class CredentialError extends Error {
  constructor(readonly code: string) { super(code) }
}

/** Loads the WebAssembly credential client (about 250 KB) on first use. */
export async function loadGroupsCredentialWasm(): Promise<CredentialWasm> {
  const m = await import('../vendor/groups-credential/coh_groups_credential.js')
  await m.default()
  return m as unknown as CredentialWasm
}

export class GroupsV2Credential {
  private queue: Promise<unknown> = Promise.resolve()

  private constructor(
    private readonly t: CredentialTransport,
    private readonly store: GroupsV2StateStore,
    private client: RawCredentialClient,
    private readonly now: () => number,
  ) {}

  /** `pinnedPublicKey` (hex) is the issuer key built into the app. */
  static async open(deps: { wasm: CredentialWasm; transport: CredentialTransport; store: GroupsV2StateStore
    pinnedPublicKey: string; now?: () => number }): Promise<GroupsV2Credential> {
    const pin = deps.pinnedPublicKey.toLowerCase()
    if (!/^(?:[0-9a-f]{2})+$/.test(pin)) throw new CredentialError('groups_v2_credential_pin')
    const served = (await deps.transport.credentialPublicKey()).public_key
    if (typeof served !== 'string' || served.toLowerCase() !== pin) throw new CredentialError('groups_v2_credential_key_mismatch')
    const saved = await deps.store.load()
    let client: RawCredentialClient
    if (saved) {
      client = deps.wasm.CredentialClient.importState(unhex(JSON.parse(saved).state))
      // A different pinned key means a new issuer; the old credential cannot be used with it, and
      // its hidden `k` must not be silently replaced (bans follow `k`): stop and report.
      if (hex(client.publicKey()) !== pin) throw new CredentialError('groups_v2_credential_key_changed')
    } else {
      client = new deps.wasm.CredentialClient(unhex(pin))
    }
    return new GroupsV2Credential(deps.transport, deps.store, client, deps.now ?? minuteNow)
  }

  private run<T>(f: () => Promise<T>): Promise<T> {
    const next = this.queue.then(f, f)
    this.queue = next.catch(() => undefined)
    return next
  }

  private async save() {
    await this.store.save(JSON.stringify({ v: 1, state: hex(this.client.exportState()) }))
  }

  /** Minute the held credential expires (-1 if none). */
  expiresMinute(): number { return this.client.expiresMinute() }

  /** Obtains the first credential or renews the current one when it is close to expiry. */
  ensure(): Promise<void> {
    return this.run(async () => {
      if (!this.client.hasCredential()) {
        const req = this.client.requestFirst()
        const { reply } = await this.t.credentialIssue(hex(req))
        this.client.finishFirst(unhex(reply))
        await this.save()
      } else if (this.client.expiresMinute() - this.now() <= RENEW_BEFORE_MIN) {
        const req = this.client.requestRenew()
        const { reply } = await this.t.credentialRenew(hex(req))
        this.client.finishRenew(unhex(reply))
        await this.save()
      }
    })
  }

  /** A presentation for one request, after making sure the credential is fresh. */
  async present(context: Uint8Array): Promise<Uint8Array> {
    await this.ensure()
    return this.client.present(context, this.now())
  }

  /** As `present`, with this account's pseudonym in `groupId` (for joins and bans). */
  async presentWithNym(context: Uint8Array, groupId: Uint8Array): Promise<Uint8Array> {
    await this.ensure()
    return this.client.presentWithNym(context, groupId, this.now())
  }

  nym(groupId: Uint8Array): Uint8Array { return this.client.nym(groupId) }
}
