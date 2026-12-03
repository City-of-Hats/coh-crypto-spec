// Groups v2 (MLS) local state: one encrypted record per account in its own IndexedDB database,
// so the main coh_e2ee_store schema is untouched. The record is the MLS client state (keys and
// group secrets) plus decrypted message history, encrypted with the existing at-rest key and
// bound (AAD) to this store, record and account. Nothing is stored in plaintext.
import { decryptPayloadRequiredV2, encryptPayloadRequiredV2, type AtRestAadContext } from './e2eeAtRestCrypto'

const DB = 'coh_groups_v2_mls'
const STORE = 'state'
const SCHEMA = 1

export interface GroupsV2StateStore {
  load(): Promise<string | null>
  save(value: string): Promise<void>
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1)
    r.onupgradeneeded = () => { if (!r.result.objectStoreNames.contains(STORE)) r.result.createObjectStore(STORE) }
    r.onsuccess = () => resolve(r.result)
    r.onerror = () => reject(r.error ?? new Error('groups_v2_store_open'))
    r.onblocked = () => reject(new Error('groups_v2_store_blocked'))
  })
}

function run<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return open().then(db => new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, mode)
    const req = f(tx.objectStore(STORE))
    tx.oncomplete = () => { db.close(); resolve(req.result) }
    tx.onerror = tx.onabort = () => { db.close(); reject(tx.error ?? new Error('groups_v2_store_write')) }
  }))
}

/** `accountKey`: a stable, non-secret per-account value (the hashed session subject). `record`
 * 'credential' (E01-c1) is the eligibility credential and 'wake' (E01-e) the relay token, each kept
 * as its own encrypted record. */
export function openGroupsV2Store(accountKey: string, record: 'state' | 'credential' | 'wake' | 'permits' = 'state'): GroupsV2StateStore {
  if (!/^[0-9a-f]{64}$/.test(accountKey)) throw new Error('groups_v2_store_account')
  const recordKey = record === 'state' ? accountKey : `${accountKey}:${record}`
  const ctx: AtRestAadContext = { store: DB, recordKey, ownerHat: 'GROUPS-V2', scope: record === 'state' ? 'groups-v2-mls' : `groups-v2-${record}`, schema: SCHEMA }
  return {
    async load() {
      const stored = await run<unknown>('readonly', s => s.get(recordKey))
      if (stored === undefined) return null
      if (typeof stored !== 'string') throw new Error('groups_v2_store_record')
      return decryptPayloadRequiredV2(stored, ctx)
    },
    async save(value: string) {
      const sealed = await encryptPayloadRequiredV2(value, ctx)
      await run('readwrite', s => s.put(sealed, recordKey))
    },
  }
}

/** sha256(subject) hex from the current session token (claims are read, not trusted for access;
 * the server decides access). Separates local state per account on a shared browser. */
export async function groupsV2AccountKey(token: string): Promise<string> {
  const part = token.split('.')[1]
  if (!part) throw new Error('groups_v2_store_account')
  const claims = JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/')))
  const sub = typeof claims?.sub === 'string' ? claims.sub : ''
  if (!sub) throw new Error('groups_v2_store_account')
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('coh-groups-v2/' + sub))
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
}
