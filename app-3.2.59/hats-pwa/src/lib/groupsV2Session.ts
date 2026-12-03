/**
 * The opened Groups engine, kept while the app is unlocked (22 Nov 2026).
 *
 * Owner, 22 Nov 2026: the Groups tab took 1 to 2 seconds to open, every time. The Groups page built its engine from
 * nothing on every visit and showed an empty page meanwhile: on the way it asked the server for the credential key
 * and then for the permit key, one request after the other, and read four records from the device. Leaving the tab
 * threw all of it away.
 *
 * Now the opened engine is kept for the signed-in account and the selected Hat, so that coming back to the tab is
 * immediate. It is let go when the app locks, on sign-out and when the account or the Hat changes (App.tsx), so the
 * group keys are in memory exactly as long as the keys of the 1:1 chats are. The key checks against the keys built
 * into the app are unchanged; they run when the engine is opened, which is now once per unlock, not once per visit.
 *
 * This module holds no Groups code (the Groups page is loaded on demand); the app shell can import it.
 */
export type SessionKeeper<T> = Readonly<{
  /** What is open for `key` right now, without waiting; null while it is opening or when nothing is kept. */
  current(key: string): T | null
  /**
   * Opens once for `key`: a second call while it is open or opening gets the same result. With `keep`, a result
   * for which it returns false is handed to the caller and not kept (the next call opens again).
   */
  open(key: string, opener: () => Promise<T>, keep?: (value: T) => boolean): Promise<T>
  /** Lets go of what is kept. An opening that is already running finishes and its result is not kept; one that
   * has not started yet does not start (its callers get SESSION_LET_GO). */
  drop(): void
}>

/** The failure of an opening that was let go before it started. Nothing went wrong: open again if still wanted. */
export const SESSION_LET_GO = 'groups_v2_session_let_go'
export const isSessionLetGo = (error: unknown): boolean => error instanceof Error && error.message === SESSION_LET_GO

/** How long a new opening waits for the one before it. Longer than that (a request that hangs) and it starts anyway. */
export const OPENING_QUEUE_WAIT_MS = 4000

export function createSessionKeeper<T>(waitMs = OPENING_QUEUE_WAIT_MS,
  setTimer: (run: () => void, ms: number) => unknown = (run, ms) => setTimeout(run, ms)): SessionKeeper<T> {
  type Entry = { key: string; value: T | null; promise: Promise<T> }
  let kept: Entry | null = null
  // One opening at a time: a new one starts only after the one before it has ended (two openings of the same
  // account at once would each read and write the same records on the device), or after `waitMs` if that one
  // hangs, so that a stuck request does not hold the next visit back for its whole timeout.
  let tail: Promise<unknown> = Promise.resolve()
  return Object.freeze({
    current(key: string): T | null { return kept && kept.key === key ? kept.value : null },
    open(key: string, opener: () => Promise<T>, keep?: (value: T) => boolean): Promise<T> {
      if (kept && kept.key === key) return kept.promise
      const entry: Entry = { key, value: null, promise: null as unknown as Promise<T> }
      const before = Promise.race([tail, new Promise<void>(resolve => { setTimer(resolve, waitMs) })])
      entry.promise = before.then(() => {
        // Let go while it waited (the app locked, another account or Hat): it must not start now, under a lock
        // screen or with another account's sign-in.
        if (kept !== entry) throw new Error(SESSION_LET_GO)
        return opener()
      }).then(value => {
        if (kept === entry) { if (!keep || keep(value)) entry.value = value; else kept = null }
        return value
      }, error => {
        // A failed opening is not kept: the next visit tries again.
        if (kept === entry) kept = null
        throw error
      })
      tail = entry.promise.then(() => undefined, () => undefined)
      kept = entry
      return entry.promise
    },
    drop(): void { kept = null },
  })
}

/**
 * The checks an opening needs from the server. The credential and the ownership permits each compare a key with
 * the one built into the app and change nothing: they are asked at the same time (before: one after the other).
 * Notices (`wake`) can register a token for the Hat on the server, so they are asked only once the credential is
 * in order, as before. Without a credential nothing can be opened, so its failure is the failure of the opening.
 * Notices and permits are optional: a failure of theirs gives null, as before, and `complete` is then false (the
 * caller does not keep such an opening, so that the next visit asks again).
 */
export async function openTogether<C, W, P>(steps: Readonly<{
  credential: () => Promise<C>; wake: () => Promise<W | null>; permits: () => Promise<P | null>
}>): Promise<{ credential: C; wake: W | null; permits: P | null; complete: boolean }> {
  let complete = true
  const optional = <V>(step: () => Promise<V | null>): Promise<V | null> => {
    const failed = (): null => { complete = false; return null }
    try { return step().catch(failed) } catch { return Promise.resolve(failed()) }
  }
  const permitsAsked = optional(steps.permits)
  const credential = await steps.credential()
  const wake = await optional(steps.wake)
  const permits = await permitsAsked
  return { credential, wake, permits, complete }
}

/**
 * Whether the records an engine was opened from are still as that engine left them (22 Nov 2026, review). On the
 * web two browser tabs share one set of Groups records. An engine that is kept while its tab shows something else
 * would not see what the other tab wrote, and would later write its older view over it; before, every visit read
 * the records again. Every write of an engine leaves a new stamp; a kept engine is used again only while the
 * stamp is the one it saw when it was opened or left itself. In the app (one page) the stamp never differs.
 */
export function trackGroupsV2Records(stampKey: string, storage: Pick<Storage, 'getItem' | 'setItem'> = localStorage) {
  const read = (): string | null => { try { return storage.getItem(stampKey) } catch { return null } }
  // Taken before any record is read: a write by another tab during the opening then reads as "not current".
  let seen = read()
  const fresh = () => { const bytes = crypto.getRandomValues(new Uint8Array(12)); return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('') }
  return Object.freeze({
    /** The same store; each save leaves a stamp. */
    stamped<S extends { load(): Promise<string | null>; save(value: string): Promise<void> }>(store: S): S {
      return { ...store, load: () => store.load(), save: async (value: string) => {
        await store.save(value)
        seen = fresh()
        try { storage.setItem(stampKey, seen) } catch { /* no stamp: other tabs cannot tell, as before */ }
      } }
    },
    current(): boolean { return read() === seen },
  })
}

/** The key under which an opened engine is kept: the signed-in account and the selected Hat. Null: keep nothing. */
export function groupsV2SessionKey(subject: string | null | undefined, hatCode: string | null | undefined): string | null {
  return subject && hatCode ? `${subject}\n${hatCode}` : null
}

/** What the Groups page keeps (typed there); the app shell only lets go of it. */
export const groupsV2Sessions = createSessionKeeper<unknown>()
export function dropGroupsV2Session(): void { groupsV2Sessions.drop() }

// ── Opening in the background after unlock, only for an account that has groups on this device ──

const USED_KEY = 'coh_groups_v2_in_use'
/** A short fingerprint of the account, so that the mark of one account does not start anything for another. */
function mark(subject: string): string {
  let h = 2166136261
  for (let i = 0; i < subject.length; i++) { h ^= subject.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0 }
  return h.toString(16)
}
/** Called by the Groups page once its engine is open: whether this account has any group here. */
export function noteGroupsV2InUse(subject: string | null | undefined, inUse: boolean): void {
  if (!subject) return
  try {
    if (inUse) localStorage.setItem(USED_KEY, mark(subject))
    else if (localStorage.getItem(USED_KEY) === mark(subject)) localStorage.removeItem(USED_KEY)
  } catch { /* no mark, no background opening */ }
}
export function groupsV2InUse(subject: string | null | undefined): boolean {
  if (!subject) return false
  try { return localStorage.getItem(USED_KEY) === mark(subject) } catch { return false }
}
/** How long after unlock the background opening starts (the app's own start comes first). */
export const GROUPS_V2_WARM_DELAY_MS = 2500
