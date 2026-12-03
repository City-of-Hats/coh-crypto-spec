// Groups v2 Stage 4 message retention (plan §10). The same rule as the service (expiry_ms in
// groups_v2_mls_routes.py), checked against shared hand-written vectors
// (packages/groups-mls/tests/fixtures/retention-vectors.json).

/** Retention codes 0..9 and how they are shown. */
export const RETENTION_LABELS = ['Off', '1 hour', '12 hours', '24 hours', '7 days', '14 days', '1 month', '3 months', '6 months', '1 year'] as const
const HOURS: Record<number, number> = { 1: 1, 2: 12, 3: 24, 4: 7 * 24, 5: 14 * 24 }
const MONTHS: Record<number, number> = { 6: 1, 7: 3, 8: 6, 9: 12 }

export const retentionLabel = (code: number | undefined) => RETENTION_LABELS[code ?? 0] ?? 'Off'

/** Expiry (UTC ms) of a message accepted at `at` under retention `code`; null for Off. Hours and
 * days are elapsed time; months and years are calendar additions at the same UTC time, clamped to
 * the month's last day (Jan 31 + 1 month = Feb 28/29; Feb 29 + 1 year = Feb 28). */
export function expiryMs(at: number, code: number | undefined): number | null {
  if (!code) return null
  if (HOURS[code]) return at + HOURS[code]! * 3600_000
  const months = MONTHS[code]
  if (!months) throw new Error('groups_v2_retention')
  const d = new Date(at)
  const total = d.getUTCMonth() + months
  const y = d.getUTCFullYear() + Math.floor(total / 12), m = total % 12
  const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate()
  return Date.UTC(y, m, Math.min(d.getUTCDate(), last), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds())
}
