import { createHash } from 'node:crypto'
import { inTransaction, type Db } from './db.js'

export type AuditEvent =
  | 'register' | 'login_ok' | 'login_fail' | 'lockout' | 'reauth'
  | 'refresh_reuse' | 'logout' | 'logout_all' | 'password_change'

export interface AuditEntry {
  event: AuditEvent
  userId?: number | null
  ip?: string | null
  /** Só identificadores e motivos. Nunca senha, token ou e-mail. */
  details?: Record<string, string | number | boolean | null>
}

const GENESIS = Buffer.alloc(32)

/** JSON com as chaves em ordem alfabética, para o mesmo conteúdo sempre dar o mesmo texto. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (value && typeof value === 'object') {
    const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`
  }
  return JSON.stringify(value ?? null)
}

interface Content {
  createdAt: string
  event: string
  userId: number | null
  ip: string | null
  details: Record<string, unknown>
}

/** hash = SHA-256(hash da linha anterior + conteúdo canônico desta linha). */
const chainHash = (prev: Buffer, content: Content) =>
  createHash('sha256').update(prev).update(canonical(content), 'utf8').digest()

/** Acrescenta um evento ao fim da corrente. */
export const audit = (db: Db, entry: AuditEntry) => inTransaction(db, async (client) => {
  // Um evento por vez: dois ao mesmo tempo apontariam para o mesmo anterior.
  await client.query('SELECT pg_advisory_xact_lock(727003)')
  const last = await client.query<{ hash: Buffer }>('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')
  const prev = last.rows[0]?.hash ?? GENESIS
  const content: Content = {
    createdAt: new Date().toISOString(),
    event: entry.event,
    userId: entry.userId ?? null,
    ip: entry.ip ?? null,
    details: entry.details ?? {},
  }
  await client.query(
    `INSERT INTO audit_log (created_at, event, user_id, ip, details, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [content.createdAt, content.event, content.userId, content.ip, content.details, prev,
      chainHash(prev, content)],
  )
})

/**
 * Refaz a corrente do início ao fim. Devolve o id da primeira linha alterada, fora de ordem ou
 * com o elo quebrado, ou null se tudo confere.
 */
export async function verifyAuditChain(db: Db): Promise<{ ok: boolean; count: number; brokenAt: number | null }> {
  let prev: Buffer = GENESIS
  let after = 0
  let count = 0
  for (;;) {
    const { rows } = await db.query<{
      id: number; created_at: Date; event: string; user_id: number | null; ip: string | null
      details: Record<string, unknown>; prev_hash: Buffer; hash: Buffer
    }>('SELECT * FROM audit_log WHERE id > $1 ORDER BY id LIMIT 1000', [after])
    if (!rows.length) return { ok: true, count, brokenAt: null }
    for (const row of rows) {
      const expected = chainHash(prev, {
        createdAt: row.created_at.toISOString(),
        event: row.event,
        userId: row.user_id,
        ip: row.ip,
        details: row.details,
      })
      if (!row.prev_hash.equals(prev) || !row.hash.equals(expected)) {
        return { ok: false, count, brokenAt: row.id }
      }
      prev = row.hash
      after = row.id
      count++
    }
  }
}
