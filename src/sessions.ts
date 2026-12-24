import { createHash, randomBytes } from 'node:crypto'
import { inTransaction, type Db } from './db.js'

/** Token de acesso: 15 minutos. */
export const ACCESS_TTL_SECONDS = 15 * 60
/** Sessão parada por mais que isto expira. */
export const IDLE_TIMEOUT_SECONDS = 15 * 60
/** Duração máxima da sessão, mesmo em uso contínuo. */
export const ABSOLUTE_TIMEOUT_SECONDS = 12 * 60 * 60
/** Ações sensíveis exigem senha conferida há no máximo 10 minutos. */
export const FRESH_AUTH_SECONDS = 10 * 60

export interface Session {
  id: string
  userId: number
  authTime: Date
  expiresAt: Date
}

const sha256 = (token: string) => createHash('sha256').update(token, 'utf8').digest()
const newRefreshToken = () => randomBytes(32).toString('base64url')

interface SessionRow {
  id: string; user_id: number; auth_time: Date; expires_at: Date
}
const toSession = (r: SessionRow): Session =>
  ({ id: r.id, userId: r.user_id, authTime: r.auth_time, expiresAt: r.expires_at })

/** Abre uma sessão e devolve o primeiro refresh token dela (só o hash fica no banco). */
export const createSession = (db: Db, userId: number) => inTransaction(db, async (client) => {
  const { rows } = await client.query<SessionRow>(
    `INSERT INTO sessions (user_id, expires_at) VALUES ($1, now() + make_interval(secs => $2))
     RETURNING id, user_id, auth_time, expires_at`,
    [userId, ABSOLUTE_TIMEOUT_SECONDS],
  )
  const refreshToken = newRefreshToken()
  await client.query('INSERT INTO refresh_tokens (token_hash, session_id) VALUES ($1, $2)',
    [sha256(refreshToken), rows[0]!.id])
  return { session: toSession(rows[0]!), refreshToken }
})

/**
 * Confere a sessão de um token de acesso e marca a atividade. Devolve null se ela foi
 * encerrada, passou de 12 horas ou ficou 15 minutos parada.
 */
export async function touchSession(db: Db, sessionId: string, userId: number): Promise<Session | null> {
  const { rows } = await db.query<SessionRow>(
    `UPDATE sessions SET last_seen_at = now()
     WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
       AND last_seen_at > now() - make_interval(secs => $3)
     RETURNING id, user_id, auth_time, expires_at`,
    [sessionId, userId, IDLE_TIMEOUT_SECONDS],
  )
  return rows[0] ? toSession(rows[0]) : null
}

export type RefreshResult =
  | { status: 'ok'; session: Session; refreshToken: string }
  | { status: 'invalid' }
  | { status: 'reused'; session: Session }

/**
 * Troca o refresh token por um novo (rotação). Um token que já foi trocado indica cópia
 * roubada: a sessão inteira é encerrada, derrubando também quem estava com o token novo.
 */
export const rotateRefreshToken = (db: Db, refreshToken: string) =>
  inTransaction(db, async (client): Promise<RefreshResult> => {
    const { rows } = await client.query<SessionRow & {
      used_at: Date | null; revoked_at: Date | null; active: boolean
    }>(
      `SELECT s.id, s.user_id, s.auth_time, s.expires_at, s.revoked_at, rt.used_at,
              s.expires_at > now() AND s.last_seen_at > now() - make_interval(secs => $2) AS active
       FROM refresh_tokens rt JOIN sessions s ON s.id = rt.session_id
       WHERE rt.token_hash = $1
       FOR UPDATE OF rt, s`,
      [sha256(refreshToken), IDLE_TIMEOUT_SECONDS],
    )
    const row = rows[0]
    if (!row || row.revoked_at) return { status: 'invalid' }
    if (row.used_at) {
      await client.query(
        `UPDATE sessions SET revoked_at = now(), revoked_reason = 'refresh_reuse' WHERE id = $1`,
        [row.id],
      )
      return { status: 'reused', session: toSession(row) }
    }
    if (!row.active) return { status: 'invalid' }

    await client.query('UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1',
      [sha256(refreshToken)])
    await client.query('UPDATE sessions SET last_seen_at = now() WHERE id = $1', [row.id])
    const next = newRefreshToken()
    await client.query('INSERT INTO refresh_tokens (token_hash, session_id) VALUES ($1, $2)',
      [sha256(next), row.id])
    return { status: 'ok', session: toSession(row), refreshToken: next }
  })

/** Registra que a senha acabou de ser conferida nesta sessão (reautenticação). */
export async function markFreshAuth(db: Db, sessionId: string): Promise<Session> {
  const { rows } = await db.query<SessionRow>(
    `UPDATE sessions SET auth_time = now() WHERE id = $1
     RETURNING id, user_id, auth_time, expires_at`, [sessionId],
  )
  return toSession(rows[0]!)
}

export async function revokeSession(db: Db, sessionId: string, reason: string) {
  await db.query(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = $2 WHERE id = $1 AND revoked_at IS NULL`,
    [sessionId, reason],
  )
}

/** Encerra todas as sessões do usuário, menos exceptId (se informado). Devolve quantas. */
export async function revokeUserSessions(db: Db, userId: number, reason: string, exceptId?: string) {
  const { rowCount } = await db.query(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = $2
     WHERE user_id = $1 AND revoked_at IS NULL AND ($3::uuid IS NULL OR id <> $3)`,
    [userId, reason, exceptId ?? null],
  )
  return rowCount ?? 0
}
