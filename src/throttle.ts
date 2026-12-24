import { createHash } from 'node:crypto'
import type { Db } from './db.js'

/** 10 falhas em 15 minutos bloqueiam a conta por 15 minutos. */
export const MAX_FAILURES = 10
export const FAILURE_WINDOW_SECONDS = 15 * 60
export const LOCK_SECONDS = 15 * 60

/** A chave é o e-mail normalizado com SHA-256: o e-mail em si não fica guardado. */
export const throttleKey = (email: string) =>
  createHash('sha256').update(email.trim().toLowerCase(), 'utf8').digest()

/** Segundos que faltam para o desbloqueio, ou 0 se a conta não está bloqueada. */
export async function lockedFor(db: Db, key: Buffer): Promise<number> {
  const { rows } = await db.query<{ seconds: number }>(
    `SELECT ceil(extract(epoch FROM locked_until - now()))::int AS seconds
     FROM login_throttle WHERE key = $1 AND locked_until > now()`, [key],
  )
  return rows[0]?.seconds ?? 0
}

/** Conta uma falha. Devolve true quando esta falha acabou de bloquear a conta. */
export async function recordFailure(db: Db, key: Buffer): Promise<boolean> {
  // Falhas antigas (fora da janela de 15 minutos) não contam.
  const { rows } = await db.query<{ failures: number }>(
    `INSERT INTO login_throttle AS t (key, failures, window_start) VALUES ($1, 1, now())
     ON CONFLICT (key) DO UPDATE SET
       failures = CASE WHEN t.window_start > now() - make_interval(secs => $2)
                       THEN t.failures + 1 ELSE 1 END,
       window_start = CASE WHEN t.window_start > now() - make_interval(secs => $2)
                           THEN t.window_start ELSE now() END
     RETURNING failures`,
    [key, FAILURE_WINDOW_SECONDS],
  )
  if (rows[0]!.failures < MAX_FAILURES) return false
  // Bloqueia e zera a contagem: depois do desbloqueio, a conta tem mais 10 tentativas.
  await db.query(
    `UPDATE login_throttle SET locked_until = now() + make_interval(secs => $2),
       failures = 0, window_start = now() WHERE key = $1`,
    [key, LOCK_SECONDS],
  )
  return true
}

export async function clearFailures(db: Db, key: Buffer) {
  await db.query('DELETE FROM login_throttle WHERE key = $1', [key])
}
