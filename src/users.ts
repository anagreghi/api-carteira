import { pgCode, type Db } from './db.js'
import { httpError } from './errors.js'

/** Cria o usuário e a conta dele em um único comando: ou os dois existem, ou nenhum. */
export async function createUser(
  db: Db, input: { name: string; email: string; passwordHash: string },
): Promise<{ id: number; name: string; email: string }> {
  const email = input.email.toLowerCase()
  try {
    const { rows } = await db.query<{ user_id: number }>(
      `WITH u AS (
         INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id
       )
       INSERT INTO accounts (user_id) SELECT id FROM u RETURNING user_id`,
      [input.name, email, input.passwordHash],
    )
    return { id: rows[0]!.user_id, name: input.name, email }
  } catch (error) {
    if (pgCode(error) === '23505') throw httpError(409, 'E-mail já cadastrado')
    throw error
  }
}
