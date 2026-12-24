import { createHash, randomBytes } from 'node:crypto'
import { inTransaction, type Db } from './db.js'
import { httpError } from './errors.js'
import type { SendEmail } from './mailer.js'
import { hashPassword, verifyPassword } from './password.js'
import { createUser } from './users.js'

/** Mensagens por endereço a cada hora, para ninguém usar a API para lotar a caixa de outra pessoa. */
const EMAILS_PER_HOUR = 3

const hashToken = (token: string) => createHash('sha256').update(token).digest('hex')

/**
 * Guarda o cadastro e envia o código de confirmação.
 * Quem chama deve responder sempre a mesma coisa: só o dono do e-mail descobre se ele já tem conta.
 */
export async function requestRegistration(
  db: Db, sendEmail: SendEmail, input: { name: string; email: string; password: string },
): Promise<void> {
  const email = input.email.toLowerCase()
  const passwordHash = await hashPassword(input.password)
  const token = randomBytes(16).toString('hex')

  const registered = await inTransaction(db, async (client) => {
    // Pedidos simultâneos para o mesmo e-mail passam um de cada vez pela contagem abaixo.
    await client.query('SELECT pg_advisory_xact_lock(727003, hashtext($1))', [email])
    await client.query('DELETE FROM pending_registrations WHERE expires_at < now()')
    const { rows } = await client.query<{ pending: number; registered: boolean }>(
      `SELECT (SELECT count(*) FROM pending_registrations WHERE email = $1) AS pending,
              EXISTS (SELECT 1 FROM users WHERE email = $1) AS registered`, [email],
    )
    if (rows[0]!.pending >= EMAILS_PER_HOUR) return null
    await client.query(
      `INSERT INTO pending_registrations (token_hash, name, email, password_hash, expires_at)
       VALUES ($1, $2, $3, $4, now() + interval '1 hour')`,
      [hashToken(token), input.name, email, passwordHash],
    )
    return rows[0]!.registered
  })
  if (registered === null) return

  await sendEmail(registered
    ? {
        to: email,
        subject: 'Você já tem uma carteira',
        text: 'Recebemos um pedido de cadastro com este e-mail, mas ele já tem uma conta. ' +
          'Entre com a sua senha. Se não foi você, ignore esta mensagem.',
      }
    : {
        to: email,
        subject: 'Confirme o seu cadastro',
        text: `Seu código de confirmação: ${token}\n\n` +
          'Envie o código e a senha escolhida para /v1/auth/confirm em até 1 hora. ' +
          'Se não foi você, ignore esta mensagem: nenhuma conta será criada.',
      })
}

/**
 * Cria o usuário. A senha é pedida de novo para que o dono do e-mail não confirme, sem perceber,
 * um cadastro que outra pessoa fez com o endereço dele e com a senha dela.
 */
export async function confirmRegistration(db: Db, input: { token: string; password: string }) {
  const refused = () => httpError(400, 'Código inválido ou expirado, ou senha diferente da escolhida')
  const { rows } = await db.query<{ name: string; email: string; password_hash: string }>(
    'SELECT name, email, password_hash FROM pending_registrations WHERE token_hash = $1 AND expires_at >= now()',
    [hashToken(input.token)],
  )
  const pending = rows[0]
  if (!pending || !(await verifyPassword(input.password, pending.password_hash)).valid) throw refused()

  try {
    const user = await createUser(db, {
      name: pending.name, email: pending.email, passwordHash: pending.password_hash,
    })
    await db.query('DELETE FROM pending_registrations WHERE email = $1', [pending.email])
    return user
  } catch (error) {
    if ((error as { statusCode?: number }).statusCode === 409) throw refused()
    throw error
  }
}
