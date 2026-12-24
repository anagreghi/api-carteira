// Cria duas contas de demonstração com saldo. Pode ser executado mais de uma vez.
import { env } from './config.js'
import { migrate, openDb } from './db.js'
import { deposit } from './ledger.js'
import { hashPassword } from './password.js'
import { createUser } from './users.js'

const password = env('DEMO_PASSWORD')
if (password.length < 8) throw new Error('DEMO_PASSWORD precisa de 8 caracteres ou mais')

const db = openDb(env('DATABASE_URL'))
try {
  await migrate(db)
  for (const [name, email] of [['Ana', 'ana@example.com'], ['Bruno', 'bruno@example.com']] as const) {
    const { rows } = await db.query<{ id: number }>('SELECT id FROM users WHERE email = $1', [email])
    const user = rows[0] ?? await createUser(db, { name, email, passwordHash: await hashPassword(password) })
    await deposit(db, { userId: user.id, idempotencyKey: 'seed-inicial', amountCents: 100_000 })
  }
  console.log('Contas prontas: ana@example.com e bruno@example.com')
} finally {
  await db.end()
}
