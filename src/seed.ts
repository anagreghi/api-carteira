// Cria duas contas de demonstração com saldo. Pode ser executado mais de uma vez.
import { hibpBreachCheck } from './breach.js'
import { env } from './config.js'
import { migrate, openDb } from './db.js'
import { deposit } from './ledger.js'
import { hashPassword, PASSWORD_MAX, PASSWORD_MIN } from './password.js'
import { createUser } from './users.js'

// A senha das contas de demonstração vem só do ambiente; nada fica no código.
const password = env('DEMO_PASSWORD')
if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
  throw new Error(`DEMO_PASSWORD precisa ter de ${PASSWORD_MIN} a ${PASSWORD_MAX} caracteres`)
}
const leaks = await hibpBreachCheck()(password).catch(() => {
  console.warn('Consulta de senhas vazadas indisponível; seguindo sem ela')
  return 0
})
if (leaks > 0) throw new Error('DEMO_PASSWORD aparece em vazamentos conhecidos; escolha outra')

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
