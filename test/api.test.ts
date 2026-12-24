import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import type { buildApp } from '../src/app.js'
import type { Db } from '../src/db.js'
import type { Email } from '../src/mailer.js'
import { createTestDb, LEAKED, PASSWORD, testApp } from './helpers.js'

// Cada execução usa um banco próprio, criado e removido aqui.
let db: Db
let drop: () => Promise<void>
let app: Awaited<ReturnType<typeof buildApp>>

interface User { token: string; email: string }
let count = 0

const post = (path: string, payload: object, user?: User, key: string = randomUUID()) =>
  app.inject({
    method: 'POST', url: `/v1${path}`, payload,
    headers: { 'idempotency-key': key, ...(user && { authorization: `Bearer ${user.token}` }) },
  })
const get = async (path: string, user: User) =>
  (await app.inject({ url: `/v1${path}`, headers: { authorization: `Bearer ${user.token}` } })).json()

async function newUser(balanceCents = 0): Promise<User> {
  const n = ++count
  const credentials = { email: `pessoa${n}@example.com`, password: PASSWORD }
  const send = (path: string, payload: object) => app.inject({
    method: 'POST', url: `/v1/auth/${path}`, payload,
    remoteAddress: `10.0.0.${n}`, // um IP por pessoa, para não esbarrar no limite de tentativas
  })
  assert.equal((await send('register', { name: `Pessoa ${n}`, ...credentials })).statusCode, 201)
  const user = { email: credentials.email, token: (await send('login', credentials)).json().token }
  if (balanceCents) assert.equal((await post('/deposits', { amountCents: balanceCents }, user)).statusCode, 201)
  return user
}
const balance = async (user: User) => (await get('/balance', user)).balanceCents as number
const pay = (from: User, to: User, amountCents: number, key?: string) =>
  post('/transfers', { toEmail: to.email, amountCents }, from, key)

before(async () => {
  ({ db, drop } = await createTestDb())
  app = await testApp(db)
})
after(async () => {
  try {
    // Depois de todos os testes, os livros precisam fechar.
    const { rows } = await db.query(`
      SELECT a.id FROM accounts a LEFT JOIN entries e ON e.account_id = a.id
      GROUP BY a.id HAVING a.balance_cents <> coalesce(sum(e.amount_cents), 0)`)
    assert.deepEqual(rows, [], 'todo saldo é igual à soma dos seus lançamentos')
    const total = await db.query('SELECT sum(balance_cents)::bigint AS total FROM accounts')
    assert.equal(total.rows[0].total, 0, 'nenhum centavo é criado ou perdido')
  } finally {
    await app?.close()
    await drop()
  }
})

test('autenticação', async () => {
  const user = await newUser()
  const wrong = { email: user.email, password: 'errada' }
  assert.equal((await post('/auth/login', wrong)).statusCode, 401)
  const repeated = { name: 'x', email: user.email.toUpperCase(), password: PASSWORD }
  assert.equal((await post('/auth/register', repeated)).statusCode, 409)
  assert.equal((await app.inject('/v1/balance')).statusCode, 401)
  assert.equal((await post('/deposits', { amountCents: 1 })).statusCode, 401)
})

test('deposita, transfere e mostra nos dois extratos', async () => {
  const [ana, bia] = [await newUser(1000), await newUser()]
  const response = await post('/transfers',
    { toEmail: bia.email.toUpperCase(), amountCents: 300, description: 'Almoço' }, ana)
  assert.equal(response.statusCode, 201)
  assert.equal(response.json().balanceAfterCents, 700)
  assert.deepEqual([await balance(ana), await balance(bia)], [700, 300])
  const [sent] = (await get('/statement', ana)).entries
  const [received] = (await get('/statement', bia)).entries
  assert.equal(sent.amountCents, -300)
  assert.equal(received.amountCents, 300)
  assert.equal(received.description, 'Almoço')
  assert.equal(received.transactionId, sent.transactionId)
})

test('20 transferências simultâneas não gastam o mesmo saldo', async () => {
  const [ana, bia] = [await newUser(500), await newUser()]
  const results = await Promise.all(Array.from({ length: 20 }, () => pay(ana, bia, 100)))
  assert.deepEqual(results.map((r) => r.statusCode).sort(),
    [...Array(5).fill(201), ...Array(15).fill(422)])
  assert.deepEqual([await balance(ana), await balance(bia)], [0, 500])
})

test('transferências cruzadas simultâneas não travam', async () => {
  const [ana, bia] = [await newUser(5000), await newUser(5000)]
  const results = await Promise.all(
    Array.from({ length: 40 }, (_, i) => i % 2 ? pay(ana, bia, 10) : pay(bia, ana, 10)))
  assert.ok(results.every((r) => r.statusCode === 201))
  assert.deepEqual([await balance(ana), await balance(bia)], [5000, 5000])
})

test('repetir o pedido com a mesma chave não cobra duas vezes', async () => {
  const [ana, bia] = [await newUser(1000), await newUser()]
  const key = randomUUID()
  const results = await Promise.all(Array.from({ length: 10 }, () => pay(ana, bia, 400, key)))
  assert.ok(results.every((r) => r.statusCode === 201))
  assert.equal(new Set(results.map((r) => r.body)).size, 1, 'todas recebem o mesmo recibo')
  assert.equal(results.filter((r) => r.headers['idempotency-replayed'] === 'false').length, 1)
  assert.deepEqual([await balance(ana), await balance(bia)], [600, 400])
  assert.equal((await pay(ana, bia, 1, key)).statusCode, 422, 'mesma chave, outro valor')
  assert.equal((await pay(bia, ana, 1, key)).statusCode, 201, 'a chave é separada por usuário')
})

test('falha por saldo não consome a chave', async () => {
  const [ana, bia] = [await newUser(), await newUser()]
  const key = randomUUID()
  assert.equal((await pay(ana, bia, 100, key)).statusCode, 422)
  await post('/deposits', { amountCents: 100 }, ana)
  assert.equal((await pay(ana, bia, 100, key)).statusCode, 201)
})

test('recusa pedidos inválidos', async () => {
  const [ana, bia] = [await newUser(1000), await newUser()]
  for (const amountCents of [0, -5, 1.5, '100', null, 10_000_001]) {
    const r = await post('/transfers', { toEmail: bia.email, amountCents }, ana)
    assert.equal(r.statusCode, 400, `valor ${amountCents}`)
  }
  assert.equal((await pay(ana, ana, 1)).statusCode, 422)
  assert.equal((await pay(ana, { token: '', email: 'ninguem@example.com' }, 1)).statusCode, 404)
  assert.equal((await pay(ana, bia, 1, 'curta')).statusCode, 400)
  const nul = { toEmail: bia.email, amountCents: 1, description: 'a\u0000b' }
  assert.equal((await post('/transfers', nul, ana)).statusCode, 400)
  const noKey = await app.inject({
    method: 'POST', url: '/v1/deposits', payload: { amountCents: 1 },
    headers: { authorization: `Bearer ${ana.token}` },
  })
  assert.equal(noKey.statusCode, 400)
  assert.equal(await balance(ana), 1000)
})

test('extrato pagina sem repetir nem pular', async () => {
  const user = await newUser()
  for (let i = 1; i <= 5; i++) await post('/deposits', { amountCents: i }, user)
  const amounts: number[] = []
  let cursor: number | null = null
  do {
    const page = await get(`/statement?limit=2${cursor ? `&before=${cursor}` : ''}`, user)
    amounts.push(...page.entries.map((e: { amountCents: number }) => e.amountCents))
    cursor = page.nextCursor
  } while (cursor)
  assert.deepEqual(amounts, [5, 4, 3, 2, 1])
})

test('o banco protege o histórico e os saldos', async () => {
  await newUser(100)
  await assert.rejects(db.query('UPDATE entries SET amount_cents = 1'), /imutáveis/)
  await assert.rejects(db.query('DELETE FROM transactions'), /imutáveis/)
  await assert.rejects(
    db.query('UPDATE accounts SET balance_cents = -1 WHERE user_id IS NOT NULL'), /no_overdraft/)
  await assert.rejects(db.query(`
    INSERT INTO entries (transaction_id, account_id, amount_cents, balance_after_cents)
    SELECT max(t.id), (SELECT min(id) FROM accounts WHERE id NOT IN
      (SELECT account_id FROM entries WHERE transaction_id = (SELECT max(id) FROM transactions))), 5, 5
    FROM transactions t`), /não soma zero/)
})

test('com envio de e-mail, a conta só existe depois de confirmada pelo dono', async () => {
  const sent: Email[] = []
  // Mensagens ficam numa lista: nada sai para o Mailjet nem para a rede.
  const confirming = await testApp(db, { sendEmail: async (email) => { sent.push(email) } })
  const send = (path: string, payload: object) =>
    confirming.inject({ method: 'POST', url: `/v1/auth/${path}`, payload })
  const mailed = async (total: number) => {
    for (let i = 0; i < 200 && sent.length < total; i++) await sleep(10)
    assert.equal(sent.length, total)
    return sent.at(-1)!
  }
  const codeIn = (email: Email) => /confirmação: (\w+)/.exec(email.text)![1]!
  try {
    const [sender, email] = [await newUser(100), 'dona@example.com']
    const stranger = { name: 'Outra pessoa', email, password: 'frase da outra pessoa' }
    const owner = { name: 'Dona', email: 'Dona@example.com', password: 'frase secreta da dona' }

    const first = await send('register', stranger)
    assert.equal(first.statusCode, 202)
    const strangersCode = codeIn(await mailed(1))
    const leaked = await send('register', { ...owner, password: LEAKED })
    assert.equal(leaked.statusCode, 422, 'senha vazada é recusada antes de mandar e-mail')
    assert.equal((await send('login', stranger)).statusCode, 401, 'ainda não existe')
    assert.equal((await pay(sender, { token: '', email }, 1)).statusCode, 404, 'e não recebe')

    await send('register', owner)
    const ownersCode = codeIn(await mailed(2))
    const confirm = (token: string, password: string) => send('confirm', { token, password })
    assert.equal((await confirm(strangersCode, owner.password)).statusCode, 400, 'código do cadastro de outra pessoa')
    assert.equal((await confirm('0'.repeat(32), owner.password)).statusCode, 400)
    const created = await confirm(ownersCode, owner.password)
    assert.equal(created.statusCode, 201)
    assert.equal(created.json().name, 'Dona')
    const audited = await db.query(`SELECT details FROM audit_log WHERE event = 'register' AND user_id = $1`,
      [created.json().id])
    assert.deepEqual(audited.rows.map((r) => r.details), [{ emailConfirmed: true }], 'a confirmação entra na auditoria')
    assert.equal((await confirm(ownersCode, owner.password)).statusCode, 400, 'o código vale uma vez')
    assert.equal((await confirm(strangersCode, stranger.password)).statusCode, 400, 'os outros pedidos caem')
    assert.equal((await send('login', owner)).statusCode, 200)
    assert.equal((await pay(sender, { token: '', email }, 1)).statusCode, 201)

    const repeated = await send('register', stranger)
    assert.deepEqual([repeated.statusCode, repeated.body], [202, first.body], 'a resposta não revela a conta')
    assert.match((await mailed(3)).subject, /já tem/)

    await Promise.all(Array.from({ length: 3 }, () => send('register', stranger)))
    await sleep(500)
    assert.equal(sent.length, 5, 'no máximo 3 mensagens por hora para o mesmo e-mail')
  } finally {
    await confirming.close()
  }
})

test('transferências têm limite por usuário', async () => {
  const [ana, bia] = [await newUser(100), await newUser(100)]
  const codes = []
  for (let i = 0; i < 31; i++) codes.push((await pay(ana, { token: '', email: `p${i}@example.org` }, 1)).statusCode)
  assert.deepEqual([codes[29], codes[30]], [404, 429])
  assert.equal((await pay(bia, ana, 1)).statusCode, 201, 'o limite é separado por usuário')
})

test('respostas levam cabeçalhos de segurança', async () => {
  for (const url of ['/health', '/docs/']) {
    const { headers } = await app.inject(url)
    assert.equal(headers['x-content-type-options'], 'nosniff')
    assert.match(String(headers['content-security-policy']), /default-src/)
    assert.ok(headers['strict-transport-security'])
  }
})

test('login tem limite de tentativas por visitante', async () => {
  const codes = []
  for (let i = 0; i < 11; i++) {
    const email = `ninguem${i}@example.com` // e-mails diferentes: aqui o limite testado é o do IP
    codes.push((await post('/auth/login', { email, password: 'x' })).statusCode)
  }
  assert.equal(codes.at(-1), 429)
  const otherVisitor = await app.inject({
    method: 'POST', url: '/v1/auth/login', headers: { 'cf-connecting-ip': '203.0.113.9' },
    payload: { email: 'ninguem@example.com', password: 'x' },
  })
  assert.equal(otherVisitor.statusCode, 401, 'o limite é separado por visitante')
})
