import argon2 from 'argon2'
import assert from 'node:assert/strict'
import { randomBytes, scryptSync } from 'node:crypto'
import { PassThrough } from 'node:stream'
import { after, before, describe, test } from 'node:test'
import type { buildApp } from '../src/app.js'
import { verifyAuditChain } from '../src/audit.js'
import { hibpBreachCheck } from '../src/breach.js'
import type { Db } from '../src/db.js'
import { hashPassword, verifyPassword } from '../src/password.js'
import { createTestDb, fakeBreachCheck, LEAKED, PASSWORD, testApp } from './helpers.js'

let db: Db
let drop: () => Promise<void>
let app: Awaited<ReturnType<typeof buildApp>>

before(async () => {
  ({ db, drop } = await createTestDb())
  app = await testApp(db)
})
after(async () => {
  await app?.close()
  await drop()
})

// Cada chamada sai de um IP diferente, para o limite por IP não interferir nos outros testes.
let ipCount = 0
const nextIp = () => `198.51.${Math.floor(++ipCount / 250)}.${(ipCount % 250) + 1}`
const call = (method: 'GET' | 'POST', url: string, payload?: object, token?: string, ip = nextIp()) =>
  app.inject({
    method, url, ...(payload && { payload }),
    headers: { 'cf-connecting-ip': ip, ...(token && { authorization: `Bearer ${token}` }) },
  })

let userCount = 0
async function register(password = PASSWORD) {
  const email = `seg${++userCount}@example.com`
  const r = await call('POST', '/v1/auth/register', { name: 'Teste', email, password })
  assert.equal(r.statusCode, 201, r.body)
  return { email, password, id: r.json().id as number }
}
const login = (email: string, password: string, ip?: string) =>
  call('POST', '/v1/auth/login', { email, password }, undefined, ip)
async function session(user: { email: string; password: string }) {
  const r = await login(user.email, user.password)
  assert.equal(r.statusCode, 200, r.body)
  return r.json() as { token: string; refreshToken: string; expiresIn: number }
}
const balance = (token: string) => call('GET', '/v1/balance', undefined, token)
const makeStale = (userId: number) =>
  db.query(`UPDATE sessions SET auth_time = now() - interval '11 minutes' WHERE user_id = $1`, [userId])
const events = async (userId: number) =>
  (await db.query<{ event: string }>('SELECT event FROM audit_log WHERE user_id = $1 ORDER BY id', [userId]))
    .rows.map((r) => r.event)

describe('senhas', () => {
  test('tamanho de 15 a 128 caracteres, sem regras de composição', async () => {
    const reg = (password: string) => call('POST', '/v1/auth/register',
      { name: 'x', email: `tam${++userCount}@example.com`, password })
    assert.equal((await reg('a'.repeat(14))).statusCode, 400)
    assert.equal((await reg('só minúsculas e espaços')).statusCode, 201)
    assert.equal((await reg('a'.repeat(128))).statusCode, 201)
    assert.equal((await reg('a'.repeat(129))).statusCode, 400)
  })

  test('senha vazada é recusada no cadastro', async () => {
    const r = await call('POST', '/v1/auth/register', { name: 'x', email: 'vazada@example.com', password: LEAKED })
    assert.equal(r.statusCode, 422)
    assert.equal(r.json().code, 'senha_vazada')
  })

  test('se a consulta de vazamentos cair, o cadastro segue e o log avisa', async () => {
    const stream = new PassThrough()
    let log = ''
    stream.on('data', (chunk) => { log += chunk })
    const offline = await testApp(db, { breachCheck: fakeBreachCheck({ offline: true }), logger: { stream } })
    try {
      const r = await offline.inject({ method: 'POST', url: '/v1/auth/register',
        payload: { name: 'x', email: 'offline@example.com', password: LEAKED } })
      assert.equal(r.statusCode, 201)
      assert.match(log, /"level":40.*senhas vazadas indispon/)
      assert.doesNotMatch(log, /offline@example\.com|senha vazada em algum lugar/, 'sem e-mail nem senha no log')
    } finally {
      await offline.close()
    }
  })

  test('Have I Been Pwned: só o prefixo sai, com Add-Padding, e o enchimento é ignorado', async () => {
    // SHA-1 de "password" = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    const requests: { url: string; headers: Headers }[] = []
    const fakeFetch = (async (url: string, init: RequestInit) => {
      requests.push({ url, headers: new Headers(init.headers) })
      return new Response('0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n')
    }) as typeof fetch
    const check = hibpBreachCheck({ fetch: fakeFetch })
    assert.equal(await check('password'), 3861493)
    assert.equal(requests[0]!.url, 'https://api.pwnedpasswords.com/range/5BAA6')
    assert.equal(requests[0]!.headers.get('add-padding'), 'true')
    const notFound = hibpBreachCheck({
      fetch: (async () => new Response('0018A45C4D1DEF81644B54AB7F969B88D65:0\n')) as unknown as typeof fetch,
    })
    assert.equal(await notFound('outra coisa qualquer'), 0)
    const down = hibpBreachCheck({
      fetch: (async () => new Response('', { status: 503 })) as unknown as typeof fetch,
    })
    await assert.rejects(down('x'))
  })

  test('hash Argon2id com parâmetros da OWASP', async () => {
    const hash = await hashPassword(PASSWORD)
    assert.match(hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/)
    assert.deepEqual(await verifyPassword(PASSWORD, hash), { valid: true, needsRehash: false })
    assert.equal((await verifyPassword('outra senha qualquer!', hash)).valid, false)
    assert.equal((await verifyPassword(PASSWORD, 'lixo')).valid, false)
  })

  test('hash antigo (scrypt ou Argon2 fraco) é refeito no login', async () => {
    for (const legacy of [
      (pw: string) => {
        const salt = randomBytes(16)
        return `${salt.toString('hex')}:${scryptSync(pw, salt, 64).toString('hex')}`
      },
      (pw: string) => argon2.hash(pw, { type: argon2.argon2i, memoryCost: 4096, timeCost: 1 }),
    ]) {
      const user = await register()
      await db.query('UPDATE users SET password_hash = $1 WHERE id = $2', [await legacy(PASSWORD), user.id])
      await session(user)
      const { rows } = await db.query('SELECT password_hash FROM users WHERE id = $1', [user.id])
      assert.match(rows[0].password_hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/)
      await session(user) // e o hash novo continua aceitando a mesma senha
    }
  })
})

describe('login', () => {
  test('mesma resposta para e-mail inexistente e senha errada', async () => {
    const user = await register()
    const wrong = await login(user.email, 'senha errada de propósito')
    const unknown = await login('nao-existe@example.com', 'senha errada de propósito')
    assert.equal(wrong.statusCode, 401)
    assert.equal(unknown.statusCode, 401)
    assert.equal(wrong.body, unknown.body)
  })

  test('10 falhas bloqueiam a conta por 15 minutos, mesmo vindo de IPs diferentes', async () => {
    const user = await register()
    for (let i = 0; i < 10; i++) {
      assert.equal((await login(user.email, 'senha errada de propósito')).statusCode, 401)
    }
    const blocked = await login(user.email, user.password)
    assert.equal(blocked.statusCode, 429, 'nem a senha certa entra durante o bloqueio')
    assert.equal(blocked.json().code, 'conta_bloqueada')
    assert.ok(Number(blocked.headers['retry-after']) > 800)

    // Um e-mail que não existe bloqueia igual: o bloqueio não revela quem tem conta.
    for (let i = 0; i < 10; i++) await login('fantasma@example.com', 'senha errada de propósito')
    const ghost = await login('fantasma@example.com', 'senha errada de propósito')
    assert.equal(ghost.statusCode, 429)
    assert.deepEqual(ghost.json(), blocked.json())

    assert.ok((await events(user.id)).includes('lockout'))
    await db.query(`UPDATE login_throttle SET locked_until = now() - interval '1 second'`)
    assert.equal((await login(user.email, user.password)).statusCode, 200, 'depois do prazo, entra')
  })

  test('limite por IP nas rotas de autenticação', async () => {
    const codes = []
    for (let i = 0; i < 11; i++) {
      codes.push((await login(`ip${i}@example.com`, 'qualquer coisa', '192.0.2.77')).statusCode)
    }
    assert.equal(codes.at(-1), 429)
  })
})

describe('tokens e sessões', () => {
  test('token de acesso de 15 minutos com claims conferidas', async () => {
    const user = await register()
    const { token, expiresIn } = await session(user)
    assert.equal(expiresIn, 900)
    const [header, payload] = token.split('.').slice(0, 2)
      .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString()))
    assert.equal(header.alg, 'HS256')
    for (const claim of ['iss', 'aud', 'exp', 'iat', 'jti', 'sub', 'sid', 'auth_time']) {
      assert.ok(claim in payload, `claim ${claim}`)
    }
    assert.equal(payload.exp - payload.iat, 900)
    assert.equal((await balance(token)).statusCode, 200)

    // alg "none", outro público e claims faltando são recusados.
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
    const none = `${b64({ alg: 'none', typ: 'JWT' })}.${b64(payload)}.`
    assert.equal((await balance(none)).statusCode, 401)
    const otherAud = app.jwt.sign({ ...payload, aud: 'outra-api', iss: undefined, exp: undefined, iat: undefined })
    assert.equal((await balance(otherAud)).statusCode, 401)
    const { auth_time: _, ...noAuthTime } = payload
    const missing = app.jwt.sign({ ...noAuthTime, exp: undefined, iat: undefined, iss: undefined, aud: undefined })
    assert.equal((await balance(missing)).statusCode, 401)
  })

  test('refresh token gira a cada uso e o reuso encerra a sessão', async () => {
    const user = await register()
    const first = await session(user)
    const r1 = await call('POST', '/v1/auth/refresh', { refreshToken: first.refreshToken })
    assert.equal(r1.statusCode, 200)
    const second = r1.json()
    assert.notEqual(second.refreshToken, first.refreshToken)
    assert.equal((await balance(second.token)).statusCode, 200)

    // Alguém reusa o token antigo: a sessão inteira cai, inclusive o token novo.
    const reuse = await call('POST', '/v1/auth/refresh', { refreshToken: first.refreshToken })
    assert.equal(reuse.statusCode, 401)
    assert.equal((await call('POST', '/v1/auth/refresh', { refreshToken: second.refreshToken })).statusCode, 401)
    assert.equal((await balance(second.token)).statusCode, 401)
    assert.ok((await events(user.id)).includes('refresh_reuse'))

    // Só o hash do refresh token fica guardado.
    const stored = await db.query('SELECT 1 FROM refresh_tokens WHERE token_hash = $1',
      [Buffer.from(second.refreshToken)])
    assert.equal(stored.rowCount, 0)
  })

  test('sessão expira após 15 minutos parada e 12 horas no total', async () => {
    const user = await register()
    const idle = await session(user)
    await db.query(`UPDATE sessions SET last_seen_at = now() - interval '16 minutes' WHERE user_id = $1`, [user.id])
    assert.equal((await balance(idle.token)).statusCode, 401)
    assert.equal((await call('POST', '/v1/auth/refresh', { refreshToken: idle.refreshToken })).statusCode, 401)

    const old = await session(user)
    await db.query(`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE user_id = $1`, [user.id])
    assert.equal((await balance(old.token)).statusCode, 401)
    assert.equal((await call('POST', '/v1/auth/refresh', { refreshToken: old.refreshToken })).statusCode, 401)
  })

  test('logout encerra a sessão na hora', async () => {
    const user = await register()
    const s = await session(user)
    assert.equal((await call('POST', '/v1/auth/logout', undefined, s.token)).statusCode, 204)
    assert.equal((await balance(s.token)).statusCode, 401)
    assert.equal((await call('POST', '/v1/auth/refresh', { refreshToken: s.refreshToken })).statusCode, 401)
  })

  test('logout-all exige reautenticação e encerra todas as sessões', async () => {
    const user = await register()
    const [a, b] = [await session(user), await session(user)]
    await makeStale(user.id)
    const stale = await call('POST', '/v1/auth/logout-all', undefined, a.token)
    assert.equal(stale.statusCode, 401)
    assert.equal(stale.json().code, 'reautenticacao_necessaria')
    assert.match(String(stale.headers['www-authenticate']), /insufficient_user_authentication/)

    const reauth = await call('POST', '/v1/auth/reauthenticate', { password: user.password }, a.token)
    assert.equal(reauth.statusCode, 200)
    assert.equal((await call('POST', '/v1/auth/logout-all', undefined, reauth.json().token)).statusCode, 204)
    for (const s of [a, b]) {
      assert.equal((await balance(s.token)).statusCode, 401)
      assert.equal((await call('POST', '/v1/auth/refresh', { refreshToken: s.refreshToken })).statusCode, 401)
    }
    assert.deepEqual((await events(user.id)).filter((e) => e !== 'login_ok'),
      ['register', 'reauth', 'logout_all'])
  })
})

describe('reautenticação', () => {
  test('trocar a senha exige senha conferida há até 10 minutos', async () => {
    const user = await register()
    const [mine, other] = [await session(user), await session(user)]
    await makeStale(user.id)
    const change = (token: string, currentPassword: string, newPassword = 'minha frase nova e comprida') =>
      call('POST', '/v1/auth/password', { currentPassword, newPassword }, token)

    const stale = await change(mine.token, user.password)
    assert.equal(stale.statusCode, 401)
    assert.equal(stale.json().code, 'reautenticacao_necessaria')

    assert.equal((await call('POST', '/v1/auth/reauthenticate',
      { password: 'senha errada de propósito' }, mine.token)).statusCode, 403)
    assert.equal((await call('POST', '/v1/auth/reauthenticate',
      { password: user.password }, mine.token)).statusCode, 200)

    assert.equal((await change(mine.token, 'senha atual errada!!')).statusCode, 403)
    assert.equal((await change(mine.token, user.password, LEAKED)).statusCode, 422)
    assert.equal((await change(mine.token, user.password, 'curta')).statusCode, 400)
    assert.equal((await change(mine.token, user.password)).statusCode, 204)

    assert.equal((await balance(mine.token)).statusCode, 200, 'a sessão atual continua')
    assert.equal((await balance(other.token)).statusCode, 401, 'as outras são encerradas')
    assert.equal((await login(user.email, user.password)).statusCode, 401)
    assert.equal((await login(user.email, 'minha frase nova e comprida')).statusCode, 200)
    assert.ok((await events(user.id)).includes('password_change'))
  })

  test('transferência acima de R$ 5.000 exige reautenticação recente', async () => {
    const [ana, bia] = [await register(), await register()]
    const s = await session(ana)
    const pay = (amountCents: number) => app.inject({
      method: 'POST', url: '/v1/transfers', payload: { toEmail: bia.email, amountCents },
      headers: { authorization: `Bearer ${s.token}`, 'idempotency-key': randomBytes(8).toString('hex') },
    })
    await app.inject({
      method: 'POST', url: '/v1/deposits', payload: { amountCents: 1_000_000 },
      headers: { authorization: `Bearer ${s.token}`, 'idempotency-key': 'deposito-grande' },
    })
    assert.equal((await pay(600_000)).statusCode, 201, 'logo após o login, a senha é recente')
    await makeStale(ana.id)
    assert.equal((await pay(100)).statusCode, 201, 'valores pequenos não pedem a senha')
    const big = await pay(500_001)
    assert.equal(big.statusCode, 401)
    assert.equal(big.json().code, 'reautenticacao_necessaria')
  })
})

describe('auditoria', () => {
  test('corrente de hashes confere e detecta alteração', async () => {
    await register()
    const ok = await verifyAuditChain(db)
    assert.ok(ok.ok)
    assert.ok(ok.count > 0)

    await assert.rejects(db.query('UPDATE audit_log SET event = $1', ['x']), /imutáveis/)
    await assert.rejects(db.query('DELETE FROM audit_log'), /imutáveis/)
    await assert.rejects(db.query('TRUNCATE audit_log'), /imutáveis/)

    // Simula alguém com acesso total ao banco que desliga a proteção e altera uma linha.
    const { rows: [row] } = await db.query<{ id: number; event: string }>(
      'SELECT id, event FROM audit_log ORDER BY id LIMIT 1 OFFSET 1')
    await db.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_immutable')
    try {
      await db.query(`UPDATE audit_log SET event = 'login_ok' WHERE id = $1`, [row!.id])
      assert.deepEqual(await verifyAuditChain(db), { ok: false, count: 1, brokenAt: row!.id })
      await db.query('UPDATE audit_log SET event = $1 WHERE id = $2', [row!.event, row!.id])
    } finally {
      await db.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_immutable')
    }
    assert.ok((await verifyAuditChain(db)).ok)
  })

  test('o registro não guarda senha, token nem e-mail', async () => {
    const user = await register()
    const s = await session(user)
    await call('POST', '/v1/auth/refresh', { refreshToken: s.refreshToken })
    const { rows } = await db.query('SELECT * FROM audit_log')
    const text = JSON.stringify(rows)
    for (const secret of [user.password, user.email, s.token, s.refreshToken]) {
      assert.ok(!text.includes(secret))
    }
  })
})

describe('configuração', () => {
  test('cabeçalhos de segurança na API e na documentação', async () => {
    const api = await call('GET', '/health')
    assert.equal(api.headers['x-content-type-options'], 'nosniff')
    assert.equal(api.headers['referrer-policy'], 'no-referrer')
    assert.match(String(api.headers['strict-transport-security']), /max-age=\d+; includeSubDomains/)
    assert.match(String(api.headers['content-security-policy']), /default-src 'none'.*frame-ancestors 'none'/)
    assert.equal(api.headers['access-control-allow-origin'], undefined)

    const v1 = await call('POST', '/v1/auth/login', { email: 'x@example.com', password: 'y' })
    assert.equal(v1.headers['cache-control'], 'no-store')
    assert.match(String(v1.headers['content-security-policy']), /default-src 'none'/)

    const docs = await call('GET', '/docs/')
    const csp = String(docs.headers['content-security-policy'])
    assert.match(csp, /script-src 'self';/)
    assert.doesNotMatch(csp.match(/script-src [^;]*/)![0], /unsafe-inline/)
    assert.match(csp, /frame-ancestors 'none'/)
  })

  test('CORS fechado por padrão e aberto só para a lista', async () => {
    const preflight = (a: typeof app) => a.inject({
      method: 'OPTIONS', url: '/v1/balance',
      headers: { origin: 'https://app.example.com', 'access-control-request-method': 'GET' },
    })
    assert.equal((await preflight(app)).headers['access-control-allow-origin'], undefined)
    const open = await testApp(db, { corsOrigins: ['https://app.example.com'] })
    try {
      assert.equal((await preflight(open)).headers['access-control-allow-origin'], 'https://app.example.com')
    } finally {
      await open.close()
    }
  })

  test('o log esconde senha, token e e-mail', async () => {
    const stream = new PassThrough()
    let log = ''
    stream.on('data', (chunk) => { log += chunk })
    const logged = await testApp(db, { logger: { stream } })
    try {
      logged.log.info({ password: 'p1', body: { refreshToken: 'r1', email: 'e@example.com' } }, 'teste')
      logged.log.info({ req: { headers: { authorization: 'Bearer abc' } } }, 'teste')
    } finally {
      await logged.close()
    }
    assert.doesNotMatch(log, /p1|r1|e@example\.com|Bearer abc/)
    assert.match(log, /\[oculto\]/)
  })

  test('JWT_SECRET curto impede a aplicação de subir', async () => {
    await assert.rejects(testApp(db, { jwtSecret: 'curto' }), /32 caracteres/)
  })
})
