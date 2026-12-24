import assert from 'node:assert/strict'
import { afterEach, mock, test } from 'node:test'
import { emailConfig } from '../src/config.js'
import { mailjetMailer } from '../src/mailer.js'

const send = mailjetMailer({ apiKey: 'chave', secretKey: 'segredo', from: 'carteira@example.com' })
const email = { to: 'ana@example.com', subject: 'Seu código', text: 'Código: 123' }

const reply = (status: number, body: string) =>
  mock.method(globalThis, 'fetch', async () => new Response(body, { status }))

afterEach(() => mock.restoreAll())

test('envia a mensagem no formato do Mailjet, com a chave e o segredo', async () => {
  const fetched = reply(200, JSON.stringify({ Messages: [{ Status: 'success' }] }))
  await send(email)
  const [url, init] = fetched.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, 'https://api.mailjet.com/v3.1/send')
  assert.equal(new Headers(init.headers).get('authorization'), `Basic ${btoa('chave:segredo')}`)
  assert.deepEqual(JSON.parse(String(init.body)), {
    Messages: [{
      From: { Email: 'carteira@example.com', Name: 'API de carteira' },
      To: [{ Email: 'ana@example.com' }],
      Subject: 'Seu código',
      TextPart: 'Código: 123',
    }],
  })
})

test('recusa do Mailjet vira erro com o código e sem o e-mail da pessoa', async () => {
  const errors = [{ ErrorCode: 'send-0008', ErrorMessage: 'ana@example.com' }]
  const cases: [number, string, RegExp][] = [
    [200, JSON.stringify({ Messages: [{ Status: 'error', Errors: errors }] }), /HTTP 200, send-0008/],
    [401, JSON.stringify({ ErrorCode: 'mj-0015', ErrorMessage: 'x' }), /HTTP 401, mj-0015/],
    [502, '<html>', /HTTP 502, sem código/],
  ]
  for (const [status, body, expected] of cases) {
    reply(status, body)
    await assert.rejects(send(email), (error: Error) =>
      expected.test(error.message) && !error.message.includes('ana@example.com'))
    mock.restoreAll()
  }
})

test('a configuração exige as três variáveis juntas', () => {
  const names = ['MAILJET_API_KEY', 'MAILJET_SECRET_KEY', 'EMAIL_FROM'] as const
  const before = names.map((name) => process.env[name])
  try {
    for (const name of names) delete process.env[name]
    assert.equal(emailConfig(), undefined)
    process.env.MAILJET_API_KEY = 'a'
    process.env.EMAIL_FROM = 'b@example.com'
    assert.throws(emailConfig, /MAILJET_SECRET_KEY/)
    process.env.MAILJET_SECRET_KEY = 'c'
    assert.deepEqual(emailConfig(), { apiKey: 'a', secretKey: 'c', from: 'b@example.com' })
  } finally {
    names.forEach((name, i) => {
      if (before[i] === undefined) delete process.env[name]
      else process.env[name] = before[i]
    })
  }
})
