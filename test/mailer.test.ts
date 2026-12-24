import assert from 'node:assert/strict'
import { test } from 'node:test'
import { mailjetMailer } from '../src/mailer.js'

const send = mailjetMailer({ apiKey: 'chave', secretKey: 'segredo', from: 'remetente@example.com' })
const email = { to: 'ana@example.com', subject: 'Assunto', text: 'Texto' }

test('envia no formato da Mailjet', async (t) => {
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => new Response('{}'))
  await send(email)

  const [url, init] = fetchMock.mock.calls[0]!.arguments as unknown as [string, RequestInit]
  assert.equal(url, 'https://api.mailjet.com/v3.1/send')
  assert.equal(new Headers(init.headers).get('authorization'), `Basic ${btoa('chave:segredo')}`)
  assert.deepEqual(JSON.parse(init.body as string), {
    Messages: [{
      From: { Name: 'API de carteira', Email: 'remetente@example.com' },
      To: [{ Email: 'ana@example.com' }],
      Subject: 'Assunto',
      TextPart: 'Texto',
    }],
  })
})

test('a recusa vira erro sem expor o destinatário', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response('ana@example.com', { status: 401 }))
  await assert.rejects(send(email), { message: 'A Mailjet recusou o envio (HTTP 401)' })
})
