import type { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import { Type } from 'typebox'
import type { Db } from '../db.js'
import { httpError } from '../errors.js'
import type { SendEmail } from '../mailer.js'
import { hashPassword, verifyPassword } from '../password.js'
import { confirmRegistration, requestRegistration } from '../registration.js'
import { ApiError, Email } from '../schemas.js'
import { createUser } from '../users.js'

export const authRoutes: FastifyPluginAsyncTypebox<{
  db: Db
  sendEmail?: SendEmail | undefined
}> = async (app, { db, sendEmail }) => {
  // Usado quando o e-mail não existe, para a resposta levar o mesmo tempo.
  const dummyHash = await hashPassword('senha inexistente')
  const config = { rateLimit: { max: 10, timeWindow: '1 minute' } }

  const User = Type.Object({ id: Type.Integer(), name: Type.String(), email: Type.String() })
  const Password = Type.String({ minLength: 8, maxLength: 128, examples: ['senha-de-teste'] })

  app.post('/register', {
    config,
    schema: {
      tags: ['Autenticação'],
      summary: sendEmail ? 'Pedir cadastro (o código chega por e-mail)' : 'Criar usuário e carteira',
      body: Type.Object({
        name: Type.String({ minLength: 1, maxLength: 200, pattern: '\\S', examples: ['Ana'] }),
        email: Email,
        password: Password,
      }),
      response: {
        201: Type.Object(User.properties, { description: 'Conta criada, quando a API não confirma e-mails' }),
        202: Type.Object({ message: Type.String() }, { description: 'Pedido recebido; falta confirmar o e-mail' }),
        '4xx': ApiError,
      },
    },
  }, async (req, reply) => {
    if (!sendEmail) {
      const { password, ...user } = req.body
      return reply.code(201).send(await createUser(db, { ...user, passwordHash: await hashPassword(password) }))
    }
    // Sem esperar o envio: nem a resposta nem o tempo dela revelam se o e-mail já tem conta.
    requestRegistration(db, sendEmail, req.body)
      .catch((error: unknown) => req.log.error(error, 'Falha ao pedir a confirmação do cadastro'))
    return reply.code(202).send({ message: 'Se o e-mail puder ser cadastrado, você receberá um código para confirmar' })
  })

  if (sendEmail) {
    app.post('/confirm', {
      config,
      schema: {
        tags: ['Autenticação'],
        summary: 'Confirmar o e-mail e criar usuário e carteira',
        body: Type.Object({
          token: Type.String({ minLength: 1, maxLength: 100, description: 'Código recebido por e-mail' }),
          password: Password,
        }),
        response: { 201: User, '4xx': ApiError },
      },
    }, async (req, reply) => reply.code(201).send(await confirmRegistration(db, req.body)))
  }

  app.post('/login', {
    config,
    schema: {
      tags: ['Autenticação'],
      summary: 'Obter token de acesso (válido por 1 hora)',
      body: Type.Object({ email: Email,
        password: Type.String({ maxLength: 128, examples: ['senha-de-teste'] }),
      }),
      response: { 200: Type.Object({ token: Type.String() }), '4xx': ApiError },
    },
  }, async (req) => {
    const { rows } = await db.query<{ id: number; password_hash: string }>(
      'SELECT id, password_hash FROM users WHERE email = $1', [req.body.email.toLowerCase()],
    )
    const user = rows[0]
    const valid = await verifyPassword(req.body.password, user?.password_hash ?? dummyHash)
    if (!user || !valid) throw httpError(401, 'E-mail ou senha incorretos')
    return { token: app.jwt.sign({ id: user.id }) }
  })
}
