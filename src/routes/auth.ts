import type { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import { Type } from 'typebox'
import type { Db } from '../db.js'
import { httpError } from '../errors.js'
import { hashPassword, verifyPassword } from '../password.js'
import { ApiError, Email } from '../schemas.js'
import { createUser } from '../users.js'

export const authRoutes: FastifyPluginAsyncTypebox<{ db: Db }> = async (app, { db }) => {
  // Usado quando o e-mail não existe, para a resposta levar o mesmo tempo.
  const dummyHash = await hashPassword('senha inexistente')
  const config = { rateLimit: { max: 10, timeWindow: '1 minute' } }

  app.post('/register', {
    config,
    schema: {
      tags: ['Autenticação'],
      summary: 'Criar usuário e carteira',
      body: Type.Object({
        name: Type.String({ minLength: 1, maxLength: 200, pattern: '\\S', examples: ['Ana'] }),
        email: Email,
        password: Type.String({ minLength: 8, maxLength: 128, examples: ['senha-de-teste'] }),
      }),
      response: {
        201: Type.Object({ id: Type.Integer(), name: Type.String(), email: Type.String() }),
        '4xx': ApiError,
      },
    },
  }, async (req, reply) => reply.code(201).send(await createUser(db, req.body)))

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
