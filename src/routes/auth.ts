import type { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import type { FastifyBaseLogger, FastifyReply, FastifyRequest } from 'fastify'
import { randomUUID } from 'node:crypto'
import { Type } from 'typebox'
import { audit } from '../audit.js'
import { requireFreshAuth, requireUser, signAccessToken } from '../auth.js'
import type { BreachCheck } from '../breach.js'
import type { Db } from '../db.js'
import { httpError } from '../errors.js'
import type { SendEmail } from '../mailer.js'
import { hashPassword, PASSWORD_MAX, PASSWORD_MIN, verifyPassword } from '../password.js'
import { confirmRegistration, requestRegistration } from '../registration.js'
import { ApiError, Email } from '../schemas.js'
import {
  createSession, markFreshAuth, revokeSession, revokeUserSessions, rotateRefreshToken,
} from '../sessions.js'
import { clearFailures, lockedFor, recordFailure, throttleKey } from '../throttle.js'
import { createUser } from '../users.js'

export interface AuthRouteOptions {
  db: Db
  breachCheck: BreachCheck
  /** IP do visitante, já considerando o proxy da hospedagem. */
  clientIp: (req: FastifyRequest) => string
  /** Com ele, a conta só é criada depois que o dono do e-mail confirma o cadastro. */
  sendEmail?: SendEmail | undefined
}

const NewPassword = Type.String({
  minLength: PASSWORD_MIN, maxLength: PASSWORD_MAX, examples: ['uma frase longa que só eu sei'],
  description: `De ${PASSWORD_MIN} a ${PASSWORD_MAX} caracteres, sem regras de composição. ` +
    'Senhas que aparecem em vazamentos conhecidos são recusadas.',
})
const AnyPassword = Type.String({ maxLength: PASSWORD_MAX, examples: ['uma frase longa que só eu sei'] })
const Tokens = Type.Object({
  token: Type.String({ description: 'Token de acesso (JWT), válido por 15 minutos' }),
  tokenType: Type.Literal('Bearer'),
  expiresIn: Type.Integer({ description: 'Segundos até o token de acesso expirar' }),
  refreshToken: Type.String({
    description: 'Use uma única vez em /v1/auth/refresh para obter tokens novos. Guarde só na memória.',
  }),
})
const AccessToken = Type.Object({
  token: Type.String(), tokenType: Type.Literal('Bearer'), expiresIn: Type.Integer(),
})
const User = Type.Object({ id: Type.Integer(), name: Type.String(), email: Type.String() })
const secured = [{ bearer: [] }]
const tags = ['Autenticação']

export const authRoutes: FastifyPluginAsyncTypebox<AuthRouteOptions> = async (
  app, { db, breachCheck, clientIp, sendEmail },
) => {
  // Usado quando o e-mail não existe, para a resposta levar o mesmo tempo.
  const dummyHash = await hashPassword(randomUUID())
  // Limite por IP, além do bloqueio por conta.
  const config = { rateLimit: { max: 10, timeWindow: '1 minute' } }
  const authenticated = requireUser(db)

  /** Recusa senhas vazadas. Se a consulta falhar, segue sem ela e só registra o aviso. */
  async function assertNotBreached(password: string, log: FastifyBaseLogger) {
    let count: number
    try {
      count = await breachCheck(password)
    } catch (error) {
      log.warn({ reason: (error as Error).message },
        'Consulta de senhas vazadas indisponível; cadastro segue sem ela')
      return
    }
    if (count > 0) {
      throw httpError(422,
        'Esta senha aparece em vazamentos de dados conhecidos. Escolha outra.', 'senha_vazada')
    }
  }

  /**
   * Confere a senha de um usuário (ou de ninguém, se o e-mail não existe) respeitando o
   * bloqueio por conta. Refaz o hash se ele for de um formato antigo.
   */
  async function checkPassword(
    req: FastifyRequest, reply: FastifyReply, email: string, password: string,
    user: { id: number; password_hash: string } | undefined, wrong: () => Error,
  ) {
    const ip = clientIp(req)
    const key = throttleKey(email)
    const wait = await lockedFor(db, key)
    if (wait) {
      await audit(db, { event: 'login_fail', userId: user?.id ?? null, ip, details: { reason: 'locked' } })
      reply.header('retry-after', String(wait))
      throw httpError(429,
        'Muitas tentativas com esta conta. Tente de novo em alguns minutos.', 'conta_bloqueada')
    }
    const { valid, needsRehash } = await verifyPassword(password, user?.password_hash ?? dummyHash)
    if (!user || !valid) {
      const lockedNow = await recordFailure(db, key)
      await audit(db, {
        event: 'login_fail', userId: user?.id ?? null, ip,
        details: { reason: user ? 'wrong_password' : 'unknown_user' },
      })
      if (lockedNow) await audit(db, { event: 'lockout', userId: user?.id ?? null, ip })
      throw wrong()
    }
    await clearFailures(db, key)
    if (needsRehash) {
      await db.query('UPDATE users SET password_hash = $1 WHERE id = $2',
        [await hashPassword(password), user.id])
    }
    return { ip, rehashed: needsRehash }
  }

  const findUser = async (by: { email: string } | { id: number }) => {
    const { rows } = await db.query<{ id: number; email: string; password_hash: string }>(
      'SELECT id, email, password_hash FROM users WHERE email = $1 OR id = $2',
      'email' in by ? [by.email, null] : [null, by.id],
    )
    return rows[0]
  }

  app.post('/register', {
    config,
    schema: {
      tags,
      summary: sendEmail ? 'Pedir cadastro (o código chega por e-mail)' : 'Criar usuário e carteira',
      body: Type.Object({
        name: Type.String({ minLength: 1, maxLength: 200, pattern: '\\S', examples: ['Ana'] }),
        email: Email,
        password: NewPassword,
      }),
      response: {
        201: Type.Object(User.properties, { description: 'Conta criada, quando a API não confirma e-mails' }),
        202: Type.Object({ message: Type.String() }, { description: 'Pedido recebido; falta confirmar o e-mail' }),
        '4xx': ApiError,
      },
    },
  }, async (req, reply) => {
    // A consulta só depende da senha: recusar uma senha vazada não revela se o e-mail tem conta.
    await assertNotBreached(req.body.password, req.log)
    if (!sendEmail) {
      const { password, ...input } = req.body
      const user = await createUser(db, { ...input, passwordHash: await hashPassword(password) })
      await audit(db, { event: 'register', userId: user.id, ip: clientIp(req) })
      return reply.code(201).send(user)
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
        tags,
        summary: 'Confirmar o e-mail e criar usuário e carteira',
        description: 'Pede o código recebido por e-mail e a mesma senha escolhida no cadastro.',
        body: Type.Object({
          token: Type.String({ minLength: 1, maxLength: 100, description: 'Código recebido por e-mail' }),
          password: AnyPassword,
        }),
        response: { 201: User, '4xx': ApiError },
      },
    }, async (req, reply) => {
      const user = await confirmRegistration(db, req.body)
      await audit(db, { event: 'register', userId: user.id, ip: clientIp(req), details: { emailConfirmed: true } })
      return reply.code(201).send(user)
    })
  }

  app.post('/login', {
    config,
    schema: {
      tags,
      summary: 'Entrar: devolve token de acesso (15 min) e refresh token',
      description: 'Depois de 10 senhas erradas em 15 minutos, a conta fica bloqueada por 15 minutos (429).',
      body: Type.Object({ email: Email, password: AnyPassword }),
      response: { 200: Tokens, '4xx': ApiError },
    },
  }, async (req, reply) => {
    const email = req.body.email.toLowerCase()
    const user = await findUser({ email })
    const { ip, rehashed } = await checkPassword(req, reply, email, req.body.password, user,
      () => httpError(401, 'E-mail ou senha incorretos', 'credenciais_invalidas'))
    const { session, refreshToken } = await createSession(db, user!.id)
    await audit(db, { event: 'login_ok', userId: user!.id, ip, details: { sessionId: session.id, rehashed } })
    return { ...signAccessToken(app, session), refreshToken }
  })

  app.post('/refresh', {
    config,
    schema: {
      tags,
      summary: 'Trocar o refresh token por tokens novos',
      description: 'Cada refresh token vale uma vez. Reusar um token já trocado encerra a sessão. ' +
        'A sessão expira após 15 minutos parada ou 12 horas depois do login.',
      body: Type.Object({ refreshToken: Type.String({ minLength: 1, maxLength: 100 }) }),
      response: { 200: Tokens, '4xx': ApiError },
    },
  }, async (req) => {
    const result = await rotateRefreshToken(db, req.body.refreshToken)
    if (result.status === 'reused') {
      await audit(db, {
        event: 'refresh_reuse', userId: result.session.userId, ip: clientIp(req),
        details: { sessionId: result.session.id },
      })
    }
    if (result.status !== 'ok') {
      throw httpError(401, 'Refresh token inválido ou expirado; faça login de novo', 'refresh_invalido')
    }
    return { ...signAccessToken(app, result.session), refreshToken: result.refreshToken }
  })

  app.post('/reauthenticate', {
    config,
    onRequest: authenticated,
    schema: {
      tags, security: secured,
      summary: 'Confirmar a senha antes de uma ação sensível',
      description: 'Libera, por 10 minutos, trocar a senha, encerrar todas as sessões e ' +
        'transferências acima de R$ 5.000,00.',
      body: Type.Object({ password: AnyPassword }),
      response: { 200: AccessToken, '4xx': ApiError },
    },
  }, async (req, reply) => {
    const user = (await findUser({ id: req.user.id }))!
    const { ip } = await checkPassword(req, reply, user.email, req.body.password, user,
      () => httpError(403, 'Senha incorreta', 'senha_incorreta'))
    const session = await markFreshAuth(db, req.user.sessionId)
    await audit(db, { event: 'reauth', userId: user.id, ip, details: { sessionId: session.id } })
    return signAccessToken(app, session)
  })

  app.post('/password', {
    config,
    onRequest: [authenticated, requireFreshAuth],
    schema: {
      tags, security: secured,
      summary: 'Trocar a senha (exige reautenticação recente)',
      description: 'Encerra todas as outras sessões do usuário.',
      body: Type.Object({ currentPassword: AnyPassword, newPassword: NewPassword }),
      response: { 204: Type.Null(), '4xx': ApiError },
    },
  }, async (req, reply) => {
    const user = (await findUser({ id: req.user.id }))!
    const { ip } = await checkPassword(req, reply, user.email, req.body.currentPassword, user,
      () => httpError(403, 'Senha atual incorreta', 'senha_incorreta'))
    await assertNotBreached(req.body.newPassword, req.log)
    await db.query('UPDATE users SET password_hash = $1 WHERE id = $2',
      [await hashPassword(req.body.newPassword), user.id])
    const revoked = await revokeUserSessions(db, user.id, 'password_change', req.user.sessionId)
    await audit(db, { event: 'password_change', userId: user.id, ip, details: { sessionsRevoked: revoked } })
    return reply.code(204).send(null)
  })

  app.post('/logout', {
    onRequest: authenticated,
    schema: {
      tags, security: secured, summary: 'Encerrar esta sessão',
      response: { 204: Type.Null(), '4xx': ApiError },
    },
  }, async (req, reply) => {
    await revokeSession(db, req.user.sessionId, 'logout')
    await audit(db, {
      event: 'logout', userId: req.user.id, ip: clientIp(req), details: { sessionId: req.user.sessionId },
    })
    return reply.code(204).send(null)
  })

  app.post('/logout-all', {
    onRequest: [authenticated, requireFreshAuth],
    schema: {
      tags, security: secured,
      summary: 'Encerrar todas as sessões, inclusive esta (exige reautenticação recente)',
      response: { 204: Type.Null(), '4xx': ApiError },
    },
  }, async (req, reply) => {
    const revoked = await revokeUserSessions(db, req.user.id, 'logout_all')
    await audit(db, {
      event: 'logout_all', userId: req.user.id, ip: clientIp(req), details: { sessionsRevoked: revoked },
    })
    return reply.code(204).send(null)
  })
}
