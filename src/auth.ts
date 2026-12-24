import '@fastify/jwt'
import { randomUUID } from 'node:crypto'
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import type { Db } from './db.js'
import { httpError } from './errors.js'
import { ACCESS_TTL_SECONDS, FRESH_AUTH_SECONDS, touchSession, type Session } from './sessions.js'

declare module '@fastify/jwt' {
  interface FastifyJWT {
    /** sub = id do usuário, sid = sessão, auth_time = quando a senha foi conferida. */
    payload: { sub: string; sid: string; auth_time: number; jti: string }
    user: { id: number; sessionId: string; authTime: number }
  }
}

export const JWT_ALGORITHM = 'HS256'

/** Assina um token de acesso de no máximo 15 minutos, sem passar do fim da sessão. */
export function signAccessToken(app: FastifyInstance, session: Session) {
  const remaining = Math.floor((session.expiresAt.getTime() - Date.now()) / 1000)
  const expiresIn = Math.max(1, Math.min(ACCESS_TTL_SECONDS, remaining))
  const token = app.jwt.sign({
    sub: String(session.userId),
    sid: session.id,
    auth_time: Math.floor(session.authTime.getTime() / 1000),
    jti: randomUUID(),
  }, { expiresIn }) // número = segundos
  return { token, tokenType: 'Bearer' as const, expiresIn }
}

const unauthorized = () => httpError(401, 'Token ausente, inválido ou expirado', 'token_invalido')

/**
 * Exige um token de acesso válido e uma sessão ainda aberta. Conferir a sessão no banco é o
 * que faz o logout valer na hora, e não só quando o token expira.
 */
export const requireUser = (db: Db) => async (req: FastifyRequest) => {
  try {
    await req.jwtVerify()
  } catch {
    throw unauthorized()
  }
  const session = await touchSession(db, req.user.sessionId, req.user.id)
  if (!session) throw unauthorized()
  // O banco é a fonte de verdade: a reautenticação atualiza auth_time na hora.
  req.user.authTime = Math.floor(session.authTime.getTime() / 1000)
}

/**
 * Para ações sensíveis: a senha precisa ter sido conferida há no máximo 10 minutos. Caso
 * contrário, 401 com o desafio de RFC 9470 para o cliente pedir a senha de novo.
 */
export async function requireFreshAuth(req: FastifyRequest, reply: FastifyReply) {
  const age = Math.floor(Date.now() / 1000) - req.user.authTime
  if (age <= FRESH_AUTH_SECONDS) return
  reply.header('www-authenticate',
    `Bearer error="insufficient_user_authentication", max_age=${FRESH_AUTH_SECONDS}`)
  throw httpError(401,
    'Confirme a senha em /v1/auth/reauthenticate para continuar (vale por 10 minutos)',
    'reautenticacao_necessaria')
}
