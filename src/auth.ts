import '@fastify/jwt'
import type { FastifyRequest } from 'fastify'
import { httpError } from './errors.js'

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: { id: number }
    user: { id: number }
  }
}

export async function requireUser(req: FastifyRequest) {
  try {
    await req.jwtVerify()
  } catch {
    throw httpError(401, 'Token ausente, inválido ou expirado')
  }
}
