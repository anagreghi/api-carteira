import helmet from '@fastify/helmet'
import jwt from '@fastify/jwt'
import rateLimit from '@fastify/rate-limit'
import swagger from '@fastify/swagger'
import swaggerUi from '@fastify/swagger-ui'
import Fastify, { type FastifyError } from 'fastify'
import { pgCode, type Db } from './db.js'
import type { SendEmail } from './mailer.js'
import { authRoutes } from './routes/auth.js'
import { walletRoutes } from './routes/wallet.js'
import { validatorCompiler } from './validation.js'

const intro = (confirmsEmail: boolean) => `Projeto de portfólio: os depósitos são simulados e não há dinheiro real.

**Como testar**
1. Crie duas contas em \`/v1/auth/register\` e não use uma senha real. ${confirmsEmail
  ? 'O código que chega por e-mail\n   confirma cada uma em \`/v1/auth/confirm\`.'
  : 'Invente os e-mails (o do\n   exemplo pode já estar em uso).'}
2. Faça login com a primeira e copie o \`token\`.
3. Clique em **Authorize** e cole o token.
4. Deposite um valor e transfira para o e-mail da segunda conta. Cada pedido novo precisa de uma
   \`idempotency-key\` diferente; repetir a mesma devolve o recibo original, sem cobrar de novo.

Os valores são em centavos: 2500 = R$ 25,00.
[Código no GitHub](https://github.com/anagreghi/api-carteira)`

export async function buildApp(options: {
  db: Db
  jwtSecret: string
  logger?: boolean
  /** Cabeçalho em que o proxy da hospedagem informa o IP real do visitante. */
  clientIpHeader?: string
  /** Com ele, a conta só é criada depois que o dono do e-mail confirma o cadastro. */
  sendEmail?: SendEmail
}) {
  const { db } = options
  if (options.jwtSecret.length < 32) throw new Error('JWT_SECRET precisa de 32 caracteres ou mais')

  const app = Fastify({ logger: options.logger ?? false })

  app.setValidatorCompiler(validatorCompiler)

  app.setErrorHandler<FastifyError>((error, req, reply) => {
    if ((error.statusCode ?? 500) < 500) return reply.send(error)
    // Classe 22 do PostgreSQL: valor que o banco não aceita (ex.: caractere nulo em um texto).
    if (pgCode(error)?.startsWith('22')) {
      return reply.code(400).send({
        statusCode: 400, error: 'Bad Request', message: 'Valor inválido na requisição',
      })
    }
    req.log.error(error)
    return reply.code(500).send({
      statusCode: 500, error: 'Internal Server Error', message: 'Erro interno',
    })
  })

  await app.register(helmet)
  await app.register(jwt, { secret: options.jwtSecret, sign: { expiresIn: '1h' } })
  const ipHeader = options.clientIpHeader?.toLowerCase()
  await app.register(rateLimit, {
    global: false,
    // Atrás de um proxy, req.ip é o do proxy: sem isto, todos dividiriam o mesmo limite.
    keyGenerator: (req) => {
      const ip = ipHeader && req.headers[ipHeader]
      return typeof ip === 'string' && ip ? ip : req.ip
    },
  })
  await app.register(swagger, {
    openapi: {
      info: { title: 'API de carteira digital', version: '1.0.0', description: intro(options.sendEmail !== undefined) },
      components: {
        securitySchemes: { bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } },
      },
    },
  })
  await app.register(swaggerUi, { routePrefix: '/docs', staticCSP: true, theme: { title: 'API de carteira digital' } })

  app.get('/', { schema: { hide: true } }, async (_req, reply) => reply.redirect('/docs'))
  app.get('/health', { schema: { tags: ['Sistema'] } }, async () => {
    await db.query('SELECT 1')
    return { status: 'ok' }
  })
  await app.register(authRoutes, { prefix: '/v1/auth', db, sendEmail: options.sendEmail })
  await app.register(walletRoutes, { prefix: '/v1', db })

  return app
}
