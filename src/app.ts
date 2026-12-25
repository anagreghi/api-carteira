import cors from '@fastify/cors'
import helmet from '@fastify/helmet'
import jwt from '@fastify/jwt'
import rateLimit from '@fastify/rate-limit'
import swagger from '@fastify/swagger'
import swaggerUi from '@fastify/swagger-ui'
import Fastify, { type FastifyError, type FastifyRequest } from 'fastify'
import { JWT_ALGORITHM } from './auth.js'
import { hibpBreachCheck, type BreachCheck } from './breach.js'
import { pgCode, type Db } from './db.js'
import type { SendEmail } from './mailer.js'
import { authRoutes } from './routes/auth.js'
import { walletRoutes } from './routes/wallet.js'
import { validatorCompiler } from './validation.js'

const intro = (confirmsEmail: boolean) => `Projeto de portfólio: os depósitos são simulados e não há dinheiro real.

**Como testar**
1. Crie duas contas em \`/v1/auth/register\` e não use uma senha real. A senha precisa de 15
   caracteres ou mais: uma frase serve. ${confirmsEmail
  ? 'O código que chega por e-mail confirma cada uma\n   em \`/v1/auth/confirm\`.'
  : 'Invente os e-mails (o do exemplo pode já estar\n   em uso).'}
2. Faça login com a primeira e copie o \`token\` (vale 15 minutos; renove com o
   \`refreshToken\` em \`/v1/auth/refresh\`).
3. Clique em **Authorize** e cole o token.
4. Deposite um valor e transfira para o e-mail da segunda conta. Cada pedido novo precisa de uma
   \`idempotency-key\` diferente; repetir a mesma devolve o recibo original, sem cobrar de novo.

Os valores são em centavos: 2500 = R$ 25,00. Transferências acima de R$ 5.000,00, trocar a senha
e encerrar todas as sessões pedem a senha de novo em \`/v1/auth/reauthenticate\` (vale 10 minutos).
[Código no GitHub](https://github.com/greghiapm/api-carteira)`

/** CSP da página /docs: scripts só do próprio servidor; estilos inline só porque o Swagger UI usa. */
const DOCS_CSP = "default-src 'none'; script-src 'self'; script-src-attr 'none'; " +
  "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; " +
  "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"

/**
 * Configuração do log: nada de senha, token, e-mail ou cabeçalho de autorização, mesmo que
 * alguém registre o corpo de uma requisição por engano.
 */
export const loggerOptions = {
  level: 'info',
  redact: {
    paths: [
      'req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]',
      'password', 'currentPassword', 'newPassword', 'token', 'refreshToken', 'email', 'toEmail',
      '*.password', '*.currentPassword', '*.newPassword', '*.token', '*.refreshToken',
      '*.email', '*.toEmail', 'err.detail', 'err.parameters',
    ],
    censor: '[oculto]',
  },
}

export async function buildApp(options: {
  db: Db
  jwtSecret: string
  /** true para registrar no terminal; um stream para os testes lerem o log. */
  logger?: boolean | { stream: NodeJS.WritableStream }
  /** Cabeçalho em que o proxy da hospedagem informa o IP real do visitante. */
  clientIpHeader?: string
  /** Origens com permissão de CORS. Vazio (padrão): nenhuma. */
  corsOrigins?: string[]
  /** Consulta de senhas vazadas. Padrão: Have I Been Pwned. Os testes trocam por uma falsa. */
  breachCheck?: BreachCheck
  jwtIssuer?: string
  jwtAudience?: string
  /** Com ele, a conta só é criada depois que o dono do e-mail confirma o cadastro. */
  sendEmail?: SendEmail
}) {
  const { db } = options
  if (options.jwtSecret.length < 32) throw new Error('JWT_SECRET precisa de 32 caracteres ou mais')
  const issuer = options.jwtIssuer ?? 'api-carteira'
  const audience = options.jwtAudience ?? 'api-carteira'

  const app = Fastify({
    logger: options.logger
      ? { ...loggerOptions, ...(typeof options.logger === 'object' && { stream: options.logger.stream }) }
      : false,
    bodyLimit: 64 * 1024,
  })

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

  // Cabeçalhos de segurança. A API só devolve JSON, então a CSP proíbe tudo; a página /docs
  // tem a própria CSP, mais abaixo.
  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"],
      },
    },
    strictTransportSecurity: { maxAge: 63_072_000, includeSubDomains: true },
    referrerPolicy: { policy: 'no-referrer' },
  })
  // CORS fechado por padrão: só as origens listadas em CORS_ORIGINS. Sem cookies.
  await app.register(cors, {
    origin: options.corsOrigins?.length ? options.corsOrigins : false,
    methods: ['GET', 'POST'],
    allowedHeaders: ['authorization', 'content-type', 'idempotency-key'],
    exposedHeaders: ['idempotency-replayed', 'retry-after', 'www-authenticate'],
    credentials: false,
    maxAge: 600,
  })
  // Respostas com saldo, extrato ou tokens não podem ficar em cache.
  app.addHook('onRequest', async (req, reply) => {
    if (req.url.startsWith('/v1/')) reply.header('cache-control', 'no-store')
  })

  // Algoritmo fixo (sem "none" nem troca de algoritmo) e todas as claims conferidas.
  await app.register(jwt, {
    secret: options.jwtSecret,
    sign: { algorithm: JWT_ALGORITHM, iss: issuer, aud: audience },
    verify: {
      algorithms: [JWT_ALGORITHM],
      allowedIss: issuer,
      allowedAud: audience,
      requiredClaims: ['iss', 'aud', 'exp', 'iat', 'jti', 'sub', 'sid', 'auth_time'],
    },
    formatUser: (p) => ({ id: Number(p.sub), sessionId: p.sid, authTime: p.auth_time }),
  })
  const ipHeader = options.clientIpHeader?.toLowerCase()
  // Atrás de um proxy, req.ip é o do proxy: sem isto, todos dividiriam o mesmo limite.
  const clientIp = (req: FastifyRequest) => {
    const ip = ipHeader && req.headers[ipHeader]
    return typeof ip === 'string' && ip ? ip : req.ip
  }
  await app.register(rateLimit, { global: false, keyGenerator: clientIp })
  await app.register(swagger, {
    openapi: {
      info: { title: 'API de carteira digital', version: '1.0.0', description: intro(options.sendEmail !== undefined) },
      components: {
        securitySchemes: { bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } },
      },
    },
  })
  await app.register(swaggerUi, {
    routePrefix: '/docs', theme: { title: 'API de carteira digital' }, staticCSP: DOCS_CSP,
  })

  app.get('/', { schema: { hide: true } }, async (_req, reply) => reply.redirect('/docs'))
  app.get('/health', { schema: { tags: ['Sistema'] } }, async () => {
    await db.query('SELECT 1')
    return { status: 'ok' }
  })
  await app.register(authRoutes, {
    prefix: '/v1/auth', db, clientIp, breachCheck: options.breachCheck ?? hibpBreachCheck(),
    sendEmail: options.sendEmail,
  })
  await app.register(walletRoutes, { prefix: '/v1', db })

  return app
}
