import { buildApp } from './app.js'
import { emailConfig, env } from './config.js'
import { migrate, openDb } from './db.js'
import { mailjetMailer } from './mailer.js'

// Segredos só vêm do ambiente. Sem um JWT_SECRET forte, o servidor nem sobe.
const jwtSecret = env('JWT_SECRET')
if (jwtSecret.length < 32) throw new Error('JWT_SECRET precisa de 32 caracteres ou mais')

const db = openDb(env('DATABASE_URL'))
await migrate(db)

const email = emailConfig()
const app = await buildApp({
  db,
  jwtSecret,
  logger: true,
  ...(process.env.CLIENT_IP_HEADER && { clientIpHeader: process.env.CLIENT_IP_HEADER }),
  ...(process.env.JWT_ISSUER && { jwtIssuer: process.env.JWT_ISSUER }),
  ...(process.env.JWT_AUDIENCE && { jwtAudience: process.env.JWT_AUDIENCE }),
  corsOrigins: (process.env.CORS_ORIGINS ?? '').split(',').map((o) => o.trim()).filter(Boolean),
  ...(email && { sendEmail: mailjetMailer(email) }),
})
if (!email) app.log.warn('Sem as variáveis do Mailjet, os e-mails dos cadastros não são confirmados')
db.on('error', (error) => app.log.error(error))
app.addHook('onClose', () => db.end())

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => { void app.close() })
}

await app.listen({ port: Number(env('PORT', '3000')), host: '0.0.0.0' })
