import { buildApp } from './app.js'
import { emailConfig, env } from './config.js'
import { migrate, openDb } from './db.js'
import { mailjetMailer } from './mailer.js'

const db = openDb(env('DATABASE_URL'))
await migrate(db)

const email = emailConfig()
const app = await buildApp({
  db,
  jwtSecret: env('JWT_SECRET'),
  logger: true,
  ...(process.env.CLIENT_IP_HEADER && { clientIpHeader: process.env.CLIENT_IP_HEADER }),
  ...(email && { sendEmail: mailjetMailer(email) }),
})
if (!email) app.log.warn('Sem MAILJET_API_KEY, MAILJET_SECRET_KEY e EMAIL_FROM, os e-mails dos cadastros não são confirmados')
db.on('error', (error) => app.log.error(error))
app.addHook('onClose', () => db.end())

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => { void app.close() })
}

await app.listen({ port: Number(env('PORT', '3000')), host: '0.0.0.0' })
