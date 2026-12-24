import { buildApp } from './app.js'
import { env } from './config.js'
import { migrate, openDb } from './db.js'

const db = openDb(env('DATABASE_URL'))
await migrate(db)

const app = await buildApp({
  db,
  jwtSecret: env('JWT_SECRET'),
  logger: true,
  ...(process.env.CLIENT_IP_HEADER && { clientIpHeader: process.env.CLIENT_IP_HEADER }),
})
db.on('error', (error) => app.log.error(error))
app.addHook('onClose', () => db.end())

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => { void app.close() })
}

await app.listen({ port: Number(env('PORT', '3000')), host: '0.0.0.0' })
