import { env } from './config.js'
import { migrate, openDb } from './db.js'

const db = openDb(env('DATABASE_URL'))
await migrate(db).finally(() => db.end())
console.log('Migrações aplicadas')
