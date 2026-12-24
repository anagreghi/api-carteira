import { readdir, readFile } from 'node:fs/promises'
import pg from 'pg'

export type Db = pg.Pool
export type Client = pg.PoolClient

// bigint chega como texto. Em centavos, os valores daqui cabem com folga em um number.
pg.types.setTypeParser(pg.types.builtins.INT8, Number)

export const openDb = (connectionString: string): Db => new pg.Pool({ connectionString })

/** Executa tudo ou nada: qualquer erro desfaz as alterações. */
export async function inTransaction<T>(db: Db, work: (client: Client) => Promise<T>): Promise<T> {
  const client = await db.connect()
  let broken = false
  try {
    await client.query('BEGIN')
    const result = await work(client)
    await client.query('COMMIT')
    return result
  } catch (error) {
    // Se nem o ROLLBACK funcionar, a conexão é descartada em vez de voltar ao pool.
    await client.query('ROLLBACK').catch(() => { broken = true })
    throw error
  } finally {
    client.release(broken)
  }
}

const MIGRATIONS = new URL('../migrations/', import.meta.url)

/** Aplica, em ordem e uma única vez, os arquivos de migrations/. */
export const migrate = (db: Db) => inTransaction(db, async (client) => {
  // Evita que duas instâncias migrem ao mesmo tempo.
  await client.query('SELECT pg_advisory_xact_lock(727002)')
  await client.query('CREATE TABLE IF NOT EXISTS migrations (name text PRIMARY KEY)')
  const { rows } = await client.query<{ name: string }>('SELECT name FROM migrations')
  const applied = new Set(rows.map((r) => r.name))
  for (const name of (await readdir(MIGRATIONS)).sort()) {
    if (!name.endsWith('.sql') || applied.has(name)) continue
    await client.query(await readFile(new URL(name, MIGRATIONS), 'utf8'))
    await client.query('INSERT INTO migrations (name) VALUES ($1)', [name])
  }
})

/** Código de erro do PostgreSQL, por exemplo 23505 (valor único repetido). */
export const pgCode = (error: unknown) =>
  error instanceof pg.DatabaseError ? error.code : undefined
