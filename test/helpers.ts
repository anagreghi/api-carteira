import { randomUUID } from 'node:crypto'
import { buildApp } from '../src/app.js'
import { migrate, openDb } from '../src/db.js'

/** Senha de teste que passa na regra de tamanho. Não é usada em lugar nenhum fora daqui. */
export const PASSWORD = 'frase de teste bem comprida'
/** Senha que a consulta falsa de vazamentos considera vazada. */
export const LEAKED = 'senha vazada em algum lugar'

/** Consulta de vazamentos sem rede: só LEAKED aparece; 'offline' simula a API fora do ar. */
export const fakeBreachCheck = (mode: { offline?: boolean } = {}) => async (password: string) => {
  if (mode.offline) throw new Error('fora do ar')
  return password === LEAKED ? 42 : 0
}

/** Cria um banco próprio para o arquivo de teste e devolve a função que o remove. */
export async function createTestDb() {
  const baseUrl = process.env.TEST_DATABASE_URL ?? 'postgres://postgres:postgres@localhost:5432/postgres'
  const dbName = `test_${randomUUID().replaceAll('-', '')}`
  const root = openDb(baseUrl)
  await root.query(`CREATE DATABASE ${dbName}`)
  const url = new URL(baseUrl)
  url.pathname = dbName
  const db = openDb(url.href)
  await migrate(db)
  await migrate(db) // aplicar de novo não pode falhar
  const drop = async () => {
    await db.end()
    await root.query(`DROP DATABASE IF EXISTS ${dbName}`)
    await root.end()
  }
  return { db, drop }
}

export const testApp = (db: Awaited<ReturnType<typeof createTestDb>>['db'], extra: Partial<Parameters<typeof buildApp>[0]> = {}) =>
  buildApp({
    db, jwtSecret: 'x'.repeat(32), clientIpHeader: 'CF-Connecting-IP', breachCheck: fakeBreachCheck(),
    ...extra,
  })
