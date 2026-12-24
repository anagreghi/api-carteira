import type { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import type { FastifyRequest } from 'fastify'
import { Type } from 'typebox'
import { requireFreshAuth, requireUser } from '../auth.js'
import type { Db } from '../db.js'
import { accountOf, deposit, transfer } from '../ledger.js'
import { ApiError, Email } from '../schemas.js'

const Cents = Type.Integer({
  minimum: 1, maximum: 10_000_000, examples: [2500], description: 'Valor em centavos (até R$ 100.000,00)',
})
const MovementType = Type.Union([Type.Literal('deposit'), Type.Literal('transfer')])
const Receipt = Type.Object({
  id: Type.Integer(),
  type: MovementType,
  amountCents: Type.Integer(),
  description: Type.String(),
  createdAt: Type.String(),
  balanceAfterCents: Type.Integer(),
})
const IdempotencyHeaders = Type.Object({
  'idempotency-key': Type.String({
    minLength: 8, maxLength: 100, examples: ['pedido-0001'],
    description: 'Identificador único do pedido, como um UUID. Use o mesmo ao tentar de novo.',
  }),
})
const secured = [{ bearer: [] }]

/** Pedidos por minuto de cada usuário. Os de transferência são menos porque revelam quem tem conta. */
const limitPerUser = (max: number) => ({
  rateLimit: { max, timeWindow: '1 minute', keyGenerator: (req: FastifyRequest) => `user:${req.user.id}` },
})

/** Transferências acima deste valor (R$ 5.000,00) exigem senha conferida há até 10 minutos. */
export const FRESH_AUTH_TRANSFER_CENTS = 500_000

export const walletRoutes: FastifyPluginAsyncTypebox<{ db: Db }> = async (app, { db }) => {
  app.addHook('onRequest', requireUser(db))

  app.get('/balance', {
    config: limitPerUser(60),
    schema: {
      tags: ['Carteira'], summary: 'Consultar saldo', security: secured,
      response: { 200: Type.Object({ balanceCents: Type.Integer() }), '4xx': ApiError },
    },
  }, async (req) => ({ balanceCents: (await accountOf(db, req.user.id)).balance_cents }))

  app.post('/deposits', {
    config: limitPerUser(60),
    schema: {
      tags: ['Carteira'], summary: 'Depositar (simulado, sem dinheiro real)', security: secured,
      headers: IdempotencyHeaders,
      body: Type.Object({ amountCents: Cents }),
      response: { 201: Receipt, '4xx': ApiError },
    },
  }, async (req, reply) => {
    const { receipt, replayed } = await deposit(db, {
      userId: req.user.id,
      idempotencyKey: req.headers['idempotency-key'],
      amountCents: req.body.amountCents,
    })
    return reply.code(201).header('idempotency-replayed', String(replayed)).send(receipt)
  })

  app.post('/transfers', {
    config: limitPerUser(30),
    schema: {
      tags: ['Carteira'], summary: 'Transferir para outro usuário', security: secured,
      description: 'Acima de R$ 5.000,00, exige reautenticação recente (/v1/auth/reauthenticate).',
      headers: IdempotencyHeaders,
      body: Type.Object({
        toEmail: Type.Unsafe<string>({ ...Email, examples: ['bruno@example.com'] }),
        amountCents: Cents,
        description: Type.Optional(Type.String({ maxLength: 200, examples: ['Almoço'] })),
      }),
      response: { 201: Receipt, '4xx': ApiError },
    },
  }, async (req, reply) => {
    if (req.body.amountCents > FRESH_AUTH_TRANSFER_CENTS) await requireFreshAuth(req, reply)
    const { receipt, replayed } = await transfer(db, {
      userId: req.user.id,
      idempotencyKey: req.headers['idempotency-key'],
      toEmail: req.body.toEmail,
      amountCents: req.body.amountCents,
      description: req.body.description ?? '',
    })
    return reply.code(201).header('idempotency-replayed', String(replayed)).send(receipt)
  })

  app.get('/statement', {
    config: limitPerUser(60),
    schema: {
      tags: ['Carteira'], summary: 'Extrato, do mais recente ao mais antigo', security: secured,
      querystring: Type.Object({
        limit: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, default: 20 })),
        before: Type.Optional(Type.Integer({
          minimum: 1, maximum: Number.MAX_SAFE_INTEGER,
          description: 'nextCursor da página anterior',
        })),
      }),
      response: {
        200: Type.Object({
          entries: Type.Array(Type.Object({
            id: Type.Integer(),
            transactionId: Type.Integer(),
            type: MovementType,
            amountCents: Type.Integer({ description: 'Negativo quando o dinheiro sai' }),
            balanceAfterCents: Type.Integer(),
            counterparty: Type.Union([Type.String(), Type.Null()]),
            description: Type.String(),
            createdAt: Type.String(),
          })),
          nextCursor: Type.Union([Type.Integer(), Type.Null()]),
        }),
        '4xx': ApiError,
      },
    },
  }, async (req) => {
    const limit = req.query.limit ?? 20
    const { rows } = await db.query<{
      id: number; transaction_id: number; type: 'deposit' | 'transfer'; amount_cents: number
      balance_after_cents: number; counterparty: string | null; description: string; created_at: Date
    }>(
      `SELECT e.id, e.transaction_id, t.type, e.amount_cents, e.balance_after_cents,
              u.name AS counterparty, t.description, t.created_at
       FROM accounts own
       JOIN entries e ON e.account_id = own.id
       JOIN transactions t ON t.id = e.transaction_id
       JOIN accounts other ON other.id =
         CASE WHEN t.from_account_id = own.id THEN t.to_account_id ELSE t.from_account_id END
       LEFT JOIN users u ON u.id = other.user_id
       WHERE own.user_id = $1 AND ($2::bigint IS NULL OR e.id < $2)
       ORDER BY e.id DESC LIMIT $3`,
      [req.user.id, req.query.before ?? null, limit + 1], // +1 revela se há outra página
    )
    const page = rows.slice(0, limit)
    return {
      entries: page.map((r) => ({
        id: r.id,
        transactionId: r.transaction_id,
        type: r.type,
        amountCents: r.amount_cents,
        balanceAfterCents: r.balance_after_cents,
        counterparty: r.counterparty,
        description: r.description,
        createdAt: r.created_at.toISOString(),
      })),
      nextCursor: rows.length > limit ? page.at(-1)!.id : null,
    }
  })
}
