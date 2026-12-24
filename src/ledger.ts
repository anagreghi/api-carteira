import { inTransaction, type Db } from './db.js'
import { httpError } from './errors.js'

export interface Movement {
  userId: number
  idempotencyKey: string
  type: 'deposit' | 'transfer'
  fromAccountId: number
  toAccountId: number
  amountCents: number
  description: string
}

export interface Receipt {
  id: number
  type: 'deposit' | 'transfer'
  amountCents: number
  description: string
  createdAt: string
  /** Saldo de quem fez o pedido, logo após a operação. */
  balanceAfterCents: number
}

interface TransactionRow {
  id: number
  type: 'deposit' | 'transfer'
  from_account_id: number
  to_account_id: number
  amount_cents: number
  description: string
  created_at: Date
}

/**
 * Move dinheiro entre duas contas. É o único lugar do código que altera saldos.
 * Repetir a mesma chave de idempotência devolve o recibo original, sem mover de novo.
 */
export const move = (db: Db, m: Movement): Promise<{ receipt: Receipt; replayed: boolean }> =>
  inTransaction(db, async (client) => {
    // Se outro pedido com a mesma chave estiver em andamento, o INSERT espera ele terminar.
    const inserted = await client.query<TransactionRow>(
      `INSERT INTO transactions
         (user_id, idempotency_key, type, from_account_id, to_account_id, amount_cents, description)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (user_id, idempotency_key) DO NOTHING RETURNING *`,
      [m.userId, m.idempotencyKey, m.type, m.fromAccountId, m.toAccountId, m.amountCents, m.description],
    )
    const ownAccountId = m.type === 'deposit' ? m.toAccountId : m.fromAccountId
    const toReceipt = (t: TransactionRow, balanceAfterCents: number): Receipt => ({
      id: t.id,
      type: t.type,
      amountCents: t.amount_cents,
      description: t.description,
      createdAt: t.created_at.toISOString(),
      balanceAfterCents,
    })

    const created = inserted.rows[0]
    if (!created) {
      const { rows } = await client.query<TransactionRow & { balance_after_cents: number }>(
        `SELECT t.*, e.balance_after_cents FROM transactions t
         LEFT JOIN entries e ON e.transaction_id = t.id AND e.account_id = $3
         WHERE t.user_id = $1 AND t.idempotency_key = $2`,
        [m.userId, m.idempotencyKey, ownAccountId],
      )
      const t = rows[0]!
      const same = t.type === m.type && t.from_account_id === m.fromAccountId &&
        t.to_account_id === m.toAccountId && t.amount_cents === m.amountCents &&
        t.description === m.description
      if (!same) throw httpError(422, 'Idempotency-Key já usada em um pedido diferente')
      return { receipt: toReceipt(t, t.balance_after_cents), replayed: true }
    }

    // Bloqueia as contas sempre na ordem do id. Sem isso, A→B e B→A ao mesmo tempo
    // poderiam esperar um pelo outro para sempre (deadlock). NO KEY porque o INSERT acima
    // já segura as duas linhas por causa das chaves estrangeiras; FOR UPDATE conflitaria.
    const accounts = await client.query<{ id: number; user_id: number | null; balance_cents: number }>(
      'SELECT * FROM accounts WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE',
      [[m.fromAccountId, m.toAccountId]],
    )
    const from = accounts.rows.find((a) => a.id === m.fromAccountId)!
    if (from.user_id !== null && from.balance_cents < m.amountCents) {
      throw httpError(422, 'Saldo insuficiente')
    }

    const { rows: balances } = await client.query<{ account_id: number; balance_after_cents: number }>(
      `WITH delta (account_id, amount) AS (VALUES ($2::int, -$4::bigint), ($3::int, $4::bigint)),
       updated AS (
         UPDATE accounts a SET balance_cents = a.balance_cents + d.amount
         FROM delta d WHERE a.id = d.account_id
         RETURNING a.id, d.amount, a.balance_cents
       )
       INSERT INTO entries (transaction_id, account_id, amount_cents, balance_after_cents)
       SELECT $1, id, amount, balance_cents FROM updated
       RETURNING account_id, balance_after_cents`,
      [created.id, m.fromAccountId, m.toAccountId, m.amountCents],
    )
    const own = balances.find((b) => b.account_id === ownAccountId)!
    return { receipt: toReceipt(created, own.balance_after_cents), replayed: false }
  })

export async function accountOf(db: Db, userId: number) {
  const { rows } = await db.query<{ id: number; balance_cents: number }>(
    'SELECT id, balance_cents FROM accounts WHERE user_id = $1', [userId],
  )
  if (!rows[0]) throw httpError(401, 'Usuário não encontrado')
  return rows[0]
}

export const deposit = async (
  db: Db, input: { userId: number; idempotencyKey: string; amountCents: number },
) => {
  const own = await accountOf(db, input.userId)
  const external = await db.query<{ id: number }>('SELECT id FROM accounts WHERE user_id IS NULL')
  return move(db, {
    ...input, type: 'deposit', description: 'Depósito',
    fromAccountId: external.rows[0]!.id, toAccountId: own.id,
  })
}

export const transfer = async (
  db: Db,
  input: {
    userId: number; idempotencyKey: string; toEmail: string; amountCents: number; description: string
  },
) => {
  const { toEmail, ...rest } = input
  const own = await accountOf(db, input.userId)
  const { rows } = await db.query<{ id: number }>(
    'SELECT a.id FROM accounts a JOIN users u ON u.id = a.user_id WHERE u.email = $1',
    [toEmail.toLowerCase()],
  )
  if (!rows[0]) throw httpError(404, 'Destinatário não encontrado')
  if (rows[0].id === own.id) throw httpError(422, 'Não é possível transferir para a própria conta')
  return move(db, { ...rest, type: 'transfer', fromAccountId: own.id, toAccountId: rows[0].id })
}
