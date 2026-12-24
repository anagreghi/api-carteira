CREATE TABLE users (
  id            integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name          text NOT NULL,
  email         text NOT NULL UNIQUE,
  password_hash text NOT NULL
);

-- A conta sem usuário representa o "mundo externo": é de onde vem o dinheiro dos
-- depósitos. Só ela pode ficar negativa.
CREATE TABLE accounts (
  id            integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id       integer UNIQUE REFERENCES users,
  balance_cents bigint NOT NULL DEFAULT 0,
  CONSTRAINT accounts_no_overdraft CHECK (user_id IS NULL OR balance_cents >= 0)
);
CREATE UNIQUE INDEX accounts_single_external ON accounts ((user_id IS NULL)) WHERE user_id IS NULL;
INSERT INTO accounts (user_id) VALUES (NULL);

CREATE TABLE transactions (
  id              integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id         integer NOT NULL REFERENCES users,
  idempotency_key text NOT NULL,
  type            text NOT NULL CHECK (type IN ('deposit', 'transfer')),
  from_account_id integer NOT NULL REFERENCES accounts,
  to_account_id   integer NOT NULL REFERENCES accounts,
  amount_cents    bigint NOT NULL CHECK (amount_cents > 0),
  description     text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (from_account_id <> to_account_id),
  -- O mesmo pedido, repetido pelo mesmo usuário, só pode ser registrado uma vez.
  UNIQUE (user_id, idempotency_key)
);

-- Livro-razão em partidas dobradas: cada transação gera um débito e um crédito.
CREATE TABLE entries (
  id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  transaction_id      integer NOT NULL REFERENCES transactions,
  account_id          integer NOT NULL REFERENCES accounts,
  amount_cents        bigint NOT NULL CHECK (amount_cents <> 0),
  balance_after_cents bigint NOT NULL,
  UNIQUE (transaction_id, account_id)
);
CREATE INDEX entries_statement_idx ON entries (account_id, id DESC);

-- Ao confirmar, os lançamentos de cada transação precisam somar zero.
CREATE FUNCTION check_entries_balance() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (SELECT sum(amount_cents) FROM entries WHERE transaction_id = NEW.transaction_id) <> 0 THEN
    RAISE EXCEPTION 'A transação % não soma zero', NEW.transaction_id USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER entries_balance AFTER INSERT ON entries
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_entries_balance();

-- O histórico não pode ser reescrito: correções são novas transações.
CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Registros de % são imutáveis', TG_TABLE_NAME;
END $$;
CREATE TRIGGER entries_immutable BEFORE UPDATE OR DELETE ON entries
  FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER transactions_immutable BEFORE UPDATE OR DELETE ON transactions
  FOR EACH ROW EXECUTE FUNCTION forbid_change();
