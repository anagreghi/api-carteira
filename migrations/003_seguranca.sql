-- Sessões com renovação (refresh token), bloqueio por tentativas e registro de auditoria.

-- Cada login abre uma sessão. O token de acesso (JWT) vale 15 minutos e aponta para ela;
-- encerrar a sessão invalida na hora todos os tokens dela.
CREATE TABLE sessions (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      integer NOT NULL REFERENCES users,
  created_at   timestamptz NOT NULL DEFAULT now(),
  -- Última vez em que a senha foi conferida (login ou reautenticação).
  auth_time    timestamptz NOT NULL DEFAULT now(),
  -- Última atividade: depois de 15 minutos parada, a sessão expira.
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  -- Limite absoluto: 12 horas depois do login, mesmo com uso contínuo.
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  revoked_reason text
);
CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;

-- Refresh tokens são aleatórios e só o SHA-256 deles fica guardado. Cada um vale uma vez:
-- usar um token já trocado indica roubo e encerra a sessão inteira (a "família").
CREATE TABLE refresh_tokens (
  token_hash bytea PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES sessions,
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at    timestamptz
);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens (session_id);

-- Falhas de login por conta. A chave é o SHA-256 do e-mail normalizado e vale também para
-- e-mails que não existem, para o bloqueio não revelar quais contas estão cadastradas.
CREATE TABLE login_throttle (
  key          bytea PRIMARY KEY,
  failures     integer NOT NULL,
  window_start timestamptz NOT NULL,
  locked_until timestamptz
);

-- Eventos de segurança, só inclusão. Cada linha guarda o hash da anterior (prev_hash) e o
-- próprio hash, calculado sobre prev_hash e o conteúdo; alterar ou apagar uma linha quebra a
-- corrente. Nunca guarda senha, token ou e-mail.
CREATE TABLE audit_log (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  created_at timestamptz NOT NULL,
  event      text NOT NULL,
  user_id    integer,
  ip         text,
  details    jsonb NOT NULL DEFAULT '{}',
  prev_hash  bytea NOT NULL,
  hash       bytea NOT NULL UNIQUE
);
CREATE TRIGGER audit_log_immutable BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION forbid_change();
