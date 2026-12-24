-- Cadastros à espera da confirmação do e-mail. O usuário só passa a existir depois dela.
CREATE TABLE pending_registrations (
  token_hash    text PRIMARY KEY, -- o código em si só vai no e-mail
  name          text NOT NULL,
  email         text NOT NULL,
  password_hash text NOT NULL,
  expires_at    timestamptz NOT NULL
);
CREATE INDEX pending_registrations_email_idx ON pending_registrations (email);
