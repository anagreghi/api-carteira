# API de carteira digital

API REST para guardar saldo, transferir entre usuários e consultar extrato, com foco em
**consistência**: nenhum centavo é criado, perdido ou gasto duas vezes.

Projeto de portfólio: os depósitos são simulados e não há dinheiro real.

**Demonstração:** https://api-carteira-1q2a.onrender.com/docs (plano grátis: o primeiro acesso
pode levar cerca de um minuto).

Para testar pelo navegador: crie duas contas em `register` (senha de 15 caracteres ou mais; uma
frase serve), faça `login`, cole o token em **Authorize**, deposite e transfira para o e-mail da
outra conta. Não use uma senha real.

**Tecnologias:** TypeScript, Fastify, PostgreSQL, JWT, Argon2id, OpenAPI e GitHub Actions.

## Como rodar

Requer Node.js 22+ e Docker.

```bash
npm install
docker compose up -d
cp .env.example .env   # preencha JWT_SECRET e DEMO_PASSWORD (15+ caracteres)
npm run seed           # cria as tabelas e as contas ana@ e bruno@example.com, com R$ 1.000 cada
npm run dev
```

Documentação interativa: http://localhost:3000/docs

- Testes (com o banco ligado): `npm test`
- Produção: `npm run build && npm start`

## Publicar

O [`render.yaml`](render.yaml) descreve o serviço no Render (New → Blueprint). As tabelas
são criadas ao iniciar. O banco grátis do Render expira em 30 dias; para usar outro PostgreSQL,
basta trocar `DATABASE_URL`.

### Variáveis de ambiente

Nenhum valor fica no repositório. No Render, todas ficam no serviço, em **Environment**;
localmente, no arquivo `.env` (que o Git ignora).

| Variável | Onde | Para quê |
|---|---|---|
| `DATABASE_URL` | Render → Environment (o Blueprint liga ao banco sozinho) | Conexão com o PostgreSQL |
| `JWT_SECRET` | Render → Environment (o Blueprint gera um valor aleatório) | Assinatura dos tokens; 32+ caracteres, senão o servidor não sobe |
| `CORS_ORIGINS` | Render → Environment | Origens do front-end, separadas por vírgula. Vazio = nenhuma |
| `CLIENT_IP_HEADER` | Render → Environment (já vem no Blueprint) | Cabeçalho com o IP real do visitante, para os limites por IP |
| `NODE_ENV` | Render → Environment (já vem no Blueprint) | `production` |
| `JWT_ISSUER`, `JWT_AUDIENCE` | Render → Environment (opcionais) | Emissor e público dos tokens; padrão `api-carteira` |
| `MAILJET_API_KEY`, `MAILJET_SECRET_KEY`, `EMAIL_FROM` | Render → Environment (o Blueprint pede os valores) | Confirmação do e-mail no cadastro pelo Mailjet; as três juntas ou nenhuma. Sem elas, a conta é criada na hora |
| `DEMO_PASSWORD` | Só onde roda `npm run seed` (`.env` local ou o Shell do Render) | Senha das contas de demonstração; 15+ caracteres, conferida contra vazamentos |

## Rotas

| Método | Rota | O que faz |
|---|---|---|
| POST | `/v1/auth/register` | Cria usuário e carteira (com o envio de e-mail ligado, manda o código de confirmação) |
| POST | `/v1/auth/confirm` | Confirma o e-mail e cria a conta (só com o envio de e-mail ligado) |
| POST | `/v1/auth/login` | Devolve o token de acesso (15 min) e o refresh token |
| POST | `/v1/auth/refresh` | Troca o refresh token por tokens novos (cada um vale uma vez) |
| POST | `/v1/auth/reauthenticate` | Confirma a senha antes de uma ação sensível (vale 10 min) |
| POST | `/v1/auth/password` | Troca a senha (exige reautenticação recente) |
| POST | `/v1/auth/logout` | Encerra esta sessão |
| POST | `/v1/auth/logout-all` | Encerra todas as sessões (exige reautenticação recente) |
| GET | `/v1/balance` | Saldo |
| POST | `/v1/deposits` | Depósito simulado |
| POST | `/v1/transfers` | Transferência por e-mail |
| GET | `/v1/statement?limit=20&before=` | Extrato paginado |

Fora `register`, `confirm`, `login` e `refresh`, todas exigem `Authorization: Bearer <token>`. Depósitos e
transferências também exigem `Idempotency-Key`, um identificador único do pedido:

```bash
curl localhost:3000/v1/transfers \
  -H "authorization: Bearer $TOKEN" -H "idempotency-key: $(uuidgen)" \
  -H "content-type: application/json" \
  -d '{"toEmail":"bruno@example.com","amountCents":2500,"description":"Almoço"}'
```

## Decisões técnicas

- **Saldo não é gasto duas vezes:** as contas são bloqueadas no banco antes de conferir o saldo.
  Um teste dispara 20 transferências de uma conta que só cobre 5, e exatamente 5 passam.
- **Sem deadlock:** as contas são bloqueadas sempre na ordem do id, então A→B e B→A ao mesmo
  tempo não ficam esperando um pelo outro.
- **Idempotência:** se a conexão cair e o cliente repetir o pedido com a mesma chave, ele recebe
  o recibo original e nada é cobrado de novo, mesmo com os pedidos chegando juntos.
- **Partidas dobradas:** cada operação grava um débito e um crédito que somam zero. O banco
  confere essa soma e impede alterar ou apagar o histórico.
- **Defesa em camadas:** mesmo com um erro no código, uma restrição do banco impede saldo negativo.
- **E-mail confirmado:** com as variáveis do Mailjet (veja `.env.example`), a conta só passa a existir
  quando o dono do e-mail envia o código recebido e a senha. A resposta do cadastro é sempre a mesma, e só
  ele descobre se já tinha conta. Sem as variáveis, a conta é criada na hora: serve para testar, não para
  uso real.
- **Limite por usuário:** as rotas de carteira aceitam até 60 pedidos por minuto (30 em transferências).
- **Centavos inteiros:** evitam erros de arredondamento.
- **Paginação por cursor:** o extrato não repete nem pula itens quando chegam novas transações.

O núcleo está em [`src/ledger.ts`](src/ledger.ts) e [`migrations/001_init.sql`](migrations/001_init.sql).

## Segurança

Segue o padrão de segurança dos meus projetos (OWASP Top 10:2025, OWASP ASVS 5.0 nível 2,
NIST SP 800-63B-4 e LGPD). O que está implementado, item por item:

**1. Login**
- Senha de 15 a 128 caracteres, sem regras de composição e sem troca periódica forçada.
- Senha nova (cadastro e troca) conferida contra vazamentos no Have I Been Pwned pela API de
  faixa: só os 5 primeiros caracteres do SHA-1 saem do servidor, com `Add-Padding` e tempo
  limite de 2 s. Se a API não responder, o cadastro segue e o log registra um aviso
  ([`src/breach.ts`](src/breach.ts)).
- Hash Argon2id com os parâmetros da OWASP (19 MiB, 2 passadas, 1 via). Hashes antigos (scrypt
  da primeira versão ou Argon2 mais fraco) são refeitos no próximo login, sem o usuário perceber
  ([`src/password.ts`](src/password.ts)).
- Mesma resposta, e tempo parecido, para e-mail inexistente e senha errada.
- Bloqueio por conta: 10 falhas em 15 minutos bloqueiam por 15 minutos (429 com `Retry-After`).
  O contador usa o SHA-256 do e-mail e vale também para e-mails sem conta, então o bloqueio não
  revela quem está cadastrado ([`src/throttle.ts`](src/throttle.ts)).
- Limite por IP (10 por minuto) em todas as rotas de autenticação e, nas rotas da carteira, por
  usuário (60 por minuto; 30 em transferências).
- Confirmação do e-mail no cadastro (com as variáveis do Mailjet): a conta só existe depois que o
  dono do e-mail envia o código e a senha escolhida, então o login exige e-mail confirmado. O código
  tem 128 bits, vale 1 hora e uma vez, e só o SHA-256 dele fica no banco; no máximo 3 mensagens
  por hora para o mesmo endereço ([`src/registration.ts`](src/registration.ts)).

**2. Acesso mínimo**
- Toda rota da carteira exige token e sessão aberta; o usuário vem sempre do token, nunca do
  pedido, então ninguém consulta ou movimenta a conta de outro (sem IDOR).

**3. Sessão**
- Token de acesso JWT de 15 minutos, algoritmo fixo (HS256; `none` e troca de algoritmo são
  recusados) e claims `iss`, `aud`, `exp`, `iat`, `jti`, `sub`, `sid` e `auth_time` conferidas.
- Refresh token aleatório (256 bits), guardado só como SHA-256, trocado a cada uso. Reusar um
  token já trocado indica roubo: a sessão inteira é encerrada e o evento vai para a auditoria.
- A sessão expira após 15 minutos parada e 12 horas no total. Cada pedido confere a sessão no
  banco, então `logout` e `logout-all` valem na hora ([`src/sessions.ts`](src/sessions.ts)).
- Reautenticação: trocar a senha, encerrar todas as sessões e transferir acima de R$ 5.000,00
  exigem senha conferida há até 10 minutos (`auth_time`). Sem isso, a API responde 401 com
  `code: "reautenticacao_necessaria"` e o cabeçalho `WWW-Authenticate` da RFC 9470.
- Trocar a senha encerra as outras sessões.
- Sem cookies: o cliente guarda o token só na memória (ou `sessionStorage`), nunca em `localStorage`.

**4. Transporte e segredos**
- O Render só serve HTTPS; a API envia HSTS de 2 anos.
- Segredos só em variáveis de ambiente. Sem `JWT_SECRET` de 32+ caracteres o servidor não sobe;
  `DEMO_PASSWORD` e as chaves do Mailjet também vêm só do ambiente.

**5. Registro**
- Tabela `audit_log` só de inclusão (o banco recusa `UPDATE`, `DELETE` e `TRUNCATE`) com cadastro
  (na confirmação do e-mail, quando ligada),
  login certo e errado, bloqueio, reuso de refresh token, reautenticação, logout, logout-all e
  troca de senha. Cada linha guarda o hash da anterior; `verifyAuditChain` refaz a corrente e
  aponta a primeira linha alterada ([`src/audit.ts`](src/audit.ts)). Sem senha, token ou e-mail.
- O log da aplicação esconde senha, tokens, e-mails e o cabeçalho `Authorization`.

**6. Código e dependências**
- Versões travadas (`package-lock.json` e versões exatas no `package.json`).
- CI: testes, `npm audit --audit-level=high`, CodeQL, gitleaks e SBOM CycloneDX (artefato `sbom`).
  Dependabot para pacotes npm e actions. Consultas SQL sempre parametrizadas.

**7. Configuração**
- `@fastify/helmet`: na API, CSP `default-src 'none'; frame-ancestors 'none'`; na página `/docs`,
  scripts só do próprio servidor (sem `unsafe-inline` em script). Também `X-Content-Type-Options`,
  `Referrer-Policy: no-referrer` e `Cache-Control: no-store` nas respostas da API.
- CORS fechado por padrão; abre só para `CORS_ORIGINS`.
- Erros 500 respondem só "Erro interno"; os detalhes ficam no log, sem dados pessoais.

**8/9. Dados e LGPD**
- Guarda só nome, e-mail, hash da senha e o necessário para sessões e auditoria. Cadastros à
  espera de confirmação expiram em 1 hora e são apagados no pedido seguinte. Na
  demonstração os dados são fictícios e o banco grátis some em 30 dias. Em produção valeria
  definir prazo de retenção para `sessions`, `refresh_tokens` e `audit_log`, backup cifrado e um
  canal para o titular pedir seus dados ou a exclusão.

Os testes de segurança estão em [`test/seguranca.test.ts`](test/seguranca.test.ts).

## Limites

- **Passkeys (WebAuthn/FIDO2):** dependem de um front-end servido de uma origem fixa, onde o
  navegador cria e usa a chave. Este projeto é só a API de demonstração, sem tela própria; o
  login por passkey fica para o aplicativo cliente. Aqui a senha segue as regras acima.
- **Auditoria só de inclusão:** o banco impede alterar o registro, mas quem tem acesso de dono ao
  banco pode desligar a proteção. A corrente de hashes mostra a alteração; em produção valeria
  um usuário do banco só com `INSERT` nessa tabela e uma cópia em armazenamento imutável.
- **Sem as variáveis do Mailjet**, o cadastro revela e-mail em uso (409) e a conta vale sem
  confirmar o e-mail: serve para testar, não para uso real. Com elas, a resposta é sempre a mesma (202).
- Os limites por IP e por usuário ficam na memória e são contados por servidor; o bloqueio por
  conta fica no banco.
- Todos os depósitos passam por uma mesma conta "externa", que vira gargalo em volume alto.
- A transferência avisa quando o destinatário não existe. O limite por usuário dificulta usar isso para
  descobrir quem tem conta, mas não impede.
- Contas criadas antes de ligar a confirmação de e-mail continuam valendo sem confirmar.
