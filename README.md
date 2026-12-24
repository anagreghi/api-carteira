# API de carteira digital

API REST para guardar saldo, transferir entre usuários e consultar extrato, com foco em
**consistência**: nenhum centavo é criado, perdido ou gasto duas vezes.

Projeto de portfólio: os depósitos são simulados e não há dinheiro real.

**Demonstração:** https://api-carteira-1q2a.onrender.com/docs (plano grátis: o primeiro acesso
pode levar cerca de um minuto).

Para testar pelo navegador: crie duas contas em `register`, faça `login`, cole o token em
**Authorize**, deposite e transfira para o e-mail da outra conta. Não use uma senha real.

**Tecnologias:** TypeScript, Fastify, PostgreSQL, JWT, OpenAPI e GitHub Actions.

## Como rodar

Requer Node.js 22+ e Docker.

```bash
npm install
docker compose up -d
cp .env.example .env   # preencha JWT_SECRET e DEMO_PASSWORD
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

## Rotas

| Método | Rota | O que faz |
|---|---|---|
| POST | `/v1/auth/register` | Cria usuário e carteira |
| POST | `/v1/auth/confirm` | Confirma o e-mail e cria a conta (só com o envio de e-mail ligado) |
| POST | `/v1/auth/login` | Devolve o token de acesso |
| GET | `/v1/balance` | Saldo |
| POST | `/v1/deposits` | Depósito simulado |
| POST | `/v1/transfers` | Transferência por e-mail |
| GET | `/v1/statement?limit=20&before=` | Extrato paginado |

Fora as de autenticação, todas exigem `Authorization: Bearer <token>`. Depósitos e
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
- **E-mail confirmado:** com `MAILJET_API_KEY`, `MAILJET_SECRET_KEY` e `EMAIL_FROM`, a conta só passa a existir quando o dono do
  e-mail envia o código recebido e a senha. A resposta do cadastro é sempre a mesma, e só ele descobre se
  já tinha conta. Sem as variáveis, a conta é criada na hora: serve para testar, não para uso real.
- **Limite por usuário:** as rotas de carteira aceitam até 60 pedidos por minuto (30 em transferências).
- **Centavos inteiros:** evitam erros de arredondamento.
- **Paginação por cursor:** o extrato não repete nem pula itens quando chegam novas transações.

O núcleo está em [`src/ledger.ts`](src/ledger.ts) e [`migrations/001_init.sql`](migrations/001_init.sql).

## Limitações conhecidas

- Todos os depósitos passam por uma mesma conta "externa", que vira gargalo em volume alto.
- O token vale 1 hora e não pode ser revogado antes disso.
- Os limites de tentativas ficam na memória, portanto são contados por servidor.
- A transferência avisa quando o destinatário não existe. O limite por usuário dificulta usar isso para
  descobrir quem tem conta, mas não impede.
- Contas criadas antes de ligar a confirmação de e-mail continuam valendo sem confirmar.
