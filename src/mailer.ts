export interface Email {
  to: string
  subject: string
  text: string
}
export type SendEmail = (email: Email) => Promise<void>

export interface MailjetOptions {
  apiKey: string
  secretKey: string
  from: string
}

/** Envia pela Send API v3.1 do Mailjet (https://dev.mailjet.com). */
export const mailjetMailer = ({ apiKey, secretKey, from }: MailjetOptions): SendEmail =>
  async ({ to, subject, text }) => {
    const response = await fetch('https://api.mailjet.com/v3.1/send', {
      method: 'POST',
      headers: {
        authorization: `Basic ${Buffer.from(`${apiKey}:${secretKey}`).toString('base64')}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        Messages: [{
          From: { Email: from, Name: 'API de carteira' },
          To: [{ Email: to }],
          Subject: subject,
          TextPart: text,
        }],
      }),
      signal: AbortSignal.timeout(15_000),
    })
    // Só o código HTTP e o do Mailjet: o resto da resposta pode trazer o endereço da pessoa, e o erro vai para o log.
    const body = await response.json().catch(() => undefined) as MailjetResponse | undefined
    const message = body?.Messages?.[0]
    if (response.ok && message?.Status === 'success') return
    const code = message?.Errors?.[0]?.ErrorCode ?? body?.ErrorCode ?? 'sem código'
    throw new Error(`O Mailjet recusou o envio (HTTP ${response.status}, ${code})`)
  }

interface MailjetResponse {
  ErrorCode?: string
  Messages?: { Status?: string; Errors?: { ErrorCode?: string }[] }[]
}
