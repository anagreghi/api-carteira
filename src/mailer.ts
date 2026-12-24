export interface Email {
  to: string
  subject: string
  text: string
}
export type SendEmail = (email: Email) => Promise<void>

/** Envia pela Send API v3.1 da Mailjet (https://dev.mailjet.com/email/guides/send-api-v31/). */
export const mailjetMailer = (options: { apiKey: string; secretKey: string; from: string }): SendEmail => {
  const credentials = Buffer.from(`${options.apiKey}:${options.secretKey}`).toString('base64')
  return async ({ to, subject, text }) => {
    const response = await fetch('https://api.mailjet.com/v3.1/send', {
      method: 'POST',
      headers: { authorization: `Basic ${credentials}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        Messages: [{
          From: { Name: 'API de carteira', Email: options.from },
          To: [{ Email: to }],
          Subject: subject,
          TextPart: text,
        }],
      }),
      signal: AbortSignal.timeout(15_000),
    })
    // Sem o corpo da resposta: ele pode trazer o endereço da pessoa, e o erro vai para o log.
    if (!response.ok) throw new Error(`A Mailjet recusou o envio (HTTP ${response.status})`)
  }
}
