export interface Email {
  to: string
  subject: string
  text: string
}
export type SendEmail = (email: Email) => Promise<void>

/** Envia pela API HTTP da Brevo (https://www.brevo.com). */
export const brevoMailer = (options: { apiKey: string; from: string }): SendEmail =>
  async ({ to, subject, text }) => {
    const response = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': options.apiKey, 'content-type': 'application/json' },
      body: JSON.stringify({
        sender: { name: 'API de carteira', email: options.from },
        to: [{ email: to }],
        subject,
        textContent: text,
      }),
      signal: AbortSignal.timeout(15_000),
    })
    // Sem o corpo da resposta: ele pode trazer o endereço da pessoa, e o erro vai para o log.
    if (!response.ok) throw new Error(`A Brevo recusou o envio (HTTP ${response.status})`)
  }
