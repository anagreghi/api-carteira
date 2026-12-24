import type { MailjetOptions } from './mailer.js'
import { existsSync } from 'node:fs'

if (existsSync('.env')) process.loadEnvFile('.env')

/** A confirmação de e-mail liga quando as três variáveis existem. Só parte delas é erro de configuração. */
export function emailConfig(): MailjetOptions | undefined {
  const { MAILJET_API_KEY: apiKey, MAILJET_SECRET_KEY: secretKey, EMAIL_FROM: from } = process.env
  if (!apiKey && !secretKey && !from) return undefined
  if (!apiKey || !secretKey || !from) {
    throw new Error('Defina MAILJET_API_KEY, MAILJET_SECRET_KEY e EMAIL_FROM juntas, ou nenhuma delas')
  }
  return { apiKey, secretKey, from }
}

export function env(name: string, fallback?: string): string {
  const value = process.env[name] || fallback
  if (!value) throw new Error(`Defina a variável ${name} (veja .env.example)`)
  return value
}
