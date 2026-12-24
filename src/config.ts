import { existsSync } from 'node:fs'

if (existsSync('.env')) process.loadEnvFile('.env')

/** A confirmação de e-mail liga quando as duas variáveis existem. Só uma delas é erro de configuração. */
export function emailConfig(): { apiKey: string; from: string } | undefined {
  const { BREVO_API_KEY: apiKey, EMAIL_FROM: from } = process.env
  if (!apiKey && !from) return undefined
  if (!apiKey || !from) throw new Error('Defina BREVO_API_KEY e EMAIL_FROM juntas, ou nenhuma das duas')
  return { apiKey, from }
}

export function env(name: string, fallback?: string): string {
  const value = process.env[name] || fallback
  if (!value) throw new Error(`Defina a variável ${name} (veja .env.example)`)
  return value
}
