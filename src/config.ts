import { existsSync } from 'node:fs'

if (existsSync('.env')) process.loadEnvFile('.env')

export function env(name: string, fallback?: string): string {
  const value = process.env[name] || fallback
  if (!value) throw new Error(`Defina a variável ${name} (veja .env.example)`)
  return value
}
