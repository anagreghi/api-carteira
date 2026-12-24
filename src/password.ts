import argon2 from 'argon2'
import { scrypt as scryptCallback, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'

const scrypt = promisify<string, Buffer, number, Buffer>(scryptCallback)

/** Limites de senha (NIST SP 800-63B-4): sem regras de composição nem troca periódica. */
export const PASSWORD_MIN = 15
export const PASSWORD_MAX = 128

/** Argon2id com os parâmetros mínimos recomendados pela OWASP: 19 MiB, 2 passadas, 1 via. */
const ARGON2 = { type: argon2.argon2id, memoryCost: 19_456, timeCost: 2, parallelism: 1 } as const

// A mesma senha digitada com acentos compostos ou decompostos precisa dar o mesmo hash.
const normalize = (password: string) => password.normalize('NFKC')

export const hashPassword = (password: string): Promise<string> =>
  argon2.hash(normalize(password), ARGON2)

/**
 * Confere a senha. needsRehash indica um hash antigo (scrypt ou Argon2 com parâmetros mais
 * fracos), que deve ser refeito agora que a senha em texto está disponível.
 */
export async function verifyPassword(
  password: string, stored: string,
): Promise<{ valid: boolean; needsRehash: boolean }> {
  if (stored.startsWith('$argon2')) {
    try {
      const valid = await argon2.verify(stored, normalize(password))
      return { valid, needsRehash: valid && argon2.needsRehash(stored, ARGON2) }
    } catch {
      return { valid: false, needsRehash: false }
    }
  }
  // Formato da primeira versão: "sal:hash" em hexadecimal, com scrypt.
  const [salt = '', hash = ''] = stored.split(':')
  const expected = Buffer.from(hash, 'hex')
  if (!salt || expected.length !== 64) return { valid: false, needsRehash: false }
  const actual = await scrypt(password, Buffer.from(salt, 'hex'), 64)
  const valid = timingSafeEqual(actual, expected)
  return { valid, needsRehash: valid }
}
