import { createHash } from 'node:crypto'

/**
 * Diz em quantos vazamentos conhecidos a senha aparece (0 = nenhum). Lança erro quando não
 * consegue consultar; quem chama decide seguir em frente (falha aberta).
 */
export type BreachCheck = (password: string) => Promise<number>

/**
 * Consulta a API de faixa do Have I Been Pwned com k-anonymity: só os 5 primeiros caracteres
 * hexadecimais do SHA-1 saem daqui. Add-Padding faz a resposta ter tamanho parecido para
 * qualquer prefixo, para quem observa a rede não deduzir qual foi consultado.
 */
export function hibpBreachCheck(options: { timeoutMs?: number; fetch?: typeof fetch } = {}): BreachCheck {
  const doFetch = options.fetch ?? fetch
  return async (password) => {
    const sha1 = createHash('sha1').update(password.normalize('NFKC'), 'utf8').digest('hex').toUpperCase()
    const prefix = sha1.slice(0, 5)
    const suffix = sha1.slice(5)
    const response = await doFetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'add-padding': 'true', 'user-agent': 'api-carteira' },
      signal: AbortSignal.timeout(options.timeoutMs ?? 2000),
    })
    if (!response.ok) throw new Error(`Have I Been Pwned respondeu ${response.status}`)
    for (const line of (await response.text()).split('\n')) {
      const [candidate, count] = line.trim().split(':')
      // As linhas de enchimento têm contagem 0 e não indicam vazamento.
      if (candidate === suffix) return Number(count) || 0
    }
    return 0
  }
}
