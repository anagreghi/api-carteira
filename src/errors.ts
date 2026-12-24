/** Erro com status HTTP. code é um identificador estável para o cliente tratar o caso. */
export const httpError = (statusCode: number, message: string, code?: string) =>
  Object.assign(new Error(message), { statusCode }, code && { code })
