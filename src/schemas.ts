import { Type } from 'typebox'

export const Email = Type.String({ format: 'email', maxLength: 254, examples: ['ana@example.com'] })

/** Formato de todas as respostas de erro. */
export const ApiError = Type.Object({
  statusCode: Type.Integer(),
  code: Type.Optional(Type.String()),
  error: Type.String(),
  message: Type.String(),
}, { description: 'Pedido recusado; o motivo está em message' })
