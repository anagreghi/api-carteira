import { Ajv, type Options } from 'ajv'
import addFormats from 'ajv-formats'
import type { FastifySchemaCompiler } from 'fastify'

const create = (options: Options) => {
  const ajv = new Ajv({ useDefaults: true, removeAdditional: true, ...options })
  addFormats.default(ajv)
  return ajv
}

// Parâmetros de URL chegam sempre como texto e precisam de conversão. No corpo JSON,
// converter esconderia erros: um valor "100" (texto) seria aceito como número.
const text = create({ coerceTypes: 'array' })
const json = create({ coerceTypes: false })

export const validatorCompiler: FastifySchemaCompiler<object> = ({ schema, httpPart }) =>
  (httpPart === 'body' ? json : text).compile(schema)
