/**
 * Helpers for deriving URLs from the incoming request
 */

import type { OIDCPluginConfig } from '../types/config.js'
import type { Request } from '../types/handlers.js'

const firstHeaderValue = (value: string | string[] | undefined) =>
  (Array.isArray(value) ? value[0] : value)?.split(',')[0].trim() || undefined

/**
 * Origin (`protocol://host[:port]`) the client used to reach the dev server.
 * Honors reverse-proxy headers and HTTP/2's `:authority`.
 */
export const getRequestOrigin = (req: Request): string => {
  const protocol =
    firstHeaderValue(req.headers['x-forwarded-proto']) ??
    (req.socket?.encrypted ? 'https' : 'http')
  const host =
    firstHeaderValue(req.headers['x-forwarded-host']) ??
    firstHeaderValue(req.headers['host']) ??
    firstHeaderValue(req.headers[':authority']) ??
    // Every HTTP/1.1 and HTTP/2 request names its host; this only covers hand-built requests
    'localhost'
  return `${protocol}://${host}`
}

/**
 * The configured issuer, or one derived from the request (origin + basePath)
 */
export const resolveIssuer = (config: OIDCPluginConfig, req: Request): string =>
  config.issuer || `${getRequestOrigin(req)}${config.basePath ?? '/oidc'}`

const readStream = (req: Request): Promise<string> =>
  new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on?.('data', (chunk: Buffer) => chunks.push(chunk))
    req.on?.('end', () => resolve(Buffer.concat(chunks).toString()))
    req.on?.('error', reject)
  })

/**
 * Read an application/x-www-form-urlencoded body, whether or not another
 * middleware already parsed it
 */
export const readFormBody = async (
  req: Request,
): Promise<Record<string, string>> => {
  const body = req.body ?? (req.on ? await readStream(req) : undefined)

  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    return Object.fromEntries(new URLSearchParams(body.toString()))
  }
  if (typeof body === 'object' && body !== null) {
    const params: Record<string, string> = {}
    for (const [key, value] of Object.entries(body)) {
      if (value === undefined || value === null) continue
      params[key] =
        typeof value === 'string'
          ? value
          : typeof value === 'number' ||
              typeof value === 'boolean' ||
              typeof value === 'bigint'
            ? String(value)
            : JSON.stringify(value)
    }
    return params
  }
  return {}
}
