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
