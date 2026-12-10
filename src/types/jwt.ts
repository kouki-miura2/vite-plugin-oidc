/**
 * JWT-related type definitions
 */

export interface JWTPayload {
  iss: string
  aud: string
  sub: string
  iat: number
  exp: number
  [key: string]: unknown
}

export interface AccessTokenPayload extends JWTPayload {
  scope?: string
  client_id: string
}

export interface TokenValidationResult {
  valid: boolean
  payload?: JWTPayload
  error?: string
}

export interface TokenGenerationOptions {
  issuer: string
  audience: string
  subject: string
  expiresIn: number
  additionalClaims?: Record<string, unknown>
}
