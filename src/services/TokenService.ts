/**
 * Token service for generating OIDC-compliant access tokens and ID tokens
 */

import { DEFAULT_EXPIRATION } from '../constants.js'
import { JWTUtil } from '../utils/JWTUtil.js'
import type {
  UserProfile,
  JWTConfig,
  TokenExpirationConfig,
} from '../types/index.js'

export interface TokenResponse {
  access_token: string
  token_type: string
  expires_in: number
  refresh_token: string
  id_token?: string
  scope?: string
}

export interface TokenGenerationRequest {
  clientId: string
  userId: string
  scope?: string
  nonce?: string
  userProfile?: UserProfile
  // Overrides the configured issuer, e.g. one derived from the request
  issuer?: string
}

export class TokenService {
  private jwtUtil: JWTUtil
  private issuer: string
  private tokenExpiration: Required<TokenExpirationConfig>
  private basePath: string

  constructor(
    jwtConfig: JWTConfig,
    issuer: string,
    tokenExpiration: TokenExpirationConfig = {},
    basePath: string,
  ) {
    this.jwtUtil = new JWTUtil(jwtConfig)
    this.issuer = issuer
    this.basePath = basePath

    // Set default token expiration times
    this.tokenExpiration = {
      authorizationCode: tokenExpiration.authorizationCode || 600, // 10 minutes
      accessToken: tokenExpiration.accessToken || 3600, // 1 hour
      idToken: tokenExpiration.idToken || 3600, // 1 hour
    }
  }

  /**
   * Generate access token and ID token for a successful authorization
   */
  generateTokens(request: TokenGenerationRequest): TokenResponse {
    const { clientId, userId, scope, nonce, userProfile } = request
    const issuer = request.issuer || this.issuer
    const userClaims = this.buildUserClaims(userProfile, scope)

    // Generate access token
    const accessToken = this.jwtUtil.generateAccessToken({
      issuer,
      clientId,
      userId,
      expiresIn: this.tokenExpiration.accessToken,
      scope,
      userClaims,
    })

    // Prepare token response
    const tokenResponse: TokenResponse = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: this.tokenExpiration.accessToken,
      // A self-contained JWT, because keycloak-js decodes it
      refresh_token: this.jwtUtil.generateToken({
        issuer,
        audience: clientId,
        subject: userId,
        expiresIn: DEFAULT_EXPIRATION.SESSION,
        additionalClaims: { typ: 'Refresh', scope },
      }),
      scope,
    }

    // Generate ID token if openid scope is requested
    if (scope && scope.includes('openid')) {
      const idToken = this.jwtUtil.generateIDToken({
        issuer,
        clientId,
        userId,
        expiresIn: this.tokenExpiration.idToken,
        nonce,
        userProfile: userClaims,
      })

      tokenResponse.id_token = idToken
    }

    return tokenResponse
  }

  /**
   * Generate only an access token (for client credentials flow, etc.)
   */
  generateAccessToken(
    request: Omit<TokenGenerationRequest, 'nonce' | 'userProfile'>,
  ): string {
    return this.jwtUtil.generateAccessToken({
      issuer: request.issuer || this.issuer,
      clientId: request.clientId,
      userId: request.userId,
      expiresIn: this.tokenExpiration.accessToken,
      scope: request.scope,
    })
  }

  /**
   * Generate only an ID token
   */
  generateIDToken(request: TokenGenerationRequest): string {
    const { clientId, userId, nonce, userProfile, scope } = request

    return this.jwtUtil.generateIDToken({
      issuer: request.issuer || this.issuer,
      clientId,
      userId,
      expiresIn: this.tokenExpiration.idToken,
      nonce,
      userProfile: this.buildUserClaims(userProfile, scope),
    })
  }

  /**
   * Validate an access token
   */
  validateAccessToken(
    token: string,
    issuer: string = this.issuer,
  ): {
    valid: boolean
    payload?: unknown
    error?: string
  } {
    const result = this.jwtUtil.validateToken(token)

    if (!result.valid || !result.payload) {
      return result
    }

    // Verify it's an access token
    if (!this.jwtUtil.isAccessToken(result.payload)) {
      return {
        valid: false,
        error: 'Token is not an access token',
      }
    }

    // Verify issuer
    if (result.payload.iss !== issuer) {
      return {
        valid: false,
        error: 'Invalid token issuer',
      }
    }

    return result
  }

  /**
   * Verify a refresh token and return whom it was issued for
   */
  verifyRefreshToken(
    token: string,
    clientId: string,
    issuer: string = this.issuer,
  ): { userId: string; scope?: string } {
    const { payload } = this.jwtUtil.validateToken(token)

    if (
      payload?.typ !== 'Refresh' ||
      payload.aud !== clientId ||
      payload.iss !== issuer
    ) {
      throw new Error('Invalid refresh token')
    }

    return { userId: payload.sub, scope: payload.scope as string | undefined }
  }

  /**
   * Build the claims of the tokens and the UserInfo response from the scope
   */
  buildUserClaims(
    userProfile?: UserProfile,
    scope?: string,
  ): Record<string, unknown> {
    if (!userProfile) {
      return {}
    }

    const claims: Record<string, unknown> = {}
    const scopes = scope ? scope.split(' ') : []
    const isKeycloakMode = this.basePath && this.basePath.includes('/realms')

    // Always include sub claim
    claims.sub = userProfile.sub

    // Include profile claims if profile scope is requested
    if (scopes.includes('profile')) {
      if (userProfile.name) claims.name = userProfile.name
      if (userProfile.given_name) claims.given_name = userProfile.given_name
      if (userProfile.family_name) claims.family_name = userProfile.family_name
      if (userProfile.picture) claims.picture = userProfile.picture
      if (userProfile.locale) claims.locale = userProfile.locale
    }

    // Include email claims if email scope is requested
    if (scopes.includes('email')) {
      if (userProfile.email) claims.email = userProfile.email
      if (userProfile.email_verified !== undefined)
        claims.email_verified = userProfile.email_verified
    }

    // Add Keycloak-specific claims when in Keycloak mode
    if (isKeycloakMode) {
      // preferred_username is commonly used by Keycloak
      if (userProfile.username) {
        claims.preferred_username = userProfile.username
      } else if (userProfile.email) {
        claims.preferred_username = userProfile.email
      }

      // Add given_name and family_name even if profile scope is not requested (Keycloak behavior)
      if (userProfile.given_name) claims.given_name = userProfile.given_name
      if (userProfile.family_name) claims.family_name = userProfile.family_name

      // Add other Keycloak-specific claims
      if (userProfile.name) claims.name = userProfile.name
      if (userProfile.email) claims.email = userProfile.email
      if (userProfile.email_verified !== undefined)
        claims.email_verified = userProfile.email_verified
    }

    // Include any additional custom claims
    Object.keys(userProfile).forEach((key) => {
      if (
        ![
          'sub',
          'name',
          'given_name',
          'family_name',
          'email',
          'email_verified',
          'picture',
          'locale',
          'username',
        ].includes(key)
      ) {
        claims[key] = userProfile[key]
      }
    })

    return claims
  }

  /**
   * Get token expiration configuration
   */
  getTokenExpiration(): Required<TokenExpirationConfig> {
    return { ...this.tokenExpiration }
  }

  /**
   * Get the issuer URL
   */
  getIssuer(): string {
    return this.issuer
  }

  /**
   * Get the JWT algorithm being used
   */
  getAlgorithm(): string {
    return this.jwtUtil.getAlgorithm()
  }
}
