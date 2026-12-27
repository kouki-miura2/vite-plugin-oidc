/**
 * Token Handler for OIDC Token Endpoint
 * Handles /token requests and manages token exchange
 */

import type { Request, Response } from '../types/handlers.js'
import type {
  TokenParams,
  TokenResponse,
  ValidationResult,
  OIDCError,
} from '../types/oidc.js'
import type { InMemoryStore, AccessToken } from '../types/storage.js'
import type {
  UserAccount,
  ClientConfig,
  OIDCPluginConfig,
} from '../types/config.js'
import {
  TokenService,
  type TokenGenerationRequest,
} from '../services/TokenService.js'
import { PKCEUtil } from '../utils/PKCEUtil.js'
import { ValidationUtil } from '../utils/ValidationUtil.js'
import { logger } from '../utils/Logger.js'
import { readFormBody, resolveIssuer } from '../utils/RequestUtil.js'

export class TokenHandler {
  private store: InMemoryStore
  private config: OIDCPluginConfig
  private users: UserAccount[]
  private clients: ClientConfig[]
  private tokenService: TokenService

  constructor(
    store: InMemoryStore,
    config: OIDCPluginConfig,
    users: UserAccount[],
    clients: ClientConfig[],
    tokenService: TokenService,
  ) {
    this.store = store
    this.config = config
    this.users = users
    this.clients = clients
    this.tokenService = tokenService
  }

  async handleToken(req: Request, res: Response): Promise<void> {
    const requestId = this.generateRequestId()

    try {
      // Only accept POST requests
      if (req.method !== 'POST') {
        const error = ValidationUtil.createErrorResponse(
          'invalid_request',
          'Token endpoint only accepts POST requests',
        )
        logger.logTokenError(error, { requestId })
        this.sendErrorResponse(res, error)
        return
      }

      // Parse token request parameters from body
      const params = await this.parseTokenParams(req)

      // Log the token request
      logger.logTokenRequest({
        clientId: params.client_id,
        grantType: params.grant_type,
        authorizationCode: params.code,
        requestId,
      })

      // Validate the token request
      const validation = this.validateTokenRequest(params)

      if (!validation.isValid) {
        logger.logTokenError(validation.error!, {
          clientId: params.client_id,
          grantType: params.grant_type,
          requestId,
        })
        this.sendErrorResponse(res, validation.error!)
        return
      }

      // Exchange the authorization code or refresh token for tokens
      const isRefresh = params.grant_type === 'refresh_token'
      try {
        const issuer = resolveIssuer(this.config, req)
        const tokenResponse = isRefresh
          ? this.refreshTokens(params.refresh_token!, params.client_id, issuer)
          : this.exchangeCodeForTokens(
              params.code,
              params.code_verifier,
              issuer,
            )

        // Get user info for logging
        const authCode = this.store.getAuthorizationCode(params.code)
        if (authCode) {
          logger.logTokenSuccess({
            clientId: params.client_id,
            userId: authCode.userId,
            scope: authCode.scope,
            requestId,
          })
        }

        // Send successful token response
        res.statusCode = 200
        res.setHeader('Content-Type', 'application/json')
        res.setHeader('Cache-Control', 'no-store')
        res.setHeader('Pragma', 'no-cache')
        res.end(JSON.stringify(tokenResponse))
        return
      } catch {
        const oidcError = ValidationUtil.createErrorResponse(
          'invalid_grant',
          isRefresh
            ? 'Invalid refresh token'
            : 'Invalid authorization code or code verifier',
        )
        logger.logTokenError(oidcError, {
          clientId: params.client_id,
          grantType: params.grant_type,
          requestId,
        })
        this.sendErrorResponse(res, oidcError)
        return
      }
    } catch (error) {
      const oidcError = ValidationUtil.createErrorResponse(
        'server_error',
        'Internal server error',
      )

      logger.error(
        'Token handler error',
        {
          endpoint: '/token',
          requestId,
          errorMessage:
            error instanceof Error ? error.message : 'Unknown error',
        },
        error instanceof Error ? error : undefined,
      )

      this.sendErrorResponse(res, oidcError)
    }
  }

  validateTokenRequest(params: TokenParams): ValidationResult {
    return ValidationUtil.validateTokenRequest(params, this.clients)
  }

  exchangeCodeForTokens(
    code: string,
    codeVerifier: string,
    issuer?: string,
  ): TokenResponse {
    // Retrieve and validate authorization code
    const authCode = this.store.getAuthorizationCode(code)
    if (!authCode) {
      throw new Error('Invalid authorization code')
    }

    // Verify PKCE code challenge
    if (
      !PKCEUtil.verifyCodeChallenge(
        codeVerifier,
        authCode.codeChallenge,
        authCode.codeChallengeMethod,
      )
    ) {
      throw new Error('Invalid code verifier')
    }

    const tokenResponse = this.issueTokens({ ...authCode, issuer })

    // Delete the authorization code (one-time use)
    this.store.deleteAuthorizationCode(code)

    return tokenResponse
  }

  private refreshTokens(
    refreshToken: string,
    clientId: string,
    issuer: string,
  ): TokenResponse {
    const { userId, scope } = this.tokenService.verifyRefreshToken(
      refreshToken,
      clientId,
      issuer,
    )
    return this.issueTokens({ clientId, userId, scope, issuer })
  }

  private issueTokens({
    clientId,
    userId,
    scope,
    nonce,
    issuer,
  }: Omit<TokenGenerationRequest, 'userProfile'>): TokenResponse {
    const user = this.users.find((u) => u.profile.sub === userId)
    if (!user) {
      throw new Error('User not found')
    }

    const tokenResponse = this.tokenService.generateTokens({
      clientId,
      userId,
      scope,
      nonce,
      userProfile: user.profile,
      issuer,
    })

    // Store the access token for later validation
    const tokenExpiration = this.tokenService.getTokenExpiration()
    const accessTokenData: AccessToken = {
      token: tokenResponse.access_token,
      userId,
      clientId,
      scope,
      expiresAt: Date.now() + tokenExpiration.accessToken * 1000,
    }

    this.store.storeAccessToken(accessTokenData)

    return tokenResponse
  }

  private async parseTokenParams(req: Request): Promise<TokenParams> {
    // Parse form-encoded body
    const body = await readFormBody(req)

    return {
      grant_type: body.grant_type || '',
      code: body.code || '',
      redirect_uri: body.redirect_uri || '',
      client_id: body.client_id || '',
      code_verifier: body.code_verifier || '',
      refresh_token: body.refresh_token,
    }
  }

  private generateRequestId(): string {
    return `token_${Date.now()}_${Math.random().toString(36).substring(2)}`
  }

  private sendErrorResponse(res: Response, error: OIDCError): void {
    const statusCode = ValidationUtil.getErrorStatusCode(error.error)

    res.statusCode = statusCode
    res.setHeader('Content-Type', 'application/json')
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Pragma', 'no-cache')
    res.end(JSON.stringify(error))
  }
}
