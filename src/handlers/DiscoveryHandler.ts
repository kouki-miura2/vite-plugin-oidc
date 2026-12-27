/**
 * Discovery Handler for OIDC Discovery endpoint
 * Implements /.well-known/openid-configuration endpoint
 */

import type { Request, Response } from '../types/handlers.js'
import type { DiscoveryDocument } from '../types/oidc.js'
import type { OIDCPluginConfig } from '../types/config.js'
import { ENDPOINTS, KEYCLOAK_ENDPOINTS, SUPPORTED } from '../constants.js'
import { resolveIssuer } from '../utils/RequestUtil.js'

export class DiscoveryHandler {
  private config: OIDCPluginConfig
  private issuer: string
  private basePath: string

  constructor(config: OIDCPluginConfig, issuer: string) {
    this.config = config
    this.issuer = issuer
    this.basePath = config.basePath ?? '/oidc'
  }

  /**
   * Handle OIDC Discovery requests
   */
  async handleDiscovery(req: Request, res: Response): Promise<void> {
    try {
      const discoveryDocument = this.generateDiscoveryDocument(
        this.issuer || resolveIssuer(this.config, req),
      )

      res.setHeader('Content-Type', 'application/json')
      res.setHeader('Cache-Control', 'public, max-age=3600') // Cache for 1 hour
      res.statusCode = 200
      res.end(JSON.stringify(discoveryDocument, null, 2))

      if (this.config.development?.enableLogging) {
        console.log('[OIDC Discovery] Discovery document served')
      }
    } catch (error) {
      console.error('[OIDC Discovery] Error serving discovery document:', error)

      res.setHeader('Content-Type', 'application/json')
      res.statusCode = 500
      res.end(
        JSON.stringify({
          error: 'server_error',
          error_description:
            'Internal server error while generating discovery document',
        }),
      )
    }
  }

  /**
   * Generate OIDC Discovery document with all required endpoints
   */
  generateDiscoveryDocument(issuer: string = this.issuer): DiscoveryDocument {
    const baseUrl = issuer.endsWith(this.basePath)
      ? issuer
      : `${issuer}${this.basePath}`

    // Check if this is Keycloak-compatible mode (basePath contains /realms)
    const isKeycloakMode = this.basePath.includes('/realms')

    // Use appropriate endpoint paths based on mode
    const authEndpoint = isKeycloakMode
      ? KEYCLOAK_ENDPOINTS.AUTHORIZE
      : ENDPOINTS.AUTHORIZE
    const tokenEndpoint = isKeycloakMode
      ? KEYCLOAK_ENDPOINTS.TOKEN
      : ENDPOINTS.TOKEN
    const userinfoEndpoint = isKeycloakMode
      ? KEYCLOAK_ENDPOINTS.USERINFO
      : ENDPOINTS.USERINFO
    const logoutEndpoint = isKeycloakMode
      ? KEYCLOAK_ENDPOINTS.LOGOUT
      : '/logout'
    const jwksEndpoint = isKeycloakMode
      ? KEYCLOAK_ENDPOINTS.JWKS
      : ENDPOINTS.JWKS

    return {
      issuer,
      authorization_endpoint: `${baseUrl}${authEndpoint}`,
      token_endpoint: `${baseUrl}${tokenEndpoint}`,
      userinfo_endpoint: `${baseUrl}${userinfoEndpoint}`,
      jwks_uri: `${baseUrl}${jwksEndpoint}`,
      response_types_supported: [...SUPPORTED.RESPONSE_TYPES],
      grant_types_supported: [...SUPPORTED.GRANT_TYPES],
      code_challenge_methods_supported: [...SUPPORTED.CODE_CHALLENGE_METHODS],
      scopes_supported: [...SUPPORTED.SCOPES],
      claims_supported: [...SUPPORTED.CLAIMS],
      token_endpoint_auth_methods_supported: [
        ...SUPPORTED.TOKEN_ENDPOINT_AUTH_METHODS,
      ],

      // Additional optional fields for better compatibility
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: [this.getSigningAlgorithm()],
      response_modes_supported: ['query', 'fragment'],

      // Additional endpoints that might be useful
      end_session_endpoint: `${baseUrl}${logoutEndpoint}`,

      // Claims parameter support
      claims_parameter_supported: false,
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
    }
  }

  /**
   * Get the signing algorithm from JWT configuration
   */
  private getSigningAlgorithm(): string {
    return this.config.jwt?.algorithm || 'HS256'
  }

  /**
   * Get the issuer URL
   */
  getIssuer(): string {
    return this.issuer
  }

  /**
   * Get the base path
   */
  getBasePath(): string {
    return this.basePath
  }
}
