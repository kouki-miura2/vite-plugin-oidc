/**
 * OIDC Middleware for Vite plugin
 */

import type { OIDCPluginConfig } from '../types/index.js'
import type { Request, Response } from '../types/handlers.js'
import { InMemoryStore } from '../storage/index.js'
import {
  DiscoveryHandler,
  JWKSHandler,
  AuthorizationHandler,
  LoginUIHandler,
  TokenHandler,
  UserInfoHandler,
  LogoutHandler,
} from '../handlers/index.js'
import { KEYCLOAK_ENDPOINTS } from '../constants.js'
import { TokenService } from '../services/TokenService.js'
import { currentEndpoint, Logger, LogLevel } from '../utils/Logger.js'

type Handler = (req: Request, res: Response) => Promise<void>

/**
 * Creates OIDC middleware for handling authentication requests
 */
export const createOIDCMiddleware = (config: Required<OIDCPluginConfig>) => {
  // The store cleans up expired items on its own interval
  const store = new InMemoryStore()
  const logger = Logger.getInstance()

  logger.configure({
    logLevel: config.development.enableLogging ? LogLevel.INFO : LogLevel.WARN,
    enableConsoleOutput: config.development.enableLogging,
  })

  const tokenService = new TokenService(
    config.jwt,
    config.issuer,
    config.tokenExpiration,
    config.basePath,
  )

  const discovery = new DiscoveryHandler(config, config.issuer)
  const jwks = new JWKSHandler(config)
  const authorization = new AuthorizationHandler(store, config, config.clients)
  const loginUI = new LoginUIHandler(store, config, config.users)
  const token = new TokenHandler(
    store,
    config,
    config.users,
    config.clients,
    tokenService,
  )
  const userInfo = new UserInfoHandler(
    store,
    config,
    config.users,
    tokenService,
  )
  const logout = new LogoutHandler(store, config)

  const authorize: Handler = (req, res) =>
    authorization.handleAuthorize(req, res)
  const issueToken: Handler = (req, res) => token.handleToken(req, res)
  const getUserInfo: Handler = (req, res) => userInfo.handleUserInfo(req, res)
  const endSession: Handler = (req, res) => logout.handleLogout(req, res)
  const getKeys: Handler = (req, res) => jwks.handleJWKS(req, res)

  // Path -> HTTP method -> handler
  const routes: Record<string, Record<string, Handler>> = {
    '/.well-known/openid-configuration': {
      GET: (req, res) => discovery.handleDiscovery(req, res),
    },
    '/jwks': { GET: getKeys },
    '/authorize': { GET: authorize },
    '/login': {
      GET: (req, res) => loginUI.handleLoginPage(req, res),
      POST: (req, res) => loginUI.handleLoginSubmit(req, res),
    },
    '/token': { POST: issueToken },
    '/userinfo': { GET: getUserInfo },
    '/logout': { GET: endSession },
  }

  // Keycloak paths, as used by keycloak-js
  if (config.basePath.includes('/realms')) {
    Object.assign(routes, {
      [KEYCLOAK_ENDPOINTS.AUTHORIZE]: { GET: authorize },
      [KEYCLOAK_ENDPOINTS.TOKEN]: { POST: issueToken },
      [KEYCLOAK_ENDPOINTS.USERINFO]: { GET: getUserInfo },
      [KEYCLOAK_ENDPOINTS.LOGOUT]: { GET: endSession },
      [KEYCLOAK_ENDPOINTS.JWKS]: { GET: getKeys },
      // loadUserProfile()
      '/account': {
        GET: (req, res) =>
          userInfo.handleUserInfo(req, res, (profile) => ({
            id: profile.sub,
            username: profile.username || profile.email,
            firstName: profile.given_name,
            lastName: profile.family_name,
            email: profile.email,
            emailVerified: profile.email_verified,
          })),
      },
      // keycloak-js requires an answer to its third-party cookie check.
      // 'unsupported' makes it skip the session iframe and use prompt=none.
      '/protocol/openid-connect/3p-cookies/step1.html': {
        GET: async (_req, res) => {
          res.setHeader('Content-Type', 'text/html')
          res.end("<script>parent.postMessage('unsupported', '*')</script>")
        },
      },
    } satisfies Record<string, Record<string, Handler>>)
  }

  const middleware = async (req: Request, res: Response, next: () => void) => {
    const path = (req.url ?? '').split('?')[0]
    const method = req.method ?? 'GET'
    const route = routes[path]

    if (!route) {
      next()
      return
    }

    const handler = route[method]
    if (!handler) {
      const allowed = Object.keys(route).join(', ')
      res.statusCode = 405
      res.setHeader('Content-Type', 'application/json')
      res.setHeader('Allow', allowed)
      res.setHeader('Cache-Control', 'no-store')
      res.end(
        JSON.stringify({
          error: 'invalid_request',
          error_description: `Method ${method} not allowed for ${path}. Expected: ${allowed}`,
        }),
      )
      return
    }

    try {
      await currentEndpoint.run(config.basePath + path, () => handler(req, res))
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : String(error)
      logger.error(
        'Middleware error:',
        { endpoint: config.basePath + path, method, errorMessage },
        error instanceof Error ? error : new Error(errorMessage),
      )

      if (!res.headersSent) {
        res.statusCode = 500
        res.setHeader('Content-Type', 'application/json')
        res.setHeader('Cache-Control', 'no-store')
        res.end(
          JSON.stringify({
            error: 'server_error',
            error_description: config.development.enableLogging
              ? `Internal server error: ${errorMessage}`
              : 'Internal server error',
          }),
        )
      }
    }
  }

  return Object.assign(middleware, {
    cleanup: () => {
      store.stopCleanup()
      store.clear()
    },
  })
}
