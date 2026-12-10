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
  ThirdPartyCookiesHandler,
} from '../handlers/index.js'
import { TokenService } from '../services/TokenService.js'
import { Logger, LogLevel } from '../utils/Logger.js'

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
  const authorization = new AuthorizationHandler(
    store,
    config,
    config.users,
    config.clients,
  )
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
  const thirdPartyCookies = new ThirdPartyCookiesHandler(config)

  const authorize: Handler = (req, res) =>
    authorization.handleAuthorize(req, res)
  const issueToken: Handler = (req, res) => token.handleToken(req, res)
  const getUserInfo: Handler = (req, res) => userInfo.handleUserInfo(req, res)
  const endSession: Handler = (req, res) => logout.handleLogout(req, res)

  // Path -> HTTP method -> handler. Keycloak-compatible paths share the handlers.
  const routes: Record<string, Record<string, Handler>> = {
    '/.well-known/openid-configuration': {
      GET: (req, res) => discovery.handleDiscovery(req, res),
    },
    '/jwks': { GET: (req, res) => jwks.handleJWKS(req, res) },
    '/authorize': { GET: authorize },
    '/protocol/openid-connect/auth': { GET: authorize },
    '/login': {
      GET: (req, res) => loginUI.handleLoginPage(req, res),
      POST: (req, res) => loginUI.handleLoginSubmit(req, res),
    },
    '/token': { POST: issueToken },
    '/protocol/openid-connect/token': { POST: issueToken },
    '/userinfo': { GET: getUserInfo },
    '/protocol/openid-connect/userinfo': { GET: getUserInfo },
    '/logout': { GET: endSession },
    '/protocol/openid-connect/logout': { GET: endSession },
    '/protocol/openid-connect/3p-cookies/step1.html': {
      GET: (req, res) => thirdPartyCookies.handleStep1(req, res),
    },
    '/protocol/openid-connect/3p-cookies/step2.html': {
      GET: (req, res) => thirdPartyCookies.handleStep2(req, res),
    },
    '/protocol/openid-connect/login-status-iframe.html': {
      GET: (req, res) => thirdPartyCookies.handleLoginStatusIframe(req, res),
    },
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
      await handler(req, res)
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : String(error)
      logger.error(
        'Middleware error:',
        { endpoint: path, method, errorMessage },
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
