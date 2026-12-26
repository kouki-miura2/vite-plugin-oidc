/**
 * Login UI Handler for OIDC Login Page
 * Handles login page display and form submission
 */

import fs from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'
import type { Request, Response } from '../types/handlers.js'
import type { InMemoryStore, Session } from '../types/storage.js'
import type { UserAccount, OIDCPluginConfig } from '../types/config.js'
import type { AuthorizationParams } from '../types/oidc.js'
import { ValidationUtil } from '../utils/ValidationUtil.js'
import { readFormBody } from '../utils/RequestUtil.js'

// Get current directory for ES modules
const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

// Load HTML templates at build time
const loginHTML = fs.readFileSync(
  path.join(__dirname, '../assets/templates/login.html'),
  'utf-8',
)

export class LoginUIHandler {
  private store: InMemoryStore
  private config: OIDCPluginConfig
  private users: UserAccount[]

  constructor(
    store: InMemoryStore,
    config: OIDCPluginConfig,
    users: UserAccount[],
  ) {
    this.store = store
    this.config = config
    this.users = users
  }

  async handleLoginPage(req: Request, res: Response): Promise<void> {
    try {
      // Parse query parameters to get return_to URL and any error messages
      const url = new URL(req.url || '', 'http://localhost')
      const returnTo = url.searchParams.get('return_to') || ''
      const error = url.searchParams.get('error') || undefined

      // Debug logging
      if (this.config.development?.enableLogging) {
        console.log('[LoginUI] Page request', {
          url: req.url,
          returnTo,
          error,
          userAgent: req.headers['user-agent'],
        })
      }

      // Generate login HTML
      const loginHtml = this.generateLoginHTML(this.users, error, returnTo)

      res.statusCode = 200
      res.setHeader('Content-Type', 'text/html; charset=utf-8')
      res.end(loginHtml)
    } catch (error) {
      console.error('Login page handler error:', error)
      res.statusCode = 500
      res.setHeader('Content-Type', 'text/plain')
      res.end('Internal Server Error')
    }
  }

  async handleLoginSubmit(req: Request, res: Response): Promise<void> {
    try {
      // Parse form data from request body
      const formData = await readFormBody(req)
      const { sub, return_to } = formData

      // The user picked on the login page signs in without a password
      const user = this.users.find((u) => u.profile.sub === sub)

      if (!user) {
        // Unknown user, redirect back to login with error
        const basePath = this.config.basePath || '/oidc'
        let errorUrl = `${basePath}/login?error=${encodeURIComponent(
          'Unknown user',
        )}`
        if (return_to) {
          errorUrl += `&return_to=${encodeURIComponent(return_to)}`
        }

        res.statusCode = 302
        res.setHeader('Location', errorUrl)
        res.end()
        return
      }

      // Authentication successful, create session
      const sessionId = this.generateSessionId()
      const sessionExpiration = Date.now() + 24 * 60 * 60 * 1000 // 24 hours

      const session: Session = {
        sessionId,
        userId: user.profile.sub,
        createdAt: Date.now(),
        expiresAt: sessionExpiration,
      }

      this.store.storeSession(session)

      // Set session cookie
      // Use root path to ensure cookie is accessible across all paths
      const cookieValue = `oidc_session=${sessionId}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax`
      res.setHeader('Set-Cookie', cookieValue)

      // Redirect back to original authorization request
      if (return_to) {
        // Parse the return_to URL to extract authorization parameters
        const returnUrl = new URL(return_to, 'http://localhost')

        const clientId = returnUrl.searchParams.get('client_id')
        const redirectUri = returnUrl.searchParams.get('redirect_uri')
        const state = returnUrl.searchParams.get('state') || undefined
        const codeChallenge = returnUrl.searchParams.get('code_challenge')
        const codeChallengeMethod = returnUrl.searchParams.get(
          'code_challenge_method',
        )
        const scope = returnUrl.searchParams.get('scope') || undefined
        const responseMode =
          returnUrl.searchParams.get('response_mode') || 'query'
        const nonce = returnUrl.searchParams.get('nonce') || undefined

        // Issue a code directly only for a request /authorize itself would accept
        // (registered client and redirect_uri, valid PKCE parameters)
        const validation = ValidationUtil.validateAuthorizationRequest(
          Object.fromEntries(
            returnUrl.searchParams,
          ) as unknown as AuthorizationParams,
          this.config.clients ?? [],
        )
        if (
          validation.isValid &&
          clientId &&
          redirectUri &&
          codeChallenge &&
          codeChallengeMethod
        ) {
          // Generate authorization code
          const authCode = this.generateAuthorizationCode()
          const codeExpiration = Date.now() + 10 * 60 * 1000 // 10 minutes

          // Store authorization code
          this.store.storeAuthorizationCode({
            code: authCode,
            clientId,
            userId: user.profile.sub,
            redirectUri,
            codeChallenge,
            codeChallengeMethod,
            scope,
            nonce,
            expiresAt: codeExpiration,
          })

          // Redirect directly to client with authorization code
          const clientRedirectUrl = new URL(redirectUri)

          if (responseMode === 'fragment') {
            // Use fragment for keycloak-js compatibility
            let fragment = `code=${encodeURIComponent(authCode)}`
            if (state) {
              fragment += `&state=${encodeURIComponent(state)}`
            }
            clientRedirectUrl.hash = fragment
          } else {
            // Use query parameters (default)
            clientRedirectUrl.searchParams.set('code', authCode)
            if (state) {
              clientRedirectUrl.searchParams.set('state', state)
            }
          }

          res.statusCode = 302
          res.setHeader('Location', clientRedirectUrl.toString())
          res.end()
        } else if (/^\/(?![/\\])/.test(return_to)) {
          // Fallback: redirect back to the authorization endpoint, which reports the
          // invalid request. Same-origin paths only, to avoid an open redirect.
          // return_to is relative to the plugin's mount point (basePath)
          const basePath = (this.config.basePath || '/oidc').replace(/\/$/, '')
          res.statusCode = 302
          res.setHeader(
            'Location',
            return_to.startsWith(`${basePath}/`)
              ? return_to
              : `${basePath}${return_to}`,
          )
          res.end()
        } else {
          res.statusCode = 400
          res.setHeader('Content-Type', 'text/plain')
          res.end('Invalid return_to: must be a same-origin path')
        }
      } else {
        // No return URL, show simple success message
        res.statusCode = 200
        res.setHeader('Content-Type', 'text/plain; charset=utf-8')
        res.end('Login successful')
      }
    } catch (error) {
      console.error('Login submit handler error:', error)
      res.statusCode = 500
      res.setHeader('Content-Type', 'text/plain')
      res.end('Internal Server Error')
    }
  }

  generateLoginHTML(
    users: UserAccount[],
    error?: string,
    returnTo?: string,
  ): string {
    const basePath = this.config.basePath || '/oidc'

    // Debug mode - log when login page is generated
    if (this.config.development?.enableLogging) {
      console.log('[LoginUI] Generating login page', {
        error,
        returnTo,
        userCount: users.length,
      })
    }

    const errorMessage = error
      ? `<div class="error">
        ${this.escapeHtml(error)}
      </div>`
      : ''

    const userCards =
      users.length > 0
        ? users.map((user) => this.renderUserCard(user)).join('\n')
        : '<p class="empty">No users configured. Add <code>users</code> to the plugin options.</p>'

    // Replace template variables (using global replace)
    return loginHTML
      .replace(/\{\{errorMessage\}\}/g, errorMessage)
      .replace(/\{\{userCards\}\}/g, () => userCards)
      .replace(/\{\{basePath\}\}/g, basePath)
      .replace(/\{\{returnTo\}\}/g, this.escapeHtml(returnTo || ''))
  }

  // A submit button per user, showing every claim set in its profile.
  // Spans only: a button may contain phrasing content only.
  private renderUserCard(user: UserAccount): string {
    const { name, picture, ...claims } = user.profile
    const title = typeof name === 'string' && name ? name : user.profile.sub
    const avatar =
      typeof picture === 'string' && picture
        ? `<img class="avatar" src="${this.escapeHtml(picture)}" alt="" />`
        : ''
    const rows = Object.entries(claims)
      .filter(([, value]) => value !== undefined && value !== null)
      .map(([key, value]) => {
        const text = typeof value === 'string' ? value : JSON.stringify(value)
        return `<span class="claim"><span class="key">${this.escapeHtml(key)}</span><span class="value">${this.escapeHtml(text)}</span></span>`
      })
      .join('')

    return `<button type="submit" name="sub" value="${this.escapeHtml(user.profile.sub)}" class="card">
        <span class="card-header">${avatar}<span class="name">${this.escapeHtml(title)}</span></span>
        <span class="claims">${rows}</span>
      </button>`
  }

  private generateSessionId(): string {
    // Generate a secure random session ID
    const timestamp = Date.now().toString()
    const randomBytes = Math.random().toString(36).substring(2)
    const sessionData = `session:${timestamp}:${randomBytes}`

    return Buffer.from(sessionData).toString('base64url')
  }

  private generateAuthorizationCode(): string {
    // Generate a secure random authorization code
    const timestamp = Date.now().toString()
    const randomBytes = Math.random().toString(36).substring(2)
    const codeData = `auth_code:${timestamp}:${randomBytes}`

    return Buffer.from(codeData).toString('base64url')
  }

  private escapeHtml(text: string): string {
    const escapeMap: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }
    return text.replace(/[&<>"']/g, (match) => escapeMap[match])
  }
}
