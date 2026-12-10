/**
 * Structured logging utility for OIDC operations
 * Provides clear error messages and debugging information for developers
 */

import type { OIDCError } from '../types/oidc.js'

export enum LogLevel {
  ERROR = 0,
  WARN = 1,
  INFO = 2,
  DEBUG = 3,
}

export interface LogContext {
  endpoint?: string
  clientId?: string
  userId?: string
  requestId?: string
  timestamp?: number
  [key: string]: unknown
}

export interface LogEntry {
  level: LogLevel
  message: string
  context?: LogContext
  error?: Error | OIDCError
  timestamp: number
}

export class Logger {
  private static instance: Logger
  private logLevel: LogLevel = LogLevel.INFO
  private enableConsoleOutput: boolean = true

  private constructor() {}

  static getInstance(): Logger {
    if (!Logger.instance) {
      Logger.instance = new Logger()
    }
    return Logger.instance
  }

  /**
   * Configure logger settings
   */
  configure(options: {
    logLevel?: LogLevel
    enableConsoleOutput?: boolean
  }): void {
    if (options.logLevel !== undefined) {
      this.logLevel = options.logLevel
    }
    if (options.enableConsoleOutput !== undefined) {
      this.enableConsoleOutput = options.enableConsoleOutput
    }
  }

  /**
   * Log error message
   */
  error(
    message: string,
    context?: LogContext,
    error?: Error | OIDCError,
  ): void {
    this.log(LogLevel.ERROR, message, context, error)
  }

  /**
   * Log warning message
   */
  warn(message: string, context?: LogContext): void {
    this.log(LogLevel.WARN, message, context)
  }

  /**
   * Log info message
   */
  info(message: string, context?: LogContext): void {
    this.log(LogLevel.INFO, message, context)
  }

  /**
   * Log debug message
   */
  debug(message: string, context?: LogContext): void {
    this.log(LogLevel.DEBUG, message, context)
  }

  /**
   * Log OIDC authorization request
   */
  logAuthorizationRequest(context: {
    clientId: string
    redirectUri: string
    responseType: string
    scope?: string
    state?: string
    codeChallenge: string
    requestId?: string
  }): void {
    this.info('Authorization request received', {
      endpoint: '/authorize',
      clientId: context.clientId,
      redirectUri: context.redirectUri,
      responseType: context.responseType,
      scope: context.scope,
      state: context.state,
      codeChallenge: context.codeChallenge ? '[PRESENT]' : '[MISSING]',
      requestId: context.requestId,
    })
  }

  /**
   * Log OIDC authorization success
   */
  logAuthorizationSuccess(context: {
    clientId: string
    userId: string
    authorizationCode: string
    requestId?: string
  }): void {
    this.info('Authorization successful', {
      endpoint: '/authorize',
      clientId: context.clientId,
      userId: context.userId,
      authorizationCode: '[GENERATED]',
      requestId: context.requestId,
    })
  }

  /**
   * Log OIDC authorization error
   */
  logAuthorizationError(
    error: OIDCError,
    context: {
      clientId?: string
      redirectUri?: string
      requestId?: string
    },
  ): void {
    this.error(
      'Authorization request failed',
      {
        endpoint: '/authorize',
        clientId: context.clientId,
        redirectUri: context.redirectUri,
        requestId: context.requestId,
        errorCode: error.error,
        errorDescription: error.error_description,
      },
      error,
    )
  }

  /**
   * Log token request
   */
  logTokenRequest(context: {
    clientId: string
    grantType: string
    authorizationCode: string
    requestId?: string
  }): void {
    this.info('Token request received', {
      endpoint: '/token',
      clientId: context.clientId,
      grantType: context.grantType,
      authorizationCode: '[PRESENT]',
      requestId: context.requestId,
    })
  }

  /**
   * Log token exchange success
   */
  logTokenSuccess(context: {
    clientId: string
    userId: string
    scope?: string
    requestId?: string
  }): void {
    this.info('Token exchange successful', {
      endpoint: '/token',
      clientId: context.clientId,
      userId: context.userId,
      scope: context.scope,
      accessToken: '[GENERATED]',
      idToken: '[GENERATED]',
      requestId: context.requestId,
    })
  }

  /**
   * Log token error
   */
  logTokenError(
    error: OIDCError,
    context: {
      clientId?: string
      grantType?: string
      requestId?: string
    },
  ): void {
    this.error(
      'Token request failed',
      {
        endpoint: '/token',
        clientId: context.clientId,
        grantType: context.grantType,
        requestId: context.requestId,
        errorCode: error.error,
        errorDescription: error.error_description,
      },
      error,
    )
  }

  /**
   * Log userinfo request
   */
  logUserInfoRequest(context: {
    userId?: string
    clientId?: string
    scope?: string
    requestId?: string
  }): void {
    this.info('UserInfo request received', {
      endpoint: '/userinfo',
      userId: context.userId,
      clientId: context.clientId,
      scope: context.scope,
      requestId: context.requestId,
    })
  }

  /**
   * Log userinfo success
   */
  logUserInfoSuccess(context: {
    userId: string
    clientId?: string
    requestId?: string
  }): void {
    this.info('UserInfo request successful', {
      endpoint: '/userinfo',
      userId: context.userId,
      clientId: context.clientId,
      requestId: context.requestId,
    })
  }

  /**
   * Log userinfo error
   */
  logUserInfoError(
    error: OIDCError,
    context: {
      userId?: string
      clientId?: string
      requestId?: string
    },
  ): void {
    this.error(
      'UserInfo request failed',
      {
        endpoint: '/userinfo',
        userId: context.userId,
        clientId: context.clientId,
        requestId: context.requestId,
        errorCode: error.error,
        errorDescription: error.error_description,
      },
      error,
    )
  }

  /**
   * Internal logging method
   */
  private log(
    level: LogLevel,
    message: string,
    context?: LogContext,
    error?: Error | OIDCError,
  ): void {
    if (level > this.logLevel) {
      return
    }

    const logEntry: LogEntry = {
      level,
      message,
      context: {
        ...context,
        timestamp: Date.now(),
      },
      error,
      timestamp: Date.now(),
    }

    // Console output
    if (this.enableConsoleOutput) {
      this.outputToConsole(logEntry)
    }
  }

  /**
   * Output log entry to console
   */
  private outputToConsole(entry: LogEntry): void {
    const timestamp = new Date(entry.timestamp).toISOString()
    const levelName = LogLevel[entry.level]
    const prefix = `[${timestamp}] [${levelName}] [vite-plugin-oidc]`

    let output = `${prefix} ${entry.message}`

    if (entry.context && Object.keys(entry.context).length > 0) {
      const contextStr = JSON.stringify(entry.context, null, 2)
      output += `\n  Context: ${contextStr}`
    }

    if (entry.error) {
      if ('error' in entry.error) {
        // OIDC Error
        output += `\n  OIDC Error: ${entry.error.error}`
        if (entry.error.error_description) {
          output += ` - ${entry.error.error_description}`
        }
      } else {
        // Standard Error
        output += `\n  Error: ${entry.error.message}`
        if (entry.error.stack) {
          output += `\n  Stack: ${entry.error.stack}`
        }
      }
    }

    switch (entry.level) {
      case LogLevel.ERROR:
        console.error(output)
        break
      case LogLevel.WARN:
        console.warn(output)
        break
      case LogLevel.INFO:
        console.info(output)
        break
      case LogLevel.DEBUG:
        console.debug(output)
        break
    }
  }
}

// Export singleton instance
export const logger = Logger.getInstance()
