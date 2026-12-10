/**
 * Unit tests for Logger
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vite-plus/test'
import { Logger, LogLevel, logger } from './Logger.js'
import type { OIDCError } from '../types/oidc.js'

describe('Logger', () => {
  const testLogger = Logger.getInstance()
  const spies = {
    error: vi.spyOn(console, 'error'),
    warn: vi.spyOn(console, 'warn'),
    info: vi.spyOn(console, 'info'),
    debug: vi.spyOn(console, 'debug'),
  }
  // Last line printed through the given console method
  const lastOutput = (method: keyof typeof spies) =>
    String(spies[method].mock.calls.at(-1)?.[0] ?? '')

  beforeEach(() => {
    Object.values(spies).forEach((spy) => spy.mockReset())
    testLogger.configure({
      logLevel: LogLevel.DEBUG,
      enableConsoleOutput: true,
    })
  })

  afterEach(() => {
    testLogger.configure({ logLevel: LogLevel.INFO, enableConsoleOutput: true })
  })

  describe('basic logging', () => {
    it('should log error messages with context', () => {
      testLogger.error('Test error message', { endpoint: '/test' })

      expect(lastOutput('error')).toContain(
        '[ERROR] [vite-plugin-oidc] Test error message',
      )
      expect(lastOutput('error')).toContain('"endpoint": "/test"')
    })

    it('should log warning, info and debug messages', () => {
      testLogger.warn('Test warning message')
      testLogger.info('Test info message')
      testLogger.debug('Test debug message')

      expect(lastOutput('warn')).toContain(
        '[WARN] [vite-plugin-oidc] Test warning message',
      )
      expect(lastOutput('info')).toContain(
        '[INFO] [vite-plugin-oidc] Test info message',
      )
      expect(lastOutput('debug')).toContain(
        '[DEBUG] [vite-plugin-oidc] Test debug message',
      )
    })

    it('should include error details', () => {
      testLogger.error('Failed', {}, new Error('boom'))

      expect(lastOutput('error')).toContain('Error: boom')
    })
  })

  describe('log level filtering', () => {
    it('should filter logs based on log level', () => {
      testLogger.configure({ logLevel: LogLevel.WARN })

      testLogger.debug('Debug message')
      testLogger.info('Info message')
      testLogger.warn('Warning message')
      testLogger.error('Error message')

      expect(spies.debug).not.toHaveBeenCalled()
      expect(spies.info).not.toHaveBeenCalled()
      expect(spies.warn).toHaveBeenCalledOnce()
      expect(spies.error).toHaveBeenCalledOnce()
    })
  })

  describe('OIDC-specific logging', () => {
    it('should log authorization requests', () => {
      testLogger.logAuthorizationRequest({
        clientId: 'test_client',
        redirectUri: 'https://example.com/callback',
        responseType: 'code',
        scope: 'openid profile',
        state: 'xyz',
        codeChallenge: 'challenge123',
        requestId: 'req_123',
      })

      const output = lastOutput('info')
      expect(output).toContain('Authorization request received')
      expect(output).toContain('"endpoint": "/authorize"')
      expect(output).toContain('"clientId": "test_client"')
    })

    it('should not print generated codes or tokens', () => {
      testLogger.logAuthorizationSuccess({
        clientId: 'test_client',
        userId: 'user123',
        authorizationCode: 'code123',
        requestId: 'req_123',
      })
      expect(lastOutput('info')).toContain('Authorization successful')
      expect(lastOutput('info')).not.toContain('code123')

      testLogger.logTokenSuccess({
        clientId: 'test_client',
        userId: 'user123',
        scope: 'openid profile',
        requestId: 'req_123',
      })
      expect(lastOutput('info')).toContain('Token exchange successful')
      expect(lastOutput('info')).toContain('"accessToken": "[GENERATED]"')
    })

    it('should log authorization errors', () => {
      const error: OIDCError = {
        error: 'invalid_request',
        error_description: 'Missing client_id parameter',
      }

      testLogger.logAuthorizationError(error, {
        clientId: 'test_client',
        redirectUri: 'https://example.com/callback',
        requestId: 'req_123',
      })

      const output = lastOutput('error')
      expect(output).toContain('Authorization request failed')
      expect(output).toContain(
        'OIDC Error: invalid_request - Missing client_id parameter',
      )
    })

    it('should log token and userinfo requests', () => {
      testLogger.logTokenRequest({
        clientId: 'test_client',
        grantType: 'authorization_code',
        authorizationCode: 'code123',
        requestId: 'req_123',
      })
      expect(lastOutput('info')).toContain('"endpoint": "/token"')

      testLogger.logUserInfoRequest({
        userId: 'user123',
        clientId: 'test_client',
        scope: 'openid profile',
        requestId: 'req_123',
      })
      expect(lastOutput('info')).toContain('"endpoint": "/userinfo"')
    })
  })

  describe('console output', () => {
    it('should not output to console when disabled', () => {
      testLogger.configure({ enableConsoleOutput: false })
      testLogger.info('Test message')

      expect(spies.info).not.toHaveBeenCalled()
    })
  })

  describe('singleton behavior', () => {
    it('should return the same instance', () => {
      expect(Logger.getInstance()).toBe(logger)
    })
  })
})
