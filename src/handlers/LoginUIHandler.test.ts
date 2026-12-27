import { describe, it, expect, vi } from 'vite-plus/test'
import { LoginUIHandler } from './LoginUIHandler.js'
import { InMemoryStore } from '../storage/index.js'
import { PKCETestHelper } from '../test-helpers/PKCETestHelper.js'
import type { UserAccount } from '../types/index.js'

const createHandler = (users: UserAccount[]) =>
  new LoginUIHandler(
    new InMemoryStore(),
    { development: { enableLogging: false } },
    users,
  )

describe('LoginUIHandler user cards', () => {
  it('should render a card with every claim set in the profile', () => {
    const user: UserAccount = {
      profile: {
        sub: 'alice',
        name: 'Alice',
        picture: 'https://example.com/alice.png',
        email: 'alice@example.com',
        email_verified: true,
        role: 'admin',
        department: 'Engineering',
      },
    }

    const html = createHandler([user]).generateLoginHTML([user])

    expect(html).toContain('name="sub" value="alice"')
    expect(html).toContain('<span class="name">Alice</span>')
    expect(html).toContain('src="https://example.com/alice.png"')
    for (const text of [
      'alice@example.com',
      'email_verified',
      'true',
      'role',
      'admin',
      'department',
      'Engineering',
    ]) {
      expect(html).toContain(text)
    }
  })

  it('should use sub as the card title when name is not set', () => {
    const user: UserAccount = { profile: { sub: 'user-1' } }

    const html = createHandler([user]).generateLoginHTML([user])

    expect(html).toContain('<span class="name">user-1</span>')
    expect(html).not.toContain('class="avatar"')
  })

  it('should escape profile values', () => {
    const user: UserAccount = {
      profile: { sub: 'x"y', name: '<script>alert(1)</script>' },
    }

    const html = createHandler([user]).generateLoginHTML([user])

    expect(html).not.toContain('<script>alert(1)</script>')
    expect(html).toContain('&lt;script&gt;')
    expect(html).toContain('value="x&quot;y"')
  })

  it('should tell how to add users when none are configured', () => {
    const html = createHandler([]).generateLoginHTML([])

    expect(html).toContain('No users configured')
  })
})

describe('LoginUIHandler sign-in', () => {
  it('should apply the configured authorization code lifetime', async () => {
    const store = new InMemoryStore()
    const storeCode = vi.spyOn(store, 'storeAuthorizationCode')
    const redirectUri = 'http://localhost:5173/'
    const handler = new LoginUIHandler(
      store,
      {
        clients: [{ client_id: 'my-app', redirect_uris: [redirectUri] }],
        tokenExpiration: { authorizationCode: 5 },
      },
      [{ profile: { sub: 'alice' } }],
    )
    const query = new URLSearchParams({
      client_id: 'my-app',
      redirect_uri: redirectUri,
      response_type: 'code',
      code_challenge: PKCETestHelper.getFixedValidPKCEPair().codeChallenge,
      code_challenge_method: 'S256',
    })

    await handler.handleLoginSubmit(
      {
        method: 'POST',
        url: '/login',
        headers: {},
        body: { sub: 'alice', return_to: `/authorize?${query}` },
      },
      { statusCode: 200, setHeader: vi.fn(), end: vi.fn() },
    )
    store.stopCleanup()

    const lifetime = storeCode.mock.calls[0][0].expiresAt - Date.now()
    expect(lifetime).toBeGreaterThan(0)
    expect(lifetime).toBeLessThanOrEqual(5000)
  })
})
