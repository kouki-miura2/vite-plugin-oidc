/**
 * Runs the plugin in a real Vite dev server and speaks HTTP to it
 */

import { createPublicKey, generateKeyPairSync } from 'node:crypto'
import { createServer as createHttpServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import jwt from 'jsonwebtoken'
import { createServer, type ViteDevServer } from 'vite-plus'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'
import oidc, { keycloak } from './index.js'
import { PKCETestHelper } from './test-helpers/PKCETestHelper.js'

const APP = 'http://localhost:5173'
const options = {
  clients: [{ client_id: 'my-app', redirect_uris: [`${APP}/*`] }],
  users: [
    {
      profile: {
        sub: 'alice',
        given_name: 'Alice',
        email: 'alice@example.com',
        username: 'alice1',
        realm_access: { roles: ['admin'] },
      },
    },
  ],
  development: { enableLogging: false },
}

interface Tokens {
  access_token: string
  refresh_token: string
  id_token: string
}

let vite: ViteDevServer
let http: Server

const start = async (plugin: ReturnType<typeof oidc>) => {
  vite = await createServer({
    configFile: false,
    logLevel: 'silent',
    appType: 'custom',
    server: { middlewareMode: true, ws: false },
    plugins: [plugin],
  })
  http = createHttpServer(vite.middlewares)
  await new Promise<void>((resolve) => http.listen(0, resolve))
  return `http://localhost:${(http.address() as AddressInfo).port}`
}

afterEach(async () => {
  await new Promise((resolve) => http.close(resolve))
  await vite.close()
})

const authorizeQuery = (params: Record<string, string> = {}) =>
  new URLSearchParams({
    client_id: 'my-app',
    redirect_uri: `${APP}/deep/page?tab=1`,
    response_type: 'code',
    response_mode: 'fragment',
    scope: 'openid custom-scope',
    code_challenge: PKCETestHelper.getFixedValidPKCEPair().codeChallenge,
    code_challenge_method: 'S256',
    ...params,
  }).toString()

const fragmentOf = (res: Response) =>
  new URLSearchParams(new URL(res.headers.get('location')!).hash.slice(1))

const postToken = (realm: string, body: Record<string, string>) =>
  fetch(`${realm}/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({ client_id: 'my-app', ...body }),
  })

const signIn = async (realm: string): Promise<Tokens> => {
  const login = await fetch(`${realm}/login`, {
    method: 'POST',
    redirect: 'manual',
    body: new URLSearchParams({
      sub: 'alice',
      return_to: `/protocol/openid-connect/auth?${authorizeQuery()}`,
    }),
  })
  const res = await postToken(realm, {
    grant_type: 'authorization_code',
    code: fragmentOf(login).get('code')!,
    redirect_uri: `${APP}/deep/page?tab=1`,
    code_verifier: PKCETestHelper.getFixedValidPKCEPair().codeVerifier,
  })
  expect(res.status).toBe(200)
  return (await res.json()) as Tokens
}

describe('keycloak()', () => {
  it('should put user claims such as roles in the access token', async () => {
    const realm = `${await start(keycloak({ realm: 'my realm', ...options }))}/realms/my%20realm`
    const { access_token } = await signIn(realm)

    expect(jwt.decode(access_token)).toMatchObject({
      iss: realm,
      sub: 'alice',
      client_id: 'my-app',
      preferred_username: 'alice1',
      realm_access: { roles: ['admin'] },
    })
  })

  it('should exchange a refresh token, but no other token', async () => {
    const realm = `${await start(keycloak({ realm: 'r', ...options }))}/realms/r`
    const { refresh_token, id_token } = await signIn(realm)
    const refresh = (token: string, params = {}) =>
      postToken(realm, {
        grant_type: 'refresh_token',
        refresh_token: token,
        ...params,
      })

    const res = await refresh(refresh_token)
    expect(res.status).toBe(200)
    const renewed = (await res.json()) as Tokens
    expect(jwt.decode(renewed.refresh_token)).toMatchObject({ sub: 'alice' })

    const userInfo = await fetch(`${realm}/protocol/openid-connect/userinfo`, {
      headers: { Authorization: `Bearer ${renewed.access_token}` },
    })
    expect(await userInfo.json()).toMatchObject({ sub: 'alice' })

    for (const invalid of [id_token, renewed.access_token, 'garbage']) {
      const rejected = await refresh(invalid)
      expect(rejected.status).toBe(400)
      expect(await rejected.json()).toMatchObject({ error: 'invalid_grant' })
    }
    expect((await refresh('')).status).toBe(400)
    expect((await refresh(refresh_token, { client_id: 'other' })).ok).toBe(
      false,
    )
  })

  it('should return the claims of the access token from UserInfo', async () => {
    const realm = `${await start(keycloak({ realm: 'r', ...options }))}/realms/r`
    const { access_token } = await signIn(realm)

    const res = await fetch(`${realm}/protocol/openid-connect/userinfo`, {
      headers: { Authorization: `Bearer ${access_token}` },
    })
    const claims = {
      sub: 'alice',
      preferred_username: 'alice1',
      given_name: 'Alice',
      email: 'alice@example.com',
      realm_access: { roles: ['admin'] },
    }
    expect(await res.json()).toEqual(claims)
    expect(jwt.decode(access_token)).toMatchObject(claims)
  })

  it('should return the profile keycloak-js loads from /account', async () => {
    const realm = `${await start(keycloak({ realm: 'r', ...options }))}/realms/r`
    const { access_token } = await signIn(realm)

    const res = await fetch(`${realm}/account`, {
      headers: { Authorization: `Bearer ${access_token}` },
    })
    expect(await res.json()).toEqual({
      id: 'alice',
      username: 'alice1',
      firstName: 'Alice',
      email: 'alice@example.com',
    })
    expect((await fetch(`${realm}/account`)).status).toBe(401)
  })

  it('should answer prompt=none with login_required when signed out', async () => {
    const realm = `${await start(keycloak({ realm: 'r', ...options }))}/realms/r`
    const res = await fetch(
      `${realm}/protocol/openid-connect/auth?${authorizeQuery({ prompt: 'none' })}`,
      { redirect: 'manual' },
    )
    expect(fragmentOf(res).get('error')).toBe('login_required')
  })

  it('should log requests with their path, and issued tokens', async () => {
    const info = vi.spyOn(console, 'info').mockImplementation(() => {})
    const log = vi.spyOn(console, 'log').mockImplementation(() => {})
    const realm = `${await start(keycloak({ ...options, realm: 'r', development: { enableLogging: true } }))}/realms/r`
    await fetch(`${realm}/protocol/openid-connect/auth?${authorizeQuery()}`)
    await signIn(realm)
    const output = info.mock.calls.flat().join('\n')
    info.mockRestore()
    log.mockRestore()

    expect(output).toContain(
      '"endpoint": "/realms/r/protocol/openid-connect/auth"',
    )
    expect(output).toContain('Token exchange successful')
  })

  it('should sign RS256 tokens with the key that JWKS lists', async () => {
    const keys = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    })
    const realm = `${await start(
      keycloak({
        ...options,
        realm: 'r',
        jwt: { algorithm: 'RS256', ...keys },
      }),
    )}/realms/r`
    const { access_token } = await signIn(realm)

    const discovery = await fetch(`${realm}/.well-known/openid-configuration`)
    const jwksUri = `${realm}/protocol/openid-connect/certs`
    expect(await discovery.json()).toMatchObject({ jwks_uri: jwksUri })

    const jwks = (await (await fetch(jwksUri)).json()) as {
      keys: Record<string, string>[]
    }
    const kid = jwt.decode(access_token, { complete: true })?.header.kid
    const key = jwks.keys.find((k) => k.kid === kid)!
    expect(key).toBeDefined()
    expect(
      jwt.verify(access_token, createPublicKey({ key, format: 'jwk' }), {
        algorithms: ['RS256'],
        issuer: realm,
      }),
    ).toMatchObject({ sub: 'alice' })
  })

  it('should answer the third-party cookie check', async () => {
    const realm = `${await start(keycloak({ realm: 'r', ...options }))}/realms/r`
    const res = await fetch(
      `${realm}/protocol/openid-connect/3p-cookies/step1.html`,
    )
    expect(res.headers.get('content-type')).toContain('text/html')
    expect(await res.text()).toContain("postMessage('unsupported'")
  })
})

describe('oidc()', () => {
  it.each(['/', '/oidc/'])(
    'should build URLs without a double slash for basePath %s',
    async (basePath) => {
      const origin = await start(oidc({ ...options, basePath }))
      const base = origin + basePath.slice(0, -1)

      const discovery = await fetch(`${base}/.well-known/openid-configuration`)
      expect(await discovery.json()).toMatchObject({
        issuer: base,
        authorization_endpoint: `${base}/authorize`,
      })

      const res = await fetch(`${base}/authorize?${authorizeQuery()}`)
      expect(res.url.startsWith(`${base}/login?return_to=`)).toBe(true)
      expect(await res.text()).toContain('value="alice"')

      const rejected = await fetch(`${base}/login`, {
        method: 'POST',
        body: new URLSearchParams({ sub: 'nobody' }),
      })
      expect(rejected.url).toBe(`${base}/login?error=Unknown%20user`)
    },
  )

  it('should not serve the Keycloak endpoints', async () => {
    const base = `${await start(oidc(options))}/oidc`
    expect((await fetch(`${base}/account`)).status).toBe(404)
    expect((await fetch(`${base}/protocol/openid-connect/auth`)).status).toBe(
      404,
    )
  })
})
