import { describe, it, expect } from 'vite-plus/test'
import { getRequestOrigin, resolveIssuer } from './RequestUtil.js'

describe('getRequestOrigin', () => {
  it('uses the Host header over plain HTTP', () => {
    expect(getRequestOrigin({ headers: { host: '192.168.1.10:5174' } })).toBe(
      'http://192.168.1.10:5174',
    )
  })

  it('uses https on an encrypted socket', () => {
    expect(
      getRequestOrigin({
        headers: { host: 'localhost:5173' },
        socket: { encrypted: true },
      }),
    ).toBe('https://localhost:5173')
  })

  it("uses HTTP/2's :authority when there is no Host header", () => {
    expect(
      getRequestOrigin({
        headers: { ':authority': 'myapp.test:5173' },
        socket: { encrypted: true },
      }),
    ).toBe('https://myapp.test:5173')
  })

  it('prefers reverse-proxy headers, taking the first value', () => {
    expect(
      getRequestOrigin({
        headers: {
          host: 'localhost:5173',
          'x-forwarded-proto': 'https, http',
          'x-forwarded-host': 'dev.example.com',
        },
      }),
    ).toBe('https://dev.example.com')
  })
})

describe('resolveIssuer', () => {
  const req = { headers: { host: 'localhost:5174' } }

  it('derives the issuer from the request origin and basePath', () => {
    expect(resolveIssuer({ basePath: '/realms/myrealm' }, req)).toBe(
      'http://localhost:5174/realms/myrealm',
    )
  })

  it('defaults basePath to /oidc', () => {
    expect(resolveIssuer({}, req)).toBe('http://localhost:5174/oidc')
  })

  it('keeps an explicitly configured issuer', () => {
    expect(resolveIssuer({ issuer: 'https://auth.example.com' }, req)).toBe(
      'https://auth.example.com',
    )
  })
})
