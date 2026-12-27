# vite-plugin-oidc

A Vite plugin that mocks an OpenID Connect (OIDC) server inside the Vite dev server, so you can develop a frontend with sign-in without setting up Keycloak or another identity provider.

- 🚀 **Zero configuration**: add the plugin and sign in
- 👥 **One-click sign-in**: pick a test user from a list, with no password to type
- 🔑 **Keycloak support**: switch an app that uses `keycloak-js` by changing only its server URL
- 📝 **Standard protocol**: Authorization Code Flow with PKCE, refresh tokens, Discovery, JWKS and UserInfo

> ⚠️ **For development only.** Users sign in without a password, and the default signing key is public. Never use this plugin to protect a real application.

## Installation

```bash
npm i -D vite-plugin-oidc   # with Vite+: vp add -D vite-plugin-oidc
```

## Quick Start

Pick the entry point for your app:

| Your app uses                                    | Use                          |
| ------------------------------------------------ | ---------------------------- |
| A standard OIDC client, such as `oidc-client-ts` | [`oidc()`](#standard-oidc)   |
| `keycloak-js`, and connects to a Keycloak realm  | [`keycloak()`](#keycloak)    |
| MSAL.js, and connects to Microsoft Entra ID      | [`oidc()`](#msaljs-entra-id) |

### Standard OIDC

```typescript
// vite.config.ts
import { defineConfig } from 'vite-plus' // or 'vite'
import oidc from 'vite-plugin-oidc'

export default defineConfig({
  plugins: [oidc()], // Zero configuration: user "johndoe" and client "my-app" are ready to use
})
```

Then sign in from your app with any OIDC client library that uses PKCE, for example [oidc-client-ts](https://github.com/authts/oidc-client-ts):

```typescript
// src/main.ts
import { UserManager } from 'oidc-client-ts'

const userManager = new UserManager({
  authority: 'http://localhost:5173/oidc', // origin + basePath
  client_id: 'my-app',
  redirect_uri: 'http://localhost:5173/',
})

if (location.search.includes('code=')) {
  await userManager.signinRedirectCallback()
  history.replaceState({}, '', '/')
}

const user = await userManager.getUser()
if (user) {
  console.log(`Signed in as ${user.profile.sub}`)
} else {
  await userManager.signinRedirect() // Shows the built-in login page
}
```

### Keycloak

```typescript
// vite.config.ts
import { defineConfig } from 'vite-plus' // or 'vite'
import { keycloak } from 'vite-plugin-oidc'

export default defineConfig({
  plugins: [keycloak({ realm: 'myrealm' })], // User "johndoe" and client "my-app" are ready to use
})
```

Then change only `url` in your app that uses `keycloak-js`:

```typescript
const keycloak = new Keycloak({
  url: 'http://localhost:5173', // was: the URL of your Keycloak server
  realm: 'myrealm',
  clientId: 'my-app',
})
```

`keycloak-js` returns to the current page after sign-in, but the default client allows only `http://localhost:5173/`. To sign in from other pages, register your client with a wildcard:

```typescript
keycloak({
  realm: 'myrealm',
  clients: [
    { client_id: 'my-app', redirect_uris: ['http://localhost:5173/*'] },
  ],
})
```

See [Keycloak Support](#keycloak-support) for roles and what is covered.

### MSAL.js (Entra ID)

MSAL.js accepts only an HTTPS authority, so serve your app over HTTPS, for example with [@vitejs/plugin-basic-ssl](https://github.com/vitejs/vite-plugin-basic-ssl):

```typescript
// vite.config.ts
import { defineConfig } from 'vite-plus' // or 'vite'
import basicSsl from '@vitejs/plugin-basic-ssl'
import oidc from 'vite-plugin-oidc'

export default defineConfig({
  plugins: [
    basicSsl(),
    oidc({
      users: [
        {
          profile: {
            sub: 'johndoe',
            name: 'John Doe',
            preferred_username: 'johndoe@example.com', // account.username
            roles: ['Admin'], // Add the Entra ID claims your app reads, such as oid and tid
          },
        },
      ],
      clients: [
        { client_id: 'my-app', redirect_uris: ['https://localhost:5173/'] },
      ],
    }),
  ],
})
```

Then change the configuration of `@azure/msal-browser` in your app:

```typescript
const msalInstance = new PublicClientApplication({
  auth: {
    clientId: 'my-app',
    authority: 'https://localhost:5173/oidc', // was: https://login.microsoftonline.com/{tenant}
    knownAuthorities: ['localhost:5173'],
    redirectUri: 'https://localhost:5173/',
  },
  system: { protocolMode: 'OIDC' }, // in `auth` before MSAL.js v5
})
```

Tested with `loginRedirect()`, `acquireTokenSilent()` and `logoutRedirect()` of MSAL.js v5. API scopes such as `api://my-api/read` are not added to the access token, and Microsoft Graph is not mocked.

## Configuration

### Options

| Option                              | Default                                                                | Description                                                                                                                       |
| ----------------------------------- | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `basePath`                          | `'/oidc'`                                                              | Base path of the endpoints. `keycloak()` takes `realm` instead                                                                    |
| `issuer`                            | Request origin + `basePath`                                            | Issuer URL, also used to build the endpoint URLs in Discovery. By default it follows the protocol, host and port the browser used |
| `users`                             | `[{ profile: { sub: 'johndoe' } }]`                                    | [Test users](#users)                                                                                                              |
| `clients`                           | `[{ client_id: 'my-app', redirect_uris: ['http://localhost:5173/'] }]` | [Registered clients](#clients)                                                                                                    |
| `jwt.algorithm`                     | `'HS256'`                                                              | `'HS256'`, or `'RS256'` if a backend verifies the tokens with JWKS                                                                |
| `jwt.secret`                        | `'dev-secret-key-change-in-production'`                                | Signing secret for HS256                                                                                                          |
| `jwt.privateKey`, `jwt.publicKey`   | -                                                                      | PEM keys, required for RS256                                                                                                      |
| `tokenExpiration.authorizationCode` | `600`                                                                  | Lifetime in seconds                                                                                                               |
| `tokenExpiration.accessToken`       | `3600`                                                                 | Lifetime in seconds                                                                                                               |
| `tokenExpiration.idToken`           | `3600`                                                                 | Lifetime in seconds                                                                                                               |
| `development.enableLogging`         | `true`                                                                 | Log requests to the console                                                                                                       |

Setting `users`, `clients`, `jwt` or `development` replaces its default as a whole. For example, `jwt` always needs `secret` or the RS256 keys, and `development: {}` turns logging off.

### Users

The login page shows a card for each user with every claim in its `profile`. Users are identified by `sub`, so make it unique:

```typescript
users: [
  {
    profile: {
      sub: '1',
      name: 'Test User',
      email: 'test@example.com',
      email_verified: true,
      picture: 'https://example.com/avatar.png', // Shown on the card
      role: 'admin', // Any custom claim
    },
  },
]
```

### Clients

```typescript
clients: [
  {
    client_id: 'my-app',
    redirect_uris: [
      'http://localhost:5173/callback', // Exact match
      'http://localhost:5173/app/*', // Any path under /app/
    ],
  },
]
```

After logout, the plugin redirects only to an origin that appears in `redirect_uris`.

## Supported OIDC Features

| Feature               | Supported                                                                                                                                                   |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Flow                  | Authorization Code (`response_type=code`) with PKCE. `code_challenge_method=S256` is required                                                               |
| Response modes        | `query` (default), `fragment`                                                                                                                               |
| Silent sign-in        | `prompt=none`                                                                                                                                               |
| Grant types           | `authorization_code`, `refresh_token` (refresh tokens are valid for 24 hours)                                                                               |
| Client authentication | `none` (public clients)                                                                                                                                     |
| Scopes                | `openid` (adds an ID token), `profile`, `email`. Other scopes are accepted and add no claims. `keycloak()` always includes the `profile` and `email` claims |

The access token, the ID token and the UserInfo response contain the same user claims. Custom claims are always included, whatever the scope.

**Not supported**: Implicit and Hybrid Flow, session monitoring in an iframe (`monitorSession` in `oidc-client-ts`), `prompt=login` (sign out to switch users), token revocation, DPoP, and `POST` requests to the authorization, UserInfo and logout endpoints.

### Endpoints

Paths are relative to `basePath`, for example `http://localhost:5173/oidc/authorize`. With `keycloak()`, Discovery announces the Keycloak paths.

| Endpoint      | Path                                | Keycloak path                       |
| ------------- | ----------------------------------- | ----------------------------------- |
| Discovery     | `/.well-known/openid-configuration` | Same                                |
| Authorization | `/authorize`                        | `/protocol/openid-connect/auth`     |
| Token         | `/token`                            | `/protocol/openid-connect/token`    |
| UserInfo      | `/userinfo`                         | `/protocol/openid-connect/userinfo` |
| Logout        | `/logout`                           | `/protocol/openid-connect/logout`   |
| JWKS          | `/jwks`                             | `/protocol/openid-connect/certs`    |
| Login page    | `/login`                            | Same                                |

## Keycloak Support

`keycloak({ realm, ...options })` takes the same options as `oidc()`, except that `realm` replaces `basePath`. It serves the endpoints under `/realms/{realm}`, where `keycloak-js` expects them.

| `keycloak-js`                                                                | Supported                |
| ---------------------------------------------------------------------------- | ------------------------ |
| `init()` with `login-required` or `check-sso`                                | ✅                       |
| `login()`, `logout()`, `updateToken()`                                       | ✅                       |
| `hasRealmRole()`, `hasResourceRole()`                                        | ✅ See the example below |
| `loadUserInfo()`, `loadUserProfile()`                                        | ✅                       |
| `register()`, `accountManagement()`, `idpHint`, `login({ prompt: 'login' })` | ❌                       |
| Authorization Services (`keycloak-authz`), DPoP                              | ❌                       |
| Detecting a logout in another tab                                            | ❌                       |

To test roles, add them to a user:

```typescript
users: [
  {
    profile: {
      sub: 'johndoe',
      username: 'johndoe',
      realm_access: { roles: ['admin'] }, // hasRealmRole('admin')
      resource_access: { 'my-app': { roles: ['editor'] } }, // hasResourceRole('editor')
    },
  },
]
```

Good to know:

- **`username`** in a user's `profile` becomes the `preferred_username` claim. Without it, `email` is used.
- **Backend APIs**: an API that validates tokens issued by your real Keycloak rejects the tokens of this plugin. Mock the API as well, or make it trust the plugin's issuer, with [`jwt.algorithm`](#options) set to `'RS256'`.
- **`check-sso`** redirects the whole page once to check for a session, as `keycloak-js` does in browsers that block third-party cookies. To check in an iframe instead, set both `silentCheckSsoRedirectUri` and `silentCheckSsoFallback: false`. The client's `redirect_uris` must allow that URI, or `init()` never finishes.
- **Restarting the dev server** ends the sign-in session.
- **Older Keycloak URLs** that include `/auth`: use `oidc({ basePath: '/auth/realms/myrealm', ...options })`.
- **`keycloak-js` with `oidcProvider`**: use `oidc()`, and pass `checkLoginIframe: false` to `init()`.

## Troubleshooting

| Error                                                            | Check                                                                                                      |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `unauthorized_client`, `invalid_client`                          | `client_id` matches an entry in `clients`                                                                  |
| `invalid_request`: `redirect_uri not registered for this client` | `redirect_uri` matches an entry in the client's `redirect_uris`, including the port and the trailing slash |
| `invalid_request`: `Missing required parameter: code_challenge`  | PKCE is enabled in your client library                                                                     |

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md), and run `vp run ready` (check, test and build) before you open a pull request.

## License

[MIT](LICENSE)
