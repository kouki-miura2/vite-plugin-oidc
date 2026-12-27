# vite-plugin-oidc

A Vite plugin that provides a complete OIDC (OpenID Connect) server for local development, supporting Authorization Code Flow with PKCE.

## Features

- 🔐 **Complete OIDC Implementation**: Full Authorization Code Flow + PKCE support
- 🚀 **Seamless Vite Integration**: Runs inside the Vite dev server — works with zero configuration
- 👥 **Multi-User Testing**: Configure multiple test users and sign in as any of them with one click — no password to type
- 🔧 **Flexible Configuration**: Customizable endpoints, JWT settings, and token expiration
- 📝 **Standard Compliance**: OIDC Discovery, JWKS, and UserInfo endpoints
- 🔒 **Security-First**: Mandatory PKCE, redirect URI validation, and proper token management
- ⚡ **Lightweight**: In-memory storage with automatic cleanup

## Why vite-plugin-oidc?

### Without vite-plugin-oidc

You need to set up and maintain an OIDC server (like Keycloak, etc.) just for frontend development:

```mermaid
graph LR
    A[Frontend Developer] --> B[Need OIDC for Development]
    B --> C[Setup OIDC Server<br/>Keycloak/etc.]
    C --> D[Configure Realm/Client]
    D --> E[Manage Server]
    E --> F[Start Development]

    style C fill:#cc3333
    style D fill:#cc3333
    style E fill:#cc3333
```

### With vite-plugin-oidc

Just install the plugin and start developing immediately:

```mermaid
graph LR
    A[Frontend Developer] --> B[Need OIDC for Development]
    B --> C[Install vite-plugin-oidc]
    C --> D[Configure in vite.config.ts]
    D --> E[Start Development]

    style C fill:#119922
    style D fill:#119922
```

**Benefits:**

- ⏱️ **Instant Setup**: No external OIDC server required
- 🎯 **Focused Development**: Concentrate on your frontend code, not infrastructure
- 🔄 **Easy Testing**: Quickly test with multiple users and scenarios

## Installation

With [Vite+](https://viteplus.dev/):

```bash
vp add -D vite-plugin-oidc
```

With plain Vite:

```bash
npm i -D vite-plugin-oidc
```

## Quick Start

Pick the entry point for your app:

| Your app uses                                    | Use                        |
| ------------------------------------------------ | -------------------------- |
| A standard OIDC client, such as `oidc-client-ts` | [`oidc()`](#standard-oidc) |
| `keycloak-js`, and connects to a Keycloak realm  | [`keycloak()`](#keycloak)  |

### Standard OIDC

```typescript
// vite.config.ts
import { defineConfig } from 'vite-plus' // or 'vite' for plain Vite
import oidc from 'vite-plugin-oidc'

export default defineConfig({
  plugins: [oidc()], // Zero configuration: user "johndoe" and client "my-app" are ready to use
})
```

Then sign in from your app with any OIDC client library, for example [oidc-client-ts](https://github.com/authts/oidc-client-ts) (`vp add oidc-client-ts`). It uses Authorization Code Flow + PKCE by default:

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

An app that signs in with `keycloak-js` keeps its code. Register the realm in the plugin:

```typescript
// vite.config.ts
import { defineConfig } from 'vite-plus' // or 'vite' for plain Vite
import { keycloak } from 'vite-plugin-oidc'

export default defineConfig({
  plugins: [
    keycloak({
      realm: 'myrealm',
      clients: [
        { client_id: 'my-app', redirect_uris: ['http://localhost:5173/*'] },
      ],
      users: [
        {
          profile: {
            sub: 'alice',
            username: 'alice',
            email: 'alice@example.com',
            realm_access: { roles: ['admin'] }, // For hasRealmRole('admin')
          },
        },
      ],
    }),
  ],
})
```

Then point `url` at the Vite dev server:

```typescript
const keycloak = new Keycloak({
  url: 'http://localhost:5173', // was: the URL of your Keycloak server
  realm: 'myrealm',
  clientId: 'my-app',
})
```

See [Keycloak Support](#keycloak-support) for what is covered.

## Architecture

```
src/
├── assets/
│   └── templates/   # HTML templates for login UI
├── handlers/        # OIDC endpoint handlers
├── middleware/      # Vite middleware that routes requests to handlers
├── services/        # Token issuing logic
├── storage/         # In-memory data storage
├── test-helpers/    # Shared test configuration and PKCE helpers
├── types/           # TypeScript definitions
└── utils/           # JWT, PKCE, logging, request and validation utilities
```

## Configuration Options

### Default Values

These options work without being set. When omitted, the plugin uses the following defaults:

| Option                              | Default                                                                | Description                                                        |
| :---------------------------------- | :--------------------------------------------------------------------- | :----------------------------------------------------------------- |
| `basePath`                          | `'/oidc'`                                                              | Base path for OIDC endpoints                                       |
| `issuer`                            | Request origin + `basePath`                                            | OIDC issuer URL (e.g. `http://localhost:5173/oidc`)                |
| `jwt.algorithm`                     | `'HS256'`                                                              | JWT signing algorithm                                              |
| `jwt.secret`                        | `'dev-secret-key-change-in-production'`                                | HS256 signing secret                                               |
| `tokenExpiration.authorizationCode` | `600`                                                                  | Authorization code lifetime in seconds (10 minutes)                |
| `tokenExpiration.accessToken`       | `3600`                                                                 | Access token lifetime in seconds (1 hour)                          |
| `tokenExpiration.idToken`           | `3600`                                                                 | ID token lifetime in seconds (1 hour)                              |
| `development.enableLogging`         | `true`                                                                 | Enable detailed logging                                            |
| `clients`                           | `[{ client_id: 'my-app', redirect_uris: ['http://localhost:5173/'] }]` | Registered clients. Setting `clients` replaces this default client |
| `users`                             | `[{ profile: { sub: 'johndoe' } }]`                                    | Test users. Setting `users` replaces this default user             |

Nested objects (`jwt`, `development`) replace the default object as a whole: set `jwt` only together with `secret` (HS256) or `privateKey`/`publicKey` (RS256), and setting `development: {}` turns logging off.

### Basic Configuration

| Option     | Type     | Default                     | Description                                                                                                             |
| :--------- | :------- | :-------------------------- | :---------------------------------------------------------------------------------------------------------------------- |
| `basePath` | `string` | `'/oidc'`                   | Base path for OIDC endpoints                                                                                            |
| `issuer`   | `string` | Request origin + `basePath` | OIDC issuer URL. By default it follows the host, port and protocol the browser used (e.g. `http://localhost:5173/oidc`) |

### User Configuration

Configure test users for authentication. The login page shows a card per user with every claim set in its `profile` (`name`, `email`, `picture`, custom claims such as `role`, ...); click or tap a card to sign in as that user and return to the `redirect_uri`. No username or password is needed. Each user is identified by `profile.sub`, so give every user a unique `sub`:

```typescript
users: [
  {
    profile: {
      sub: '1',
      name: 'Test User',
      given_name: 'Test',
      family_name: 'User',
      email: 'test@example.com',
      email_verified: true,
      role: 'user', // Custom claims are supported
      department: 'Engineering',
    },
  },
]
```

### Client Configuration

Configure OAuth2/OIDC clients that can authenticate:

```typescript
clients: [
  {
    client_id: 'my-spa-app',
    redirect_uris: [
      'http://localhost:5173/callback',
      'http://localhost:3000/callback',
    ],
  },
  {
    client_id: 'another-client',
    redirect_uris: ['http://localhost:8080/auth/callback'],
  },
]
```

#### Security Model

**Client Registration**:

- `client_id`: Must match the client ID used in your application
- `redirect_uris`: **Pre-registered allowed redirect URIs** for security
- The `redirect_uri` parameter sent by your client **must match** one of these pre-registered URIs
- As in Keycloak, a trailing `/*` matches any path: `http://localhost:5173/*`

**PKCE Support**:

- PKCE is **always mandatory** (no client setting is needed to enable it) - all authorization requests must include:
  - `code_challenge`: Base64url-encoded string (43-128 characters)
  - `code_challenge_method`: Only `'S256'` is supported
- Token exchange requires the corresponding `code_verifier`

**Important Security Notes**:

- `redirect_uri` validation prevents redirect attacks
- PKCE prevents authorization code interception attacks
- Both are essential for secure OAuth2/OIDC implementation

### JWT Configuration

```typescript
jwt: {
  algorithm: 'HS256', // or 'RS256'
  secret: 'your-secret-key' // for HS256
  // For RS256, use privateKey and publicKey instead
}
```

### Token Expiration

```typescript
tokenExpiration: {
  authorizationCode: 600, // 10 minutes (seconds)
  accessToken: 3600,      // 1 hour (seconds)
  idToken: 3600          // 1 hour (seconds)
}
```

### Development Settings

```typescript
development: {
  enableLogging: true,    // Enable detailed logging
}
```

## Supported OIDC Features

This plugin implements the **standard OIDC protocol** with the following features:

### **Scopes**

- `openid` (required)
- `profile` (name, given_name, family_name, picture, locale)
- `email` (email, email_verified)
- Any other scope is accepted and adds no claims

Custom claims in a user's `profile` are always included in the access token, ID token and UserInfo response.

### **Grant Types**

- `authorization_code` (with mandatory PKCE)
- `refresh_token` (every token response includes a refresh token, valid for 24 hours)

### **Response Types**

- `code` (Authorization Code Flow), returned in the query or the fragment (`response_mode`)

### **Token Endpoint Authentication**

- `none` (public clients with PKCE)

### **Code Challenge Methods**

- `S256` (SHA256, recommended and only supported method)

### **Not Supported**

- Implicit and Hybrid Flow
- Session monitoring in an iframe (`monitorSession` in `oidc-client-ts`)
- Token revocation and DPoP
- `POST` requests to the authorization, UserInfo and logout endpoints

## Keycloak Support

`keycloak({ realm, ...options })` takes the same options as `oidc()`, except that `realm` replaces `basePath`. It serves the endpoints under `/realms/{realm}`, where `keycloak-js` expects them.

| `keycloak-js`                                   | Supported                                                           |
| ----------------------------------------------- | ------------------------------------------------------------------- |
| `init()` with `login-required` or `check-sso`   | ✅                                                                  |
| `login()`, `logout()`, `updateToken()`          | ✅                                                                  |
| `hasRealmRole()`, `hasResourceRole()`           | ✅ Set `realm_access` and `resource_access` in the user's `profile` |
| `loadUserInfo()`, `loadUserProfile()`           | ✅                                                                  |
| `register()`, `accountManagement()`, `idpHint`  | ❌                                                                  |
| Authorization Services (`keycloak-authz`), DPoP | ❌                                                                  |
| Detecting a logout in another tab               | ❌                                                                  |

Good to know:

- **Backend APIs**: an API that validates tokens issued by your real Keycloak rejects the tokens of this plugin. Mock the API as well, or make it trust the plugin's issuer.
- **`check-sso`** redirects the whole page once to check for a session, as `keycloak-js` does in browsers that block third-party cookies. To check in an iframe instead, set both `silentCheckSsoRedirectUri` and `silentCheckSsoFallback: false`.
- **Restarting the dev server** ends the sign-in session.
- **Older Keycloak URLs** that include `/auth`: use `oidc({ basePath: '/auth/realms/myrealm', ...options })`.
- **`keycloak-js` with `oidcProvider`**: use `oidc()`, and pass `checkLoginIframe: false` to `init()`.

## Complete Configuration Example

```typescript
export default defineConfig({
  plugins: [
    oidc({
      basePath: '/auth/oidc',
      issuer: 'http://localhost:5173/auth/oidc',
      users: [
        {
          profile: {
            sub: '1',
            name: 'Admin User',
            email: 'admin@example.com',
            email_verified: true,
            role: 'admin',
          },
        },
        {
          profile: {
            sub: '2',
            name: 'Regular User',
            email: 'user@example.com',
            email_verified: true,
            role: 'user',
          },
        },
      ],
      clients: [
        {
          client_id: 'web-app',
          redirect_uris: [
            'http://localhost:5173/callback',
            'http://localhost:5173/',
          ],
        },
      ],
      jwt: {
        algorithm: 'HS256',
        secret: 'dev-secret-change-in-production',
      },
      tokenExpiration: {
        authorizationCode: 600,
        accessToken: 3600,
        idToken: 3600,
      },
      development: {
        enableLogging: true,
      },
    }),
  ],
})
```

## Available Endpoints

When configured with `basePath: '/oidc'`, the following standard OIDC endpoints are available:

| Endpoint          | Path                                | Description                             |
| ----------------- | ----------------------------------- | --------------------------------------- |
| **Discovery**     | `/.well-known/openid-configuration` | OIDC provider metadata                  |
| **Authorization** | `/authorize`                        | OAuth2/OIDC authorization endpoint      |
| **Token**         | `/token`                            | Token exchange endpoint                 |
| **UserInfo**      | `/userinfo`                         | User profile information endpoint       |
| **JWKS**          | `/jwks`                             | JSON Web Key Set for token verification |
| **Login UI**      | `/login`                            | Built-in user selection page            |
| **Logout**        | `/logout`                           | Session termination endpoint            |

### Example URLs (basePath: '/oidc')

```
http://localhost:5173/oidc/.well-known/openid-configuration
http://localhost:5173/oidc/authorize
http://localhost:5173/oidc/token
http://localhost:5173/oidc/userinfo
http://localhost:5173/oidc/jwks
http://localhost:5173/oidc/login
http://localhost:5173/oidc/logout
```

## Troubleshooting

### `unauthorized_client` Error

If you see this error, check that:

1. Your application's `client_id` matches one configured in the `clients` array
2. The `redirect_uri` in your request is listed in the client's `redirect_uris`

### `invalid_request` Error

Common causes:

- Missing required parameters (`client_id`, `redirect_uri`, `response_type`, `code_challenge`)
- Invalid `code_challenge` format (must be base64url-encoded, 43-128 characters)
- `code_challenge_method` must be `'S256'` (only supported method)
- `redirect_uri` not pre-registered for the client

### PKCE Implementation Notes

This plugin **requires PKCE** for all authorization flows:

1. **Authorization Request** must include:

   ```
   code_challenge=<base64url-encoded-challenge>
   code_challenge_method=S256
   ```

2. **Token Exchange** must include:

   ```
   code_verifier=<original-verifier-string>
   ```

3. **Code Challenge Generation** (client-side):

   ```javascript
   // Generate random verifier
   const codeVerifier = generateRandomString(128)

   // Create challenge
   const codeChallenge = base64urlEncode(sha256(codeVerifier))
   ```

## Security Considerations

⚠️ **Development Only**: This plugin is designed exclusively for development environments.

### What's Included

- ✅ PKCE (Proof Key for Code Exchange)
- ✅ Redirect URI validation
- ✅ State parameter validation
- ✅ Token expiration and cleanup
- ✅ Secure session management

### What's NOT Included

- ❌ Production-grade security
- ❌ Persistent storage
- ❌ Rate limiting
- ❌ Advanced authentication methods
- ❌ Multi-tenancy support

## Contributing

Contributions are welcome! Please read our contributing guidelines and submit pull requests to our GitHub repository.

This project uses [Vite+](https://viteplus.dev/) (`vp`) as its toolchain:

```bash
vp install     # Install dependencies
vp check       # Format, lint, and type check
vp test        # Run tests
vp run build   # Build the plugin
vp run ready   # Check, test, and build in one go
```

## License

MIT License - see LICENSE file for details.
