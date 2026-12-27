# Contributing to vite-plugin-oidc

Bug reports, ideas and pull requests are welcome.

## Reporting Issues

[Open an issue](https://github.com/kouki-miura2/vite-plugin-oidc/issues). For a bug, include:

- Steps to reproduce it, with your plugin options
- What you expected, and what happened instead, with any error messages
- Your versions of vite-plugin-oidc, Vite, Node.js and your OIDC client library

## Development Setup

Install [Vite+](https://viteplus.dev/guide/) (`vp`), which manages Node.js and pnpm for you. Then fork the repository and run:

```bash
git clone https://github.com/YOUR_USERNAME/vite-plugin-oidc.git
cd vite-plugin-oidc
vp install
```

| Command          | Description                                             |
| ---------------- | ------------------------------------------------------- |
| `vp test`        | Run the tests once                                      |
| `vp test watch`  | Rerun the tests when files change                       |
| `vp check --fix` | Format the code, and fix or report lint and type errors |
| `vp run build`   | Build the plugin into `dist/`                           |
| `vp run ready`   | Check, test and build: run it before a pull request     |

## Project Structure

```
src/
├── index.ts         # Entry points: oidc() and keycloak()
├── middleware/      # Routes requests to the handlers
├── handlers/        # One handler per endpoint
├── services/        # Issues and verifies tokens
├── storage/         # Keeps codes, tokens and sessions in memory
├── assets/          # HTML template of the login page
├── utils/           # JWT, PKCE, validation, request and logging helpers
├── types/           # Type definitions
└── test-helpers/    # Shared by the tests
```

## Guidelines

- **Keep it small.** Prefer built-in features over new code, and avoid new dependencies.
- Use arrow functions instead of function declarations.
- Import local files with the `.js` extension, for example `./utils/JWTUtil.js`.
- Put tests next to the code: `foo/bar.ts` and `foo/bar.test.ts`. Tests of the whole plugin are in `src/*.integration.test.ts`.
- Update the README when you change an option or a behavior.

`vp check` covers formatting, lint and types.

## Pull Requests

1. Create a branch from `main`.
2. Make your change, and add or update tests.
3. Run `vp run ready`.
4. Commit with a [Conventional Commits](https://www.conventionalcommits.org/) message, such as `fix: validate redirect_uri before issuing a code`.
5. Open a pull request to `main`.
