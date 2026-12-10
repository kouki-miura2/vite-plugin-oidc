# AGENTS.md

## Context

- **What**: A Vite plugin that mocks an OpenID Connect server for frontend development
- **Why**: Eliminates the need to set up a backend OIDC server during development
- **How**: Provides OIDC endpoints and authentication flows directly through Vite

## OpenID Connect Specification

- https://openid.net/specs/openid-connect-core-1_0.html
- https://openid.net/specs/openid-connect-discovery-1_0.html

### Japanese

- https://openid-foundation-japan.github.io/openid-connect-core-1_0.ja.html

## Conventions

- Co-location: `foo/bar.ts` + `foo/bar.test.ts`.
- Arrow functions everywhere (`const foo = (...) => {}`), no function declarations.
- Favor less code: prefer a framework's built-in feature over a hand-rolled one, and add no abstraction, layer or shared package "just in case".

## Commit, Push, and Deployment Rules

These apply to every coding agent, not only Claude Code: follow each referenced file, where it exists, with the tools you have.

- Before committing, pushing, or deploying, read and follow `.claude/skills/check-secrets/SKILL.md`, including its account-specific identifier checks. Run the scan separately for each operation's scope.
- For commits and pushes, follow `.claude/agents/github-committer.md`. Where you can delegate to the github-committer agent, commit through it, and include in the task prompt the `Co-Authored-By:` trailer line from your own attribution instructions, verbatim, so the commit credits the model the user is working with rather than the subagent's.

## Versioning

- The app version lives only in the root `package.json` `version`, as semantic versioning.
- Every commit bumps the patch version (0.1.0 → 0.1.1) in that commit. Amending a commit doesn't bump it again.
- Only the user decides major and minor bumps: change them only when told to, resetting the lower numbers (0.1.5 → 0.2.0), and no patch bump on top.
- Before committing a large change (e.g. a major feature, a breaking change, or a change to how the app is used), ask the user whether to raise the major or minor version, and don't commit until they answer.

<!--VITE PLUS START-->

# Using Vite+, the Unified Toolchain for the Web

This project is using Vite+, a unified toolchain built on top of Vite, Rolldown, Vitest, tsdown, Oxlint, Oxfmt, and Vite Task. Vite+ wraps runtime management, package management, and frontend tooling in a single global CLI called `vp`. Vite+ is distinct from Vite, and it invokes Vite through `vp dev` and `vp build`. Run `vp help` to print a list of commands and `vp <command> --help` for information about a specific command.

Docs are local at `node_modules/vite-plus/docs` or online at https://viteplus.dev/guide/.

## Built-in Commands vs Scripts

`vp <name>` runs a built-in command. `vp run <name>` runs a `package.json` script or a `vite.config.ts` task. Scripts cannot overwrite built-ins, so `vp dev` and `vp run dev` may do different things. Check `package.json` and `vite.config.ts` first, and run `vp run <name>` when the project defines a script or task with that name.

## Running Scripts

Run TypeScript and JavaScript files with `vpx <file>`, for example `vpx ./scripts/seed.ts --dry-run`. It handles enums, decorators, JSX, and tsconfig `paths`, so do not add `tsx` or `ts-node` to run scripts. `vpx --watch <file>` reruns the file when a file it uses changes, in place of `tsx watch`. `vp node <file>` runs plain Node.js.

## Tool Versions

Run `vp toolchain` to show versions and relationships in the active Vite+
release. Add a tool name to select part of the graph. For example, run
`vp toolchain vite`. Use `--global` to ignore the local `vite-plus` package. Use
`vp why <package>` to show the package-manager dependency graph.

## Review Checklist

- [ ] Run `vp install` after pulling remote changes and before getting started.
- [ ] Run `vp check` and `vp test` to format, lint, type check and test changes.
- [ ] Check if there are `vite.config.ts` tasks or `package.json` scripts necessary for validation, run via `vp run <script>`.
- [ ] If setup, runtime, or package-manager behavior looks wrong, run `vp env doctor` and include its output when asking for help.

<!--VITE PLUS END-->
