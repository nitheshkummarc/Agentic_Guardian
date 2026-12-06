# npm facts for agent prompts

- `package-lock.json` v2 and v3 list every installed package under `packages`, keyed by install path (`node_modules/a/node_modules/b`); v1 nests them under `dependencies`.
- `dev: true` marks a package installed only for development; `devOptional` packages also install in production when optional dependencies do.
- `inBundle: true` packages ship inside their parent's tarball and have no integrity of their own.
- `hasInstallScript: true` means a `preinstall`, `install` or `postinstall` script runs at install time unless scripts are off.
- `resolved` and `integrity` come from the same file, so a tampered lockfile can carry a matching pair; only the registry's own hash is a check.
- `npm ci` installs exactly the lockfile and fails when it disagrees with `package.json`; `npm install` may rewrite the lockfile.
- A project `.npmrc` can point the registry, a scope (`@scope:registry=`) or a token (`//host/:_authToken=`) anywhere.
- Node loads a dependency from the nearest `node_modules` folder up the tree, so one name can resolve to different versions.
- `require()` with a computed name is invisible to text search; no import found is not proof of no use.
- Scoped names (`@scope/name`) are encoded as `%40scope/name` in purls and as `@scope%2fname` in registry URLs.
