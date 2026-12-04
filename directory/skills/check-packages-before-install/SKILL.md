---
name: check-packages-before-install
description: Use before adding or running any npm or PyPI package (npm install, pnpm add, yarn add, bun add, npx, pip install, uv add, uvx, poetry add, pipx), especially a package you suggested yourself or one the user has not used before. Checks it for known malware, install scripts that read credentials, likely typosquats and suspicious changes since the previous release.
---

# Check packages before installing them

Packages run code on the user's machine at install time, and names an AI suggests are a known target: attackers register typosquats and names models make up. Check each new package with Brainbacked before installing it.

## When

- Before a command that adds or runs a named package: `npm install <name>`, `pnpm add`, `yarn add`, `bun add`, `npx <name>`, `pip install <name>`, `uv add`, `uvx`, `poetry add`, `pipx install`.
- Skip it for installs from a lockfile or requirements file the user already has (`npm install` or `npm ci` with no names), and for packages already in the project's dependencies at the same version.

## How

Call the brainbacked MCP tool `run` once per package:

- `capability`: `package.inspect`
- `input`: `{ "ecosystem": "npm" or "PyPI", "name": "<name>", "version": "<exact version, if pinned>" }`
- `max_usd`: `0.01`

The package files are downloaded and read on Brainbacked's side and never run. Each check costs $0.01.

## Then

- A `critical` finding or kind `malicious_package`: do not install it. Tell the user what was found and suggest the package they most likely meant (a typosquat finding names it).
- A `high` finding (for example a new install script that reads credentials or pipes a download to a shell, or a `.pth` file that runs at every Python start) or a `typosquat` finding: stop and ask the user before installing. Quote the finding titles.
- The package does not exist: say so. If you suggested the name, you may have made it up; find the real package instead of guessing.
- Otherwise install as planned. Mention medium findings (such as a changed publisher or dropped provenance) in one line.

If the brainbacked tools are not connected or the balance is too low, tell the user once and continue without the check. Credit can be added at https://brainbacked.com/credit.
