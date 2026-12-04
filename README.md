# Brainbacked for Claude Code, Codex and Cursor

Your agent installs packages you never look at. This plugin checks each one first.

Before your agent runs `npm install`, `pnpm add`, `yarn add`, `bun add`, `npx`, `pip install`, `uv add`, `uvx`, `poetry add` or `pipx`, every named package is checked.

It works with no account: the free check blocks known malware, asks about likely typosquats, and warns when a package name does not exist (a name an AI may have made up). With a key, each package also gets Brainbacked `package.inspect`: the package files are downloaded and read on our side (nothing is run), so install scripts, credential access and publisher changes are caught too.

| Result | What happens |
| --- | --- |
| Known malware (OSV malicious-package reports) | The command is blocked. The agent is told why and picks the intended package. |
| High-risk signals (with a key): an install script that reads credentials or pipes a download to a shell, a Python `.pth` file that runs at every start, a likely typosquat of a popular name | You are asked before the command runs. |
| Anything else | The command runs as normal. |

It also adds the Brainbacked MCP server: 14 security checks (vulnerable dependencies, leaked secrets, CI workflows, SBOM, TLS, email and domain setup, attack surface) your agent can call.

## Install (Claude Code)

```
/plugin marketplace add brainbacked/claude-plugin
/plugin install brainbacked@brainbacked
```

That's it: the free check is on. For the full inspection, run `/brainbacked:setup you@example.com`. It creates a free account with $0.50 of credit (about 50 package checks) and saves the key to `~/.config/brainbacked/api_key`. Already have a key? Run `/brainbacked:setup` without an email.

## Install (Codex)

```
codex plugin marketplace add brainbacked/claude-plugin
codex plugin add brainbacked@brainbacked
```

Codex asks you to review and trust the hook once (`/hooks`); the free check is then on. For the full inspection, save a key: `node ~/.codex/plugins/cache/brainbacked/brainbacked/*/scripts/setup.mjs signup you@example.com` (free account, $0.50 credit), or set `BRAINBACKED_API_KEY`. Codex hooks cannot ask you directly, so for a risky package Codex stops and asks you itself; if you say yes, it reruns the command with `BRAINBACKED_CONFIRMED=1` in front. Known malware stays blocked either way.

## Install (Cursor)

Install from the Cursor plugin marketplace once it is listed, or add the hook yourself in `~/.cursor/hooks.json`, with the path to `hooks/guard.mjs` from this repository:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "node /path/to/claude-plugin/hooks/guard.mjs" }]
  }
}
```

The free check works right away. For the full inspection, save a key with `node scripts/setup.mjs signup you@example.com` (free account, $0.50 credit), or set `BRAINBACKED_API_KEY`.

## Cost

$0.01 for each new package version checked. Results are cached on your machine (a pinned version for 7 days, latest for 6 hours), and the same package on the same day is never charged twice. `npm install` with no package names (installing from your lockfile) is not checked and costs nothing.

## Settings

| Variable | Values |
| --- | --- |
| `BRAINBACKED_API_KEY` | Your key, instead of the key file |
| `BRAINBACKED_GUARD` | `on` (default), `warn` (ask instead of block), `off` |
| `BRAINBACKED_GUARD_FAIL` | `open` (default: if the check fails, the command runs) or `closed` (you are asked) |

## What is sent

Only the package name and version, to `api.brainbacked.com`. Never your command, code or files. [Privacy](https://brainbacked.com/privacy).

## Limits

The guard reads the package's files; it does not run them, so code that only misbehaves at run time, or a payload downloaded later, can be missed. It checks the packages named in the command, not their dependencies. It needs Node 18 or newer.

MIT licensed.
