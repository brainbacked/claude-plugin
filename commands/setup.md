---
description: Set up Brainbacked (API key for the install guard and the MCP security checks)
argument-hint: "[email]"
---

Set up Brainbacked for the user. Never print, echo or repeat an API key.

1. Run `node "${CLAUDE_PLUGIN_ROOT}/scripts/setup.mjs" status`.
2. If a key is saved, report the balance and stop.
3. If not, and the user gave an email in "$ARGUMENTS", run `node "${CLAUDE_PLUGIN_ROOT}/scripts/setup.mjs" signup <email>`. This creates a free account with $0.50 of credit (about 50 package checks) and saves the key to `~/.config/brainbacked/api_key`.
4. If no email was given, ask the user whether to create a new account (and for the email) or use a key they already have. For an existing key, tell them to run this themselves so the key never enters the conversation:
   `! node "${CLAUDE_PLUGIN_ROOT}/scripts/setup.mjs" save < /path/to/keyfile` or `! pbpaste | node "${CLAUDE_PLUGIN_ROOT}/scripts/setup.mjs" save`.
5. Tell the user: without a key the guard already runs a free check (known malware, typosquats, made-up names); with the key it now also reads each package's files before `npm install`, `pip install`, `npx`, `uvx` and similar commands, blocks known malware and asks before risky installs. Each new package costs $0.01; repeats are cached. Run `/mcp` to reconnect the brainbacked MCP server so its 14 security checks are available. Add credit at https://brainbacked.com/credit.
