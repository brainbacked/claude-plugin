---
description: Check a package with Brainbacked before installing it
argument-hint: "<npm|pypi> <name>[@version]"
---

Check the package in "$ARGUMENTS" with the brainbacked MCP tool `run`, capability `package.inspect` (input: ecosystem "npm" or "PyPI", name, and version if given; max_usd 0.01). Summarize: is it known malware, does it run code at install, what changed since the previous version, is the name a likely typosquat. Lead with a clear install or do-not-install recommendation.
