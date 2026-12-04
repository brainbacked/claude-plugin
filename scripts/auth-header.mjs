#!/usr/bin/env node
// Prints the Authorization header for the Brainbacked MCP server, from BRAINBACKED_API_KEY or
// ~/.config/brainbacked/api_key. Prints {} when there is no key yet (run /brainbacked:setup).
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
let key = process.env.BRAINBACKED_API_KEY?.trim();
if (!key) { try { key = readFileSync(join(homedir(), ".config", "brainbacked", "api_key"), "utf8").trim(); } catch { /* none yet */ } }
process.stdout.write(JSON.stringify(key ? { Authorization: `Bearer ${key}` } : {}));
