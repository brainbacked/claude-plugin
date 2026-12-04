#!/usr/bin/env node
// Brainbacked setup. Never prints the key.
//   node setup.mjs status            is a key saved, and the balance
//   node setup.mjs signup <email>    create an account ($0.50 free credit) and save its key
//   node setup.mjs save              read a key from stdin and save it
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const API = (process.env.BRAINBACKED_API ?? "https://api.brainbacked.com").replace(/\/+$/, "");
const dir = join(homedir(), ".config", "brainbacked");
const file = join(dir, "api_key");
const read = () => { try { return readFileSync(file, "utf8").trim() || null; } catch { return null; } };
const save = (k) => { mkdirSync(dir, { recursive: true, mode: 0o700 }); writeFileSync(file, k + "\n", { mode: 0o600 }); chmodSync(file, 0o600); };
const out = (o) => { console.log(JSON.stringify(o, null, 2)); };

async function balance(key) {
  const r = await fetch(`${API}/v1/balance`, { headers: { authorization: `Bearer ${key}` } });
  return r.ok ? await r.json() : { error: (await r.json().catch(() => ({}))).message ?? `HTTP ${r.status}` };
}

const [cmd, arg] = process.argv.slice(2);
if (cmd === "status") {
  const key = process.env.BRAINBACKED_API_KEY?.trim() || read();
  if (!key) out({ key_saved: false, next: "run setup with your email, or save an existing key" });
  else out({ key_saved: true, source: process.env.BRAINBACKED_API_KEY ? "BRAINBACKED_API_KEY" : file, prefix: key.slice(0, 10), balance: await balance(key) });
} else if (cmd === "signup") {
  if (!arg || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(arg)) { out({ error: "give an email address" }); process.exit(1); }
  if (read()) { out({ error: `a key is already saved in ${file}; remove it first to make a new account` }); process.exit(1); }
  const r = await fetch(`${API}/v1/signup`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: arg }) });
  const b = await r.json().catch(() => ({}));
  if (!r.ok || !b.api_key) { out({ error: b.message ?? `HTTP ${r.status}` }); process.exit(1); }
  save(b.api_key);
  out({ saved_to: file, prefix: b.api_key.slice(0, 10), starter_credit_usd: b.starter_credit_usd });
} else if (cmd === "save") {
  let k = "";
  for await (const c of process.stdin) k += c;
  k = k.trim();
  if (!k) { out({ error: "no key on stdin" }); process.exit(1); }
  const b = await balance(k);
  if (b.error) { out({ error: `key not accepted: ${b.error}` }); process.exit(1); }
  save(k);
  out({ saved_to: file, prefix: k.slice(0, 10), balance: b });
} else {
  out({ usage: "setup.mjs status | signup <email> | save (key on stdin)" });
}
