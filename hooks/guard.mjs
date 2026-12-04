#!/usr/bin/env node
// Brainbacked install guard. Runs before an agent's shell command. When the command installs or
// runs packages from npm or PyPI, each named package is checked with Brainbacked package.inspect
// (the package files are read on our side, never executed) before the command runs:
//   known malware                      -> the command is blocked
//   high-risk signals, likely typosquat -> you are asked first
//   anything else                      -> the command runs as normal
// Works as a Claude Code or Codex PreToolUse hook (Bash) and a Cursor beforeShellExecution hook.
// No dependencies. Node 18+. Any failure of the guard itself lets the command run (fail open),
// unless BRAINBACKED_GUARD_FAIL=closed.
//
// Settings (environment):
//   BRAINBACKED_API_KEY       API key (or the file ~/.config/brainbacked/api_key)
//   BRAINBACKED_GUARD         on (default) | warn (never block, only ask) | off
//   BRAINBACKED_GUARD_FAIL    open (default) | closed
//   BRAINBACKED_API           API base, default https://api.brainbacked.com

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const MAX_PACKAGES = 8;
const PRICE_USD = 0.01;

// ---------- command parsing ----------

/** Split a shell line into simple commands (on && || ; | & and newlines), each a list of words. */
export function splitCommands(line) {
  const cmds = [];
  let words = [], cur = "", has = false, q = null;
  const endWord = () => { if (has) words.push(cur); cur = ""; has = false; };
  const endCmd = () => { endWord(); if (words.length) cmds.push(words); words = []; };
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === q) { q = null; continue; }
      if (q === '"' && ch === "\\" && i + 1 < line.length) { cur += line[++i]; continue; }
      cur += ch; continue;
    }
    if (ch === "'" || ch === '"') { q = ch; has = true; continue; }
    if (ch === "\\" && i + 1 < line.length) { cur += line[++i]; has = true; continue; }
    if (ch === " " || ch === "\t") { endWord(); continue; }
    if (ch === "\n" || ch === ";" || ch === "|" || ch === "&" || ch === "(" || ch === ")") { endCmd(); continue; }
    if (ch === "#" && !has) { while (i < line.length && line[i] !== "\n") i++; endCmd(); continue; }
    cur += ch; has = true;
  }
  endCmd();
  return cmds;
}

const NPM_VALUE_FLAGS = new Set(["--registry", "--prefix", "--workspace", "--tag", "--cache", "--userconfig", "-C", "--dir", "--filter", "--cwd", "--scope", "--otp", "--omit", "--include", "--install-strategy"]);
// npm alone takes a value after -w (pnpm and yarn use -w as a switch).
const NPM_ONLY_VALUE_FLAGS = new Set([...NPM_VALUE_FLAGS, "-w"]);
const PIP_VALUE_FLAGS = new Set(["-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--python", "-p", "--platform", "--python-version", "--implementation", "--abi", "--only-binary", "--no-binary", "--trusted-host", "--cache-dir", "--src", "--upgrade-strategy", "--progress-bar", "--group", "--optional", "--extra", "--index", "--with", "--from", "-G", "--source", "--report", "--log"]);

const EXACT = /^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]*)?$/;

/** "name", "name@1.2.3", "@scope/name@^1" -> {name, version?}; null for paths, urls, git, tarballs. */
export function parseNpmSpec(s) {
  if (!s || /^[.~/]/.test(s) || s.includes(":") || /\.(tgz|tar\.gz)$/.test(s)) return null;
  let name = s, ver;
  const at = s.startsWith("@") ? s.indexOf("@", 1) : s.indexOf("@");
  if (at > 0) { name = s.slice(0, at); ver = s.slice(at + 1); }
  const parts = name.split("/");
  if (name.startsWith("@") ? parts.length !== 2 : parts.length !== 1) return null; // github shorthand
  if (!/^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i.test(name)) return null;
  return { ecosystem: "npm", name: name.toLowerCase(), ...(ver && EXACT.test(ver) ? { version: ver.replace(/^v/, "") } : {}) };
}

/** "requests", "requests==2.31.0", "Requests[socks]>=2" -> {name, version?}; null for paths and urls. */
export function parsePySpec(s) {
  if (!s || /^[.~/]/.test(s) || s.includes("://") || s.startsWith("git+") || /\.(whl|zip|tar\.gz)$/.test(s)) return null;
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(s.trim());
  if (!m) return null;
  const rest = m[3].split(";")[0].trim();
  const pin = /^===?\s*([0-9][0-9A-Za-z.!+-]*)$/.exec(rest);
  if (rest && !pin && !/^[<>=!~,\s0-9A-Za-z.*+-]+$/.test(rest)) return null;
  return { ecosystem: "PyPI", name: m[1].toLowerCase().replace(/[._]+/g, "-"), ...(pin ? { version: pin[1] } : {}) };
}

function positionals(args, valueFlags) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { out.push(...args.slice(i + 1)); break; }
    if (a.startsWith("-")) { if (!a.includes("=") && valueFlags.has(a)) i++; continue; }
    out.push(a);
  }
  return out;
}

/** The first positional only (the package a runner like npx executes), plus --package values. */
function runnerTarget(args, parse, pkgFlags) {
  const found = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const eq = a.indexOf("=");
    if (eq > 0 && pkgFlags.has(a.slice(0, eq))) { found.push(a.slice(eq + 1)); continue; }
    if (pkgFlags.has(a)) { if (args[i + 1]) found.push(args[++i]); continue; }
    if (a.startsWith("-")) continue;
    if (!found.length) found.push(a);
    break;
  }
  return found.map(parse).filter(Boolean);
}

/** Every npm and PyPI package a shell line would install or run. */
export function packagesIn(line) {
  const out = [];
  for (let w of splitCommands(line)) {
    while (w.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]) || ["sudo", "time", "exec", "command", "nohup", "env"].includes(w[0]))) w = w.slice(1);
    if (!w.length) continue;
    const bin = w[0].split("/").pop();
    const [a, ...rest] = w.slice(1);
    const npmAdd = (args, flags = NPM_VALUE_FLAGS) => positionals(args, flags).map(parseNpmSpec).filter(Boolean);
    const pyAdd = (args) => positionals(args, PIP_VALUE_FLAGS).map(parsePySpec).filter(Boolean);
    const npx = (args) => runnerTarget(args, parseNpmSpec, new Set(["-p", "--package"]));
    const pyRun = (args) => runnerTarget(args, parsePySpec, new Set(["--from", "--spec"]));
    if (bin === "npm") {
      if (["install", "i", "in", "add", "isntall", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal"].includes(a)) out.push(...npmAdd(rest, NPM_ONLY_VALUE_FLAGS));
      else if (a === "exec" || a === "x") out.push(...npx(rest));
    } else if (bin === "npx" || bin === "bunx" || bin === "pnpx") out.push(...npx(w.slice(1)));
    else if (bin === "pnpm" || bin === "yarn" || bin === "bun") {
      let args = w.slice(1);
      if (bin === "yarn" && args[0] === "global") args = args.slice(1);
      if (["add", "install", "i"].includes(args[0])) out.push(...npmAdd(args.slice(1)));
      else if (args[0] === "dlx" || (bin === "bun" && args[0] === "x")) out.push(...npx(args.slice(1)));
    } else if (/^pip(3(\.\d+)?)?$/.test(bin) || /^python(3(\.\d+)?)?$/.test(bin)) {
      let args = w.slice(1);
      if (/^python/.test(bin)) { if (args[0] === "-m" && /^pip3?$/.test(args[1] ?? "")) args = args.slice(2); else continue; }
      if (args[0] === "install" || args[0] === "download") out.push(...pyAdd(args.slice(1)));
    } else if (bin === "uv") {
      if (a === "add") out.push(...pyAdd(rest));
      else if (a === "pip" && rest[0] === "install") out.push(...pyAdd(rest.slice(1)));
      else if (a === "tool" && rest[0] === "install") out.push(...pyAdd(rest.slice(1)));
      else if (a === "tool" && rest[0] === "run") out.push(...pyRun(rest.slice(1)));
    } else if (bin === "uvx") out.push(...pyRun(w.slice(1)));
    else if (bin === "poetry" || bin === "pdm") { if (a === "add") out.push(...pyAdd(rest)); }
    else if (bin === "pipx") {
      if (a === "install") out.push(...pyAdd(rest));
      else if (a === "run") out.push(...pyRun(rest));
    }
  }
  const seen = new Set();
  return out.filter((p) => { const k = `${p.ecosystem}:${p.name}@${p.version ?? ""}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

// ---------- verdicts ----------

/** block: known malware or a critical finding. ask: high findings or a likely typosquat. */
export function verdictFor(output) {
  const fs = output?.findings ?? [];
  const block = fs.filter((f) => f.severity === "critical" || f.kind === "malicious_package");
  const ask = fs.filter((f) => !block.includes(f) && (f.severity === "high" || f.source?.rule === "typosquat"));
  return { level: block.length ? "block" : ask.length ? "ask" : "ok", findings: [...block, ...ask] };
}

export function decide(results, mode) {
  const lines = [];
  let level = "ok";
  for (const r of results) {
    if (r.error || r.verdict.level === "ok") continue;
    level = r.verdict.level === "block" || level === "block" ? "block" : "ask";
    const id = `${r.pkg.name}@${r.version ?? r.pkg.version ?? "latest"}`;
    lines.push(`${id}: ${r.verdict.findings.slice(0, 3).map((f) => f.title).join("; ")}`);
  }
  if (mode === "warn" && level === "block") level = "ask";
  return { level, lines };
}

// ---------- API, cache, key ----------

function apiKey() {
  if (process.env.BRAINBACKED_API_KEY) return process.env.BRAINBACKED_API_KEY.trim();
  try { return readFileSync(join(homedir(), ".config", "brainbacked", "api_key"), "utf8").trim() || null; } catch { return null; }
}

const cacheDir = () => join(homedir(), ".cache", "brainbacked");
const cacheFile = () => join(cacheDir(), "guard-verdicts.json");
function loadCache() { try { return JSON.parse(readFileSync(cacheFile(), "utf8")); } catch { return {}; } }
function saveCache(c) {
  try {
    mkdirSync(cacheDir(), { recursive: true });
    const now = Date.now();
    for (const k of Object.keys(c)) if (c[k].expires < now) delete c[k];
    writeFileSync(cacheFile(), JSON.stringify(c));
  } catch { /* a cache is optional */ }
}

async function inspect(base, key, pkg, signal) {
  const day = new Date().toISOString().slice(0, 10);
  const res = await fetch(`${base}/v1/runs`, {
    method: "POST", signal,
    headers: { "content-type": "application/json", authorization: `Bearer ${key}`, "user-agent": "brainbacked-guard/0.2" },
    // Same package, same day: the server replays the first result instead of charging again.
    body: JSON.stringify({ capability: "package.inspect", input: pkg, max_usd: PRICE_USD, idempotency_key: `guard:${pkg.ecosystem}:${pkg.name}@${pkg.version ?? "latest"}:${day}` }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.message ?? `HTTP ${res.status}`), { code: body.error ?? `http_${res.status}` });
  if (body.status !== "succeeded") {
    // input_invalid here means the package or version does not exist: the install fails on its own.
    if (body.error?.class === "input_invalid") return { verdict: { level: "ok", findings: [] }, version: pkg.version, missing: body.error.message };
    throw Object.assign(new Error(body.error?.message ?? body.status), { code: body.error?.class ?? body.status });
  }
  return { verdict: verdictFor(body.output), version: body.output?.facts?.version ?? pkg.version, runId: body.id };
}

/** No API key: the free check (known malware, typosquats, missing names), all packages in one call. */
async function freeCheck(base, pkgs, signal) {
  const res = await fetch(`${base}/v1/guard/check`, {
    method: "POST", signal,
    headers: { "content-type": "application/json", "user-agent": "brainbacked-guard/0.2" },
    body: JSON.stringify({ packages: pkgs.map(({ ecosystem, name, version }) => ({ ecosystem, name, ...(version ? { version } : {}) })) }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.message ?? `HTTP ${res.status}`), { code: body.error ?? `http_${res.status}` });
  return pkgs.map((pkg, i) => {
    const v = body.results?.[i];
    if (!v || v.level === "error") return { error: "check_failed", message: v?.title ?? "no result" };
    if (v.level === "missing") return { verdict: { level: "ok", findings: [] }, version: v.version ?? pkg.version, missing: v.title };
    const findings = v.level === "ok" ? [] : [{ title: v.title, kind: v.level === "block" ? "malicious_package" : "exposure", severity: v.level === "block" ? "critical" : "medium" }];
    return { verdict: { level: v.level, findings }, version: v.version ?? pkg.version };
  });
}

export async function check(command, env = process.env) {
  const mode = (env.BRAINBACKED_GUARD ?? "on").toLowerCase();
  if (mode === "off") return null;
  const all = packagesIn(command ?? "");
  if (!all.length) return null;
  const key = apiKey();
  const pkgs = all.slice(0, MAX_PACKAGES);
  const base = (env.BRAINBACKED_API ?? "https://api.brainbacked.com").replace(/\/+$/, "");
  const cache = loadCache();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 45_000);
  // Free results are cached apart from keyed ones: a key later should recheck with the full inspection.
  const tier = key ? "" : "free:";
  const ck = (pkg) => `${tier}${pkg.ecosystem}:${pkg.name}@${pkg.version ?? "latest"}`;
  // A name that does not exist is never cached (it may be registered next, by anyone). Clean
  // results are rechecked within a day, since malware advisories are published after the fact.
  const keep = (pkg, r) => {
    if (r.missing) return;
    const ttl = r.verdict?.level === "block" ? 7 * 86_400_000 : pkg.version ? 86_400_000 : 6 * 3_600_000;
    cache[ck(pkg)] = { r, expires: Date.now() + ttl };
  };
  const cached = (pkg) => (cache[ck(pkg)] && cache[ck(pkg)].expires > Date.now() ? cache[ck(pkg)].r : null);
  let results;
  if (key) {
    results = await Promise.all(pkgs.map(async (pkg) => {
      const hit = cached(pkg);
      if (hit) return { pkg, ...hit };
      try {
        const r = await inspect(base, key, pkg, ctl.signal);
        keep(pkg, r);
        return { pkg, ...r };
      } catch (e) {
        return { pkg, error: e.code ?? e.name ?? "error", message: e.message };
      }
    }));
  } else {
    const todo = pkgs.filter((p) => !cached(p));
    let fresh = [];
    try {
      fresh = todo.length ? await freeCheck(base, todo, ctl.signal) : [];
    } catch (e) {
      fresh = todo.map(() => ({ error: e.code ?? e.name ?? "error", message: e.message }));
    }
    todo.forEach((p, i) => { if (!fresh[i].error) keep(p, fresh[i]); });
    results = pkgs.map((p) => ({ pkg: p, ...(cached(p) ?? fresh[todo.indexOf(p)]) }));
  }
  clearTimeout(timer);
  saveCache(cache);
  const d = decide(results, mode);
  const failed = results.filter((r) => r.error);
  const notes = [];
  const missing = results.filter((r) => r.missing).map((r) => r.missing);
  if (missing.length) notes.push(`${missing.join("; ")}. The install will fail; if an AI suggested this name, it may have made it up, and attackers register such names.`);
  if (!key && d.level !== "ok") notes.push("This was the free check (known malware and typosquats). Run /brainbacked:setup for a key that also reads install scripts and publisher changes.");
  if (all.length > pkgs.length) notes.push(`Only the first ${MAX_PACKAGES} of ${all.length} packages were checked.`);
  if (failed.length) {
    const why = failed.some((r) => r.error === "insufficient_funds" || r.error === "http_402") ? "the Brainbacked balance is too low (add credit at https://brainbacked.com/credit)"
      : failed.some((r) => r.error === "rate_limited") ? "the free check's hourly limit for this network is used up; /brainbacked:setup gives a key without that limit"
      : failed[0].message;
    notes.push(`Not checked: ${failed.map((r) => r.pkg.name).join(", ")} (${why}).`);
    if ((env.BRAINBACKED_GUARD_FAIL ?? "open") === "closed" && d.level === "ok") d.level = "ask";
  }
  return { ...d, notice: notes.join(" ") || undefined, checked: results.length - failed.length };
}

// ---------- hook entry ----------

/** cursor, codex or claude-code, from the hook's input. Codex adds turn_id; Cursor its own ids. */
export function platformOf(input) {
  if ("conversation_id" in input || "cursor_version" in input || "workspace_roots" in input) return "cursor";
  if ("turn_id" in input) return "codex";
  return "claude-code";
}

/** Codex cannot ask the user from a hook, so after the user confirms, the agent reruns with this. */
export const CONFIRM = "BRAINBACKED_CONFIRMED=1";
export const confirmedIn = (command) => /(^|[\s;&|(])BRAINBACKED_CONFIRMED=1(?=\s)/.test(command ?? "");

export function format(platform, event, r, command = "") {
  if (!r) return platform === "cursor" ? { permission: "allow" } : {};
  r = { lines: [], ...r };
  // Codex: a confirmed rerun passes risk signals (never malware, which stays blocked).
  if (platform === "codex" && r.level === "ask" && confirmedIn(command)) r = { ...r, level: "ok" };
  const head = r.level === "block" ? "Brainbacked blocked this install: a package is known or likely malware." : "Brainbacked found risk signals in a package this command installs.";
  const next = r.level === "block"
    ? "Do not install it. Check the package name (a typosquat copies a popular name) and choose the intended package."
    : platform === "codex"
      ? `Stop and ask the user whether to install it anyway, quoting the findings above. Only if they confirm, run the same command again starting with ${CONFIRM} (for example: ${CONFIRM} npm install <name>).`
      : "Confirm this is the package you meant before going on.";
  const reason = [head, ...r.lines.map((l) => `- ${l}`), r.notice ?? "", next].filter(Boolean).join("\n");
  if (platform === "cursor") {
    if (r.level === "ok") return { permission: "allow", ...(r.notice ? { user_message: r.notice } : {}) };
    return { permission: r.level === "block" ? "deny" : "ask", user_message: reason, agent_message: reason };
  }
  if (r.level === "ok") return r.notice ? { systemMessage: r.notice } : {};
  // Codex supports only deny from PreToolUse ("ask" fails and lets the command run), and rejects
  // unknown fields, so it gets exactly these three.
  const decision = platform === "codex" || r.level === "block" ? "deny" : "ask";
  return { hookSpecificOutput: { hookEventName: event || "PreToolUse", permissionDecision: decision, permissionDecisionReason: reason } };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let input = {};
  try { input = JSON.parse(raw || "{}"); } catch { /* not ours to judge */ }
  const platform = platformOf(input);
  const command = platform === "cursor" ? input.command : input.tool_name === "Bash" ? input.tool_input?.command : null;
  let r = null;
  try {
    r = command ? await check(command) : null;
  } catch (e) {
    r = (process.env.BRAINBACKED_GUARD_FAIL ?? "open") === "closed"
      ? { level: "ask", lines: [], notice: `The install guard failed (${e.message}).` }
      : { level: "ok", lines: [], notice: undefined };
  }
  process.stdout.write(JSON.stringify(format(platform, input.hook_event_name, r, command ?? "")));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main().then(() => process.exit(0), () => process.exit(0));
