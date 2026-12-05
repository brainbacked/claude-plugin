#!/usr/bin/env node
// Brainbacked install guard. Runs before an agent's shell command. When the command installs or
// runs packages from npm or PyPI, each named package is checked with Brainbacked package.inspect
// (the package files are read on our side, never executed) before the command runs:
//   known malware                      -> the command is blocked
//   high-risk signals, likely typosquat -> you are asked first
//   anything else                      -> the command runs as normal
// The dependency tree is checked for known malware too: for a named install, what the packages
// would pull in (resolved without installing or running anything); for an install from a lockfile
// (npm ci, pnpm install, pip install -r, uv sync, ...), every pinned version, before it runs.
// Works as a Claude Code or Codex PreToolUse hook (Bash) and a Cursor beforeShellExecution hook.
// No dependencies. Node 18+. Any failure of the guard itself lets the command run (fail open),
// unless BRAINBACKED_GUARD_FAIL=closed.
//
// Settings (environment):
//   BRAINBACKED_API_KEY       API key (or the file ~/.config/brainbacked/api_key)
//   BRAINBACKED_GUARD         on (default) | warn (never block, only ask) | off
//   BRAINBACKED_GUARD_TREE    on (default) | off (only the packages named in the command)
//   BRAINBACKED_GUARD_FAIL    open (default) | closed
//   BRAINBACKED_API           API base, default https://api.brainbacked.com

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, copyFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve, isAbsolute } from "node:path";
import { spawn } from "node:child_process";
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

/** Global flags may come before a package manager's subcommand (npm --prefix web install x). */
function afterGlobalFlags(args, valueFlags) {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) i += !args[i].includes("=") && valueFlags.has(args[i]) ? 2 : 1;
  return args.slice(i);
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
    if (["npm", "pnpm", "yarn", "bun"].includes(bin)) w = [w[0], ...afterGlobalFlags(w.slice(1), bin === "npm" ? NPM_ONLY_VALUE_FLAGS : NPM_VALUE_FLAGS)];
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

// ---------- dependency tree: lockfiles and resolved installs ----------

const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"];
const PY_LOCKS = ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"];
const VER = /^\d[0-9A-Za-z.+!_-]*$/;
const pyName = (n) => n.toLowerCase().replace(/[-_.]+/g, "-");
// Packages from any other registry are private or mirrored: never sent (public advisories cannot
// know a private package anyway). A lockfile entry without a source URL is from the public registry.
const PUBLIC_SOURCE = /^https:\/\/(registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmjs\.com|pypi\.org|files\.pythonhosted\.org)\//;
const isPublic = (url) => !url || PUBLIC_SOURCE.test(url);

/** Exact versions in a lockfile or pinned requirements file, by its file name. Unknown formats: []. */
export function parseLockfile(file, text) {
  const out = [];
  // unsure: the lockfile does not say which registry this came from (decided later from config).
  const add = (ecosystem, name, version, unsure = false) => {
    if (!name || !version) return;
    version = String(version).replace(/^v/, "");
    if (!VER.test(version)) return;
    out.push({ ecosystem, name: ecosystem === "PyPI" ? pyName(name) : name, version, ...(unsure ? { unsure: true } : {}) });
  };
  const base = file.split(/[\\/]/).pop();
  try {
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      const j = JSON.parse(text);
      if (j.packages) {
        for (const [k, v] of Object.entries(j.packages)) {
          if (!k || v.link || !k.includes("node_modules/") || !isPublic(v.resolved)) continue;
          add("npm", v.name ?? k.slice(k.lastIndexOf("node_modules/") + 13), v.version, !v.resolved);
        }
      } else {
        const walk = (deps) => { for (const [n, v] of Object.entries(deps ?? {})) { if (isPublic(v.resolved)) add("npm", n, v.version, !v.resolved); walk(v.dependencies); } };
        walk(j.dependencies);
      }
    } else if (base === "pnpm-lock.yaml") {
      // The packages section only (snapshots repeat it). A tarball URL names a non-default registry.
      let on = false, cur = null;
      const flush = () => { if (cur && (!cur.src || isPublic(cur.src))) add("npm", cur.name, cur.version, !cur.src); cur = null; };
      for (const line of text.split("\n")) {
        if (/^\S/.test(line)) { flush(); on = /^packages:/.test(line); continue; }
        if (!on) continue;
        const m = /^ {2}['"]?\/?((?:@[^/\s'"]+\/)?[^@\s'"/(]+)[@/](\d[^(\s'":_]*)/.exec(line);
        if (m) { flush(); cur = { name: m[1], version: m[2], src: null }; continue; }
        const t = /tarball:\s*['"]?(https?:[^'",}\s]+)/.exec(line);
        if (t && cur) cur.src = t[1];
      }
      flush();
    } else if (base === "yarn.lock") {
      let name = null, version = null, src = null;
      const flush = () => { if (name && version && isPublic(src)) add("npm", name, version, !src); name = version = src = null; };
      for (const line of text.split("\n")) {
        if (/^\S/.test(line) && line.trimEnd().endsWith(":")) {
          flush();
          const spec = line.split(",")[0].replace(/^["']|["':\s]+$/g, "").trim();
          const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
          const proto = spec.slice(at + 1);
          name = at > 0 && !/^(workspace|link|file|portal|exec|git|github|http|https):/.test(proto) ? spec.slice(0, at) : null;
          continue;
        }
        const v = /^ {2}version:? "?([^"\s]+)"?/.exec(line);
        if (v) version = v[1];
        const r = /^ {2}resolved:? "?([^"\s#]+)/.exec(line);
        if (r && /^https?:/.test(r[1])) src = r[1];
      }
      flush();
    } else if (base === "bun.lock") {
      // The second field is the registry URL, empty for the configured default.
      for (const m of text.matchAll(/:\s*\[\s*"((?:@[^"/]+\/)?[^"@]+)@([^"]+)"\s*(?:,\s*"([^"]*)")?/g)) if (isPublic(m[3])) add("npm", m[1], m[2], !m[3]);
    } else if (base === "uv.lock" || base === "poetry.lock" || base === "pdm.lock") {
      for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
        const n = /^name\s*=\s*"([^"]+)"/m.exec(block), v = /^version\s*=\s*"([^"]+)"/m.exec(block);
        if (/^source\s*=\s*\{\s*(editable|virtual|path|directory|git|url)\s*=/m.test(block)) continue;
        const reg = /^source\s*=\s*\{\s*registry\s*=\s*"([^"]+)"/m.exec(block) ?? /^url\s*=\s*"([^"]+)"/m.exec(block.split(/^\[package\.source\]/m)[1] ?? "");
        if (reg && !/^https:\/\/(pypi\.org|files\.pythonhosted\.org)\//.test(reg[1])) continue;
        if (n && v) add("PyPI", n[1], v[1], !reg);
      }
    } else if (base === "Pipfile.lock") {
      const j = JSON.parse(text);
      const pub = new Set((j._meta?.sources ?? []).filter((x) => /^https:\/\/pypi\.org\//.test(x.url ?? "")).map((x) => x.name));
      for (const sec of ["default", "develop"]) for (const [n, v] of Object.entries(j[sec] ?? {})) if (!v.index || pub.has(v.index)) add("PyPI", n, /^==(.+)$/.exec(v.version ?? "")?.[1], !pub.size);
    } else if (/\.(txt|in)$/.test(base)) {
      // A file that names another index: its packages may come from there, so none are sent.
      if (/^\s*(-i|--index-url|--extra-index-url)[\s=]+(?!https:\/\/pypi\.org\/)/m.test(text)) return [];
      for (let line of text.split("\n")) {
        line = line.split(/\s#|^#/)[0].replace(/\\$/, "").trim();
        const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([0-9][0-9A-Za-z.!+-]*)/.exec(line);
        if (m) add("PyPI", m[1], m[3], true);
      }
    }
  } catch { return []; }
  const seen = new Set();
  return out.filter((p) => { const k = `${p.ecosystem}:${p.name}@${p.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

/**
 * Installs that take their packages from a lockfile or requirements file (npm ci, pnpm install,
 * pip install -r, uv sync, ...), with the directory each runs in (following cd).
 * -> [{ dir, files: [paths to read] }]
 */
export function lockfileInstalls(line, cwd = process.cwd()) {
  const out = [];
  let dir = cwd;
  const at = (p) => (isAbsolute(p) ? p : resolve(dir, p));
  for (let w of splitCommands(line)) {
    while (w.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]) || ["sudo", "time", "exec", "command", "nohup", "env"].includes(w[0]))) w = w.slice(1);
    if (!w.length) continue;
    const bin = w[0].split("/").pop();
    const raw = w.slice(1);
    const args = ["npm", "pnpm", "yarn", "bun"].includes(bin) ? afterGlobalFlags(raw, bin === "npm" ? NPM_ONLY_VALUE_FLAGS : NPM_VALUE_FLAGS) : raw;
    if (bin === "cd") { if (args[0] && args[0] !== "-") dir = at(args[0].replace(/^~(?=\/|$)/, homedir())); continue; }
    const flagDir = (names) => { for (let i = 0; i < raw.length; i++) { const a = raw[i]; for (const n of names) { if (a === n && raw[i + 1]) return at(raw[i + 1]); if (a.startsWith(n + "=")) return at(a.slice(n.length + 1)); } } return dir; };
    const npmLike = () => out.push({ dir: flagDir(["--prefix", "-C", "--dir", "--cwd"]), files: NPM_LOCKS });
    if (bin === "npm") {
      if (args[0] === "ci" || args[0] === "clean-install" || (["install", "i", "in"].includes(args[0]) && !positionals(args.slice(1), NPM_ONLY_VALUE_FLAGS).length)) npmLike();
    } else if (bin === "pnpm" || bin === "bun") {
      if (["install", "i"].includes(args[0]) && !positionals(args.slice(1), NPM_VALUE_FLAGS).length) npmLike();
    } else if (bin === "yarn") {
      if (!positionals(args, NPM_VALUE_FLAGS).length || (args[0] === "install" && !positionals(args.slice(1), NPM_VALUE_FLAGS).length)) npmLike();
    } else if (/^pip(3(\.\d+)?)?$/.test(bin) || /^python(3(\.\d+)?)?$/.test(bin) || (bin === "uv" && args[0] === "pip")) {
      let a = args;
      if (bin === "uv") a = a.slice(1);
      else if (/^python/.test(bin)) { if (a[0] === "-m" && /^pip3?$/.test(a[1] ?? "")) a = a.slice(2); else continue; }
      if (a[0] !== "install" && a[0] !== "sync") continue;
      const files = [];
      for (let i = 1; i < a.length; i++) {
        if ((a[i] === "-r" || a[i] === "--requirement" || a[i] === "-c" || a[i] === "--constraint") && a[i + 1]) files.push(at(a[++i]));
        else if (/^(-r|--requirement=)/.test(a[i]) && a[i].length > 2) files.push(at(a[i].replace(/^(-r|--requirement=)/, "")));
        else if (a[0] === "sync" && !a[i].startsWith("-")) files.push(at(a[i]));
      }
      if (files.length) out.push({ dir, files });
    } else if (bin === "uv" && args[0] === "sync") out.push({ dir: flagDir(["--directory", "--project"]), files: ["uv.lock"] });
    else if ((bin === "poetry" || bin === "pdm") && (args[0] === "install" || args[0] === "sync")) out.push({ dir: flagDir(["-C", "--directory", "-p", "--project"]), files: PY_LOCKS });
    else if (bin === "pipenv" && (args[0] === "install" || args[0] === "sync") && !positionals(args.slice(1), new Set()).length) out.push({ dir, files: ["Pipfile.lock"] });
  }
  return out;
}

/**
 * Which registries are not public, from .npmrc (project, then user), pip and uv settings. A lockfile
 * entry whose registry is not recorded is only sent when the registry it would come from is public.
 */
export function privateRegistries(dir, env = process.env) {
  const scopes = new Set();
  let npmDefault = null;
  for (const f of [join(dir, ".npmrc"), join(homedir(), ".npmrc")]) {
    let text = "";
    try { text = readFileSync(f, "utf8"); } catch { continue; }
    for (const line of text.split("\n")) {
      const m = /^\s*(@[^:\s]+:)?registry\s*=\s*(\S+)/.exec(line);
      if (!m) continue;
      if (m[1]) { if (!isPublic(m[2].replace(/\/?$/, "/"))) scopes.add(m[1].slice(0, -1)); }
      else if (npmDefault === null) npmDefault = m[2];
    }
  }
  if (env.npm_config_registry && npmDefault === null) npmDefault = env.npm_config_registry;
  let pyIndex = env.PIP_INDEX_URL ?? env.UV_INDEX_URL ?? env.UV_DEFAULT_INDEX ?? null;
  for (const f of [join(homedir(), ".config", "pip", "pip.conf"), join(homedir(), ".pip", "pip.conf"), join(homedir(), "Library", "Application Support", "pip", "pip.conf")]) {
    if (pyIndex) break;
    try { pyIndex = /^\s*index-url\s*=\s*(\S+)/m.exec(readFileSync(f, "utf8"))?.[1] ?? null; } catch { /* none */ }
  }
  return {
    npmDefaultPrivate: !!npmDefault && !isPublic(npmDefault.replace(/\/?$/, "/")),
    scopes,
    pyDefaultPrivate: !!pyIndex && !/^https:\/\/pypi\.org\//.test(pyIndex),
  };
}

export function sendable(p, reg) {
  if (!p.unsure) return true;
  if (p.ecosystem === "PyPI") return !reg.pyDefaultPrivate;
  if (p.name.startsWith("@") && reg.scopes.has(p.name.split("/")[0])) return false;
  return !reg.npmDefaultPrivate;
}

/** Each named install in a shell line, with where it runs (following cd and --prefix) and any --registry. */
export function namedInstallGroups(line, cwd = process.cwd()) {
  const groups = [];
  let dir = cwd;
  const at = (p) => (isAbsolute(p) ? p : resolve(dir, p));
  for (const w of splitCommands(line)) {
    let c = w;
    while (c.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(c[0]) || ["sudo", "time", "exec", "command", "nohup", "env"].includes(c[0]))) c = c.slice(1);
    if (!c.length) continue;
    if (c[0] === "cd") { if (c[1] && c[1] !== "-") dir = at(c[1].replace(/^~(?=\/|$)/, homedir())); continue; }
    const pkgs = packagesIn(c.map((x) => (/[\s'"\\;&|()#]/.test(x) ? `'${x.replace(/'/g, "")}'` : x)).join(" "));
    if (!pkgs.length) continue;
    let d = dir, registry = null;
    for (let i = 1; i < c.length; i++) {
      const m = /^(--prefix|-C|--dir|--cwd|--registry)(?:=(.*))?$/.exec(c[i]);
      if (!m) continue;
      const v = m[2] ?? c[++i];
      if (!v) continue;
      if (m[1] === "--registry") registry = v; else d = at(v);
    }
    groups.push({ dir: d, registry, pkgs });
  }
  return groups;
}

/** Packages from the lockfiles those installs read (the first lockfile found in each directory). */
export function lockedPackages(installs, env = process.env) {
  const out = [], read = [];
  for (const { dir, files } of installs) {
    const reg = privateRegistries(dir, env);
    for (const f of files) {
      const path = isAbsolute(f) ? f : join(dir, f);
      if (!existsSync(path)) continue;
      try { out.push(...parseLockfile(path, readFileSync(path, "utf8")).filter((p) => sendable(p, reg)).map(({ unsure, ...p }) => p)); read.push(path); } catch { /* unreadable: skip */ }
      if (!isAbsolute(f)) break; // one lockfile per project directory
    }
  }
  return { pkgs: out, read };
}

/**
 * The full tree a named install would add, resolved without installing anything: npm resolves in an
 * empty temporary project with --package-lock-only --ignore-scripts (no package code runs); for PyPI,
 * uv pip compile --no-build, or pip --dry-run --only-binary (no sdist is built). Null when the
 * resolver is missing, fails or is slow; the named packages are still checked.
 */
export async function resolveTree(pkgs, cwd = process.cwd(), timeoutMs = 20_000, registry = null) {
  const spec = (p) => (p.version ? `${p.name}${p.ecosystem === "npm" ? "@" : "=="}${p.version}` : p.name);
  const out = [];
  let ok = false;
  const npm = pkgs.filter((p) => p.ecosystem === "npm"), py = pkgs.filter((p) => p.ecosystem === "PyPI");
  const tmp = mkdtempSync(join(tmpdir(), "bbguard-"));
  try {
    const jobs = [];
    if (npm.length) jobs.push((async () => {
      const dir = join(tmp, "npm");
      mkdirSync(dir);
      // A copy of the project's manifest and npm lockfile, so its overrides and pinned versions apply
      // as they will in the real install. A workspace root, or a project without an npm lockfile,
      // resolves in an empty project instead (the copy cannot stand in for the whole workspace).
      let manifest = null;
      try { manifest = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8")); } catch { /* none */ }
      const lock = ["package-lock.json", "npm-shrinkwrap.json"].find((f) => existsSync(join(cwd, f)));
      const snapshot = manifest && lock && !manifest.workspaces;
      writeFileSync(join(dir, "package.json"), JSON.stringify(snapshot ? { ...manifest, scripts: {} } : { name: "bbguard-resolve", version: "0.0.0", private: true }));
      if (snapshot) copyFileSync(join(cwd, lock), join(dir, lock));
      // The project's registry settings, so scoped and private registries resolve as they will.
      if (existsSync(join(cwd, ".npmrc"))) copyFileSync(join(cwd, ".npmrc"), join(dir, ".npmrc"));
      const r = await run("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error", ...(registry ? ["--registry", registry] : []), ...npm.map(spec)], { cwd: dir, timeoutMs });
      const outLock = existsSync(join(dir, "npm-shrinkwrap.json")) ? "npm-shrinkwrap.json" : "package-lock.json";
      if (r.code === 0 && existsSync(join(dir, outLock))) { out.push(...parseLockfile(outLock, readFileSync(join(dir, outLock), "utf8"))); ok = true; }
    })());
    if (py.length) jobs.push((async () => {
      let r = await run("uv", ["pip", "compile", "-", "--no-build", "--quiet", "--no-header", "--no-annotate"], { cwd: tmp, input: py.map(spec).join("\n"), timeoutMs });
      if (r.code === 0) { out.push(...parseLockfile("requirements.txt", r.stdout)); ok = true; return; }
      const report = join(tmp, "report.json");
      r = await run("python3", ["-m", "pip", "install", "--dry-run", "--ignore-installed", "--only-binary=:all:", "--quiet", "--report", report, ...py.map(spec)], { cwd: tmp, timeoutMs });
      if (r.code === 0 && existsSync(report)) {
        for (const i of JSON.parse(readFileSync(report, "utf8")).install ?? []) if (i.metadata?.name && i.metadata?.version) out.push({ ecosystem: "PyPI", name: pyName(i.metadata.name), version: i.metadata.version });
        ok = true;
      }
    })());
    await Promise.all(jobs.map((j) => j.catch(() => {})));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* temp dir */ }
  }
  return ok ? out : null;
}

/** Run a program without a shell; resolves with its exit code and output, never rejects. */
function run(cmd, args, { cwd, input, timeoutMs }) {
  return new Promise((done) => {
    let stdout = "", child;
    try { child = spawn(cmd, args, { cwd, stdio: ["pipe", "pipe", "ignore"], shell: process.platform === "win32" }); } catch { return done({ code: -1, stdout }); }
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (d) => { if (stdout.length < 5_000_000) stdout += d; });
    child.on("error", () => { clearTimeout(timer); done({ code: -1, stdout }); });
    child.on("close", (code) => { clearTimeout(timer); done({ code: code ?? -1, stdout }); });
    child.stdin.on("error", () => {});
    child.stdin.end(input ?? "");
  });
}

const TREE_CHUNK = 1000, TREE_MAX = 5000;
const treeCacheFile = () => join(cacheDir(), "guard-tree.json");

/** Known malware among exact versions, via the free tree check. Clean versions are cached a day. */
async function treeCheck(base, pkgs, signal) {
  let cache = {};
  try { cache = JSON.parse(readFileSync(treeCacheFile(), "utf8")); } catch { /* none yet */ }
  const now = Date.now();
  const key = (p) => `${p.ecosystem}:${p.name}@${p.version}`;
  const seen = new Set();
  const todo = pkgs.filter((p) => { const k = key(p); if (seen.has(k) || (cache[k] ?? 0) > now) return false; seen.add(k); return true; });
  const send = todo.slice(0, TREE_MAX);
  const chunks = [];
  for (let i = 0; i < send.length; i += TREE_CHUNK) chunks.push(send.slice(i, i + TREE_CHUNK));
  const answers = await Promise.all(chunks.map(async (chunk) => {
    const res = await fetch(`${base}/v1/guard/tree`, {
      method: "POST", signal,
      headers: { "content-type": "application/json", "user-agent": "brainbacked-guard/0.3" },
      body: JSON.stringify({ packages: chunk.map(({ ecosystem, name, version }) => ({ ecosystem, name, version })) }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.message ?? `HTTP ${res.status}`), { code: body.error ?? `http_${res.status}` });
    return { chunk, hits: body.hits ?? [], incomplete: body.incomplete ?? chunk };
  }));
  const hits = [];
  let incomplete = 0;
  for (const { chunk, hits: h, incomplete: inc } of answers) {
    // Only versions fully checked are cached as clean; the rest are asked again next time.
    const notClean = new Set([...h, ...inc].map(key));
    hits.push(...h);
    incomplete += inc.length;
    for (const p of chunk) if (!notClean.has(key(p))) cache[key(p)] = now + 86_400_000;
  }
  try {
    mkdirSync(cacheDir(), { recursive: true });
    for (const k of Object.keys(cache)) if (cache[k] < now) delete cache[k];
    writeFileSync(treeCacheFile(), JSON.stringify(cache));
  } catch { /* a cache is optional */ }
  return { hits, checked: pkgs.length, skipped: todo.length - send.length, incomplete };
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
    headers: { "content-type": "application/json", authorization: `Bearer ${key}`, "user-agent": "brainbacked-guard/0.3" },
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
    headers: { "content-type": "application/json", "user-agent": "brainbacked-guard/0.3" },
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

export async function check(command, env = process.env, cwd = process.cwd(), deps = {}) {
  const resolver = deps.resolve ?? resolveTree;
  const mode = (env.BRAINBACKED_GUARD ?? "on").toLowerCase();
  if (mode === "off") return null;
  const all = packagesIn(command ?? "");
  const treeOn = (env.BRAINBACKED_GUARD_TREE ?? "on").toLowerCase() !== "off";
  const installs = treeOn ? lockfileInstalls(command ?? "", cwd) : [];
  if (!all.length && !installs.length) return null;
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

  const named = async () => {
    if (!pkgs.length) return [];
    if (key) {
      return Promise.all(pkgs.map(async (pkg) => {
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
    }
    const todo = pkgs.filter((p) => !cached(p));
    let fresh = [];
    try {
      fresh = todo.length ? await freeCheck(base, todo, ctl.signal) : [];
    } catch (e) {
      fresh = todo.map(() => ({ error: e.code ?? e.name ?? "error", message: e.message }));
    }
    todo.forEach((p, i) => { if (!fresh[i].error) keep(p, fresh[i]); });
    return pkgs.map((p) => ({ pkg: p, ...(cached(p) ?? fresh[todo.indexOf(p)]) }));
  };

  // The dependency tree: what a lockfile install reads, and what a named install pulls in.
  const tree = async () => {
    const locked = lockedPackages(installs, env);
    // Each named install resolves in its own project, with its own lockfile, overrides and registry.
    const groups = all.length && treeOn ? namedInstallGroups(command ?? "", cwd) : [];
    const isNamed = (p) => all.some((a) => a.ecosystem === p.ecosystem && a.name === p.name);
    const perGroup = await Promise.all(groups.map(async (g) => {
      const got = await resolver(g.pkgs, g.dir, 20_000, g.registry);
      if (!got) return null;
      // Only what the install adds: versions already in the project's lockfile are not new.
      const before = new Set(lockedPackages([{ dir: g.dir, files: [...NPM_LOCKS, ...PY_LOCKS] }], env).pkgs.map((p) => `${p.ecosystem}:${p.name}@${p.version}`));
      const reg = privateRegistries(g.dir, env);
      return got.filter((p) => !isNamed(p) && !before.has(`${p.ecosystem}:${p.name}@${p.version}`) && sendable(p, reg)).map(({ unsure, ...p }) => p);
    }));
    const resolved = perGroup.some(Boolean) ? perGroup.flat().filter(Boolean) : null;
    const deps = resolved ?? [];
    const lockedKeys = new Set(locked.pkgs.map((p) => `${p.ecosystem}:${p.name}@${p.version}`));
    const list = [...locked.pkgs, ...deps];
    if (!list.length) return { results: [], read: locked.read, resolved: !!resolved };
    try {
      const r = await treeCheck(base, list, ctl.signal);
      const from = all.length === 1 ? `a dependency of ${all[0].name}` : "a dependency of this install";
      const files = locked.read.map((f) => f.split(/[\\/]/).pop()).join(", ");
      return {
        read: locked.read, resolved: !!resolved, skipped: r.skipped, incomplete: r.incomplete,
        results: r.hits.map((h) => ({
          pkg: { ecosystem: h.ecosystem, name: h.name }, version: h.version, inTree: true,
          inLock: lockedKeys.has(`${h.ecosystem}:${h.name}@${h.version}`),
          verdict: { level: "block", findings: [{ title: `${h.title} (${lockedKeys.has(`${h.ecosystem}:${h.name}@${h.version}`) ? `pinned in ${files}` : from})`, kind: "malicious_package", severity: "critical" }] },
        })),
      };
    } catch (e) {
      return { results: [], error: e.code === "rate_limited" ? "the free tree check's hourly limit for this network is used up" : e.message, read: locked.read };
    }
  };

  const [namedResults, treeResult] = await Promise.all([named(), tree()]);
  clearTimeout(timer);
  saveCache(cache);
  const results = [...namedResults, ...treeResult.results];
  const d = decide(results, mode);
  const failed = namedResults.filter((r) => r.error);
  const notes = [];
  const missing = namedResults.filter((r) => r.missing).map((r) => r.missing);
  if (missing.length) notes.push(`${missing.join("; ")}. The install will fail; if an AI suggested this name, it may have made it up, and attackers register such names.`);
  if (treeResult.results.some((r) => r.inLock)) notes.push("The lockfile pins a malicious version. Do not run this install: find which dependency pulls it in (npm ls <name>, pnpm why <name>, uv tree), upgrade or remove that dependency, and regenerate the lockfile. If it was installed before, treat the machine's credentials as exposed and rotate them.");
  else if (treeResult.results.length) notes.push("The malicious package is not named in the command; one of the named packages depends on it. Do not install it; choose another package or version.");
  if (!key && namedResults.some((r) => !r.error && r.verdict?.level !== "ok")) notes.push("This was the free check (known malware and typosquats). Run /brainbacked:setup for a key that also reads install scripts and publisher changes.");
  if (all.length > pkgs.length) notes.push(`Only the first ${MAX_PACKAGES} of ${all.length} packages were checked.`);
  if (treeResult.skipped) notes.push(`${treeResult.skipped} packages in the dependency tree were not checked (over ${TREE_MAX}).`);
  if (failed.length) {
    const why = failed.some((r) => r.error === "insufficient_funds" || r.error === "http_402") ? "the Brainbacked balance is too low (add credit at https://brainbacked.com/credit)"
      : failed.some((r) => r.error === "rate_limited") ? "the free check's hourly limit for this network is used up; /brainbacked:setup gives a key without that limit"
      : failed[0].message;
    notes.push(`Not checked: ${failed.map((r) => r.pkg.name).join(", ")} (${why}).`);
  }
  if (treeResult.error) notes.push(`The dependency tree was not checked (${treeResult.error}).`);
  if (treeResult.incomplete) notes.push(`${treeResult.incomplete} packages in the dependency tree could not be fully checked (the advisory database was slow or busy); they will be checked again next time.`);
  if ((failed.length || treeResult.error || treeResult.incomplete) && (env.BRAINBACKED_GUARD_FAIL ?? "open") === "closed" && d.level === "ok") d.level = "ask";
  const inTree = treeResult.results.length > 0 && !namedResults.some((r) => r.verdict?.level === "block");
  return { ...d, notice: notes.join(" ") || undefined, checked: namedResults.length - failed.length, ...(inTree ? { next: "Do not run this install until the malicious package is out of the dependency tree." } : {}) };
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
  const next = r.level === "block" && r.next ? r.next
    : r.level === "block"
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
    r = command ? await check(command, process.env, typeof input.cwd === "string" && input.cwd ? input.cwd : process.cwd()) : null;
  } catch (e) {
    r = (process.env.BRAINBACKED_GUARD_FAIL ?? "open") === "closed"
      ? { level: "ask", lines: [], notice: `The install guard failed (${e.message}).` }
      : { level: "ok", lines: [], notice: undefined };
  }
  process.stdout.write(JSON.stringify(format(platform, input.hook_event_name, r, command ?? "")));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main().then(() => process.exit(0), () => process.exit(0));
