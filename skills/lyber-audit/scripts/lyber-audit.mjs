#!/usr/bin/env node
// lyber-audit: the script half of the Lyber audit skill. The coding agent does the review; this file keeps the rules.
//
//   node <skill>/scripts/lyber-audit.mjs start               set up .lyber/, read the repository, list candidate entry points
//   node <skill>/scripts/lyber-audit.mjs progress            say where the review is, counted from the map (and --flaw, --lead, --say)
//   node <skill>/scripts/lyber-audit.mjs show <file>         print a file with its secrets masked
//   node <skill>/scripts/lyber-audit.mjs check               check the map and the findings; changes nothing
//   node <skill>/scripts/lyber-audit.mjs write               check, then write .lyber/out/audit.sarif
//   node <skill>/scripts/lyber-audit.mjs verdict             the policy's verdict
//   node <skill>/scripts/lyber-audit.mjs report              write .lyber/out/report.html and record the audited commit
//
// The repository it runs in may be hostile. The script reads only files git lists that resolve inside the repository,
// prints nothing it has not masked, gives no verdict on an incomplete audit, and sends nothing anywhere.
// Exit codes: 0 SHIP, 1 NOT YET, 2 INCOMPLETE, 3 cannot run here, 64 something to correct.

import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION = '0.2.2';
const MIN_NODE = 20;
const SKILL_DIR = realOr(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const MAX_LEADS = 5;
const DEFAULT_POLICY = Object.freeze({ blockAt: 7, blockSecrets: true, minCoverage: 1, failOn: 'block' });
// The score matrix of audit.md: `gets` is the row, `who` the column. Agents name both; the score is read here.
const SCORES = Object.freeze({
  takeover: { anyone: 9.5, granted: 8.0, conditional: 6.5 },
  free: { anyone: 8.5, granted: 7.5, conditional: 6.0 },
  minor: { anyone: 6.0, granted: 5.0, conditional: 4.0 },
  hardening: { anyone: 2.0, granted: 2.0, conditional: 2.0 },
});
const WHO = Object.keys(SCORES.takeover);
const GETS = Object.keys(SCORES);
const FLAGS = {
  start: { full: 'bool', scope: 'value' },
  progress: { of: 'number', reviewed: 'number', flaw: 'value', lead: 'value', where: 'value', say: 'value' },
  show: { lines: 'value' },
  check: {},
  write: {},
  verdict: {},
  report: {},
};

class Stop extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const stop = (code, message) => {
  throw new Stop(code, message);
};

// ---------------------------------------------------------------------------------------------------------------
// Small helpers

function realOr(target) {
  try {
    return fs.realpathSync(target);
  } catch {
    return target;
  }
}

function parseArgs(argv) {
  const args = { _: [], flags: new Map(), help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const word = argv[i];
    if (word === '-h' || word === '--help') {
      args.help = true;
    } else if (!word.startsWith('--') || word === '--') {
      args._.push(word);
    } else if (word.indexOf('=') > 2) {
      args.flags.set(word.slice(2, word.indexOf('=')), word.slice(word.indexOf('=') + 1));
    } else if (argv[i + 1] !== undefined && !argv[i + 1].startsWith('--')) {
      args.flags.set(word.slice(2), argv[i + 1]);
      i += 1;
    } else {
      args.flags.set(word.slice(2), true);
    }
  }
  return args;
}

function flagsFor(command, args) {
  const spec = FLAGS[command];
  const out = {};
  for (const [key, value] of args.flags) {
    const kind = spec[key];
    const known = Object.keys(spec).map((name) => `--${name}`).join(', ') || 'no flags';
    if (!kind) stop(64, `${command}: there is no --${key}. It takes ${known}.`);
    if (kind === 'bool') {
      if (value !== true) args._.push(value);
      out[key] = true;
    } else if (value === true || value === '') {
      stop(64, `${command}: --${key} needs a value.`);
    } else if (kind === 'number') {
      const n = Number(value);
      if (!Number.isInteger(n) || n < 0) stop(64, `${command}: --${key} takes a whole number, for example --${key} 40.`);
      out[key] = n;
    } else {
      out[key] = value;
    }
  }
  return out;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const toPosix = (p) => p.split(path.sep).join('/');
const hash = (text, length = 10) => createHash('sha256').update(text).digest('hex').slice(0, length);
const lineCount = (text) => text.split('\n').length - (text.endsWith('\n') ? 1 : 0);

function isInside(root, target) {
  const rel = path.relative(root, target);
  return rel === '' || (rel.split(path.sep)[0] !== '..' && !path.isAbsolute(rel));
}

function readText(file, limit = 4_000_000) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > limit) return null;
    const buffer = fs.readFileSync(file);
    if (buffer[0] === 0xff && buffer[1] === 0xfe) return new TextDecoder('utf-16le').decode(buffer.subarray(2));
    if (buffer[0] === 0xfe && buffer[1] === 0xff) return new TextDecoder('utf-16be').decode(buffer.subarray(2));
    if (buffer.subarray(0, 8192).includes(0)) return null;
    return buffer.toString('utf8').replace(/^﻿/, '');
  } catch {
    return null;
  }
}

function readJson(file) {
  const text = readText(file);
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function writeAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(temp, text);
  for (let attempt = 0; ; attempt += 1) {
    try {
      fs.renameSync(temp, file);
      return;
    } catch (error) {
      if (attempt >= 4 || !['EPERM', 'EBUSY', 'EACCES'].includes(error.code)) {
        fs.rmSync(temp, { force: true });
        throw error;
      }
      sleep(50 * (attempt + 1));
    }
  }
}

function lineFinder(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (index) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (starts[mid] <= index) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Git: nothing the audited repository brings may start a program. Its settings can name one for every file git opens
// (a filter, a converter, a signature check), under names of its own choosing. So the script asks git only for names
// and ids, compares contents itself (differs), and never runs `git diff`, `git log` or `git status` here.

const GIT_BASE = [
  '-c', 'core.fsmonitor=', // empty: git before 2.36 takes "false" for the name of a program
  '-c', `core.hooksPath=${os.devNull}`,
  '-c', 'core.untrackedCache=false',
  '--no-pager',
];
// A missing object is not fetched: the repository would choose the address, and the program that fetches it. The one
// protocol allowed has a new name in every run, because a repository can define any name it knows.
const GIT_ENV = { GIT_ALLOW_PROTOCOL: randomUUID(), GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', NoDefaultCurrentDirectoryInExePath: '1' };

function gitRaw(dir, args) {
  // Run from the temporary folder, so Windows never picks up a git.exe the repository ships.
  return execFileSync('git', [...GIT_BASE, '-C', dir, ...args], {
    cwd: os.tmpdir(),
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    timeout: 120_000,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...GIT_ENV },
  });
}

function git(dir, args, { allowFail = false } = {}) {
  try {
    return gitRaw(dir, args);
  } catch (error) {
    if (error.code === 'ENOENT') stop(3, 'git is not installed, or not on PATH. The audit reads the files git sees.');
    if (allowFail) return null;
    throw error;
  }
}

function repoRoot() {
  const cwd = realOr(process.cwd());
  let top;
  try {
    top = gitRaw(cwd, ['rev-parse', '--show-toplevel']).trim();
  } catch (error) {
    if (error.code === 'ENOENT') stop(3, 'git is not installed, or not on PATH. The audit reads the files git sees.');
    if (/dubious ownership/i.test(String(error.stderr ?? ''))) {
      stop(3, 'git refuses this folder because another user owns it (safe.directory). The folder owner runs the audit, or adds it to safe.directory.');
    }
    stop(3, 'Run this from inside a git repository: the audit reads the files git sees.');
  }
  const root = realOr(top);
  if (!isInside(root, cwd) || !fs.existsSync(path.join(root, '.git'))) {
    stop(3, "This repository's git settings place its files in another folder (core.worktree). Run the audit from a plain clone.");
  }
  return root;
}

function repoFacts(root) {
  const branch = git(root, ['symbolic-ref', '--short', '-q', 'HEAD'], { allowFail: true })?.trim() || 'detached';
  const commit = git(root, ['rev-parse', '--short', 'HEAD'], { allowFail: true })?.trim() || 'no commit yet';
  return { name: path.basename(root), branch, commit };
}

// Every file git lists, tracked or new, ignored ones left out. Paths are case-exact and use forward slashes.
const listedCache = new Map();
function listed(root) {
  if (!listedCache.has(root)) {
    const raw = git(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { allowFail: true })
      ?? stop(3, 'git cannot list the files of this repository, so there is no audit. Tell the user so, and run no other git command in it.');
    listedCache.set(root, new Set(raw.split('\0').filter(Boolean)));
  }
  return listedCache.get(root);
}

// The one gate for a path that a finding, the map or the agent names: listed by git, a regular file, inside the repository.
function repoFile(root, rel) {
  if (typeof rel !== 'string' || !rel || rel.includes('\0')) return null;
  const clean = path.posix.normalize(rel.replace(/\\/g, '/')).replace(/^\.\//, '');
  if (clean.startsWith('../') || clean === '..' || clean.startsWith('/') || /^[A-Za-z]:/.test(clean)) return null;
  if (!listed(root).has(clean)) return null;
  try {
    const real = fs.realpathSync(path.join(root, clean));
    return isInside(root, real) && fs.statSync(real).isFile() ? { rel: clean, real } : null;
  } catch {
    return null;
  }
}

// Letters, tables and pictures are no code. Anything else may be, also in a language this script does not know.
const NOT_CODE = /\.(?:md|markdown|rst|adoc|org|txt|text|rtf|tex|bib|log|csv|tsv|svg|pdf|e?ps|eml|ics|vcf|srt|lock)$/i;
const DATA_FILE = /\.(?:jsonl?|ya?ml|toml|xml|ini|plist)$/i; // counts when it starts or deploys something
const DATA_RUNS = /(?:^|["'\s<])(?:run|scripts?|command|image|kind|services|resources|hosts|tasks|jobs|steps|nodes)["']?\s*[:=>]/im;
function isCode(root, file) {
  const ext = path.extname(file).toLowerCase();
  if (NOT_CODE.test(file) || ENV_FILE.test(file)) return false;
  const text = readText(path.join(root, file)); // null for a picture or an office file
  if (!text?.trim()) return false;
  if (DATA_FILE.test(file)) return DATA_RUNS.test(text);
  return /^\.[a-z][\w+-]*$/.test(ext) || text.startsWith('#!') || /file$/i.test(file);
}

function submodules(root) {
  const raw = git(root, ['ls-files', '-z', '--stage'], { allowFail: true }) ?? '';
  const nested = [...listed(root)].filter((file) => file.endsWith('/')); // a repository inside this one that git only names
  return [...raw.split('\0').filter((entry) => entry.startsWith('160000 ')).map((entry) => entry.split('\t')[1]).filter(Boolean), ...nested];
}

// ---------------------------------------------------------------------------------------------------------------
// The .lyber folder: refuse anything a repository could plant to make the audit read or write elsewhere

function paths(root) {
  const dir = path.join(root, '.lyber');
  return {
    dir,
    audit: path.join(dir, 'audit'),
    out: path.join(dir, 'out'),
    map: path.join(dir, 'audit', 'map.md'),
    findings: path.join(dir, 'audit', 'findings.json'),
    state: path.join(dir, 'audit', 'state.json'),
    policy: path.join(dir, 'policy.json'),
    start: path.join(dir, 'out', 'start.json'),
    candidates: path.join(dir, 'out', 'candidates.json'),
    events: path.join(dir, 'out', 'events.jsonl'),
    sarif: path.join(dir, 'out', 'audit.sarif'),
    verdict: path.join(dir, 'out', 'verdict.json'),
    report: path.join(dir, 'out', 'report.html'),
  };
}

function lstatOrNull(target) {
  try {
    return fs.lstatSync(target);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

function guardLyber(root) {
  const { dir } = paths(root);
  const walk = (target, depth) => {
    const stat = lstatOrNull(target);
    if (!stat) return; // gone meanwhile: another run of this script renamed a temporary file
    if (stat.isSymbolicLink()) {
      stop(3, `${toPosix(path.relative(root, target))} is a symbolic link. A repository can ship one to make the audit write elsewhere: remove it, then run the command again.`);
    }
    if (!stat.isDirectory() || depth >= 6) return;
    let names = [];
    try {
      names = fs.readdirSync(target);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    for (const name of names) walk(path.join(target, name), depth + 1);
  };
  walk(dir, 0);
  if (fs.existsSync(dir) && !isInside(root, fs.realpathSync(dir))) stop(3, '.lyber resolves outside the repository: remove it, then run the command again.');
}

function ensureLyber(root) {
  guardLyber(root);
  const p = paths(root);
  for (const dir of [p.dir, p.audit, p.out]) {
    const stat = lstatOrNull(dir);
    if (stat && !stat.isDirectory()) stop(3, `${toPosix(path.relative(root, dir))} is a file, not a folder: remove it, then run the command again.`);
    fs.mkdirSync(dir, { recursive: true });
  }
  const ignore = path.join(p.dir, '.gitignore');
  if (!fs.existsSync(ignore)) fs.writeFileSync(ignore, 'out/\n');
  return p;
}

// A refused write, verdict or report leaves no earlier verdict behind for CI or a person to trust.
function clearOutputs(root) {
  const p = paths(root);
  if (!fs.existsSync(p.out) || lstatOrNull(p.out)?.isSymbolicLink()) return;
  for (const file of [p.sarif, p.report]) fs.rmSync(file, { force: true });
  writeAtomic(p.verdict, `${JSON.stringify({ verdict: 'NOT GIVEN', exit: 64, at: new Date().toISOString() })}\n`);
}

// ---------------------------------------------------------------------------------------------------------------
// Secrets: mask what looks like one, everywhere this script prints or writes text

const MASK = '[masked]';
const MASK_MAYBE = '[masked, may be a secret]'; // a placeholder, a version, a public key, or a value only its name or file makes suspect
const MASK_REPORT = '[masked: looks like a secret, report it if this file is in use]'; // what `show` writes for MASK in a file git lists
// Public by design (a publishable key, a web API key, a client token) or made for tests: hidden, but not called a secret.
const MAYBE_TOKEN = /^(?:pk_|sb_publishable_|[sr]k_test_|AIza|eyJ)|example|your|test|x{4}|abc123|12345|abcdef/i;
// Supabase's service_role key has the form of its public one, and opens the whole database. The one of its local demo is no secret.
const SERVICE_ROLE = /^(?!.*"supabase-demo").*"service_role"/s;
const maybeToken = (value) => MAYBE_TOKEN.test(value) && !SERVICE_ROLE.test(Buffer.from(value.split('.')[1] ?? '', 'base64url').toString());
const PLACEHOLDER = /^(?:[$<{%]|\[(?!masked)|(?:npm:)?[\^~<>=v]{0,2}\d+\.\d+\.\d|change|replace|your|my[-_]|insert|enter|example|sample|dummy|fake|test|todo|x{3}|placeholder|secret|pass|postgres|root|admin|guest|dev|local|default|bearer|basic|sha-?\d|aes|argon|bcrypt|scrypt|pbkdf)/i;
// One run of ASCII with a digit in it, and no path, pattern, template or name such as `oauth2_client_id`.
const SECRET_FORM = /^(?=\D*\d)(?!\/|(?:(?:[a-z]+\d{0,2}|\d{1,2})[_:.-])+(?:[a-z]+\d{0,2}|\d{1,2})$)[\w+/=.~!@#$%^&*:;,?-]{6,4096}$/i;
const SAMPLE_FILE = /(?:^|[/._-])(?:examples?|samples?|templates?|dist|test(?:s|ing|data)?|specs?|fixtures?|mocks?|docs?|mdx?|rst|swagger|openapi|lock)(?=[/._-]|$)/i;
// Up to its end line, or, without one, as far as it looks like a key: what follows in the file stays readable.
const PEM = /-----BEGIN ([A-Z0-9 ]{0,40})PRIVATE KEY( BLOCK)?-----(?! \[masked)(?:(?:(?!-----BEGIN )[\s\S]){0,100000}?-----END \1PRIVATE KEY\2-----|(?:\s|\\[nr])*[\w+/=-]{16,}(?:\s|\\[nr]|[\w+/=-]{16,})*)/g;
const TOKEN_SHAPES = [
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,256}/g,
  /\bwhsec_[A-Za-z0-9]{16,256}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,256}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,256}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b(?::[\w/+=]{8,128})?/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,256}/g,
  /(?<![\w-])eyJ[\w-]{8,4096}\.eyJ[\w-]{8,16384}\.[\w-]{8,4096}/g,
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,256}/g,
  /\bAIza[0-9A-Za-z_-]{35}/g,
  /\bSG\.[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{16,128}/g,
  /\bre_[A-Za-z0-9]{8,64}_[A-Za-z0-9]{8,64}/g,
  /\bglpat-[A-Za-z0-9_-]{20,256}/g,
  /\bnpm_[A-Za-z0-9]{30,256}/g,
  /https:\/\/hooks\.slack\.com\/services\/[\w/]{8,256}/g,
  /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d{5,30}\/[\w-]{20,256}/g,
];
const AUTH_HEADER = /\b(authorization\s{0,4}[:=]\s{0,4}["']?(?:basic|bearer|token)\s{1,4})([\w+/=.~-]{8,4096})/gi;
const URL_CRED = /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,30}:\/\/[^\s:@/]{0,256}:)([^\s@]{1,512}(?:@[^\s@/?#"'`]{1,256}){0,8})@/gi;
const SECRET_NAME = /(secret|token(?!i[sz])|passw(?:or)?d|pwd|passphrase|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|service[_-]?role|database[_-]?url|db[_-]?url|connection[_-]?string|dsn|credential|salt|authorization|_auth$|(?:^|[_.-])(?:key$|(?:pass|passcode|pin|pin_?code|otp)(?:$|[_.-]|\d)))/i;
const NOT_A_VALUE_NAME = /(name|names|header|ttl|timeout|expir\w{0,16}|length|len|type|path|file|field|label|hint|count|prefix|placeholder|env|kind|id|endpoint|issuer|audience|scope)$/i;
const REFERENCE = /^(\$\{|\$\(|\$[A-Z_]|process\.env|import\.meta\.env|os\.environ|os\.getenv|getenv|env\(|ENV\[|\{\{|<|null$|none$|true$|false$|undefined$)/i;
const SETTINGS_FILE = /(^|\/)(\.env[^/]*|credentials|[^/]+\.(env|ini|cfg|conf|config|properties|toml|ya?ml|sh|bash|zsh|ps1|tfvars)|Makefile|Procfile|config|Dockerfile[\w.-]*|docker-compose[\w.-]*|compose[\w.-]*\.ya?ml|\.npmrc|\.pypirc|\.netrc|web\.config)$/i;
// An environment file is where a project keeps its secrets, under any name: `show` gives its names and hides its
// values. Only what cannot be a credential by its form stays readable: nothing, a reference to another variable,
// a switch, a number, or an address with no user, no query and no token-like segment. A comment often keeps an old
// value, so it is read like a setting, and only plain words that name no secret stay.
const ENV_FILE = /(^|\/)(\.env[^/]*|[^/]+\.env)$/i;
const PLAIN_ENV_VALUE = /^(?:true|false|yes|no|on|off|null|none|-?\d{1,15}(?:\.\d{1,15})?[a-z%]{0,3})$/i;
const PLAIN_ENV_REFERENCE = /^(?:\$\{\w+\}|\$[A-Z_][A-Z0-9_]*|<[^<>]*>)$/;
const PLAIN_ENV_COMMENT = /^(?!.*(?:pass|pwd|secret|token|credential|\bkey|\bpin\b))[a-z\s,.()'/-]*$/i;
const PLAIN_ENV_URL = /^[a-z][a-z0-9+.-]{0,30}:\/\/[^\s@?#"'`\\]{1,512}$/i;
const TOKEN_LIKE_SEGMENT = /(?=[A-Za-z0-9_-]{0,63}[A-Za-z])(?=[A-Za-z0-9_-]{0,63}\d)[A-Za-z0-9_-]{20,512}/;

// What a value still says beside its mask: nothing, an address without its password, or more that has to go too.
const besideMask = (value) => String(value).trim().replace(/^\[masked[^\]]*\]$/, '').replace(/^([a-z][a-z0-9+.-]*:\/\/)[^\s:@/]*:\[masked[^\]]*\]@/i, '$1');

function plainEnvValue(value) {
  const v = besideMask(value);
  return !v || PLAIN_ENV_REFERENCE.test(v) || PLAIN_ENV_VALUE.test(v) || (PLAIN_ENV_URL.test(v) && !TOKEN_LIKE_SEGMENT.test(v));
}

const SETTINGS_LINE = /^(\s*(?:-\s+|\/\/\S*:)?(?:export\s+|ENV\s+|ARG\s+)?["']?([A-Za-z_][\w.-]{0,127})["']?(?:\s*(?::=|\?=|[:=])\s*|\s+(?=\S)))(.*?)(\r?)$/;
const ASSIGN = /(["']?)(?<![\w$])([A-Za-z_]\w{0,63})\1(\s{0,8}(?:=>|[:=])\s{0,8})(["'`])([^"'`\n]{6,512})\4/g;

function maskProse(text) {
  let count = 0;
  let out = String(text);
  out = out.replace(PEM, (whole, kind, block = '') => {
    count += 1;
    return `-----BEGIN ${kind}PRIVATE KEY${block}----- ${/[\w+/=]{16}/.test(whole) ? MASK : MASK_MAYBE}${whole.replace(/[^\n]+/g, '')}`; // the lines keep their numbers
  });
  for (const shape of TOKEN_SHAPES) {
    out = out.replace(shape, (found) => {
      count += 1;
      return maybeToken(found) ? MASK_MAYBE : MASK;
    });
  }
  out = out.replace(AUTH_HEADER, (_, head, value) => {
    count += 1;
    return `${head}${PLACEHOLDER.test(value) ? MASK_MAYBE : MASK}`;
  });
  out = out.replace(URL_CRED, (whole, head, value) => {
    if (value === MASK) return whole;
    count += 1;
    return `${head}${PLACEHOLDER.test(value) ? MASK_MAYBE : MASK}@`;
  });
  return { text: out, count };
}

function looksSecretName(name) {
  return SECRET_NAME.test(name) && !NOT_A_VALUE_NAME.test(name.replace(/["']/g, ''));
}

function looksLikeValue(value, { settings = false } = {}) {
  const v = besideMask(value);
  if (!v || REFERENCE.test(v) || (v !== String(value).trim() && PLAIN_ENV_URL.test(v))) return false;
  if (/\s/.test(v) && !/[=;]/.test(v)) return false; // prose, such as "Reset your password"
  if (!settings && /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$/.test(v)) return false; // code, such as req.body.password
  return true;
}

function maskFile(text, file) {
  const first = maskProse(text);
  let count = first.count;
  const settings = SETTINGS_FILE.test(file);
  const envFile = ENV_FILE.test(file);
  const netrc = /(^|\/)\.netrc$/.test(file);
  // Called a secret outright only when it looks like one: `key: 'preferences'` in a settings page is none.
  const maskOf = (value, name) => ((envFile || SECRET_FORM.test(value)) && !/^key$/i.test(name) && !PLACEHOLDER.test(value) && !maybeToken(value) && !plainEnvValue(value) ? MASK : MASK_MAYBE);
  const maskAssign = (line) => line.replace(ASSIGN, (whole, q, name, sep, quote, value) => {
    if (!looksSecretName(name) || !looksLikeValue(value)) return whole;
    count += 1;
    return `${q}${name}${q}${sep}${quote}${maskOf(value, name)}${quote}`;
  });
  const lines = first.text.split('\n').map((whole) => {
    const [, comment, line] = envFile ? whole.match(/^(\s*#[#\s]*)?(.*)$/s) : ['', undefined, whole];
    if (netrc) {
      return line.replace(/\b(password|passwd)(\s+)(\S{1,512})/g, (whole, key, space, value) => {
        if (value === MASK) return whole;
        count += 1;
        return `${key}${space}${MASK}`;
      });
    }
    if (envFile && (!line.trim() || (comment && PLAIN_ENV_COMMENT.test(line)))) return whole;
    if (settings) {
      const m = line.match(SETTINGS_LINE);
      const named = m ? looksSecretName(m[2]) : false;
      if (envFile && !/[:=]/.test(m?.[1] ?? '')) { // no NAME=value: the rest of a longer value, or a remark
        count += 1;
        return `${comment ?? ''}${line.includes(MASK) ? MASK : MASK_MAYBE}`;
      }
      if (m && (envFile || named)) {
        const raw = m[3].trim();
        const bare = raw.replace(/^["']|["'],?$/g, '');
        // A name that says secret hides its value in any settings file; an environment file hides every value
        // that could be a credential, whatever its name.
        const hide = (named && looksLikeValue(bare, { settings: true })) || (envFile && !plainEnvValue(bare));
        if (hide) {
          count += 1;
          const quote = /^["']/.test(raw) ? raw[0] : '';
          return `${comment ?? ''}${m[1]}${quote}${named || bare.includes(MASK) ? maskOf(bare, m[2]) : MASK_MAYBE}${quote}${m[4]}`;
        }
        return whole;
      }
    }
    return maskAssign(line);
  });
  return { text: lines.join('\n'), count };
}

// "DATABASE_PASSWORD=hunter22-prod" in prose: a name that says secret, then a literal that looks like one.
function namedSecretIn(text) {
  for (const m of String(text).matchAll(/(?<![\w$])([A-Za-z_][\w.-]{0,63})\s{0,8}(?:=>|[:=])\s{0,8}["'`]?([^\s"'`,;()[\]{}<>]{6,200})/g)) {
    const value = m[2];
    if (!looksSecretName(m[1]) || !looksLikeValue(value)) continue;
    if (/\d/.test(value) || (/[A-Z]/.test(value) && /[a-z]/.test(value) && value.length >= 12)) return true;
  }
  return false;
}

// What the script prints comes from the repository: masked, and with terminal control characters replaced.
function clean(value) {
  const text = maskProse(String(value ?? '')).text;
  let out = '';
  for (const ch of text) {
    const code = ch.codePointAt(0);
    const control = (code < 0x20 && code !== 0x09 && code !== 0x0a) || (code >= 0x7f && code <= 0x9f) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069);
    out += control ? '?' : ch;
  }
  return out;
}

// A name or a route can hold a line break: each entry stays one line, so none can write a line of this script.
const oneLine = (value) => clean(value).replace(/[\n\u2028\u2029]+/g, '?');
const say = (lines) => console.log(Array.isArray(lines) ? lines.map(oneLine).join('\n') : clean(lines));

// ---------------------------------------------------------------------------------------------------------------
// Reading the repository

const LANGS = {
  '.ts': 'TypeScript', '.tsx': 'TypeScript', '.mts': 'TypeScript', '.cts': 'TypeScript',
  '.js': 'JavaScript', '.jsx': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript',
  '.py': 'Python', '.go': 'Go', '.rb': 'Ruby', '.java': 'Java', '.kt': 'Kotlin', '.php': 'PHP',
  '.rs': 'Rust', '.cs': 'C#', '.swift': 'Swift', '.sql': 'SQL', '.sol': 'Solidity', '.svelte': 'Svelte',
};
const JS_EXT = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);
const CODE_EXT = new Set([...JS_EXT, '.py', '.go', '.rb', '.sql', '.php']);
const SENSITIVE = /(^|\/)(\.env[^/]*|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|credentials(\.json)?|secrets?\.(json|ya?ml|toml|env)|[^/]+\.(pem|key|p12|pfx|jks|keystore|tfvars))$/i;
// Settings written as code hold keys as often as .env files do: config/ folders, settings.py, secrets.ts, constants.
const SETTINGS_CODE = /(^|\/)(?:(?:config|configs|settings)\/[^/]+|[^/]*(?:config|settings|secrets?|credentials|constants)[^/]*)\.(?:m?js|cjs|ts|py|rb|php|go|json|ya?ml|toml)$/i;
const TOOL_CONFIG = /(^|\/)(?:ts|js)config[^/]*$|(^|\/)(?:eslint|prettier|babel|jest|vitest|vite|webpack|rollup|postcss|tailwind|next|nuxt|svelte|astro|playwright|tsup|turbo|lint-staged|commitlint|stylelint|drizzle|knip)[.-][^/]*$/i;
const BUILD_DIR = /(^|\/)(node_modules|vendor|dist|build|out|\.next|coverage|__generated__|generated|venv|\.venv|site-packages|__pycache__)\//;
const TEST_DIR = /(^|\/)(tests?|__tests__|spec|e2e|fixtures?)\//;
const TEST_FILE = /\.(test|spec)\.[cm]?[jt]sx?$|_test\.go$|(^|\/)test_[^/]*\.py$|_spec\.rb$/;
const ROUTE_TREE = /(^|\/)(app|pages|routes)\//;
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const SERVER_IMPORT = /\b(?:from\s{1,4}|require\(\s{0,4})['"](?:express|fastify|hono|koa|@koa\/router|koa-router|restify|polka|h3|elysia|itty-router|next-connect|@hono\/[\w-]{1,40})['"]/;

function skillPrefix(root) {
  return isInside(root, SKILL_DIR) ? toPosix(path.relative(root, SKILL_DIR)) : null;
}

// Files the audit reads: listed by git, inside the repository through every folder, outside .lyber and this skill.
function repoNames(root) {
  const skill = skillPrefix(root);
  return [...listed(root)].filter((file) => !file.startsWith('.lyber/') && !(skill && (file === skill || file.startsWith(`${skill}/`))));
}

function isOwnFile(root, file) {
  try {
    const full = path.join(root, file);
    return fs.lstatSync(full).isFile() && isInside(root, fs.realpathSync(full));
  } catch {
    return false;
  }
}

const repoFiles = (root) => repoNames(root).filter((file) => isOwnFile(root, file));

// Source files `listed` leaves out: what git ignores, and code inside .lyber. Packages, build output and this skill aside.
const TOOL_DIR = /(^|\/)(target|obj|Pods|bower_components|\.(?:nuxt|output|svelte-kit|turbo|cache|parcel-cache|vercel|netlify|terraform|gradle|tox|nox|mypy_cache|pytest_cache|ruff_cache|yarn|pnpm-store|direnv|wrangler|expo|angular|docusaurus))\//;
function hiddenSource(root) {
  const ignored = (git(root, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard'], { allowFail: true }) ?? '').split('\0');
  const skill = skillPrefix(root);
  return [...ignored, ...listed(root)].filter((file) => {
    const own = file.startsWith('.lyber/');
    if (!LANGS[path.extname(file).toLowerCase()] || /\.d\.[cm]?ts$|\.min\.js$/.test(file) || (skill && file.startsWith(`${skill}/`))) return false;
    return own || (!listed(root).has(file) && !BUILD_DIR.test(file) && !TOOL_DIR.test(file));
  });
}

// Tests, fixtures and build output are not entry points, except inside a framework's route tree (app/api/test/route.ts).
function notAnEntryFile(file) {
  if (/(^|\/)node_modules\//.test(file) || file.endsWith('.min.js') || TEST_FILE.test(file)) return true;
  const skip = file.match(TEST_DIR) ?? file.match(BUILD_DIR);
  if (!skip) return false;
  const tree = file.match(ROUTE_TREE);
  return !(tree && tree.index < skip.index);
}

const JS_FRAMEWORKS = [['next', 'Next.js'], ['express', 'Express'], ['fastify', 'Fastify'], ['hono', 'Hono'], ['koa', 'Koa'], ['@nestjs/core', 'NestJS'], ['@remix-run/node', 'Remix'], ['@sveltejs/kit', 'SvelteKit'], ['nuxt', 'Nuxt'], ['@supabase/supabase-js', 'Supabase client']];
const JS_RUNNERS = [['vitest', 'vitest'], ['jest', 'jest'], ['mocha', 'mocha'], ['ava', 'ava'], ['@playwright/test', 'Playwright']];
const PY_MANIFEST = /(^|\/)(pyproject\.toml|requirements[\w.-]*\.txt|setup\.cfg|Pipfile)$/;

// Every manifest counts, so a monorepo's packages each name their own runner ("vitest in packages/api").
function detectStack(root, files) {
  const languages = new Map();
  for (const file of files) {
    const lang = LANGS[path.extname(file).toLowerCase()];
    if (lang) languages.set(lang, (languages.get(lang) ?? 0) + 1);
  }
  const frameworks = new Set();
  const runners = new Set();
  const inDir = (file) => {
    const dir = path.posix.dirname(file);
    return dir === '.' ? '' : ` in ${dir}`;
  };
  const manifests = files.filter((file) => !BUILD_DIR.test(file) && !TEST_DIR.test(file));
  for (const file of manifests.filter((name) => path.posix.basename(name) === 'package.json')) {
    const pkg = readJson(path.join(root, file));
    if (!pkg || typeof pkg !== 'object') continue;
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    for (const [dep, label] of JS_FRAMEWORKS) if (deps[dep]) frameworks.add(label);
    for (const [dep, label] of JS_RUNNERS) if (deps[dep]) runners.add(`${label}${inDir(file)}`);
    if (/\bnode\s[^\n&|;]{0,200}?(?<=\s)--test\b/.test(Object.values(pkg.scripts ?? {}).join('\n'))) runners.add(`node --test${inDir(file)}`);
  }
  for (const file of manifests.filter((name) => PY_MANIFEST.test(name))) {
    const text = (readText(path.join(root, file)) ?? '').toLowerCase();
    for (const [needle, label] of [['django', 'Django'], ['flask', 'Flask'], ['fastapi', 'FastAPI'], ['starlette', 'Starlette']]) {
      if (text.includes(needle)) frameworks.add(label);
    }
    if (text.includes('pytest')) runners.add(`pytest${inDir(file)}`);
  }
  if (![...runners].some((r) => r.startsWith('pytest')) && files.some((file) => /(^|\/)(test_[^/]*|[^/]*_test)\.py$/.test(file))) runners.add('pytest');
  for (const file of manifests.filter((name) => path.posix.basename(name) === 'go.mod')) {
    const text = readText(path.join(root, file)) ?? '';
    for (const [needle, label] of [['gin-gonic/gin', 'Gin'], ['labstack/echo', 'Echo'], ['go-chi/chi', 'chi'], ['gofiber/fiber', 'Fiber']]) {
      if (text.includes(needle)) frameworks.add(label);
    }
    const dir = path.posix.dirname(file);
    if (files.some((name) => name.endsWith('_test.go') && (dir === '.' || name.startsWith(`${dir}/`)))) runners.add(`go test${inDir(file)}`);
  }
  for (const file of manifests.filter((name) => path.posix.basename(name) === 'Gemfile')) {
    const text = readText(path.join(root, file)) ?? '';
    if (/\brails\b/.test(text)) frameworks.add('Rails');
    if (/\brspec\b/.test(text)) runners.add(`RSpec${inDir(file)}`);
  }
  if (files.some((file) => /(^|\/)supabase\/(migrations|functions)\//.test(file))) frameworks.add('Supabase');
  return {
    languages: [...languages.entries()].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })),
    frameworks: [...frameworks],
    runners: [...runners],
  };
}

// The URL of a route file in a folder-based router: route groups and parallel-route slots are not part of it.
function treeUrl(dir) {
  const parts = (dir ?? '').split('/').filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith('@'));
  return `/${parts.join('/')}`;
}

function exportedMethods(text) {
  const methods = new Set();
  for (const m of text.matchAll(/export\s{1,8}(?:async\s{1,8})?(?:function|const|let|var)\s{1,8}(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g)) methods.add(m[1]);
  for (const m of text.matchAll(/export\s{0,8}\{([^}]{0,800})\}/g)) {
    for (const part of m[1].split(',')) {
      const names = part.trim().split(/\s{1,8}as\s{1,8}/);
      const name = (names[1] ?? names[0] ?? '').trim();
      if (HTTP_METHODS.has(name)) methods.add(name);
    }
  }
  for (const m of text.matchAll(/export\s{1,8}const\s{0,8}\{([^}]{0,400})\}\s{0,8}=/g)) {
    for (const name of m[1].split(',').map((s) => s.trim().split(/\s{0,8}:\s{0,8}/).at(-1))) if (HTTP_METHODS.has(name)) methods.add(name);
  }
  return [...methods];
}

function findCandidates(root, files) {
  const found = new Map();
  const functions = new Map();
  const add = (kind, label, file, line) => {
    const safe = maskProse(label).text;
    const key = `${safe}@${file}:${line}`;
    if (!found.has(key)) found.set(key, { kind, label: safe, where: `${file}:${line}` });
  };
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (!CODE_EXT.has(ext) || notAnEntryFile(file)) continue;
    const text = readText(path.join(root, file), 1_000_000);
    if (text === null) continue;
    const lineOf = lineFinder(text);

    if (JS_EXT.has(ext)) {
      const appRoute = file.match(/(?:^|\/)app\/(?:(.*)\/)?route\.[cm]?[jt]sx?$/);
      if (appRoute) for (const method of exportedMethods(text)) add('route', `${method} ${treeUrl(appRoute[1])}`, file, 1);
      const svelte = file.match(/(?:^|\/)src\/routes\/(?:(.*)\/)?\+server\.[cm]?[jt]s$/);
      if (svelte) for (const method of exportedMethods(text)) add('route', `${method} ${treeUrl(svelte[1])}`, file, 1);
      const pagesApi = file.match(/(?:^|\/)pages\/api\/(.*)\.[cm]?[jt]sx?$/);
      if (pagesApi) add('route', `ANY ${`/api/${pagesApi[1]}`.replace(/\/index$/, '')}`, file, 1);
      const remix = file.match(/(?:^|\/)app\/routes\/([^/]+?)(?:\/route)?\.[cm]?[jt]sx?$/);
      if (remix) {
        const url = `/${remix[1].replace(/(^|\.)_index$/, '').split('.').filter((s) => s && !s.startsWith('_')).map((s) => (s.startsWith('$') ? `:${s.slice(1)}` : s)).join('/')}`;
        if (/export\s{1,8}(?:async\s{1,8})?(?:function|const)\s{1,8}loader\b/.test(text)) add('route', `GET ${url}`, file, 1);
        if (/export\s{1,8}(?:async\s{1,8})?(?:function|const)\s{1,8}action\b/.test(text)) add('route', `POST ${url}`, file, 1);
      }
      if (/(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$/.test(file)) add('proxy', 'runs before the routes it matches', file, 1);
      if (/^[ \t]*['"]use server['"]/m.test(text)) {
        for (const m of text.matchAll(/export\s{1,8}(?:async\s{1,8}function\s{1,8}(\w{1,80})|const\s{1,8}(\w{1,80})\s{0,8}=\s{0,8}async\b)/g)) add('server action', m[1] ?? m[2], file, lineOf(m.index));
      }
      for (const m of text.matchAll(/async\s{1,8}function\s{1,8}(\w{1,80})\s{0,8}\([^)]{0,300}\)\s{0,8}\{\s{0,200}['"]use server['"]/g)) add('server action', m[1], file, lineOf(m.index));
      const server = SERVER_IMPORT.test(text) || /\b(?:express|[Rr]outer|createRouter|Hono|Koa|fastify|polka|restify)\s{0,4}\(/.test(text);
      if (server) {
        // A router mounted under a prefix: its own routes are listed with their local paths, so name the prefix.
        for (const m of text.matchAll(/\.(?:use|mount|route|register)\(\s{0,8}(['"`])(\/[^'"`\n]{0,200})\1\s{0,8},\s{0,8}([A-Za-z_$][\w$.]{0,60})\s{0,8}[,)]/g)) {
          add('router mount', `${m[2]} (${m[3]})`, file, lineOf(m.index));
        }
      }
      const router = server
        ? /\.(get|post|put|patch|delete|options|head|all)\s{0,8}\(\s{0,8}(['"`])(\/[^'"`\n]{0,300})\2/g
        : /\b(?:app|router|server|api|route|routes|fastify|hono|r)\.(get|post|put|patch|delete|options|head|all)\s{0,8}\(\s{0,8}(['"`])(\/[^'"`\n]{0,300})\2/g;
      for (const m of text.matchAll(router)) add('route', `${m[1].toUpperCase()} ${m[3]}`, file, lineOf(m.index));
      if (server) {
        for (const m of text.matchAll(/\.route\(\s{0,8}\{([^}]{0,600})\}/g)) {
          const method = m[1].match(/method\s{0,4}:\s{0,4}\[?\s{0,4}['"](\w{1,10})['"]/)?.[1];
          const url = m[1].match(/(?:url|path)\s{0,4}:\s{0,4}['"](\/[^'"]{0,300})['"]/)?.[1];
          if (url) add('route', `${(method ?? 'ANY').toUpperCase()} ${url}`, file, lineOf(m.index));
        }
      }
      if (/@Controller\(/.test(text)) {
        const controllers = [...text.matchAll(/@Controller\(\s{0,8}(?:['"]([^'"]{0,200})['"])?/g)];
        for (const m of text.matchAll(/@(Get|Post|Put|Patch|Delete|All|Options|Head)\(\s{0,8}(?:['"]([^'"]{0,200})['"])?\s{0,8}\)/g)) {
          const base = controllers.filter((c) => c.index < m.index).at(-1)?.[1] ?? '';
          const url = `/${[base, m[2] ?? ''].filter(Boolean).join('/')}`.replace(/\/+/g, '/');
          add('route', `${m[1] === 'All' ? 'ANY' : m[1].toUpperCase()} ${url}`, file, lineOf(m.index));
        }
      }
    }
    if (ext === '.py') {
      for (const m of text.matchAll(/@\w{1,60}(?:\.\w{1,60}){0,4}\.(get|post|put|patch|delete|route|api_route|websocket)\(\s{0,8}r?['"](\/[^'"]{0,300}|)['"]/g)) {
        add('route', `${['route', 'api_route'].includes(m[1]) ? 'ANY' : m[1].toUpperCase()} ${m[2] || '/'}`, file, lineOf(m.index));
      }
      for (const m of text.matchAll(/\.add_url_rule\(\s{0,8}r?['"](\/[^'"]{0,300})['"]/g)) add('route', `ANY ${m[1]}`, file, lineOf(m.index));
      if (/(^|\/)urls\.py$/.test(file)) {
        for (const m of text.matchAll(/\b(?:re_path|path|url)\(\s{0,8}r?['"]([^'"]{0,300})['"]/g)) add('route', `ANY /${m[1].replace(/^\^?\/?/, '')}`, file, lineOf(m.index));
        for (const m of text.matchAll(/\brouter\.register\(\s{0,8}r?['"]([^'"]{0,300})['"]/g)) add('route', `ANY /${m[1]}/`, file, lineOf(m.index));
      }
    }
    if (ext === '.go') {
      for (const m of text.matchAll(/\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Handle|HandleFunc)\(\s{0,8}"((?:[A-Z]{3,7} )?\/[^"]{0,300})"/g)) {
        const handle = m[1].startsWith('Handle');
        add('route', handle ? (/^[A-Z]{3,7} /.test(m[2]) ? m[2] : `ANY ${m[2]}`) : `${m[1].toUpperCase()} ${m[2]}`, file, lineOf(m.index));
      }
      // Handlers that dispatch by hand: r.URL.Path == "/x", strings.HasPrefix(r.URL.Path, "/x/"), case "/x", "/y":
      if (/URL\.Path/.test(text)) {
        const lines = text.split('\n');
        const methodOn = (line) => {
          const m = (lines[line - 1] ?? '').match(/http\.Method(Get|Post|Put|Patch|Delete|Head|Options)\b|"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"/);
          return m ? (m[1] ?? m[2]).toUpperCase() : 'ANY';
        };
        for (const m of text.matchAll(/URL\.Path\s{0,8}==\s{0,8}"(\/[^"]{0,300})"/g)) add('route', `${methodOn(lineOf(m.index))} ${m[1]}`, file, lineOf(m.index));
        for (const m of text.matchAll(/HasPrefix\(\s{0,8}\w{1,40}(?:\.\w{1,40}){0,4}\.URL\.Path\s{0,8},\s{0,8}"(\/[^"]{0,300})"\s{0,8}\)/g)) {
          add('route', `${methodOn(lineOf(m.index))} ${m[1]}*`, file, lineOf(m.index));
        }
        for (const m of text.matchAll(/^[ \t]*case[ \t]+("\/[^"\n]{0,300}"(?:[ \t]*,[ \t]*"\/[^"\n]{0,300}"){0,40})[ \t]*:/gm)) {
          for (const quoted of m[1].matchAll(/"(\/[^"]{0,300})"/g)) add('route', `ANY ${quoted[1]}`, file, lineOf(m.index));
        }
      }
    }
    if (ext === '.rb' && /(^|\/)config\/routes(\.rb|\/[^/]+\.rb)$/.test(file)) {
      text.split('\n').forEach((line, i) => {
        const mount = line.match(/^\s{0,40}mount\s{1,8}[\w:]{1,120}\s{0,8}(?:=>|,\s{0,8}at:)\s{0,8}['"]([^'"]{1,200})['"]/);
        if (mount) add('route', `ANY ${mount[1]}`, file, i + 1);
        else if (/^\s{0,40}root\b/.test(line)) add('route', 'GET /', file, i + 1);
        else {
          const m = line.match(/^\s{0,40}(get|post|put|patch|delete|resources?|match)\s{1,8}['":]?([\w/:.-]{1,200})/);
          if (m) add('route', `${m[1].toUpperCase()} ${m[2]}`, file, i + 1);
        }
      });
    }
    if (ext === '.php') {
      for (const m of text.matchAll(/Route::(get|post|put|patch|delete|any|options|match)\(\s{0,8}['"]([^'"]{0,300})['"]/g)) add('route', `${m[1] === 'any' || m[1] === 'match' ? 'ANY' : m[1].toUpperCase()} /${m[2].replace(/^\//, '')}`, file, lineOf(m.index));
    }
    if (ext === '.sql') {
      for (const m of text.matchAll(/create\s{1,8}(?:or\s{1,8}replace\s{1,8})?function\s{1,8}([\w."]{1,200})/gi)) {
        // The statement runs to the first semicolon after its dollar-quoted body, which may itself contain "create".
        const rest = text.slice(m.index, m.index + 200_000);
        const tag = rest.match(/\$([A-Za-z_]{0,30})\$/);
        let end = rest.length;
        if (tag) {
          const close = rest.indexOf(tag[0], tag.index + tag[0].length);
          const semi = close >= 0 ? rest.indexOf(';', close + tag[0].length) : -1;
          if (semi >= 0) end = semi;
        } else if (rest.indexOf(';') >= 0) end = rest.indexOf(';');
        const name = m[1].replace(/"/g, '');
        const previous = functions.get(name);
        functions.set(name, {
          kind: 'database function',
          label: maskProse(`${name}${/security\s{1,8}definer/i.test(rest.slice(0, end)) ? ' (security definer)' : ''}`).text,
          where: `${file}:${lineOf(m.index)}`,
          definitions: (previous?.definitions ?? 0) + 1,
        });
      }
      for (const m of text.matchAll(/create\s{1,8}policy\s{1,8}("[^"\n]{1,120}"|\w{1,120})\s{1,8}on\s{1,8}([\w."]{1,200})/gi)) {
        add('row policy', `${m[1].replace(/"/g, '')} on ${m[2].replace(/"/g, '')}`, file, lineOf(m.index));
      }
    }
    const edge = file.match(/(?:^|\/)supabase\/functions\/([^/_][^/]*)\/index\.[cm]?[jt]s$/);
    if (edge) add('edge function', edge[1], file, 1);
  }
  return [...found.values(), ...functions.values()];
}

function defaultBase(root) {
  const head = git(root, ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD'], { allowFail: true })?.trim();
  for (const base of [head, 'origin/main', 'origin/master', 'main', 'master'].filter(Boolean)) {
    const mergeBase = git(root, ['merge-base', 'HEAD', base], { allowFail: true })?.trim();
    if (mergeBase) return { base, mergeBase };
  }
  return null;
}

// The commit the last report recorded in .lyber/audit/state.json, when it is in this branch's history.
// Without one, the last commit that changed the map: the audit was committed there.
function lastAudit(root) {
  const state = readJson(paths(root).state);
  const recorded = typeof state?.commit === 'string' && /^[0-9a-f]{40}$/.test(state.commit) ? state.commit : null;
  if (recorded && git(root, ['merge-base', '--is-ancestor', recorded, 'HEAD'], { allowFail: true }) !== null) {
    return { base: `the last audit (${recorded.slice(0, 7)})`, mergeBase: recorded };
  }
  const touched = git(root, ['rev-list', '-1', 'HEAD', '--', '.lyber/audit/map.md'], { allowFail: true })?.trim();
  if (touched && /^[0-9a-f]{40}$/.test(touched)) return { base: `the commit that last changed the map (${touched.slice(0, 7)})`, mergeBase: touched };
  return null;
}

// Whether a file is no longer the one git stored under this id. Line ends may differ, and Git LFS stores a pointer.
function differs(root, file, id) {
  try {
    const data = fs.readFileSync(path.join(root, file));
    const stored = (d) => createHash(id.length === 40 ? 'sha1' : 'sha256').update(`blob ${d.length}\0`).update(d).digest('hex') === id;
    return !stored(data)
      && !stored(Buffer.from(`version https://git-lfs.github.com/spec/v1\noid sha256:${hash(data, 64)}\nsize ${data.length}\n`))
      && !stored(Buffer.from(data.toString('latin1').replaceAll('\r\n', '\n'), 'latin1'));
  } catch {
    return true;
  }
}

function changedFiles(root, files) {
  const base = lastAudit(root) ?? defaultBase(root);
  if (!base) return null;
  const tree = (git(root, ['ls-tree', '-r', '-z', base.mergeBase], { allowFail: true }) ?? '').split('\0');
  const before = new Map(tree.map((entry) => entry.match(/^100\d+ blob (\w+)\t(.*)$/s)).filter(Boolean).map((m) => [m[2], m[1]]));
  const changed = (file) => !before.has(file) || differs(root, file, before.get(file));
  const gone = new Set((git(root, ['ls-files', '-z', '--deleted'], { allowFail: true }) ?? '').split('\0')); // without what a sparse checkout leaves out
  const policy = '.lyber/policy.json';
  return {
    base: base.base,
    files: files.filter(changed),
    removed: [...before.keys()].filter((file) => gone.has(file) || !listed(root).has(file)),
    policyChanged: (before.has(policy) || fs.existsSync(path.join(root, policy))) && changed(policy),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The map: .lyber/audit/map.md, one table row per entry point, Status last

function splitRow(line) {
  const trimmed = line.trim();
  const cells = [];
  let cell = '';
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === '\\' && (trimmed[i + 1] === '|' || trimmed[i + 1] === '\\')) {
      cell += trimmed[i + 1];
      i += 1;
    } else if (ch === '|') {
      cells.push(cell);
      cell = '';
    } else cell += ch;
  }
  cells.push(cell);
  if (trimmed.startsWith('|')) cells.shift();
  if (trimmed.endsWith('|') && cells.length && cells.at(-1).trim() === '') cells.pop();
  return cells.map((value) => value.trim());
}

const SEPARATOR = /^\|?[ \t]{0,8}:?-+:?[ \t]{0,8}(\|[ \t]{0,8}:?-+:?[ \t]{0,8})*\|?$/;
const FILE_LINE = /(?<![\w@./-])[\w@./-]{1,512}\.[A-Za-z0-9]{1,16}:\d{1,7}/;
const FILE_LINE_ALL = new RegExp(FILE_LINE.source, 'g');
const stripEmphasis = (text) => text.replace(/^[*_`\s]+|[*_`\s]+$/g, '');

function statusKind(status) {
  const s = status.toLowerCase();
  if (s.startsWith('sound')) return 'sound';
  if (s.startsWith('reproduced')) return 'reproduced';
  if (s.startsWith('lead')) return 'lead';
  if (s.startsWith('not reviewed')) return 'notReviewed';
  return s ? 'invalid' : 'empty';
}

function citeExists(root, cite) {
  const at = cite.lastIndexOf(':');
  const file = repoFile(root, cite.slice(0, at));
  const text = file ? readText(file.real) : null;
  const line = Number(cite.slice(at + 1));
  return text !== null && line >= 1 && line <= lineCount(text);
}

function readMap(root) {
  const file = paths(root).map;
  const result = { exists: false, rows: [], problems: [], scope: null, counts: { sound: 0, reproduced: 0, lead: 0, notReviewed: 0 } };
  if (!fs.existsSync(file)) {
    result.problems.push('There is no map yet: write .lyber/audit/map.md, one table row per entry point with Status last (audit.md, step 1).');
    return result;
  }
  result.exists = true;
  const text = readText(file) ?? '';
  if (maskProse(text).count > 0 || namedSecretIn(text)) result.problems.push('map.md holds what looks like a secret. Name its kind and its place, never its value.');
  const lines = text.split(/\r?\n/);
  const scopeLine = lines.find((line) => /^\s{0,8}Scope:\s{0,8}\S/.test(line));
  if (scopeLine) result.scope = scopeLine.replace(/^\s{0,8}Scope:\s{0,8}/, '').replace(/[`*_]/g, '').trim().slice(0, 120);
  let inFence = false;
  let table = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (/^(```|~~~)/.test(line)) {
      inFence = !inFence;
      table = null;
      continue;
    }
    if (inFence) continue;
    if (!line.includes('|')) {
      table = null;
      continue;
    }
    if (!table) {
      const next = (lines[i + 1] ?? '').trim();
      if (next.includes('|') && SEPARATOR.test(next)) {
        const header = splitRow(line);
        table = { statusAt: header.findIndex((cell) => /^status$/i.test(stripEmphasis(cell))), width: header.length };
        i += 1;
      }
      continue;
    }
    if (table.statusAt < 0) continue;
    const cells = splitRow(line);
    const entry = stripEmphasis(cells[0] ?? '').replace(/`/g, '');
    const where = `map.md line ${i + 1} (${entry.slice(0, 60) || 'no entry point'})`;
    if (cells.length > table.width) {
      result.problems.push(`${where}: this row has ${cells.length} cells and the header ${table.width}. Write a pipe inside a cell as \\|.`);
      continue;
    }
    const status = stripEmphasis(cells[table.statusAt] ?? '');
    const kind = statusKind(status);
    result.rows.push({ line: i + 1, entry, status, kind, reason: status.replace(/^[a-z ]{1,40}?(?:\([^)]{0,40}\))?\s{0,4}[:—-]\s{0,4}/i, '') });
    if (kind === 'empty') result.problems.push(`${where}: no status yet. Give it sound, reproduced, lead or not reviewed.`);
    else if (kind === 'invalid') result.problems.push(`${where}: "${status.slice(0, 40)}" is not a status. Use sound, reproduced, lead or not reviewed.`);
    else {
      result.counts[kind] += 1;
      if (kind === 'sound' && !/nothing to protect/i.test(status)) {
        const cites = [...cells.join(' | ').matchAll(FILE_LINE_ALL)].map((m) => m[0]);
        if (!cites.length) result.problems.push(`${where}: a sound row names the check that protects it, as path:line, or says "sound: nothing to protect, <why>".`);
        else if (!cites.some((cite) => citeExists(root, cite))) result.problems.push(`${where}: it cites ${cites[0]}, which is not a file and line of this repository. Cite paths from the repository root.`);
      }
      if (kind === 'notReviewed' && status.replace(/^not reviewed\W{0,8}/i, '').trim().length < 3) {
        result.problems.push(`${where}: say why it was not reviewed, for example "not reviewed: generated at build time".`);
      }
    }
  }
  if (result.rows.length === 0) result.problems.push('map.md has no table with a Status column: one row per entry point, Status last (audit.md, step 1).');
  return result;
}

function mapCounts(map) {
  const statused = map.counts.sound + map.counts.reproduced + map.counts.lead;
  return { rows: map.rows.length, statused, notReviewed: map.counts.notReviewed, open: map.rows.length - statused - map.counts.notReviewed };
}

// ---------------------------------------------------------------------------------------------------------------
// The findings: .lyber/audit/findings.json

const STATUSES = new Set(['reproduced', 'supported_static', 'unresolved']);
const WHERE = /^([^\s:][^:]{0,500}):(\d{1,7})$/;

function splitProof(proofTest) {
  const parts = String(proofTest).split(/(?<!\s)\s+>\s+|::/);
  return { file: parts[0].trim(), names: parts.slice(1).map((name) => name.trim()).filter(Boolean) };
}

const BANDS = [[9, 'critical'], [7, 'high'], [4, 'medium']];
function band(score) {
  return BANDS.find(([floor]) => score >= floor)?.[1] ?? 'low';
}

function stringsOf(value) {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(stringsOf);
  if (value && typeof value === 'object') return [...Object.keys(value), ...Object.values(value).flatMap(stringsOf)];
  return [];
}

function readFindings(root) {
  const file = paths(root).findings;
  const result = { exists: false, findings: [], problems: [], warnings: [] };
  if (!fs.existsSync(file)) {
    result.problems.push('There is no .lyber/audit/findings.json yet. Write it even when nothing was proven: { "findings": [] } (audit.md, step 4).');
    return result;
  }
  result.exists = true;
  let data;
  try {
    data = JSON.parse(readText(file) ?? '');
  } catch (error) {
    result.problems.push(`findings.json is not valid JSON (${String(error.message).replace(/[,:]?\s{0,4}(?:\.\.\.)?["'].*$/s, '')}).`);
    return result;
  }
  if (!data || !Array.isArray(data.findings)) {
    result.problems.push('findings.json holds an object with a "findings" list: { "findings": [ ... ] }.');
    return result;
  }
  const seen = new Set();
  data.findings.forEach((raw, index) => {
    const problems = [];
    const f = raw && typeof raw === 'object' && !Array.isArray(raw) ? { ...raw } : {};
    const label = `finding ${index + 1}${typeof f.title === 'string' ? ` ("${maskProse(f.title).text.slice(0, 50)}")` : ''}`;
    const need = (field, min) => {
      if (typeof f[field] !== 'string' || f[field].trim().length < min) problems.push(`${label}: "${field}" needs at least ${min} characters.`);
    };
    f.kind = f.kind ?? 'flaw';
    if (!['flaw', 'secret'].includes(f.kind)) problems.push(`${label}: "kind" is "flaw" or "secret".`);
    if (f.kind === 'secret') {
      f.status = f.status ?? 'reproduced';
      f.cwe = f.cwe ?? 798;
    }
    if (!STATUSES.has(f.status)) problems.push(`${label}: "status" is reproduced (a test fails today), supported_static or unresolved (a lead).`);
    if (typeof f.title !== 'string' || f.title.trim().length < 15 || f.title.length > 120) {
      problems.push(`${label}: "title" is one sentence of 15 to 120 characters: what someone can do, to whom.`);
    } else if (FILE_LINE.test(f.title)) problems.push(`${label}: keep path:line out of the title; it goes in "where".`);
    const where = typeof f.where === 'string' ? f.where.match(WHERE) : null;
    if (!where) problems.push(`${label}: "where" is path:line, the path from the repository root.`);
    else {
      const target = repoFile(root, where[1]);
      const text = target ? readText(target.real) : null;
      if (text === null) problems.push(`${label}: "where" names ${where[1]}, which git does not list as a file of this repository (check the case and the path from the root).`);
      else if (Number(where[2]) < 1 || Number(where[2]) > lineCount(text)) problems.push(`${label}: ${target.rel} has no line ${where[2]}.`);
      else f.where = `${target.rel}:${Number(where[2])}`;
    }
    if (!Number.isInteger(f.cwe) || f.cwe <= 0) problems.push(`${label}: "cwe" is the CWE number that fits, for example 639.`);
    const lead = f.status === 'supported_static' || f.status === 'unresolved';
    if (f.kind === 'secret') {
      need('secretKind', 3);
      if (f.status !== 'reproduced') problems.push(`${label}: a committed secret is reproduced by the file itself: leave "status" out.`);
    } else if (f.status === 'reproduced') {
      if (typeof f.proofTest !== 'string' || !f.proofTest.trim()) problems.push(`${label}: a reproduced finding names its proof test: "proofTest": "path/to/test_file > test name".`);
      else {
        const proof = splitProof(f.proofTest);
        const target = repoFile(root, proof.file);
        const text = target ? readText(target.real) : null;
        if (!proof.names.length) problems.push(`${label}: "proofTest" names the file and the test: "path/to/test_file > test name".`);
        if (text === null) problems.push(`${label}: the proof test file ${proof.file} is not a file git lists in this repository.`);
        else {
          if (proof.names.length && !proof.names.every((name) => text.includes(name))) result.warnings.push(`${label}: the test name in "proofTest" does not appear in ${target.rel}; check its spelling.`);
          if (!/LYBER_RAW|--runxfail|supabase test db/.test(text)) result.warnings.push(`${label}: ${target.rel} has no bare command at its top (LYBER_RAW=1, or --runxfail for pytest). proofs.md asks for both commands.`);
          f.proofTest = `${target.rel}${proof.names.length ? ` > ${proof.names.join(' > ')}` : ''}`;
        }
      }
      if (f.score !== undefined) problems.push(`${label}: remove "score". The script reads it from "who" and "gets" (audit.md, the score).`);
      if (!WHO.includes(f.who)) problems.push(`${label}: "who" is ${WHO.join(', ')}: the column of the score matrix in audit.md.`);
      if (!GETS.includes(f.gets)) problems.push(`${label}: "gets" is ${GETS.join(', ')}: the row of the score matrix in audit.md.`);
      if (WHO.includes(f.who) && GETS.includes(f.gets)) f.score = SCORES[f.gets][f.who];
      need('guarantee', 10);
      need('impact', 20);
      need('fix', 15);
      const attack = Array.isArray(f.attack) ? f.attack.filter((step) => typeof step === 'string' && step.trim()) : null;
      if (!(attack && attack.length >= 2) && !(typeof f.attack === 'string' && f.attack.trim().length >= 40)) {
        problems.push(`${label}: "attack" lists the steps the proof takes, at least two.`);
      }
    } else if (lead) {
      need('message', 20);
      need('missing', 10);
      need('settle', 10);
      if (f.score !== undefined) problems.push(`${label}: a lead has no score. It never blocks a deploy until a test proves it.`);
      if (f.proofTest !== undefined) problems.push(`${label}: a lead with a proof test that fails is reproduced; without one, leave "proofTest" out.`);
    }
    if (f.challenge !== undefined) problems.push(`${label}: leave "challenge" out. This version has no second reviewer.`);
    for (const value of stringsOf(raw)) {
      if (maskProse(value).count > 0 || namedSecretIn(value)) {
        problems.push(`${label}: a field holds what looks like a secret. Name its kind and its place, never its value.`);
        break;
      }
    }
    // Identity comes from the canonical path, so "./server.mjs" and "server.mjs" are the same finding.
    const file = typeof f.where === 'string' && WHERE.test(f.where) ? f.where.slice(0, f.where.lastIndexOf(':')) : '';
    const key = [f.kind, f.cwe, file, f.proofTest ?? f.entryPoint ?? f.title].join('|');
    if (seen.has(key)) problems.push(`${label}: the same finding appears twice (same CWE, file and proof).`);
    seen.add(key);
    f.lead = lead;
    f.id = hash([f.kind, f.cwe, file, f.proofTest ?? f.entryPoint ?? f.title ?? ''].join('\n'));
    result.problems.push(...problems);
    result.findings.push(f);
  });
  const leads = result.findings.filter((f) => f.lead).length;
  if (leads > MAX_LEADS) result.problems.push(`${leads} leads: keep the ${MAX_LEADS} strongest in findings.json and the rest as lead rows in the map.`);
  return result;
}

function crossCheck(map, findings) {
  const problems = [];
  if (!map.exists || !findings.exists) return problems;
  const proven = findings.findings.filter((f) => f.status === 'reproduced').length;
  if (proven > 0 && map.counts.reproduced === 0) problems.push(`findings.json holds ${plural(proven, 'proven finding')} but no map row says reproduced: mark the rows they break.`);
  if (proven === 0 && map.counts.reproduced > 0) problems.push(`${plural(map.counts.reproduced, 'map row says', 'map rows say')} reproduced but findings.json proves nothing: add the findings with their proof tests, or correct the rows.`);
  return problems;
}

// Candidates from start that the map never mentions: by method and path, function name, or edge function name.
function candidateNotes(root, map) {
  if (!map.exists) return [];
  const candidates = readJson(paths(root).candidates);
  if (!Array.isArray(candidates) || candidates.length === 0) return [];
  const norm = (text) => String(text).toLowerCase().replace(/[`*]/g, '').replace(/:\w{1,60}|\{[^}\n]{0,60}\}|\[[^\]\n]{0,60}\]|<[^>\n]{0,60}>/g, ':p').replace(/[ \t]+/g, ' ');
  const mapText = norm(readText(paths(root).map) ?? '');
  const missing = candidates.filter((c) => {
    if (typeof c?.label !== 'string' || typeof c?.where !== 'string' || c.kind === 'proxy' || c.kind === 'router mount') return false;
    const name = c.label.replace(/ \(security definer\)$/, '');
    const key = c.kind === 'route' ? name.replace(/^ANY /, '') : c.kind === 'row policy' ? name.split(' on ')[0] : name.split('.').at(-1);
    return key.length > 1 && !mapText.includes(norm(key));
  });
  if (!missing.length) return [];
  const examples = missing.slice(0, 5).map((c) => `${c.label} (${c.where})`).join(', ');
  return [`${plural(missing.length, 'candidate')} from start ${missing.length === 1 ? 'is' : 'are'} not in the map, such as ${examples}. Give each a row, or a line under the table saying why it is not an entry point.`];
}

// ---------------------------------------------------------------------------------------------------------------
// The policy and the verdict

function readPolicy(root) {
  const file = paths(root).policy;
  if (!fs.existsSync(file)) return { policy: { ...DEFAULT_POLICY }, source: 'default', problems: [] };
  const text = readText(file);
  let data;
  try {
    data = JSON.parse(text ?? '');
  } catch {
    return { policy: { ...DEFAULT_POLICY }, source: '.lyber/policy.json', problems: ['.lyber/policy.json is not valid JSON.'] };
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { policy: { ...DEFAULT_POLICY }, source: '.lyber/policy.json', problems: ['.lyber/policy.json holds one object, such as { "blockAt": 7 }.'] };
  }
  const problems = [];
  const policy = { ...DEFAULT_POLICY, ...data };
  if (typeof policy.blockAt !== 'number' || policy.blockAt <= 0 || policy.blockAt > 10) problems.push('.lyber/policy.json: "blockAt" is a score above 0 and at most 10.');
  if (typeof policy.blockSecrets !== 'boolean') problems.push('.lyber/policy.json: "blockSecrets" is true or false.');
  if (typeof policy.minCoverage !== 'number' || policy.minCoverage < 0 || policy.minCoverage > 1) problems.push('.lyber/policy.json: "minCoverage" is the share of rows that must be reviewed, from 0 to 1 (1 means every row).');
  if (!['block', 'any'].includes(policy.failOn)) problems.push('.lyber/policy.json: "failOn" is "block" or "any".');
  for (const key of Object.keys(data)) if (!(key in DEFAULT_POLICY)) problems.push(`.lyber/policy.json: "${key}" is not a setting. The settings are ${Object.keys(DEFAULT_POLICY).join(', ')}.`);
  return { policy, source: '.lyber/policy.json', problems };
}

function computeVerdict(map, findings, policy) {
  const flaws = findings.findings.filter((f) => f.kind === 'flaw' && f.status === 'reproduced');
  const secrets = findings.findings.filter((f) => f.kind === 'secret');
  const leads = findings.findings.filter((f) => f.lead);
  let blocking = [...flaws.filter((f) => f.score >= policy.blockAt), ...(policy.blockSecrets ? secrets : [])];
  let toFix = [...flaws.filter((f) => f.score < policy.blockAt), ...(policy.blockSecrets ? [] : secrets)];
  if (policy.failOn === 'any') {
    blocking = [...blocking, ...toFix];
    toFix = [];
  }
  const total = map.rows.filter((row) => row.kind !== 'invalid' && row.kind !== 'empty').length;
  const reviewed = total - map.counts.notReviewed;
  const complete = total > 0 && reviewed > 0 && reviewed / total >= policy.minCoverage;
  let verdict = 'SHIP';
  let exit = 0;
  if (blocking.length > 0) {
    verdict = 'NOT YET';
    exit = 1;
  } else if (!complete) {
    verdict = 'INCOMPLETE';
    exit = 2;
  } else if (toFix.length > 0) {
    verdict = `SHIP, ${toFix.length} TO FIX`;
  }
  return { verdict, exit, blocking, toFix, leads, secrets, flaws, scope: map.scope, coverage: { total, reviewed, ...map.counts } };
}

// A repository can bring its own rules. When they change the verdict, the verdict itself says so.
function judge(map, findings, policy) {
  const result = computeVerdict(map, findings, policy);
  const usual = computeVerdict(map, findings, DEFAULT_POLICY).verdict;
  return { ...result, usual: usual === result.verdict ? undefined : usual };
}

const policyText = (policy) => `proven flaws at ${policy.blockAt.toFixed(1)} or more block, committed secrets ${policy.blockSecrets ? 'block' : 'do not'}, ${policy.minCoverage === 1 ? 'every row reviewed' : `${Math.floor(policy.minCoverage * 1000) / 10}% of rows reviewed`} for a SHIP${policy.failOn === 'any' ? ', and anything to fix blocks' : ''}`;

function verdictLine(result) {
  const word = `${result.verdict}${result.usual ? ` by this repository's own rules (by the usual rules: ${result.usual})` : ''}`;
  const scope = result.scope ? ` in scope "${result.scope}"` : '';
  const coverage = `${result.coverage.reviewed} of ${plural(result.coverage.total, 'entry point')} reviewed${scope}`;
  if (result.verdict === 'NOT YET') {
    const flaws = result.blocking.filter((f) => f.kind === 'flaw').length;
    const secrets = result.blocking.length - flaws;
    const parts = [flaws ? plural(flaws, 'proven flaw') : '', secrets ? plural(secrets, 'committed secret') : ''].filter(Boolean).join(' and ');
    return `VERDICT: ${word}, ${parts} ${result.blocking.length === 1 ? 'blocks' : 'block'} · ${coverage} (exit ${result.exit})`;
  }
  if (result.verdict === 'INCOMPLETE') {
    const sofar = result.toFix.length ? `nothing proven blocks so far, ${result.toFix.length} to fix` : 'nothing proven blocks so far';
    return `VERDICT: ${word}, ${coverage}; ${sofar} (exit ${result.exit})`;
  }
  return `VERDICT: ${word} · ${coverage} (exit ${result.exit})`;
}

// ---------------------------------------------------------------------------------------------------------------
// SARIF 2.1.0, shaped for GitHub code scanning

function sarifUri(where) {
  const file = where.slice(0, where.lastIndexOf(':'));
  return file.split('/').map((segment) => encodeURIComponent(segment)).join('/');
}

function buildSarif(root, findings, map) {
  const facts = repoFacts(root);
  const rules = [];
  const results = [];
  for (const f of findings) {
    const line = Number(f.where.slice(f.where.lastIndexOf(':') + 1));
    const ruleId = `lyber/cwe-${f.cwe}/${f.id}`;
    const score = f.kind === 'secret' ? 8 : f.lead ? null : f.score;
    const level = f.lead ? 'note' : score >= 7 ? 'error' : score >= 4 ? 'warning' : 'note';
    const description = f.kind === 'secret'
      ? `A ${f.secretKind} is committed in the repository. Revoke it and issue a new one: deleting it from the code does not reach the copies already cloned.`
      : f.lead ? `${f.message} Not proven yet: ${f.missing} To settle it: ${f.settle}` : `${f.impact} Rule broken: ${f.guarantee}.`;
    const properties = { tags: ['security', `CWE-${f.cwe}`, f.kind === 'secret' ? 'secret' : f.status], precision: f.status === 'reproduced' ? 'very-high' : f.status === 'supported_static' ? 'medium' : 'low' };
    if (score !== null) properties['security-severity'] = score.toFixed(1);
    rules.push({
      id: ruleId,
      name: f.title.replace(/[^A-Za-z0-9]+/g, ' ').trim().split(' ').slice(0, 8).map((w, i) => (i ? w[0].toUpperCase() + w.slice(1) : w.toLowerCase())).join(''),
      shortDescription: { text: f.title.slice(0, 1024) },
      fullDescription: { text: description.slice(0, 1024) },
      help: { text: (f.fix ? `Fix: ${f.fix}` : f.lead ? `To settle it: ${f.settle}` : 'Revoke and rotate the secret, then read it from the environment.').slice(0, 1024) },
      properties,
    });
    results.push({
      ruleId,
      level,
      message: { text: (f.kind === 'secret' ? f.title : `${f.title}. ${f.lead ? f.message : f.impact}`).slice(0, 1024) },
      locations: [{ physicalLocation: { artifactLocation: { uri: sarifUri(f.where) }, region: { startLine: line } } }],
      partialFingerprints: { primaryLocationLineHash: `${f.id}:1` },
      properties: Object.fromEntries(Object.entries({
        status: f.status, kind: f.kind, score: f.lead || f.kind === 'secret' ? undefined : f.score, who: f.who, gets: f.gets,
        entryPoint: f.entryPoint, guarantee: f.guarantee, attack: f.attack, impact: f.impact, protection: f.protection,
        fix: f.fix, proofTest: f.proofTest, missing: f.missing, settle: f.settle, secretKind: f.secretKind,
      }).filter(([, value]) => value !== undefined)),
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'lyber-audit', version: VERSION, informationUri: 'https://github.com/Tektonic-Company/lyber-skills', rules } },
      results,
      properties: { lyber: { branch: facts.branch, commit: facts.commit, scope: map.scope, map: map.counts, entryPoints: map.rows.length } },
    }],
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The report page, in the site's look: black paper, yellow, Archivo and IBM Plex Mono when installed, no network

const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const html = (value) => escapeHtml(clean(value));
const GRAIN = "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='180' height='180'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3' stitchTiles='stitch'/%3E%3CfeColorMatrix values='0 0 0 0 .5 0 0 0 0 .5 0 0 0 0 .5 0 0 0 .9 -.25'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E\")";

const STYLE = `
:root{color-scheme:dark;--paper:#000;--surface:#141414;--ink:#fff;--ink-2:#e6e6e1;--muted:#a3a39e;--rule:#2e2e2e;--accent:#ffd700;--accent-ink:#000;--alert:#ff6b6b;--alert-ink:#000;--radius:.375rem;--display:"Archivo","Helvetica Neue",Arial,sans-serif;--mono:"IBM Plex Mono","SFMono-Regular",Menlo,Consolas,monospace;--grain:${GRAIN}}
@media (prefers-color-scheme:light){:root{color-scheme:light;--paper:#fff;--surface:#f4f4f1;--ink:#000;--ink-2:#3c3c37;--muted:#5f5f5a;--rule:#e3e3de;--alert:#b3001b;--alert-ink:#fff}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:17px/1.6 var(--display)}
body::after{content:"";position:fixed;inset:0;pointer-events:none;opacity:.32;background-image:var(--grain)}
@media (prefers-contrast:more),(forced-colors:active),print{body::after{display:none}}
main{max-width:880px;margin:0 auto;padding:40px 16px 72px}
.eyebrow{font:600 12px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.meta{font:13px/1.5 var(--mono);color:var(--muted);margin-top:10px;overflow-wrap:anywhere}
.verdict{margin:28px 0 10px;font:800 clamp(52px,13vw,112px)/1 var(--display);letter-spacing:-.03em}
.verdict span{display:inline-block;padding:.02em .16em;border-radius:var(--radius);background:var(--accent);color:var(--accent-ink)}
.verdict.no span{background:var(--alert);color:var(--alert-ink)}
.verdict.open span{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 .06em var(--accent)}
.lede{font-size:20px;line-height:1.45;color:var(--ink-2);max-width:62ch;margin:0}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:28px 0 8px}
.stat{border:1px solid var(--rule);border-radius:var(--radius);padding:14px 16px;background:var(--surface)}
.stat b{display:block;font:700 30px/1.1 var(--display)}.stat span{font:12px/1.4 var(--mono);color:var(--muted)}
h2{font:700 24px/1.2 var(--display);margin:48px 0 12px;padding-top:18px;border-top:1px solid var(--rule)}
.card{border:1px solid var(--rule);border-radius:var(--radius);padding:18px 20px;margin:14px 0;background:var(--surface)}
.card.blocks{border-color:var(--alert)}
.card h3{font:700 19px/1.35 var(--display);margin:10px 0 12px}
.tags{display:flex;flex-wrap:wrap;gap:6px}
.tag{font:600 11px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;padding:5px 7px;border-radius:var(--radius);background:var(--rule);color:var(--ink)}
.tag.blocks{background:var(--alert);color:var(--alert-ink)}.tag.score{background:var(--accent);color:var(--accent-ink)}
dl{display:grid;grid-template-columns:132px minmax(0,1fr);gap:8px 16px;margin:0;font-size:15px}
dt{font:12px/1.9 var(--mono);color:var(--muted);text-transform:uppercase;letter-spacing:.06em}dd{margin:0;min-width:0}
code,pre{font-family:var(--mono)}code{font-size:13px;overflow-wrap:anywhere}
pre{font-size:12.5px;line-height:1.55;background:var(--paper);border:1px solid var(--rule);border-radius:var(--radius);padding:12px 14px;overflow:auto;margin:10px 0 0}
ol{margin:0;padding-left:20px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--rule);vertical-align:top}
th{font:600 12px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
footer{margin-top:56px;font:12px/1.7 var(--mono);color:var(--muted)}
@media (max-width:640px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}dl{grid-template-columns:minmax(0,1fr)}dt{line-height:1.4;margin-top:6px}}
`;

function proofExcerpt(root, proofTest) {
  if (!proofTest) return '';
  const proof = splitProof(proofTest);
  const target = repoFile(root, proof.file);
  const text = target ? readText(target.real, 1_000_000) : null;
  if (text === null || !proof.names.length) return '';
  const lines = text.split('\n');
  const first = lines.findIndex((line) => line.includes(proof.names.at(-1)));
  if (first < 0) return '';
  const indent = (line) => line.match(/^\s*/)[0].length;
  const base = indent(lines[first]);
  let last = first;
  for (let i = first + 1; i < Math.min(lines.length, first + 45); i += 1) {
    last = i;
    if (lines[i].trim() && indent(lines[i]) <= base && /^\s*(\}|\)|end\b|def |func |it\(|test\(|proof\(|@)/.test(lines[i])) break;
  }
  return maskFile(lines.slice(first, last + 1).join('\n'), target.rel).text;
}

function findingCard(root, f, blocks) {
  const rows = [];
  const row = (label, content) => {
    if (content) rows.push(`<dt>${html(label)}</dt><dd>${content}</dd>`);
  };
  row('Where', `<code>${html(f.where)}</code>`);
  row('Entry point', f.entryPoint ? `<code>${html(f.entryPoint)}</code>` : '');
  if (f.kind === 'secret') {
    row('Kind', html(f.secretKind));
    row('Next', 'Revoke it and issue a new one. Deleting it from the code does not reach the copies already cloned.');
  } else if (f.lead) {
    row('What we see', html(f.message));
    row('Not proven', html(f.missing));
    row('To settle it', html(f.settle));
  } else {
    row('Rule broken', html(f.guarantee));
    row('How', Array.isArray(f.attack) ? `<ol>${f.attack.map((step) => `<li>${html(step)}</li>`).join('')}</ol>` : html(f.attack));
    row('Impact', html(f.impact));
    row('Gets through', f.protection ? html(f.protection) : '');
    row('Fix', html(f.fix));
    const excerpt = proofExcerpt(root, f.proofTest);
    row('Proof', `<code>${html(f.proofTest)}</code>${excerpt ? `<pre>${html(excerpt)}</pre>` : ''}`);
  }
  const tags = [
    blocks ? '<span class="tag blocks">Blocks</span>' : '',
    f.kind === 'flaw' && f.status === 'reproduced' ? `<span class="tag score">${html(f.score.toFixed(1))} · ${band(f.score)}</span>` : '',
    `<span class="tag">CWE-${html(f.cwe)}</span>`,
    f.lead ? `<span class="tag">${f.status === 'unresolved' ? 'Unresolved' : 'Lead'}</span>` : '',
  ].join('');
  return `<article class="card${blocks ? ' blocks' : ''}"><div class="tags">${tags}</div><h3>${html(f.title)}</h3><dl>${rows.join('')}</dl></article>`;
}

function readEvents(root) {
  const text = readText(paths(root).events, 50_000_000);
  if (!text) return [];
  return text.split('\n').filter(Boolean).map((line) => {
    try {
      return JSON.parse(line);
    } catch {
      return null;
    }
  }).filter((event) => event && typeof event === 'object');
}

function durationText(root) {
  const times = readEvents(root).map((event) => event.t).filter((t) => typeof t === 'number');
  if (times.length < 2) return '';
  const minutes = Math.round((Math.max(...times) - Math.min(...times)) / 60000);
  return minutes >= 1 ? ` The review took about ${plural(minutes, 'minute')}.` : '';
}

function buildReport(root, map, result, policy) {
  const own = Object.keys(DEFAULT_POLICY).some((key) => policy[key] !== DEFAULT_POLICY[key]);
  const facts = repoFacts(root);
  const date = new Date().toISOString().slice(0, 10);
  const blockingIds = new Set(result.blocking.map((f) => f.id));
  const proven = [...result.flaws].sort((a, b) => b.score - a.score);
  const blocking = proven.filter((f) => blockingIds.has(f.id));
  const later = proven.filter((f) => !blockingIds.has(f.id));
  const notYet = result.verdict === 'NOT YET';
  const incomplete = result.verdict === 'INCOMPLETE';
  const reviewed = `${result.coverage.reviewed} of ${plural(result.coverage.total, 'entry point')} reviewed${result.scope ? ` in scope "${result.scope}"` : ''}.`;
  let lede = `Nothing proven blocks this deploy. ${reviewed}`;
  if (notYet) lede = `${plural(result.blocking.length, 'thing blocks', 'things block')} this deploy.${result.toFix.length ? ` ${result.toFix.length} more to fix after.` : ''} ${reviewed}`;
  else if (incomplete) lede = `Nothing proven blocks so far, but ${plural(result.coverage.notReviewed, 'entry point was', 'entry points were')} not reviewed.${result.toFix.length ? ` ${result.toFix.length} to fix.` : ''} ${reviewed}`;
  else if (result.toFix.length) lede = `Nothing proven blocks this deploy. ${result.toFix.length} to fix next. ${reviewed}`;
  const headline = notYet ? 'NOT YET' : incomplete ? 'INCOMPLETE' : 'SHIP';
  const stat = (value, label) => `<div class="stat"><b>${html(value)}</b><span>${html(label)}</span></div>`;
  const sections = [];
  const blockingSecrets = result.secrets.filter((f) => blockingIds.has(f.id));
  const otherSecrets = result.secrets.filter((f) => !blockingIds.has(f.id));
  if (blocking.length || blockingSecrets.length) sections.push(`<h2>What blocks</h2>${[...blocking, ...blockingSecrets].map((f) => findingCard(root, f, true)).join('')}`);
  if (later.length || otherSecrets.length) sections.push(`<h2>To fix next</h2>${[...later, ...otherSecrets].map((f) => findingCard(root, f, false)).join('')}`);
  if (result.leads.length) sections.push(`<h2>Leads, not proven</h2>${result.leads.map((f) => findingCard(root, f, false)).join('')}`);
  const skipped = map.rows.filter((row) => row.kind === 'notReviewed');
  const skippedRows = skipped.slice(0, 60).map((row) => `<tr><td><code>${html(row.entry)}</code></td><td>${html(row.reason)}</td></tr>`).join('');
  sections.push(`<h2>Coverage</h2><p class="lede" style="font-size:16px">${html(`${plural(result.coverage.total, 'entry point')} mapped: ${result.coverage.sound} sound, ${result.coverage.reproduced} reproduced, ${plural(result.coverage.lead, 'lead')}, ${result.coverage.notReviewed} not reviewed.`)}</p>${skipped.length ? `<table><thead><tr><th>Not reviewed</th><th>Why</th></tr></thead><tbody>${skippedRows}</tbody></table>${skipped.length > 60 ? `<p class="meta">${skipped.length - 60} more in .lyber/audit/map.md.</p>` : ''}` : ''}`);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>${html(`${result.verdict} · ${facts.name} · Lyber audit`)}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
<div class="eyebrow">LYBER · Security audit</div>
<div class="meta">${html(`${facts.name} · ${facts.branch} · ${facts.commit} · ${date}${result.scope ? ` · scope: ${result.scope}` : ''}`)}</div>
${own ? `<div class="card blocks"><b>This repository brings its own rules</b> (.lyber/policy.json): ${html(policyText(policy))}. The usual rules: ${html(policyText(DEFAULT_POLICY))}. By the usual rules the verdict is ${html(result.usual ?? result.verdict)}.</div>` : ''}
<h1 class="verdict${notYet ? ' no' : incomplete ? ' open' : ''}"><span>${html(headline)}</span></h1>
<p class="lede">${html(lede)}</p>
<div class="stats">${stat(`${result.coverage.reviewed}/${result.coverage.total}`, 'entry points reviewed')}${stat(result.flaws.length, 'proven by a test')}${stat(result.secrets.length, 'committed secrets')}${stat(result.leads.length, 'leads, not proven')}</div>
${sections.join('\n')}
<footer>${html(`Written by lyber-audit ${VERSION} on ${date}. Every proven flaw has a test in this repository that fails today.${durationText(root)} This page loads nothing from the network.`)}</footer>
</main>
</body>
</html>
`;
}

// ---------------------------------------------------------------------------------------------------------------
// Progress: an append-only event log, so sub-agents reporting at once lose nothing

function addEvent(root, event) {
  const file = paths(root).events;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, `${JSON.stringify({ t: Date.now(), ...event })}\n`);
}

function foldProgress(root) {
  const progress = { of: 0, reviewed: 0, flaws: [], leads: [] };
  for (const event of readEvents(root)) {
    if (event.kind === 'start' || event.kind === 'counts') {
      if (Number.isInteger(event.of)) progress.of = event.of;
      if (Number.isInteger(event.reviewed)) progress.reviewed = event.reviewed;
    }
    if ((event.kind === 'flaw' || event.kind === 'lead') && typeof event.text === 'string') {
      const list = event.kind === 'flaw' ? progress.flaws : progress.leads;
      if (!list.some((item) => item.text === event.text && item.where === event.where)) list.push({ text: event.text, where: event.where });
    }
  }
  return progress;
}

// Proven and leads: what was announced with --flaw and --lead, or what the map's statuses say, whichever is more.
function progressLine(progress, map) {
  const width = 20;
  const filled = progress.of > 0 ? Math.round((Math.min(progress.reviewed, progress.of) / progress.of) * width) : 0;
  const bar = '█'.repeat(filled) + '░'.repeat(width - filled);
  const proven = Math.max(progress.flaws.length, map?.counts.reproduced ?? 0);
  const leads = Math.max(progress.leads.length, map?.counts.lead ?? 0);
  return `Lyber audit  ${bar}  ${progress.reviewed}/${progress.of} entry points · ${proven} proven · ${plural(leads, 'lead')}`;
}

// ---------------------------------------------------------------------------------------------------------------
// Commands

function normalizeScope(root, value) {
  if (value === undefined) return null;
  const target = path.resolve(root, value);
  if (!fs.existsSync(target) || !isInside(root, fs.realpathSync(target))) stop(64, `start: --scope ${value} is not a path of this repository.`);
  const rel = toPosix(path.relative(root, fs.realpathSync(target)));
  return rel === '' ? null : rel;
}

// The names come first: opening every file takes a second in a large repository.
function needCode(root, files, { scope = null, clear = !scope } = {}) {
  const own = (file) => isOwnFile(root, file);
  if (files.some((file) => LANGS[path.extname(file).toLowerCase()] && own(file)) || files.some((file) => own(file) && isCode(root, file))) return;
  guardLyber(root);
  if (clear) clearOutputs(root);
  const hidden = hiddenSource(root);
  const subs = submodules(root);
  stop(3, `There is no code to audit ${scope ? `in ${scope}` : 'here'}: of ${plural(files.length, 'file')} git lists, none is a program.${hidden.length ? ` Not read: ${hidden.slice(0, 8).join(', ')}.` : ''}${subs.length ? ` Repositories of their own: ${subs.slice(0, 8).join(', ')}. Audit each inside its own folder.` : ''} Tell the user so, and give no verdict.`);
}

function cmdStart(root, flags) {
  const facts = repoFacts(root);
  const scope = normalizeScope(root, flags.scope);
  const inScope = (file) => !scope || file === scope || file.startsWith(`${scope}/`);
  const all = repoFiles(root);
  const files = all.filter(inScope);
  needCode(root, files, { scope });
  const p = ensureLyber(root);
  const stack = detectStack(root, all);
  const candidates = findCandidates(root, files);
  const sensitive = all.filter((file) => SENSITIVE.test(file) || (SETTINGS_CODE.test(file) && !TOOL_CONFIG.test(file) && !notAnEntryFile(file)));
  const subs = submodules(root);
  const hidden = hiddenSource(root);
  const map = fs.existsSync(p.map) ? readMap(root) : null;
  const counts = map ? mapCounts(map) : null;
  const sinceLast = map && !flags.full ? changedFiles(root, all) : null;
  const changed = sinceLast ? { ...sinceLast, files: sinceLast.files.filter(inScope) } : null;
  const byKind = candidates.reduce((acc, c) => ({ ...acc, [c.kind]: (acc[c.kind] ?? 0) + 1 }), {});
  writeAtomic(p.candidates, `${JSON.stringify(candidates, null, 2)}\n`);
  writeAtomic(p.start, `${JSON.stringify({ at: new Date().toISOString(), version: VERSION, repo: facts, scope, files: files.length, stack, candidates: candidates.length, sensitive, submodules: subs, hidden, map: counts, changed }, null, 2)}\n`);
  fs.rmSync(p.events, { force: true });
  addEvent(root, { kind: 'start', files: files.length, candidates: candidates.length, of: counts?.rows ?? 0, reviewed: counts?.statused ?? 0 });

  const languages = stack.languages.slice(0, 4).map((l) => `${l.name} ${l.count}`).join(', ') || 'no source files recognized';
  const out = ['LYBER AUDIT · start', `repository  ${facts.name} (${facts.branch}, ${facts.commit})`];
  if (path.relative(root, realOr(process.cwd()))) out.push(`folder      you are in a subfolder: the audit covers the whole repository, and .lyber/ is at its top, ${root}`);
  if (scope) out.push(`scope       ${scope}: write "Scope: ${scope}" above the map's table, and list only entry points in it`);
  out.push(
    `files       ${files.length}${scope ? ` in scope, ${all.length} in all` : ''} (${languages})`,
    `frameworks  ${stack.frameworks.join(', ') || 'none recognized'}`,
    `tests       ${stack.runners.join(', ') || 'no test runner found: proofs use node --test, unittest or go test (proofs.md)'}`,
    `candidates  ${candidates.length} from route patterns${candidates.length ? ` (${Object.entries(byKind).map(([kind, n]) => plural(n, kind, kind.endsWith('y') ? `${kind.slice(0, -1)}ies` : `${kind}s`)).join(', ')})` : ''}, in .lyber/out/candidates.json`,
  );
  out.push(sensitive.length
    ? `read with show  ${sensitive.slice(0, 8).join(', ')}${sensitive.length > 8 ? `, and ${sensitive.length - 8} more in .lyber/out/start.json` : ''}`
    : 'read with show  none named here; read every settings, config and environment file with show anyway');
  if (subs.length) out.push(`submodules  ${plural(subs.length, 'submodule')} not read (${subs.slice(0, 4).join(', ')}): audit each inside its own folder`);
  if (hidden.length) out.push(`not read    ${plural(hidden.length, 'source file')} that .gitignore leaves out or .lyber holds (${hidden.slice(0, 8).join(', ')}${hidden.length > 8 ? `, and ${hidden.length - 8} more in .lyber/out/start.json` : ''}): see whether the code uses them, and name them to the user`);
  if (counts) out.push(`map         ${plural(counts.rows, 'row')} from the last run: ${counts.statused} with a status, ${counts.notReviewed} not reviewed, ${counts.open} with none yet. The counts are restored. If that was not the user's own audit, its statuses prove nothing: run start --full.`);
  let run = 'First run: the whole repository.';
  if (map && flags.full) run = 'A map exists, and --full asks for the whole repository again.';
  else if (changed) run = `A map exists. Review the rows with no status and the not reviewed rows, then what changed since ${changed.base} (${plural(changed.files.length, 'file')}) and the entry points that reach it.`;
  else if (map) run = 'A map exists but no earlier commit to compare with was found: review the whole repository.';
  out.push(`run         ${run}`);
  if (changed) {
    out.push(...changed.files.slice(0, 20).map((file) => `  changed  ${file}`));
    if (changed.files.length > 20) out.push(`  and ${changed.files.length - 20} more: "changed" in .lyber/out/start.json`);
    out.push(...changed.removed.slice(0, 10).map((file) => `  removed  ${file}`));
    if (changed.policyChanged) out.push('  note     .lyber/policy.json changed since then: read the change and tell the user before you trust the verdict');
  }
  const mostly = stack.languages[0]?.name;
  out.push(`START: ${plural(files.length, 'file')}${scope ? ` in ${scope}` : ''}${mostly ? `, mostly ${mostly}` : ''}; tests ${stack.runners.length ? `run with ${stack.runners.join(', ')}` : 'have no runner yet'}. ${plural(candidates.length, 'candidate entry point')} from route patterns, a list to merge into your map. ${run}`);
  say(out);
  return 0;
}

function cmdProgress(root, flags) {
  ensureLyber(root);
  const said = [];
  const map = fs.existsSync(paths(root).map) ? readMap(root) : null;
  // With no count given, the map is the count: its rows, and its rows with a status.
  if (flags.of === undefined && flags.reviewed === undefined) {
    if (map) {
      const counts = mapCounts(map);
      addEvent(root, { kind: 'counts', of: counts.rows, reviewed: counts.statused });
    }
  } else {
    addEvent(root, { kind: 'counts', of: flags.of, reviewed: flags.reviewed });
  }
  for (const kind of ['flaw', 'lead']) {
    if (flags[kind] === undefined) continue;
    if (flags[kind].trim().length < 10) stop(64, `progress: --${kind} takes one sentence: what someone can do, to whom.`);
    if (typeof flags.where !== 'string' || !WHERE.test(flags.where)) stop(64, `progress: --${kind} goes with --where path:line.`);
    const text = maskProse(flags[kind]).text;
    addEvent(root, { kind, text, where: flags.where });
    said.push(`  ${kind === 'flaw' ? '✗ proven' : '? lead'}: ${text} (${flags.where})`);
  }
  if (flags.say !== undefined) {
    const text = maskProse(flags.say).text;
    addEvent(root, { kind: 'say', text });
    said.push(`  ${text}`);
  }
  say([progressLine(foldProgress(root), map), ...said]);
  return 0;
}

function cmdShow(root, flags, args) {
  const wanted = args._[1];
  if (!wanted) stop(64, 'show: give the file to print, relative to the folder you run it from.');
  const target = path.resolve(process.cwd(), wanted);
  const rel = toPosix(path.relative(root, target));
  if (rel === '.git' || rel.startsWith('.git/') || rel.includes('/.git/')) stop(64, `show: ${wanted} is inside .git, which the audit does not read.`);
  let real;
  try {
    real = fs.realpathSync(target);
  } catch {
    stop(64, `show: ${wanted} is not a file of this repository.`);
  }
  if (!isInside(root, real) || real === root) stop(64, `show: ${wanted} is not a file of this repository. A link that leaves the repository is not read.`);
  const stat = fs.statSync(real);
  if (!stat.isFile()) stop(64, `show: ${wanted} is not a file.`);
  if (stat.size > 4_000_000 && !flags.lines) stop(64, `show: ${wanted} is over 4 MB. Show a part of it: --lines 1-200.`);
  const text = readText(real, flags.lines ? 64_000_000 : 4_000_000);
  if (text === null) stop(64, `show: ${wanted} looks binary; there is nothing to read as text.`);
  const relReal = toPosix(path.relative(root, real));
  const masked = maskFile(text, relReal);
  const all = masked.text.split('\n');
  let from = 1;
  let to = all.length;
  if (flags.lines) {
    const m = String(flags.lines).match(/^(\d{1,9})-(\d{1,9})$/);
    if (!m || Number(m[1]) < 1 || Number(m[2]) < Number(m[1])) stop(64, 'show: --lines takes a range such as 120-240.');
    from = Number(m[1]);
    to = Math.min(Number(m[2]), all.length);
  }
  const width = String(to).length;
  const body = all.slice(from - 1, to).map((line, i) => `${String(from + i).padStart(width)}  ${line}`).join('\n');
  say(listed(root).has(relReal) ? body.replaceAll(MASK, SAMPLE_FILE.test(relReal) ? MASK_MAYBE : MASK_REPORT) : body);
  console.error(oneLine(masked.count ? `show: ${plural(masked.count, 'value')} masked in ${relReal}.` : `show: nothing to mask in ${relReal}.`));
  return 0;
}

function gather(root) {
  guardLyber(root);
  const map = readMap(root);
  const findings = readFindings(root);
  const policy = readPolicy(root);
  const problems = [...map.problems, ...findings.problems, ...crossCheck(map, findings), ...policy.problems];
  const leads = findings.findings.filter((f) => f.lead).length;
  const leadRows = leads > 0 && map.exists && map.counts.lead === 0
    ? [`findings.json holds ${plural(leads, 'lead')} but no map row says lead: mark the row each one concerns.`]
    : [];
  return { map, findings, policy, problems, warnings: [...findings.warnings, ...leadRows, ...candidateNotes(root, map)] };
}

function printProblems(label, problems, warnings) {
  say([
    ...warnings.map((warning) => `  note  ${warning}`),
    ...problems.map((problem) => `  fix   ${problem}`),
    `${label}: ${plural(problems.length, 'point')} to correct, then run it again (exit 64).`,
  ]);
  return 64;
}

function summary(map, findings) {
  const proven = findings.findings.filter((f) => f.kind === 'flaw' && f.status === 'reproduced').length;
  const secrets = findings.findings.filter((f) => f.kind === 'secret').length;
  const leads = findings.findings.filter((f) => f.lead).length;
  return [
    `map       ${plural(map.rows.length, 'entry point')}: ${map.counts.sound} sound, ${map.counts.reproduced} reproduced, ${plural(map.counts.lead, 'lead')}, ${map.counts.notReviewed} not reviewed`,
    `findings  ${proven} proven, ${plural(secrets, 'committed secret')}, ${plural(leads, 'lead')}`,
  ];
}

function cmdCheck(root) {
  const g = gather(root);
  if (g.problems.length) return printProblems('CHECK', g.problems, g.warnings);
  say([...g.warnings.map((warning) => `  note  ${warning}`), ...summary(g.map, g.findings), 'CHECK: nothing to correct.']);
  return 0;
}

function cmdWrite(root) {
  const g = gather(root);
  if (g.problems.length) {
    clearOutputs(root);
    return printProblems('WRITE: nothing written', g.problems, g.warnings);
  }
  ensureLyber(root);
  writeAtomic(paths(root).sarif, `${JSON.stringify(buildSarif(root, g.findings.findings, g.map), null, 2)}\n`);
  say([...g.warnings.map((warning) => `  note  ${warning}`), ...summary(g.map, g.findings), `WRITE: ${plural(g.findings.findings.length, 'finding')} in .lyber/out/audit.sarif (SARIF 2.1.0).`]);
  return 0;
}

function cmdVerdict(root, { quiet = false } = {}) {
  const g = gather(root);
  if (g.problems.length) {
    clearOutputs(root);
    printProblems('VERDICT: not given', g.problems, g.warnings);
    return { code: 64 };
  }
  ensureLyber(root);
  const result = judge(g.map, g.findings, g.policy.policy);
  const facts = repoFacts(root);
  const slim = (f) => ({ id: f.id, kind: f.kind, status: f.status, title: f.title, where: f.where, score: f.score, cwe: f.cwe, proofTest: f.proofTest, fix: f.fix });
  writeAtomic(paths(root).verdict, `${JSON.stringify({
    verdict: result.verdict, usualVerdict: result.usual, exit: result.exit, at: new Date().toISOString(), repo: facts, scope: result.scope ?? null,
    policy: { ...g.policy.policy, source: g.policy.source }, coverage: result.coverage,
    blocking: result.blocking.map(slim), toFix: result.toFix.map(slim), leads: result.leads.map(slim),
  }, null, 2)}\n`);
  addEvent(root, { kind: 'verdict', verdict: result.verdict });
  const lines = [
    ...summary(g.map, g.findings),
    `policy    ${g.policy.source}: ${policyText(g.policy.policy)}`,
    ...result.blocking.map((f) => `  blocks  ${f.kind === 'secret' ? `committed ${f.secretKind}` : `${f.score.toFixed(1)} ${f.title}`} (${f.where})`),
    ...result.toFix.map((f) => `  to fix  ${f.kind === 'secret' ? `committed ${f.secretKind}` : `${f.score.toFixed(1)} ${f.title}`} (${f.where})`),
    verdictLine(result),
  ];
  if (!quiet) say(lines);
  return { code: result.exit, result, map: g.map, policy: g.policy.policy, lines };
}

function cmdReport(root) {
  const outcome = cmdVerdict(root, { quiet: true });
  if (outcome.code === 64) return 64;
  writeAtomic(paths(root).report, buildReport(root, outcome.map, outcome.result, outcome.policy));
  // The next run compares with this commit, so it reviews what changed since this audit.
  const head = git(root, ['rev-parse', 'HEAD'], { allowFail: true })?.trim();
  if (head && /^[0-9a-f]{40}$/.test(head)) {
    const state = { commit: head, branch: repoFacts(root).branch, at: new Date().toISOString(), verdict: outcome.result.verdict };
    writeAtomic(paths(root).state, `${JSON.stringify(state, null, 2)}\n`);
  }
  say([...outcome.lines.slice(0, -1), 'REPORT: .lyber/out/report.html. Open it in a browser; it loads nothing from the network.', outcome.lines.at(-1)]);
  return outcome.result.exit;
}

const USAGE = `lyber-audit ${VERSION}

  start                   set up .lyber/, read the repository, list candidate entry points
                          --scope <path>: only that folder or file; --full: the whole repository again
  progress                print where the review is, counted from the map
                          --flaw "<what someone can do, to whom>" --where path:line, --lead "..." --where path:line,
                          --say "...", and --of N / --reviewed N before the map exists
  show <file>             print a file with line numbers and its secrets masked (--lines 120-240 for a part)
  check                   check .lyber/audit/map.md and .lyber/audit/findings.json; changes nothing
  write                   check, then write .lyber/out/audit.sarif
  verdict                 the policy's verdict: SHIP, SHIP, N TO FIX, NOT YET or INCOMPLETE
  report                  the verdict, .lyber/out/report.html, and the audited commit in .lyber/audit/state.json

Exit codes: 0 SHIP, 1 NOT YET, 2 INCOMPLETE, 3 cannot run here, 64 something to correct.`;

function main(argv) {
  const major = Number(process.versions.node.split('.')[0]);
  if (major < MIN_NODE) stop(3, `lyber-audit needs Node ${MIN_NODE} or later; this is Node ${process.versions.node}.`);
  const args = parseArgs(argv);
  const command = args._[0];
  if (args.help || command === 'help') {
    console.log(USAGE);
    return 0;
  }
  if (!command) {
    console.log(USAGE);
    return 64;
  }
  if (!FLAGS[command]) {
    console.log(`lyber-audit: no command "${clean(command)}".\n\n${USAGE}`);
    return 64;
  }
  const flags = flagsFor(command, args);
  const root = repoRoot();
  if (['check', 'write', 'verdict', 'report'].includes(command)) needCode(root, repoNames(root), { clear: command !== 'check' }); // start asks for its scope
  switch (command) {
    case 'start': return cmdStart(root, flags);
    case 'progress': return cmdProgress(root, flags);
    case 'show': return cmdShow(root, flags, args);
    case 'check': return cmdCheck(root);
    case 'write': return cmdWrite(root);
    case 'verdict': return cmdVerdict(root).code;
    default: return cmdReport(root);
  }
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  if (error instanceof Stop) {
    console.error(oneLine(error.message));
    process.exitCode = error.code;
  } else {
    console.error(oneLine(`lyber-audit: ${error?.message ?? error}`));
    process.exitCode = 3;
  }
}
