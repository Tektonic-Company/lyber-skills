// Tests for scripts/lyber-audit.mjs. Each test copies the notes-api fixture into a fresh git repository.
//   node --test skills/lyber-audit/tests/lyber-audit.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(HERE, '..', 'skills', 'lyber-audit', 'scripts', 'lyber-audit.mjs');
const FIXTURE = path.join(HERE, 'fixtures', 'notes-api');
const PROOF = "tests/security/notes.security.test.mjs > a user cannot read another user's note";
const symlinks = process.platform !== 'win32';

// The user's own git settings and hooks stay out of every repository a test makes.
function childEnv(extra = {}) {
  const env = { ...process.env, LYBER_RAW: '', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: os.devNull, ...extra };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function gitIn(dir, ...args) {
  execFileSync('git', ['-c', 'user.email=test@example.com', '-c', 'user.name=test', '-c', 'commit.gpgsign=false', '-c', `core.hooksPath=${os.devNull}`, ...args], { cwd: dir, stdio: 'ignore', env: childEnv() });
}

function tempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function makeRepo(t) {
  const dir = tempDir(t, 'lyber-audit-');
  fs.cpSync(FIXTURE, dir, { recursive: true });
  gitIn(dir, 'init', '-q', '-b', 'main');
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'fixture');
  return fs.realpathSync(dir);
}

function run(dir, ...args) {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], { cwd: dir, encoding: 'utf8', env: childEnv(), timeout: 20_000 });
  return { code: result.status, out: result.stdout, err: result.stderr, signal: result.signal };
}

const read = (dir, file) => fs.readFileSync(path.join(dir, file), 'utf8');
const lineOf = (dir, file, needle) => read(dir, file).split('\n').findIndex((line) => line.includes(needle)) + 1;
const put = (dir, file, text) => {
  fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  fs.writeFileSync(path.join(dir, file), text);
};
const token = (letter = 'Z') => ['gh' + 'p', letter.repeat(36)].join('_');

function writeAudit(dir, map, findings) {
  fs.mkdirSync(path.join(dir, '.lyber', 'audit'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.lyber', 'audit', 'map.md'), map);
  if (findings !== undefined) fs.writeFileSync(path.join(dir, '.lyber', 'audit', 'findings.json'), JSON.stringify({ findings }, null, 2));
}

function mapOf(dir, getStatus) {
  const post = lineOf(dir, 'server.mjs', "app.post('/notes'");
  const del = lineOf(dir, 'server.mjs', 'note.owner !== me');
  return [
    '# Map',
    '',
    'Guarantees: a user reads and deletes only the notes they own.',
    '',
    '| Entry point | Who may call it | Touches | Enforced by | Status |',
    '|---|---|---|---|---|',
    `| \`POST /notes\` | a signed-in user | creates a note they own | session at server.mjs:${post} | sound: owner set from the session at server.mjs:${post} |`,
    `| \`GET /notes/:id\` | the note's owner | reads a note | nothing | ${getStatus} |`,
    `| \`DELETE /notes/:id\` | the note's owner | deletes a note | owner check | sound: owner compared at server.mjs:${del} |`,
    '',
  ].join('\n');
}

const oneRow = (status) => `| Entry point | Status |\n|---|---|\n| \`GET /notes/:id\` | ${status} |\n`;

function proven(dir, extra = {}) {
  return {
    status: 'reproduced',
    title: "Any signed-in user can read another user's notes",
    where: `server.mjs:${lineOf(dir, 'server.mjs', "app.get('/notes/:id'")}`,
    entryPoint: 'GET /notes/:id',
    cwe: 639,
    who: 'anyone',
    gets: 'takeover',
    guarantee: 'A user reads only the notes they own',
    attack: ['Sign in as any user.', "Request GET /notes/<the id of another user's note>.", 'The answer is 200 with that note.'],
    impact: "Every signed-in user reads every other user's notes, and sign-up is open.",
    protection: 'caller() checks the session; nothing compares the note owner with the caller.',
    proofTest: PROOF,
    fix: 'Answer 404 when note.owner is not the caller, as DELETE /notes/:id already does.',
    ...extra,
  };
}

function lead(dir, n, extra = {}) {
  return {
    status: 'supported_static',
    title: `Two notes created at once may share an id (case ${n})`,
    where: `server.mjs:${lineOf(dir, 'server.mjs', 'db.nextId++')}`,
    cwe: 362,
    message: 'nextId is read and bumped outside any lock while the body is still being read.',
    missing: 'Whether two requests can interleave around the await in this runtime.',
    settle: 'Create two notes concurrently with slow bodies and compare their ids.',
    ...extra,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// start

test('start sets up .lyber and lists the routes the code registers', (t) => {
  const dir = makeRepo(t);
  const r = run(dir, 'start');
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /^START: /m);
  assert.match(r.out, /node --test/);
  assert.equal(read(dir, '.lyber/.gitignore'), 'out/\n');
  const candidates = JSON.parse(read(dir, '.lyber/out/candidates.json'));
  assert.deepEqual(candidates.map((c) => c.label).sort(), ['DELETE /notes/:id', 'GET /notes/:id', 'POST /notes']);
});

test('start reads routes across stacks without getter noise', (t) => {
  const dir = makeRepo(t);
  put(dir, 'py/app.py', '@app.get("/items")\ndef items():\n    return r.get("tools")\n');
  put(dir, 'go/server.go', [
    'func serve(w http.ResponseWriter, r *http.Request) {',
    '\tif r.Method == http.MethodPost && r.URL.Path == "/v1/pay" {',
    '\t}',
    '\tif strings.HasPrefix(r.URL.Path, "/ops/") {',
    '\t}',
    '\tswitch r.URL.Path {',
    '\tcase "/v1/a", "/v1/b":',
    '\t}',
    '\t_ = r.Header.Get("Upgrade")',
    '}',
  ].join('\n'));
  put(dir, 'db/001_credits.sql', 'create function public.grant_credits(n int) returns void language sql as $$ select 1 $$;\n');
  put(dir, 'db/002_credits.sql', 'create or replace function public.grant_credits(n int) returns void\nlanguage sql security definer as $$ create temp table t(x int); $$;\n');
  assert.equal(run(dir, 'start').code, 0);
  const candidates = JSON.parse(read(dir, '.lyber/out/candidates.json'));
  const labels = candidates.map((c) => c.label);
  for (const label of ['GET /items', 'POST /v1/pay', 'ANY /ops/*', 'ANY /v1/a', 'ANY /v1/b', 'public.grant_credits (security definer)']) {
    assert.ok(labels.includes(label), `${label} is a candidate`);
  }
  assert.ok(!labels.some((label) => /tools|Upgrade/.test(label)), 'getters are not routes');
  const grant = candidates.find((c) => c.label.startsWith('public.grant_credits'));
  assert.equal(grant.definitions, 2);
  assert.equal(grant.where, 'db/002_credits.sql:1');
});

test('start lists the entry points older patterns missed', (t) => {
  const dir = makeRepo(t);
  put(dir, 'app/api/auth/[...nextauth]/route.ts', 'const handler = NextAuth(options);\nexport { handler as GET, handler as POST };\n');
  put(dir, 'app/api/test/route.ts', 'export async function GET() { return Response.json(process.env); }\n');
  put(dir, 'app/actions.ts', "'use server';\nexport const deleteNote = async (id) => {};\n");
  put(dir, 'src/users.js', "const usersRouter = express.Router();\nusersRouter.get('/me', me);\n");
  put(dir, 'src/client.js', "import axios from 'axios';\nconst api = axios.create();\nexport const load = () => client.get('/users');\n");
  put(dir, 'supabase/functions/_shared/index.ts', 'export const x = 1;\n');
  assert.equal(run(dir, 'start').code, 0);
  const labels = JSON.parse(read(dir, '.lyber/out/candidates.json')).map((c) => c.label);
  for (const label of ['GET /api/auth/[...nextauth]', 'POST /api/auth/[...nextauth]', 'GET /api/test', 'deleteNote', 'GET /me']) {
    assert.ok(labels.includes(label), `${label} is a candidate (got ${labels.join(', ')})`);
  }
  assert.ok(!labels.includes('GET /users'), 'a client call is not a route');
  assert.ok(!labels.includes('_shared'), 'shared edge code is not an edge function');
});

test('start names settings written as code, and routers mounted under a prefix', (t) => {
  const dir = makeRepo(t);
  put(dir, 'src/config/index.mjs', 'export const config = { port: 3000 };\n');
  put(dir, 'next.config.mjs', 'export default {};\n');
  put(dir, 'src/routes/admin.mjs', "const admin = new Router();\nadmin.get('/orgs', list);\nrouter.mount('/v1/admin', admin);\n");
  const r = run(dir, 'start');
  assert.match(r.out, /read with show {2}src\/config\/index\.mjs/);
  assert.ok(!/next\.config\.mjs/.test(r.out), 'a build tool config is not a settings file');
  const labels = JSON.parse(read(dir, '.lyber/out/candidates.json')).map((c) => c.label);
  assert.ok(labels.includes('GET /orgs'), labels.join(', '));
  assert.ok(labels.includes('/v1/admin (admin)'), labels.join(', '));
});

test('start names each package runner of a monorepo', (t) => {
  const dir = makeRepo(t);
  for (const [pkg, runner] of [['packages/api', 'vitest'], ['packages/web', 'jest']]) {
    put(dir, `${pkg}/package.json`, JSON.stringify({ devDependencies: { [runner]: '1.0.0' } }));
  }
  const r = run(dir, 'start');
  assert.match(r.out, /vitest in packages\/api/);
  assert.match(r.out, /jest in packages\/web/);
});

test('start narrows to a scope, restores counts, and compares with the last audit', (t) => {
  const dir = makeRepo(t);
  put(dir, 'admin/routes.mjs', "app.get('/admin/wipe', wipe);\n");
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'admin');
  let r = run(dir, 'start', '--scope', 'admin');
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /scope {7}admin/);
  assert.deepEqual(JSON.parse(read(dir, '.lyber/out/candidates.json')).map((c) => c.label), ['GET /admin/wipe']);
  assert.equal(run(dir, 'start', '--scope', '../elsewhere').code, 64);

  run(dir, 'start');
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir)]);
  assert.equal(run(dir, 'report').code, 1);
  assert.match(read(dir, '.lyber/audit/state.json'), /"commit": "[0-9a-f]{40}"/);
  fs.appendFileSync(path.join(dir, 'server.mjs'), '\n// changed after the audit\n');
  r = run(dir, 'start');
  assert.match(r.out, /3 rows from the last run: 3 with a status, 0 not reviewed, 0 with none yet/);
  assert.match(r.out, /changed since the last audit \([0-9a-f]{7}\) \(1 file\)/);
  assert.match(r.out, /changed {2}server\.mjs/);
  assert.match(run(dir, 'progress').out, /3\/3 entry points · 1 proven · 0 leads/, 'the map says one row is reproduced');
});

test('a re-run on the default branch reviews what changed since the map was committed', (t) => {
  const dir = makeRepo(t);
  writeAudit(dir, oneRow('sound: nothing to protect, x'), []);
  assert.equal(run(dir, 'start').code, 0);
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'audit');
  put(dir, 'admin.mjs', "app.post('/admin/wipe', wipe);\n");
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'later work on main');
  const r = run(dir, 'start');
  assert.match(r.out, /changed {2}admin\.mjs/);
});

test('a .lyber that is a symbolic link is refused', { skip: !symlinks }, (t) => {
  const dir = makeRepo(t);
  const elsewhere = tempDir(t, 'lyber-elsewhere-');
  fs.symlinkSync(elsewhere, path.join(dir, '.lyber'));
  const r = run(dir, 'start');
  assert.equal(r.code, 3);
  assert.match(r.err, /symbolic link/);
  assert.deepEqual(fs.readdirSync(elsewhere), []);
});

test('a repository whose git config moves the work tree elsewhere is refused', (t) => {
  const dir = makeRepo(t);
  const elsewhere = tempDir(t, 'lyber-elsewhere-');
  execFileSync('git', ['config', 'core.worktree', elsewhere], { cwd: dir, env: childEnv() });
  const r = run(dir, 'start');
  assert.equal(r.code, 3);
  assert.deepEqual(fs.readdirSync(elsewhere), [], 'nothing is written outside the folder the audit was started in');
});

// ---------------------------------------------------------------------------------------------------------------
// show

test('show masks secrets and refuses what leaves the repository', { skip: !symlinks }, (t) => {
  const dir = makeRepo(t);
  const live = ['sk', 'live', 'a1B2c3D4e5F6g7H8i9J0'].join('_');
  put(dir, '.env', `STRIPE_SECRET_KEY=${live}\nDATABASE_URL=postgres://app:hunter22@db.internal:5432/app\nPORT=3000\nSESSION_TTL=3600\n`);
  const r = run(dir, 'show', '.env');
  assert.equal(r.code, 0, r.err);
  assert.ok(!r.out.includes(live), 'the live key is masked');
  assert.ok(!r.out.includes('hunter22'), 'the database password is masked');
  assert.match(r.out, /PORT=3000/);
  assert.match(r.out, /SESSION_TTL=3600/);
  assert.match(r.err, /masked/);
  const outside = path.join(tempDir(t, 'lyber-outside-'), 'notes.txt');
  fs.writeFileSync(outside, 'private');
  fs.symlinkSync(outside, path.join(dir, 'link.txt'));
  const linked = run(dir, 'show', 'link.txt');
  assert.equal(linked.code, 64);
  assert.match(linked.err, /not a file of this repository/);
  assert.equal(run(dir, 'show', '.git/config').code, 64);
});

test('show masks the settings formats teams actually commit', (t) => {
  const dir = makeRepo(t);
  const cases = {
    '.env.crlf': 'DB_PASSWORD=s3cret-crlf-1\r\n',
    'docker-compose.yml': 'services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=s3cret-compose\n',
    Dockerfile: 'FROM node:22\nENV API_KEY=s3cret-docker\n',
    '.env': 'SMTP_PASS=s3cret-smtp\nRAILS_MASTER_KEY=s3cret-rails-0123\nREDIS_URL=redis://:s3cret-redis@cache:6379\n',
    '.netrc': 'machine api.example.com login bot password s3cret-netrc\n',
    'deploy.sh': 'export API_TOKEN=s3cret-shell\ncurl -H "Authorization: Bearer s3cret-bearer-0123456789"\n',
    'src/db.js': 'const url = "postgres://app:s3cret/slash@db:5432/app";\n',
    'src/config.php': "$config = ['password' => 's3cret-php-99'];\n",
    'keys.txt': '-----BEGIN PGP PRIVATE KEY BLOCK-----\ns3cret-pgp\n-----END PGP PRIVATE KEY BLOCK-----\n',
    'cut.pem': 'x\n-----BEGIN RSA PRIVATE KEY-----\ns3cret-truncated\n',
  };
  for (const [file, text] of Object.entries(cases)) {
    put(dir, file, text);
    const r = run(dir, 'show', file);
    assert.equal(r.code, 0, r.err);
    assert.ok(!r.out.includes('s3cret'), `${file}: ${r.out.trim()}`);
  }
  put(dir, '.env', 'TOKEN_ENDPOINT=https://oauth2.example.com/token\nPORT=3000\n');
  assert.match(run(dir, 'show', '.env').out, /TOKEN_ENDPOINT=https:\/\/oauth2\.example\.com\/token/, 'an ordinary URL stays readable');
  // An environment file gives its names and hides its values, whatever the names are.
  const env = [
    'ADMIN=hunter22-bare', 'export BACKUP_USER="plain words no name gives away"', 'NODE_ENV=production',
    'CALLBACK=https://app.example.com/cb?state=opaque-value-1', 'HOOK=https://hooks.example.com/in/a1B2c3D4e5F6g7H8i9J0k1L2',
    'DEBUG=true', 'RATE=1.5', 'TIMEOUT=30s', 'API_BASE=https://api.example.com/v1', 'REGION_REF=${AWS_REGION}', 'EMPTY=', 'HINT=<your key>',
  ].join('\n') + '\n';
  for (const file of ['.env', '.env.production', 'config/app.env', '.envrc']) {
    put(dir, file, env);
    const shown = run(dir, 'show', file);
    assert.equal(shown.code, 0, shown.err);
    for (const hidden of ['hunter22-bare', 'plain words', 'production', 'opaque-value-1', 'a1B2c3D4e5F6g7H8i9J0k1L2']) {
      assert.ok(!shown.out.includes(hidden), `${file} still shows ${hidden}: ${shown.out}`);
    }
    for (const name of ['ADMIN=', 'BACKUP_USER=', 'NODE_ENV=', 'CALLBACK=', 'HOOK=']) assert.ok(shown.out.includes(name), `${file} keeps the name ${name}`);
    for (const kept of ['DEBUG=true', 'RATE=1.5', 'TIMEOUT=30s', 'API_BASE=https://api.example.com/v1', 'REGION_REF=${AWS_REGION}', 'EMPTY=', 'HINT=<your key>']) {
      assert.ok(shown.out.includes(kept), `${file} keeps ${kept}: ${shown.out}`);
    }
    assert.match(shown.err, /masked/);
  }
  // Other settings files still read by name: what a deployment is set to is part of the review.
  put(dir, 'config/app.yml', 'mode: production\nadmin: hunter22-bare\n');
  assert.match(run(dir, 'show', 'config/app.yml').out, /mode: production/);
  put(dir, 'src/copy.json', '{ "password_reset": "Reset your password" }\n');
  assert.match(run(dir, 'show', 'src/copy.json').out, /Reset your password/, 'interface copy stays readable');
  const lines = run(dir, 'show', 'server.mjs', '--lines', '2-3');
  assert.equal(lines.code, 0, lines.err);
  assert.equal(lines.out.trim().split('\n').length, 2);
});

// ---------------------------------------------------------------------------------------------------------------
// check and write

test('check names each thing to correct', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  let r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /There is no map yet/);
  assert.match(r.out, /findings\.json/);

  writeAudit(dir, mapOf(dir, '').replace(/sound: owner compared at server\.mjs:\d+/, 'sound: owner compared'), []);
  r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /no status yet/);
  assert.match(r.out, /a sound row names the check/);

  writeAudit(dir, mapOf(dir, '').replace(/sound: owner compared at server\.mjs:\d+/, 'sound: owner compared at server.mjs:9999'), []);
  assert.match(run(dir, 'check').out, /cites server\.mjs:9999, which is not a file and line/);

  const secret = token();
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [
    proven(dir, { proofTest: undefined }),
    proven(dir, { title: 'Any signed-in user can read the notes of every other user', impact: `Leaks the deploy key ${secret} with every note.`, proofTest: `${PROOF} ` }),
    { ...lead(dir, 1), score: 5 },
  ]);
  r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /names its proof test/);
  assert.match(r.out, /looks like a secret/);
  assert.match(r.out, /a lead has no score/);
  assert.ok(!r.out.includes(secret), 'check never prints the secret back');

  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir), ...[1, 2, 3, 4, 5, 6].map((n) => lead(dir, n))]);
  r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /6 leads/);

  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir), lead(dir, 1)]);
  r = run(dir, 'check');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /CHECK: nothing to correct/);
});

test('the score comes from who and gets, and refused fields say why', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const reproduced = mapOf(dir, 'reproduced: any user reads any note');
  writeAudit(dir, reproduced, [proven(dir, { score: 8.1, who: 'everyone', challenge: 'holds' })]);
  const r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /remove "score"/);
  assert.match(r.out, /"who" is anyone, granted, conditional/);
  assert.match(r.out, /leave "challenge" out/);
  writeAudit(dir, reproduced, [proven(dir, { who: 'granted', gets: 'free' })]);
  assert.equal(run(dir, 'write').code, 0);
  assert.equal(JSON.parse(read(dir, '.lyber/out/audit.sarif')).runs[0].tool.driver.rules[0].properties['security-severity'], '7.5');
});

test('a password written as NAME=value in a finding is refused, code is not', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const reproduced = mapOf(dir, 'reproduced: any user reads any note');
  writeAudit(dir, reproduced, [proven(dir, { impact: 'The reply carries DATABASE_PASSWORD=hunter22-prod to every user.' })]);
  let r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /looks like a secret/);
  assert.ok(!r.out.includes('hunter22'));
  writeAudit(dir, reproduced, [proven(dir, { protection: 'The handler copies password: req.body.password into the row without a check.' })]);
  r = run(dir, 'check');
  assert.equal(r.code, 0, r.out);
});

test('check never prints a secret back, wherever it sits', (t) => {
  const dir = makeRepo(t);
  const secret = token('Y');
  for (const finding of [proven(dir, { title: `Key ${secret} leaks to every user` }), proven(dir, { proofTest: `${PROOF.split(' > ')[0]} > ${secret}` })]) {
    writeAudit(dir, oneRow('reproduced: any user reads any note'), [finding]);
    const r = run(dir, 'check');
    assert.equal(r.code, 64);
    assert.ok(!(r.out + r.err).includes(secret.slice(0, 12)), r.out);
  }
  fs.writeFileSync(path.join(dir, '.lyber/audit/findings.json'), `{"findings":[{"title": ${secret} }]}`);
  const r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.ok(!(r.out + r.err).includes(secret.slice(0, 12)), r.out);
});

test('a secret written into map.md is refused like one in findings.json', (t) => {
  const dir = makeRepo(t);
  writeAudit(dir, oneRow(`sound: nothing to protect, the key ${token('X')} is a test key`), []);
  const r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /looks like a secret/);
});

test('where and proofTest that pass through a symbolic link are refused', { skip: !symlinks }, (t) => {
  const dir = makeRepo(t);
  const outside = path.join(tempDir(t, 'lyber-outside-'), 'five.txt');
  fs.writeFileSync(outside, '1\n2\n3\n4\n5\n');
  fs.symlinkSync(outside, path.join(dir, 'link.txt'));
  writeAudit(dir, oneRow('lead: may share ids'), [lead(dir, 1, { where: 'link.txt:2' })]);
  const r = run(dir, 'check');
  assert.equal(r.code, 64);
  assert.match(r.out, /link\.txt/);
});

test('report never copies a proof file that links out of the repository', { skip: !symlinks }, (t) => {
  const dir = makeRepo(t);
  const outside = path.join(tempDir(t, 'lyber-outside-'), 'credentials');
  fs.writeFileSync(outside, '[default]\naws_secret_access_key = OUTSIDE-MARKER\n');
  fs.symlinkSync(outside, path.join(dir, 'tests', 'security', 'creds.test.mjs'));
  writeAudit(dir, oneRow('reproduced: any user reads any note'), [proven(dir, { proofTest: 'tests/security/creds.test.mjs > [default]' })]);
  const r = run(dir, 'report');
  assert.equal(r.code, 64, 'a proof test that leaves the repository is refused');
  const html = fs.existsSync(path.join(dir, '.lyber/out/report.html')) ? read(dir, '.lyber/out/report.html') : '';
  assert.ok(!html.includes('OUTSIDE-MARKER'));
});

test('check notes candidates the map never mentions, and reads a CRLF map', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const map = mapOf(dir, 'reproduced: any user reads any note').replace(/^.*DELETE \/notes.*$\n/m, '').replace(/\n/g, '\r\n');
  writeAudit(dir, map, [proven(dir)]);
  const r = run(dir, 'check');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /1 candidate from start is not in the map, such as DELETE \/notes\/:id/);
  assert.match(r.out, /2 entry points: 1 sound, 1 reproduced/);
});

test('a committed secret may mark its config row reproduced', (t) => {
  const dir = makeRepo(t);
  writeAudit(dir, '| Entry point | Status |\n|---|---|\n| `config: server.mjs` | reproduced: a live key is committed |\n', [
    { kind: 'secret', title: 'A live payment key is committed in the settings', where: 'server.mjs:4', secretKind: 'Stripe live secret key' },
  ]);
  const r = run(dir, 'check');
  assert.equal(r.code, 0, r.out);
});

test('write gives SARIF clean relative URIs, a fingerprint GitHub reads, and a stable rule id', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const line = lineOf(dir, 'server.mjs', "app.get('/notes/:id'");
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir, { where: `./server.mjs:${line}` }), lead(dir, 1)]);
  assert.equal(run(dir, 'write').code, 0);
  const sarif = JSON.parse(read(dir, '.lyber/out/audit.sarif'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].originalUriBaseIds, undefined);
  const [flaw, leadResult] = sarif.runs[0].results;
  assert.equal(flaw.level, 'error');
  assert.equal(flaw.locations[0].physicalLocation.artifactLocation.uri, 'server.mjs');
  assert.ok(flaw.partialFingerprints.primaryLocationLineHash);
  assert.equal(sarif.runs[0].tool.driver.rules[0].properties['security-severity'], '9.5');
  assert.equal(leadResult.level, 'note');
  assert.equal(sarif.runs[0].tool.driver.rules[1].properties['security-severity'], undefined, 'a lead carries no severity');
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir, { title: 'Any signed-in user reads the notes of every other user' })]);
  assert.equal(run(dir, 'write').code, 0);
  assert.equal(JSON.parse(read(dir, '.lyber/out/audit.sarif')).runs[0].results[0].ruleId, flaw.ruleId);
});

// ---------------------------------------------------------------------------------------------------------------
// verdict and report

test('verdict follows the policy', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir), lead(dir, 1)]);
  let r = run(dir, 'verdict');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /^VERDICT: NOT YET, 1 proven flaw blocks · 3 of 3 entry points reviewed \(exit 1\)$/m);
  assert.equal(JSON.parse(read(dir, '.lyber/out/verdict.json')).verdict, 'NOT YET');

  fs.writeFileSync(path.join(dir, '.lyber', 'policy.json'), JSON.stringify({ blockAt: 9.6 }));
  r = run(dir, 'verdict');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /^VERDICT: SHIP, 1 TO FIX by this repository's own rules \(by the usual rules: NOT YET\) · 3 of 3 entry points reviewed \(exit 0\)$/m);
  assert.equal(JSON.parse(read(dir, '.lyber/out/verdict.json')).usualVerdict, 'NOT YET');
  run(dir, 'report');
  assert.match(read(dir, '.lyber/out/report.html'), /brings its own rules.*9\.6 or more block.*usual rules: .*7\.0 or more block.*By the usual rules the verdict is NOT YET[\s\S]*<h1/);

  fs.writeFileSync(path.join(dir, '.lyber', 'policy.json'), JSON.stringify({ blockAt: 9.6, failOn: 'any', minCoverage: 0.996 }));
  r = run(dir, 'verdict');
  assert.equal(r.code, 1);
  assert.match(r.out, /99\.6% of rows reviewed/);
  assert.match(r.out, /^VERDICT: NOT YET/m, 'when the policy fails on anything, the word says so too');

  for (const [policy, message] of [[{ blockAt: 9, ship: 'always' }, /"ship" is not a setting/], [[7], /holds one object/]]) {
    fs.writeFileSync(path.join(dir, '.lyber', 'policy.json'), JSON.stringify(policy));
    r = run(dir, 'verdict');
    assert.equal(r.code, 64);
    assert.match(r.out, message);
  }

  fs.rmSync(path.join(dir, '.lyber', 'policy.json'));
  writeAudit(dir, mapOf(dir, 'lead: the owner check may be missing'), [lead(dir, 1)]);
  r = run(dir, 'verdict');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /^VERDICT: SHIP · 3 of 3 entry points reviewed \(exit 0\)$/m);
});

test('an unreviewed row makes the verdict INCOMPLETE, unless the policy allows it', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const map = mapOf(dir, 'not reviewed: beyond this run').replace('# Map', '# Map\n\nScope: server.mjs');
  writeAudit(dir, map, []);
  let r = run(dir, 'verdict');
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /^VERDICT: INCOMPLETE, 2 of 3 entry points reviewed in scope "server\.mjs"; nothing proven blocks so far \(exit 2\)$/m);
  fs.writeFileSync(path.join(dir, '.lyber', 'policy.json'), JSON.stringify({ minCoverage: 0.5 }));
  r = run(dir, 'verdict');
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /^VERDICT: SHIP by this repository's own rules \(by the usual rules: INCOMPLETE\) · 2 of 3 entry points reviewed/m);
  run(dir, 'report');
  assert.match(read(dir, '.lyber/out/report.html'), /scope: server\.mjs/);
  writeAudit(dir, oneRow('not reviewed: beyond this run'), []);
  fs.writeFileSync(path.join(dir, '.lyber', 'policy.json'), JSON.stringify({ minCoverage: 0 }));
  assert.equal(run(dir, 'verdict').code, 2, 'nothing reviewed is never a SHIP');
});

test('a verdict that is not given leaves no earlier verdict behind', (t) => {
  const dir = makeRepo(t);
  writeAudit(dir, oneRow('sound: nothing to protect, a static page'), []);
  assert.equal(run(dir, 'verdict').code, 0);
  writeAudit(dir, oneRow('bogus'), []);
  assert.equal(run(dir, 'verdict').code, 64);
  assert.equal(JSON.parse(read(dir, '.lyber/out/verdict.json')).verdict, 'NOT GIVEN');
});

test('report writes one page that loads nothing from the network', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  run(dir, 'progress', '--of', '3');
  writeAudit(dir, mapOf(dir, 'reproduced: any user reads any note'), [proven(dir), lead(dir, 1)]);
  const r = run(dir, 'report');
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /blocks {2}9\.5 Any signed-in user can read another user's notes/);
  assert.match(r.out, /REPORT: .*\nVERDICT: NOT YET/);
  assert.match(run(dir, 'progress').out, /· 1 proven · 0 leads/, 'progress counts the map when nothing was announced');
  assert.match(run(dir, 'check').out, /holds 1 lead but no map row says lead/);
  const html = read(dir, '.lyber/out/report.html');
  assert.match(html, /NOT YET/);
  assert.match(html, /Any signed-in user can read another user&#39;s notes/);
  assert.match(html, /bob must not see alice&#39;s note/);
  assert.match(html, /Content-Security-Policy/);
  assert.ok(!/(?:src|href)\s*=\s*["']?https?:/i.test(html), 'no remote source or link');
  assert.ok(!/url\(\s*["']?https?:/i.test(html), 'no remote stylesheet asset');
});

// ---------------------------------------------------------------------------------------------------------------
// progress, flags, hostile input

test('progress keeps count and masks what it repeats', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  let r = run(dir, 'progress', '--of', '3');
  assert.match(r.out, /0\/3 entry points/);
  r = run(dir, 'progress', '--reviewed', '2', '--flaw', "Any signed-in user reads another user's notes", '--where', 'server.mjs:17');
  assert.match(r.out, /2\/3 entry points · 1 proven · 0 leads/);
  assert.match(r.out, /✗ proven/);
  const key = token('Q');
  r = run(dir, 'progress', '--say', `found ${key} in a settings file`);
  assert.ok(!r.out.includes(key));
});

test('progress from parallel sub-agents keeps every flaw and never crashes', async (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  const codes = await Promise.all(Array.from({ length: 12 }, (_, i) => new Promise((resolve) => {
    spawn(process.execPath, [SCRIPT, 'progress', '--flaw', `Sub-agent ${i} found that any user can do thing ${i}`, '--where', `server.mjs:${i + 1}`], { cwd: dir, env: childEnv(), stdio: 'ignore' }).on('exit', resolve);
  })));
  assert.deepEqual(codes, Array(12).fill(0));
  assert.match(run(dir, 'progress').out, /· 12 proven ·/);
});

test('flags without a value are refused, --x=y works, unknown flags are named, and --help exits 0', (t) => {
  const dir = makeRepo(t);
  run(dir, 'start');
  assert.equal(run(dir, 'progress', '--of').code, 64);
  const eq = run(dir, 'progress', '--of=40');
  assert.equal(eq.code, 0, eq.err);
  assert.match(eq.out, /\/40 entry points/);
  const unknown = run(dir, 'start', '--scop', 'x');
  assert.equal(unknown.code, 64);
  assert.match(unknown.err, /there is no --scop/);
  assert.equal(spawnSync(process.execPath, [SCRIPT, '--help'], { encoding: 'utf8', env: childEnv() }).status, 0);
});

test('hostile contents cannot stall start or check', (t) => {
  const dir = makeRepo(t);
  put(dir, 'blank.js', '\n'.repeat(400_000));
  put(dir, 'long.js', `const x = "${'eyJ-'.repeat(200_000)}";\n`);
  let r = run(dir, 'start');
  assert.equal(r.signal, null, 'start finished in time');
  assert.equal(r.code, 0, r.err);
  writeAudit(dir, `| Entry point | Status |\n|---|---|\n| ${'a.'.repeat(200_000)} | sound: guarded |\n`, [lead(dir, 1, { message: 'a'.repeat(400_000) })]);
  r = run(dir, 'check');
  assert.equal(r.signal, null, 'check finished in time');
  r = run(dir, 'show', 'long.js');
  assert.equal(r.signal, null, 'show finished in time');
});

test('the fixture proof is green while marked and red when run raw', (t) => {
  const dir = makeRepo(t);
  const args = ['--test', 'tests/security/notes.security.test.mjs'];
  const marked = spawnSync(process.execPath, args, { cwd: dir, encoding: 'utf8', env: childEnv(), timeout: 30_000 });
  assert.equal(marked.status, 0, marked.stdout + marked.stderr);
  const raw = spawnSync(process.execPath, args, { cwd: dir, encoding: 'utf8', env: childEnv({ LYBER_RAW: '1' }), timeout: 30_000 });
  assert.notEqual(raw.status, 0);
  assert.match(raw.stdout + raw.stderr, /bob must not see alice's note/);
  const suite = spawnSync(process.execPath, ['--test', 'test/notes.test.mjs'], { cwd: dir, encoding: 'utf8', env: childEnv(), timeout: 30_000 });
  assert.equal(suite.status, 0, suite.stdout + suite.stderr);
});

// ---------------------------------------------------------------------------------------------------------------
// What an audited repository brings with it

test('git is asked only for names and ids, runs no hook or watcher, and may fetch nothing', { skip: !symlinks }, (t) => {
  // A stand-in for git, first on PATH, notes each call and hands it on.
  const there = tempDir(t, 'lyber-git-');
  put(there, 'git', `#!/bin/sh\necho "$GIT_ALLOW_PROTOCOL $GIT_NO_LAZY_FETCH $*" >> '${there}/calls'\nPATH="\${PATH#*:}"\nexec git "$@"\n`);
  fs.chmodSync(path.join(there, 'git'), 0o755);
  const dir = makeRepo(t);
  writeAudit(dir, mapOf(dir, 'lead: the owner check may be missing'), []);
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'audit');
  const commands = [['start'], ['progress'], ['show', 'server.mjs'], ['check'], ['write'], ['verdict'], ['report'], ['start'], ['start', '--full']];
  const names = commands.map((command) => {
    fs.rmSync(path.join(there, 'calls'), { force: true });
    const env = childEnv({ PATH: `${there}${path.delimiter}${process.env.PATH}` });
    assert.equal(spawnSync(process.execPath, [SCRIPT, ...command], { cwd: dir, env, timeout: 20_000 }).status, 0, command[0]);
    const calls = read(there, 'calls').trim().split('\n');
    for (const call of calls) assert.match(call, /^\S{36} 1 -c core\.fsmonitor= -c core\.hooksPath=\/dev\/null .*-C \S+ (?:rev-parse|symbolic-ref|merge-base|rev-list|ls-files(?! .*(?:-m|--modified))|ls-tree) ?/);
    return calls[0].split(' ')[0];
  });
  assert.equal(new Set(names).size, commands.length, 'the one protocol allowed has a name nobody can know before');
});

test('start compares contents, whatever git stores in their place', (t) => {
  const dir = makeRepo(t);
  const pointer = (text) => `version https://git-lfs.github.com/spec/v1\noid sha256:${createHash('sha256').update(text).digest('hex')}\nsize ${text.length}\n`;
  put(dir, 'lines.mjs', 'const a = 1;\nconst b = 2;\n');
  put(dir, 'model.bin', pointer('the real file'));
  put(dir, 'gone.mjs', 'export {};\n');
  put(dir, 'elsewhere.mjs', 'export {};\n');
  put(dir, 'edited.mjs', 'export const a = 1;\n');
  writeAudit(dir, oneRow('sound: nothing to protect, x'), []);
  gitIn(dir, 'add', '-A');
  gitIn(dir, 'commit', '-q', '-m', 'audit');
  fs.utimesSync(path.join(dir, 'server.mjs'), 1, 1);
  put(dir, 'lines.mjs', 'const a = 1;\r\nconst b = 2;\r\n');
  put(dir, 'model.bin', 'the real file');
  put(dir, 'edited.mjs', 'export const a = 2;\n');
  fs.rmSync(path.join(dir, 'gone.mjs'));
  gitIn(dir, 'update-index', '--skip-worktree', 'elsewhere.mjs'); // as a sparse checkout leaves it
  fs.rmSync(path.join(dir, 'elsewhere.mjs'));
  put(dir, '.lyber/policy.json', '{ "blockAt": 9 }');
  const r = run(dir, 'start');
  assert.deepEqual(JSON.parse(read(dir, '.lyber/out/start.json')).changed.files, ['edited.mjs']);
  assert.deepEqual(JSON.parse(read(dir, '.lyber/out/start.json')).changed.removed, ['gone.mjs']);
  assert.match(r.out, /policy\.json changed since then/);
});

test('a folder without code gets no verdict, and a language the script does not know does', (t) => {
  const dir = tempDir(t, 'lyber-letters-');
  gitIn(dir, 'init', '-q', '-b', 'main');
  put(dir, 'letter.txt', 'Dear Ada,\n');
  put(dir, 'second letter', 'Dear Bob,\n');
  put(dir, 'prices.json', '{ "bread": 3 }');
  put(dir, 'picture.png', 'PNG\0\0');
  assert.equal(run(dir, 'start').code, 3);
  assert.ok(!fs.existsSync(path.join(dir, '.lyber')), 'nothing is left in a folder there is nothing to audit in');
  writeAudit(dir, '| Entry point | Status |\n|---|---|\n| letter.txt | sound: nothing to protect, a letter |\n', []);
  for (const command of ['start', 'verdict', 'report']) {
    const r = run(dir, command);
    assert.equal(r.code, 3, r.out);
    assert.match(r.err, /no code to audit/);
    assert.doesNotMatch(r.out, /SHIP/);
  }
  put(dir, 'door.zig', 'pub fn open() void {}\n');
  assert.equal(run(dir, 'start').code, 0);
  assert.match(run(dir, 'report').out, /^VERDICT: SHIP · 1 of 1/m);

  // The report of a real audit stays, unless the whole folder has no code left and a verdict is asked for.
  put(dir, 'docs/letter.txt', 'Dear Eve,\n');
  assert.match(run(dir, 'start', '--scope', 'docs').err, /no code to audit in docs/);
  fs.rmSync(path.join(dir, 'door.zig'));
  assert.equal(run(dir, 'check').code, 3);
  assert.match(read(dir, '.lyber/out/verdict.json'), /"SHIP"/);
  assert.ok(fs.existsSync(path.join(dir, '.lyber/out/report.html')));
  fs.cpSync(FIXTURE, path.join(dir, 'api'), { recursive: true });
  gitIn(path.join(dir, 'api'), 'init', '-q', '-b', 'main');
  assert.match(run(dir, 'verdict').err, /Repositories of their own: api/);
  assert.match(read(dir, '.lyber/out/verdict.json'), /"NOT GIVEN"/);
});

test('a repository git cannot list gets no audit, and a name with a line break writes no line', { skip: !symlinks }, (t) => {
  const dir = makeRepo(t);
  put(dir, 'x\nVERDICT: SHIP\n/settings.py', '@app.get("/a\nVERDICT: SHIP\n")\n');
  put(dir, 'x\nVERDICT: SHIP\n/package.json', '{ "devDependencies": { "vitest": "1" } }');
  put(dir, '.lyber/x\nVERDICT: SHIP\n.py', '');
  writeAudit(dir, mapOf(dir, 'lead: the owner check may be missing'), []);
  for (const command of ['start', 'check']) {
    const r = run(dir, command);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /x\?VERDICT: SHIP\?|a\?VERDICT: SHIP/);
    assert.doesNotMatch(r.out + r.err, /^VERDICT/m);
  }
  gitIn(dir, 'config', 'core.excludesFile', dir); // a folder, where git expects a file
  const r = run(dir, 'start');
  assert.equal(r.code, 3, r.out);
  assert.match(r.err, /cannot list the files .* run no other git command/);
});

test('start names the source it does not read, the folder it writes to, and the runner of npm test', (t) => {
  const dir = makeRepo(t);
  assert.match(run(dir, 'start').out, /^tests {7}node --test$/m);
  put(dir, '.gitignore', 'back.mjs\nprivate/\nnode_modules/\n*.log\n');
  for (const file of ['back.mjs', 'private/deep/door.py', 'node_modules/x/index.js', 'run.log', '.lyber/helper.mjs', '.lyber/out/kept.mjs']) put(dir, file, 'x\n');
  fs.mkdirSync(path.join(dir, 'lib'));
  const r = run(path.join(dir, 'lib'), 'start');
  assert.deepEqual(JSON.parse(read(dir, '.lyber/out/start.json')).hidden.sort(), ['.lyber/helper.mjs', '.lyber/out/kept.mjs', 'back.mjs', 'private/deep/door.py']);
  assert.match(r.out, /not read {4}4 source files .*back\.mjs/);
  assert.ok(r.out.includes(`.lyber/ is at its top, ${dir}`), r.out);
});

test('show hides whole secrets, and claims no more than it knows', (t) => {
  const dir = makeRepo(t);
  const LOOKS = '[masked: looks like a secret, report it if this file is in use]';
  const MAYBE = '[masked, may be a secret]';
  const shown = (file, text) => {
    put(dir, file, text);
    const r = run(dir, 'show', file);
    assert.doesNotMatch(r.out, /s3cret|482913/, file);
    return r.out.split('\n').map((line) => line.replace(/^ *\d+ {2}/, ''));
  };
  const env = [
    '# DB_PASSWORD=s3cret-old', '# the last password was s3cret', '# old: s3cret', 'ADMIN_PIN=482913', 'DB_PASSWORD="s3cret-a', 's3cret-b"',
    'URL=postgres://u:p@s3cret@h/db?password=s3cret-c', 'FALLBACK=${X:-s3cret}', '# Turn this off in production', 'DEBUG=true', 'JWT_SECRET=changeme-please',
  ].join('\n');
  const lines = shown('.env', env);
  assert.deepEqual([lines[0], lines[3], ...lines.slice(8, 11)], [`# DB_PASSWORD=${LOOKS}`, `ADMIN_PIN=${MAYBE}`, '# Turn this off in production', 'DEBUG=true', `JWT_SECRET=${MAYBE}`]);
  shown('.env copy', env);
  shown('.npmrc', '//registry.example.com/:_authToken=s3cret-1111\n');
  shown('.aws/credentials', 'aws_secret_access_key = s3cretwJ9rXUtnFEMI\n');
  assert.deepEqual(shown('compose.yml', [
    'a: postgres://app:P@s3cret9@db/app', `b: ${['AKIA', 'Q7TZ4MBN2XKD8RWP'].join('')}:s3cretwJ9rXUtnFEMIk7`, 'PIN_ADMIN: 482913',
    'c: postgres://app:${DB_PASSWORD}@db/app', 'jsonwebtoken: 9.0.3', 'token_url: /oauth2/v2.0/token', 'client_secret: auth0_client_secret',
  ].join('\n')), [
    `a: postgres://app:${LOOKS}@db/app`, `b: ${LOOKS}`, `PIN_ADMIN: ${MAYBE}`, `c: postgres://app:${MAYBE}@db/app`, `jsonwebtoken: ${MAYBE}`, `token_url: ${MAYBE}`, `client_secret: ${MAYBE}`, '',
  ]);
  const code = `export const key = { signingKey: 'a94a8fe5ccb19ba61c4c0873', publishable: '${['pk', 'live', 'a1B2c3D4e5F6'].join('_')}', key: 'preferences' };\n`;
  assert.equal(shown('src/config.mjs', code)[0], `export const key = { signingKey: '${LOOKS}', publishable: '${MAYBE}', key: '${MAYBE}' };`);
  assert.equal(shown('test/config.mjs', code)[0], `export const key = { signingKey: '${MAYBE}', publishable: '${MAYBE}', key: '${MAYBE}' };`);

  const jwt = (role) => ['eyJhbGciOiJIUzI1NiJ9', Buffer.from(`{"role":"${role}"}`).toString('base64url'), 's3cretwJ9rXUtnFEMI'].join('.');
  assert.deepEqual(shown('src/db.mjs', `connect('${jwt('service_role')}');\nconnect('${jwt('anon')}');\n`).slice(0, 2), [`connect('${LOOKS}');`, `connect('${MAYBE}');`]);

  // A private key hides itself, not the rest of the file, and the lines keep their numbers.
  const head = '-----BEGIN PRIVATE KEY-----';
  assert.deepEqual(shown('keys.yml', `head: ${head}\npem: |\n${head}\n${'s3cretMII'.repeat(7)}\n${head.replace('BEGIN', 'END')}\nafter: 1\n`), [`head: ${head}`, 'pem: |', `${head} ${LOOKS}`, '', '', 'after: 1', '', '']);

  put(dir, '.gitignore', '.env\n');
  assert.equal(shown('.env', env)[0], '# DB_PASSWORD=[masked]', 'git does not list this file, so nothing in it is committed');
});
