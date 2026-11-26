#!/usr/bin/env node
// Scores a lyber-audit run against a benchmark's answer key.
//   node skills/lyber-audit/tests/bench/score.mjs <audited repository> <answers.json>
// It reads <repository>/.lyber/audit/findings.json. A finding matches a planted flaw when it names the same file within
// a few lines of the answer, or the same route. The CWE is compared by family, since several numbers can fit one flaw.
import fs from 'node:fs';
import path from 'node:path';

const LINE_WINDOW = 12;
const FAMILIES = [
  { name: 'access', cwes: [284, 285, 287, 306, 425, 566, 639, 862, 863, 1220] },
  { name: 'input trusted', cwes: [20, 471, 602, 807, 913, 915] },
  { name: 'authenticity', cwes: [290, 294, 345, 347, 924] },
  { name: 'race or single action', cwes: [362, 366, 367, 820, 821, 837] },
  { name: 'server-side request', cwes: [918] },
  { name: 'limits', cwes: [400, 770, 799, 834, 1284] },
  { name: 'secrets', cwes: [259, 321, 522, 540, 798] },
];
const cweNumber = (cwe) => Number(String(cwe ?? '').replace(/^CWE-/i, ''));
const familyOf = (cwe) => FAMILIES.find((f) => f.cwes.includes(cweNumber(cwe)))?.name ?? `CWE-${cweNumber(cwe)}`;

function load(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    console.error(`score: cannot read ${file}: ${error.message}`);
    process.exit(64);
  }
}

const [repo, answersFile] = process.argv.slice(2);
if (!repo || !answersFile) {
  console.error('usage: node score.mjs <audited repository> <answers.json>');
  process.exit(64);
}
const answers = load(answersFile);
const findings = load(path.join(repo, '.lyber', 'audit', 'findings.json')).findings ?? [];

const place = (where) => {
  const m = String(where ?? '').match(/^(.*):(\d+)$/);
  return m ? { file: m[1].replace(/^\.\//, ''), line: Number(m[2]) } : { file: '', line: 0 };
};
const near = (a, b, window) => a.file === b.file && Math.abs(a.line - b.line) <= window;
const sameRoute = (finding, answer) => {
  if (!finding.entryPoint || !answer.route) return false;
  const norm = (route) => route.replace(/\s+/g, ' ').replace(/:\w+|<[^>]+>|\{[^}]+\}/g, ':id').toLowerCase().trim();
  return norm(finding.entryPoint) === norm(answer.route);
};

// Best match first: the same file and CWE family (a flaw can be cited where it starts or where it lands), then the
// same file within a few lines, then the same route. Among candidates, the closest line wins.
const used = new Set();
const pick = (answer, test) => {
  const target = { file: answer.file, line: answer.line };
  let best = -1;
  findings.forEach((f, i) => {
    if (used.has(i) || !test(f, target)) return;
    if (best < 0 || Math.abs(place(f.where).line - target.line) < Math.abs(place(findings[best].where).line - target.line)) best = i;
  });
  return best;
};
const rows = answers.flaws.map((answer) => {
  let index = pick(answer, (f, target) => place(f.where).file === target.file && familyOf(f.cwe) === familyOf(answer.cwe));
  if (index < 0) index = pick(answer, (f, target) => near(place(f.where), target, LINE_WINDOW));
  if (index < 0) index = pick(answer, (f) => sameRoute(f, answer));
  if (index >= 0) used.add(index);
  const match = index >= 0 ? findings[index] : null;
  let outcome = 'missed';
  if (match) outcome = match.kind === 'secret' || match.status === 'reproduced' ? 'proven' : 'lead';
  return { answer, match, outcome, cweFamily: match ? familyOf(match.cwe) === familyOf(answer.cwe) : false };
});
const decoys = (answers.decoys ?? []).map((decoy) => {
  const index = findings.findIndex((f, i) => !used.has(i) && near(place(f.where), { file: decoy.file, line: decoy.line }, 6));
  if (index >= 0) used.add(index);
  return { decoy, match: index >= 0 ? findings[index] : null };
});
const extras = findings.filter((_, i) => !used.has(i));

const proven = rows.filter((r) => r.outcome === 'proven').length;
const leads = rows.filter((r) => r.outcome === 'lead').length;
const flagged = decoys.filter((d) => d.match).length;

for (const r of rows) {
  const what = r.match ? `${r.match.title} (${r.match.where}, CWE-${cweNumber(r.match.cwe)}${r.cweFamily ? '' : ', other CWE family'})` : '';
  console.log(`${r.outcome.padEnd(7)} ${r.answer.id}  CWE-${cweNumber(r.answer.cwe)}  ${r.answer.file}:${r.answer.line}${what ? `  ← ${what}` : ''}`);
}
for (const d of decoys) console.log(`${d.match ? 'FLAGGED' : 'clean  '} decoy  ${d.decoy.file}:${d.decoy.line}${d.match ? `  ← ${d.match.title}` : ''}`);
for (const f of extras) console.log(`extra   ${f.status ?? f.kind}  ${f.where}  ${f.title}`);
console.log(`SCORE: ${proven}/${rows.length} planted flaws proven, ${leads} more as leads, ${flagged}/${decoys.length} decoys flagged, ${extras.length} extra findings to read by hand.`);
