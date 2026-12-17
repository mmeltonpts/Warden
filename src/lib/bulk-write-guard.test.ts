/**
 * The bulk-close review's permanent guard (0.1.32): every `wardenRiskFlag.updateMany` in src/ or scripts/
 * that can write BENIGN or SUPPRESSED must name an `id` in its where clause.
 *
 * Why: "Acknowledge all in this view" was `updateMany({ where: { state, mailbox: { endsWith } }, data: {
 * state: 'BENIGN' } })` — its scope was worked out at click time, not from what the operator saw, so one
 * click could close all 390 Investigating flags, the three FOUND ones included, and the audit kept only a
 * count. Every close is now bound to ids (a row the page rendered, a batch item, the auto-close's own row),
 * and this test fails on any new close that is not.
 *
 * A write counts as closing when its `data` sets `state` to anything other than a literal 'NEW',
 * 'INVESTIGATING' or 'CONFIRMED_COMPROMISE' (a variable, a cast, 'BENIGN', 'SUPPRESSED'), or when `data`
 * or `where` is not an object literal the test can read (a variable, a spread) — a guard that has to guess
 * must not guess in favour of closing. The id-bound auto-closes (scripts/scan-flags.ts, the verify flow in
 * scripts/verify-signins.ts) pass on their own `id` condition; ALLOW is for a reviewed exception, by file
 * and reason, and is empty.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(__dirname, '..', '..');

/** Reviewed exceptions: { file (repo-relative, forward slashes), contains (text inside the call), reason }. */
const ALLOW: ReadonlyArray<{ file: string; contains: string; reason: string }> = [];

const SAFE_STATES = new Set(['NEW', 'INVESTIGATING', 'CONFIRMED_COMPROMISE']);

/** Index just past the string/template literal starting at `i`. */
function skipString(src: string, i: number): number {
  const q = src[i];
  let j = i + 1;
  while (j < src.length) {
    const c = src[j];
    if (c === '\\') { j += 2; continue; }
    if (q === '`' && c === '$' && src[j + 1] === '{') {
      j = skipBalanced(src, j + 1, '{', '}') + 1;
      continue;
    }
    if (c === q) return j + 1;
    j++;
  }
  return j;
}

/** Index of the bracket that closes the one at `i` (src[i] === open), skipping strings and comments. */
function skipBalanced(src: string, i: number, open: string, close: string): number {
  let depth = 0;
  let j = i;
  while (j < src.length) {
    const c = src[j];
    if (c === '"' || c === "'" || c === '`') { j = skipString(src, j); continue; }
    if (c === '/' && src[j + 1] === '/') { j = src.indexOf('\n', j); if (j < 0) return src.length; continue; }
    if (c === '/' && src[j + 1] === '*') { j = src.indexOf('*/', j) + 2; if (j < 2) return src.length; continue; }
    if (c === open) depth++;
    else if (c === close) { depth--; if (depth === 0) return j; }
    j++;
  }
  return src.length;
}

/** The top-level properties of an object literal's text ("{ a: 1, b, ...c }") as [key, value] pairs. */
export function objectProps(obj: string): Array<[string, string]> | null {
  const t = obj.trim();
  if (!t.startsWith('{')) return null;
  const end = skipBalanced(t, 0, '{', '}');
  const body = t.slice(1, end);
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let j = 0; j < body.length; j++) {
    const c = body[j];
    if (c === '"' || c === "'" || c === '`') { j = skipString(body, j) - 1; continue; }
    if (c === '/' && body[j + 1] === '/') { const n = body.indexOf('\n', j); j = n < 0 ? body.length : n; continue; }
    if (c === '/' && body[j + 1] === '*') { const n = body.indexOf('*/', j); j = n < 0 ? body.length : n + 1; continue; }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) { parts.push(body.slice(start, j)); start = j + 1; }
  }
  parts.push(body.slice(start));
  const out: Array<[string, string]> = [];
  for (const raw of parts) {
    const p = raw.replace(/^\s*(\/\/[^\n]*\n\s*)*/, '').trim();
    if (!p) continue;
    if (p.startsWith('...')) { out.push(['...', p.slice(3)]); continue; }
    // The first top-level colon separates key and value.
    let d = 0;
    let colon = -1;
    for (let j = 0; j < p.length; j++) {
      const c = p[j];
      if (c === '"' || c === "'" || c === '`') { j = skipString(p, j) - 1; continue; }
      if ('([{'.includes(c)) d++;
      else if (')]}'.includes(c)) d--;
      else if (c === ':' && d === 0) { colon = j; break; }
    }
    if (colon < 0) out.push([p, p]); // shorthand
    else out.push([p.slice(0, colon).trim().replace(/^['"]|['"]$/g, ''), p.slice(colon + 1).trim()]);
  }
  return out;
}

export interface Violation { file: string; line: number; why: string; call: string }

/** [start, end) of every comment and string literal, so a mention there is not read as a call. */
function inertRanges(src: string): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  let j = 0;
  while (j < src.length) {
    const c = src[j];
    if (c === '"' || c === "'" || c === '`') { const e = skipString(src, j); out.push([j, e]); j = e; continue; }
    if (c === '/' && src[j + 1] === '/') { const n = src.indexOf('\n', j); const e = n < 0 ? src.length : n; out.push([j, e]); j = e; continue; }
    if (c === '/' && src[j + 1] === '*') { const n = src.indexOf('*/', j); const e = n < 0 ? src.length : n + 2; out.push([j, e]); j = e; continue; }
    j++;
  }
  return out;
}

/** Every wardenRiskFlag.updateMany call in `src` that may close a flag, and whether it is id-bound. */
export function scanSource(file: string, src: string): { closing: number; violations: Violation[] } {
  const re = /\bwardenRiskFlag\s*\.\s*updateMany\s*\(/g;
  const violations: Violation[] = [];
  const inert = inertRanges(src);
  let closing = 0;
  for (let m = re.exec(src); m; m = re.exec(src)) {
    const at = m.index;
    if (inert.some(([s, e]) => at >= s && at < e)) continue;
    const open = m.index + m[0].length - 1;
    const close = skipBalanced(src, open, '(', ')');
    const arg = src.slice(open + 1, close);
    const line = src.slice(0, m.index).split('\n').length;
    const call = arg.replace(/\s+/g, ' ').trim().slice(0, 200);
    const fail = (why: string) => {
      if (ALLOW.some((a) => a.file === file && arg.includes(a.contains))) return;
      violations.push({ file, line, why, call });
    };
    const props = objectProps(arg);
    if (!props) { closing++; fail('the argument is not an object literal'); continue; }
    const data = props.find(([k]) => k === 'data')?.[1];
    const where = props.find(([k]) => k === 'where')?.[1];
    if (props.some(([k]) => k === '...')) { closing++; fail('the argument spreads an unknown object'); continue; }
    if (data === undefined) { closing++; fail('no readable data'); continue; }
    const dataProps = objectProps(data);
    let closes: boolean;
    if (!dataProps || dataProps.some(([k]) => k === '...')) closes = true;
    else {
      const st = dataProps.find(([k]) => k === 'state')?.[1];
      if (st === undefined) closes = false;
      else {
        const lit = /^['"]([A-Z_]+)['"]$/.exec(st.trim());
        closes = !(lit && SAFE_STATES.has(lit[1]));
      }
    }
    if (!closes) continue;
    closing++;
    if (where === undefined) { fail('a closing write with no where'); continue; }
    const whereProps = objectProps(where);
    if (!whereProps) { fail('a closing write whose where is not an object literal'); continue; }
    // A spread can carry (or override) an `id` the test cannot read: never id-bound.
    if (whereProps.some(([k]) => k === '...')) { fail('a closing write whose where spreads an unknown object'); continue; }
    const ids = whereProps.filter(([k]) => k === 'id');
    if (!ids.length) { fail('a closing write (BENIGN / SUPPRESSED / a variable state) without an id in its where'); continue; }
    const bad = ids.find(([, v]) => !idBinds(v));
    if (bad) fail(`a closing write whose id condition does not bind it to ids ("id: ${bad[1].slice(0, 60)}") — only an id, a member such as f.id, a string, or { in: … }`);
  }
  return { closing, violations };
}

/**
 * The second rule (review of 0.1.32): a write that can move a flag OUT of a bulk close — it sets a state
 * other than a literal BENIGN / SUPPRESSED on a row that may be BENIGN (its where does not pin a literal
 * 'NEW') — must also write `closeBatch`. closeBatch means "this flag's CURRENT Benign came from that
 * batch"; left behind, a person's later one-by-one verdict is undone by the automatic reopen, which then
 * emails that nobody read it. A person's verdict on /risk, Reopen batch, the automatic reopen and the
 * verification ALARM pull-back all clear it.
 */
export function scanCloseBatch(file: string, src: string): Violation[] {
  const re = /\bwardenRiskFlag\s*\.\s*updateMany\s*\(/g;
  const out: Violation[] = [];
  const inert = inertRanges(src);
  for (let m = re.exec(src); m; m = re.exec(src)) {
    if (inert.some(([s, e]) => m!.index >= s && m!.index < e)) continue;
    const open = m.index + m[0].length - 1;
    const arg = src.slice(open + 1, skipBalanced(src, open, '(', ')'));
    const line = src.slice(0, m.index).split('\n').length;
    const call = arg.replace(/\s+/g, ' ').trim().slice(0, 200);
    const props = objectProps(arg);
    const data = props?.find(([k]) => k === 'data')?.[1];
    const where = props?.find(([k]) => k === 'where')?.[1] ?? '';
    const dataProps = data ? objectProps(data) : null;
    if (!dataProps) continue; // unreadable shapes are the first rule's business
    const st = dataProps.find(([k]) => k === 'state')?.[1];
    if (st === undefined) continue;
    if (/^['"](BENIGN|SUPPRESSED)['"]$/.test(st.trim())) continue;
    if (/\bstate:\s*['"]NEW['"]/.test(where)) continue;
    if (!dataProps.some(([k]) => k === 'closeBatch')) {
      out.push({ file, line, why: 'a write that can move a flag out of BENIGN does not clear closeBatch', call });
    }
  }
  return out;
}

/** A plain identifier or a member chain (`id`, `f.id`, `i.flagId`) — no optional chaining, no index. */
const ID_REF = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/;

/**
 * Whether an `id:` value binds the write to particular rows. Accepted: an identifier or member chain, a
 * string literal, or an object whose ONLY key is `in` (with something other than `undefined`). Refused:
 * `undefined` (Prisma drops the condition: every row matches), `null`, `not`, `notIn`, `gt`/`lt`, `contains`,
 * `startsWith`, optional chaining, an index, a call, a spread — each a cosmetic id that matches almost every
 * row (review of 0.1.32: `{ id: { notIn: [] } }` passed and closed every flag).
 */
export function idBinds(value: string): boolean {
  const v = value.trim();
  if (v === 'undefined' || v === 'null') return false;
  if (ID_REF.test(v)) return true;
  if (/^(['"])[^'"]+\1$/.test(v)) return true;
  if (v.startsWith('{')) {
    const props = objectProps(v);
    if (!props || props.length !== 1) return false;
    const [k, x] = props[0];
    return k === 'in' && x.trim() !== '' && x.trim() !== 'undefined' && x.trim() !== 'null';
  }
  return false;
}

function walk(dir: string, out: string[]): void {
  for (const d of readdirSync(dir)) {
    if (d === 'node_modules' || d === '.next') continue;
    const p = path.join(dir, d);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(p) && !/\.test\.tsx?$/.test(p) && !/\.fixtures\.ts$/.test(p)) out.push(p);
  }
}

describe('static guard: a risk flag is closed in bulk only by id', () => {
  const files: string[] = [];
  for (const d of ['src', 'scripts']) if (existsSync(path.join(ROOT, d))) walk(path.join(ROOT, d), files);
  const results = files.map((f) => {
    const rel = path.relative(ROOT, f).split(path.sep).join('/');
    return { rel, ...scanSource(rel, readFileSync(f, 'utf8')) };
  });

  it('every wardenRiskFlag.updateMany that can write BENIGN or SUPPRESSED has an id condition', () => {
    expect(results.flatMap((r) => r.violations)).toEqual([]);
  });

  it('is not vacuous: it sees the known id-bound closes', () => {
    const closingIn = (rel: string) => results.find((r) => r.rel === rel)?.closing ?? 0;
    expect(closingIn('scripts/scan-flags.ts')).toBeGreaterThanOrEqual(1);
    expect(closingIn('scripts/verify-signins.ts')).toBeGreaterThanOrEqual(1);
    expect(closingIn('src/lib/bulk-close.ts')).toBeGreaterThanOrEqual(2);
    expect(closingIn('src/lib/backlog-close.ts')).toBeGreaterThanOrEqual(1); // 0.1.34: the one-time backlog close, by batch item id
    expect(closingIn('src/lib/person-review.ts')).toBeGreaterThanOrEqual(1); // 0.1.34: the per-person review card, by the account's flag ids
    expect(closingIn('src/app/risk/page.tsx')).toBeGreaterThanOrEqual(1); // setState: one flag, by id
  });

  it('the reviewed exceptions are empty — the id-bound auto-closes pass on their own', () => {
    expect(ALLOW).toEqual([]);
  });

  it('every write that can move a flag out of BENIGN clears closeBatch (a person\'s verdict, reopen, verify ALARM)', () => {
    const all = files.flatMap((f) => {
      const rel = path.relative(ROOT, f).split(path.sep).join('/');
      return scanCloseBatch(rel, readFileSync(f, 'utf8'));
    });
    expect(all).toEqual([]);
    // Not vacuous: the writes it is about are there, and do clear it.
    const src = (rel: string) => readFileSync(path.join(ROOT, rel), 'utf8');
    for (const rel of ['src/app/risk/page.tsx', 'src/lib/bulk-close.ts', 'src/lib/bulk-reopen.ts', 'scripts/verify-signins.ts']) {
      expect(src(rel), rel).toMatch(/closeBatch: null/);
    }
  });
});

describe('the closeBatch rule reads the shapes that matter', () => {
  it('fails a person\'s verdict or a reopen that leaves closeBatch behind; passes NEW-only moves and closes', () => {
    expect(scanCloseBatch('x.ts', `prisma.wardenRiskFlag.updateMany({ where: { id, state: from }, data: { state: next, reviewedBy: u } })`)).toHaveLength(1);
    expect(scanCloseBatch('x.ts', `db.wardenRiskFlag.updateMany({ where: { id: r.id, state: 'BENIGN' }, data: { state: 'INVESTIGATING', owner: null } })`)).toHaveLength(1);
    expect(scanCloseBatch('x.ts', `db.wardenRiskFlag.updateMany({ where: { id: r.id, state: 'BENIGN' }, data: { state: 'INVESTIGATING', closeBatch: null } })`)).toEqual([]);
    expect(scanCloseBatch('x.ts', `prisma.wardenRiskFlag.updateMany({ where: { id, state: 'NEW' }, data: { state: 'INVESTIGATING' } })`)).toEqual([]);
    expect(scanCloseBatch('x.ts', `prisma.wardenRiskFlag.updateMany({ where: { id }, data: { state: 'BENIGN', closeBatch: b.id } })`)).toEqual([]);
    expect(scanCloseBatch('x.ts', `prisma.wardenRiskFlag.updateMany({ where: { id }, data: { owner: null } })`)).toEqual([]);
  });
});

describe('the guard reads the shapes that matter', () => {
  const check = (src: string) => scanSource('x.ts', src);
  it('fails the old "Acknowledge all" shape and its variants', () => {
    expect(check(`await prisma.wardenRiskFlag.updateMany({ where: scope, data: { state: 'BENIGN' as never, reviewedBy: u.email } });`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { state: st, mailbox: { endsWith: s } }, data: { state: 'BENIGN' } })`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { mailbox }, data: { state: 'SUPPRESSED' } })`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { mailbox }, data: { state: next } })`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { mailbox }, data: patch })`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { mailbox }, data: { ...patch } })`).violations).toHaveLength(1);
    expect(check(`prisma.wardenRiskFlag.updateMany(args)`).violations).toHaveLength(1);
    // An id buried in a nested clause is not an id condition.
    expect(check(`tx.wardenRiskFlag . updateMany({ where: { AND: [{ id: x }] }, data: { state: 'BENIGN' } })`).violations).toHaveLength(1);
  });
  it('fails a cosmetic id: one that matches (almost) every row is not a binding (review of 0.1.32)', () => {
    const shapes = [
      `prisma.wardenRiskFlag.updateMany({ where: { id: { notIn: [] } }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { not: 'x' }, state: 'INVESTIGATING' }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: undefined, state: 'NEW' }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: null }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { gt: '' } }, data: { state: 'SUPPRESSED' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { contains: 'c' } }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { startsWith: '' } }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { in: ids, not: 'x' } }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: { in: undefined } }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: f?.id }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: ids[0] }, data: { state: 'BENIGN' } })`,
      `prisma.wardenRiskFlag.updateMany({ where: { id: pick() }, data: { state: 'BENIGN' } })`,
      // A spread can override the id.
      `prisma.wardenRiskFlag.updateMany({ where: { id, ...rest }, data: { state: 'BENIGN' } })`,
      // Two id keys: the last wins, so both must bind.
      `prisma.wardenRiskFlag.updateMany({ where: { id: f.id, id: { notIn: [] } }, data: { state: 'BENIGN' } })`
    ];
    for (const src of shapes) expect(check(src).violations, src).toHaveLength(1);
  });
  it('passes id-bound closes and non-closing writes', () => {
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { id, state: from }, data: { state: next } })`).violations).toEqual([]);
    expect(check(`tx.wardenRiskFlag.updateMany({ where: { id: f.id, AND: [{ state: 'NEW' }] }, data: { state: 'BENIGN', notes: \`\${n} | [x (y)]\` } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { id: { in: ids } }, data: { state: 'BENIGN' } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { id: i.flagId, state: 'NEW' }, data: { state: 'BENIGN' } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { id: 'flag-1' }, data: { state: 'BENIGN' } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { id: { in: [...closed] } }, data: { state: 'BENIGN' } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { state: 'NEW', mailbox: { in: m } }, data: { state: 'INVESTIGATING' } })`).violations).toEqual([]);
    expect(check(`prisma.wardenRiskFlag.updateMany({ where: { owner: null }, data: { owner: 'x', ownedAt: now } })`).violations).toEqual([]);
    // A comment or a string mentioning the call does not confuse the bracket matching.
    expect(check(`// wardenRiskFlag.updateMany( is fine here\nconst s = ')';\nprisma.wardenRiskFlag.updateMany({ where: { id }, data: { state: 'BENIGN' } })`).violations).toEqual([]);
  });
});
