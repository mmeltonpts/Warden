/**
 * The GAM launch guard (0.1.37, spec L8): every GAM run goes through src/lib/gam-exec.ts `runGam`, which writes the
 * run ledger's start row BEFORE GAM starts and exactly one end row after. The key watch matches each use of Warden's
 * own key to a ledgered run, so a launch that bypasses runGam is a use the reconcile cannot explain — and, in alarm
 * mode, an alarm on Warden's own work.
 *
 * What this checks:
 *   1. outside comments, no `child_process` (import, require or the string of a dynamic import), spawnSync,
 *      execFileSync, execSync or fork( in src/ or scripts/ (*.fixtures.ts included; only *.test.* files are skipped)
 *      except in ALLOWED (gam-exec.ts, ai.ts, systemctl.ts);
 *   2. the two non-GAM launchers never mention GAM, and spawn exactly the program they are for;
 *   3. gam-exec.ts has exactly one spawn(, `await ledger.start(` before it inside runGam, and ledger.finish( reached
 *      from both its 'close' and its 'error' handler;
 *   4. not vacuous: each rerouted launch site imports gam-exec or gam-read; ALLOWED has exactly three entries, all
 *      present;
 *   5. package.json carries no other launcher library (execa, cross-spawn, zx, shelljs, node-pty);
 *   6. behaviour, with spawn and the ledger mocked, for every public entry point that launches GAM: ledger.start
 *      before spawn, one finish per run on close, on the timeout and on a spawn error, no spawn when the start row
 *      cannot be written, an unknown argument shape refused without spawning;
 *   7. the shell scripts' GAM lines (deploy/*.sh, docker/*.sh) match a reviewed list, so a new one is reviewed;
 *   and the ledger is append-only: no update, updateMany or upsert of WardenGamRun / WardenGamRunEnd anywhere, and
 *   no delete outside the retention prune.
 *
 * A tripwire for honest mistakes, like bulk-write-guard.test.ts: a module name built from strings, a hand-typed GAM or
 * forged ledger rows are what the runtime reconcile catches. Every failure names file:line, so a failing run is the
 * worklist.
 */
import { describe, it, expect, vi, beforeEach, afterEach, afterAll, beforeAll } from 'vitest';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { readFileSync, readdirSync, statSync, existsSync, rmSync } from 'node:fs';
import path from 'node:path';
// The TypeScript 6 compiler API. TypeScript 7 has none, which is why Warden stays on 6 for now
// (README, 0.1.47; .github/dependabot.yml).
import ts from 'typescript';

const ROOT = path.resolve(__dirname, '..', '..');
const SELF = 'src/lib/gam-launch-guard.test.ts';

/** The only files that may hold a child-process launch, and what each launches. Exactly three. */
const ALLOWED: Readonly<Record<string, string>> = {
  'src/lib/gam-exec.ts': 'GAM (runGam — the one GAM launcher)',
  'src/lib/ai.ts': 'the AI CLI (claude / codex)',
  'src/lib/systemctl.ts': 'systemctl (the scheduler unit\'s host gate read)'
};

/** Every file that launched GAM in v0.1.36 (map §1), plus the by-hand wrapper: each must now go through gam-exec or gam-read. */
const REROUTED = [
  'src/lib/gam.ts', 'src/lib/gam-read.ts', 'src/lib/gam-mailbox.ts', 'src/lib/user-actions.ts', 'src/lib/setup-checks.ts',
  'src/lib/worker.ts', 'src/lib/loginscan.ts',
  'scripts/gam-check.ts', 'scripts/ingest-reports.ts', 'scripts/preflight.ts', 'scripts/queue-student-vpn.ts', 'scripts/scan-admins.ts',
  'scripts/scan-exfil.ts', 'scripts/scan-exports.ts', 'scripts/scan-forwarding.ts', 'scripts/scan-logins.ts', 'scripts/sync-quarantine.ts',
  'scripts/gam.ts'
];
/** These two must import gam-exec itself (gam-read imports gam.ts, so gam.ts reaching gam-read would be a cycle). */
const MUST_IMPORT_EXEC = ['src/lib/gam.ts', 'src/lib/gam-read.ts', 'scripts/gam.ts'];

// ─── source helpers ──────────────────────────────────────────────────────────

const rel = (abs: string) => path.relative(ROOT, abs).split(path.sep).join('/');
const read = (r: string) => readFileSync(path.join(ROOT, r), 'utf8');

function walk(dir: string, out: string[], opts: { tests: boolean }): void {
  if (!existsSync(dir)) return;
  for (const d of readdirSync(dir)) {
    if (d === 'node_modules' || d === '.next') continue;
    const p = path.join(dir, d);
    if (statSync(p).isDirectory()) walk(p, out, opts);
    else if (/\.(ts|tsx|js|mjs|cjs)$/.test(p) && !/\.d\.ts$/.test(p)) {
      const isTest = /\.test\.[cm]?[tj]sx?$/.test(p) || /\.fixtures\.ts$/.test(p);
      if (opts.tests || !isTest) out.push(p);
    }
  }
}
function sources(opts: { tests: boolean }): string[] {
  const out: string[] = [];
  for (const d of ['src', 'scripts']) walk(path.join(ROOT, d), out, opts);
  return out.map(rel).sort();
}

function sourceFile(file: string, text: string): ts.SourceFile {
  const kind = /\.tsx$/.test(file) ? ts.ScriptKind.TSX : /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
}

const stripped = new Map<string, string>();

/** The text with every comment blanked (newlines kept, so line numbers hold); strings and code untouched. */
export function stripComments(file: string, text: string): string {
  const key = `${file}\0${text.length}\0${text}`;
  const hit = stripped.get(key);
  if (hit !== undefined) return hit;
  const out = stripCommentsUncached(file, text);
  stripped.set(key, out);
  return out;
}

function stripCommentsUncached(file: string, text: string): string {
  const sf = sourceFile(file, text);
  const ranges = new Map<number, number>();
  const add = (rs: ts.CommentRange[] | undefined) => rs?.forEach((r) => ranges.set(r.pos, r.end));
  const visit = (n: ts.Node) => {
    add(ts.getLeadingCommentRanges(text, n.getFullStart()));
    add(ts.getTrailingCommentRanges(text, n.getEnd()));
    for (const c of n.getChildren(sf)) visit(c);
  };
  visit(sf);
  const chars = text.split('');
  for (const [s, e] of ranges) for (let i = s; i < e; i++) if (chars[i] !== '\n' && chars[i] !== '\r') chars[i] = ' ';
  return chars.join('');
}

const lineOf = (text: string, at: number) => text.slice(0, at).split('\n').length;

export interface Hit { file: string; line: number; what: string }

/** Point 1: the ability to launch, not a call shape. */
const LAUNCH = [/\bchild_process\b/g, /\bspawnSync\b/g, /\bexecFileSync\b/g, /\bexecSync\b/g, /\bfork\(/g];

export function launchHits(file: string, text: string): Hit[] {
  const code = stripComments(file, text);
  const hits: Hit[] = [];
  for (const re of LAUNCH) {
    re.lastIndex = 0;
    for (let m = re.exec(code); m; m = re.exec(code)) hits.push({ file, line: lineOf(code, m.index), what: m[0] });
  }
  return hits.sort((a, b) => a.line - b.line);
}

/** The first argument's text of every call to one of `names` (an identifier or a member ending in it). */
function callFirstArgs(file: string, text: string, names: readonly string[]): Array<{ name: string; arg: string; line: number }> {
  const sf = sourceFile(file, text);
  const out: Array<{ name: string; arg: string; line: number }> = [];
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n)) {
      const callee = n.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : '';
      if (names.includes(name)) {
        out.push({ name, arg: n.arguments[0]?.getText(sf) ?? '', line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1 });
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** Module specifiers a file imports (static import/export from, dynamic import(), require()). */
function importsOf(file: string, text: string): string[] {
  const sf = sourceFile(file, text);
  const out: string[] = [];
  const visit = (n: ts.Node) => {
    if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) out.push(n.moduleSpecifier.text);
    if (ts.isCallExpression(n) && (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === 'require'))) {
      const a = n.arguments[0];
      if (a && ts.isStringLiteral(a)) out.push(a.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

// ─── 1. no launch outside the three allowed files ────────────────────────────

describe('L8.1 — no child process outside gam-exec.ts, ai.ts and systemctl.ts', () => {
  // *.fixtures.ts are scanned too: a "fixtures" name is no exemption — production code can import one, and a launch in
  // a file so named would otherwise pass unseen (they mention child_process only in comments, which are ignored).
  const files = [...new Set([...sources({ tests: false }), ...sources({ tests: true }).filter((f) => /\.fixtures\.ts$/.test(f))])].sort();

  it('scans the *.fixtures.ts files as well as production code', () => {
    const fixtures = sources({ tests: true }).filter((f) => /\.fixtures\.ts$/.test(f));
    expect(fixtures).toContain('src/lib/gam-fake.fixtures.ts');
    for (const f of fixtures) expect(files, f).toContain(f);
  });

  it('every launch capability in src/ and scripts/ is in an ALLOWED file (the failure lists each file:line still to reroute)', () => {
    const offending = files
      .filter((f) => !Object.prototype.hasOwnProperty.call(ALLOWED, f))
      .flatMap((f) => launchHits(f, read(f)))
      .map((h) => `${h.file}:${h.line}: ${h.what} — route this GAM launch through runGam (src/lib/gam-exec.ts) or a gam-read/gam wrapper`);
    expect(offending).toEqual([]);
  });

  it('reads the shapes that matter: imports, require, a dynamic import string, sync launches, fork — and never a comment', () => {
    const shapes: Array<[string, number]> = [
      [`import { spawn } from 'node:child_process';`, 1],
      [`import * as cp from "child_process";`, 1],
      [`const cp = require('child_process');`, 1],
      [`const { execFile } = await import('node:child_process');`, 1],
      [`const m = 'node:' + 'child_process';`, 1],
      [`r = spawnSync(p, a);`, 1],
      [`execFileSync(p);`, 1],
      [`execSync('gam version');`, 1],
      [`cluster.fork();`, 1],
      [`// import { spawn } from 'node:child_process'\n/* spawnSync( execSync */ const x = 1;`, 0],
      [`const url = 'http://example.org/x'; // child_process`, 0],
      [`const s = \`\${a}/* not a comment child_process */\`;`, 1]
    ];
    for (const [src, n] of shapes) expect(launchHits('x.ts', src), src).toHaveLength(n);
  });
});

// ─── 2. the two non-GAM launchers ────────────────────────────────────────────

describe('L8.2 — the non-GAM launchers cannot launch GAM', () => {
  const EXPECTED_FIRST_ARG: Record<string, string> = { 'src/lib/ai.ts': 'bin', 'src/lib/systemctl.ts': "'systemctl'" };

  it.each(Object.keys(EXPECTED_FIRST_ARG))('%s never mentions GAM and spawns only its own program', (f) => {
    expect(existsSync(path.join(ROOT, f)), `${f} must exist (move scan-exports' systemctl call into src/lib/systemctl.ts)`).toBe(true);
    const text = read(f);
    const code = stripComments(f, text);
    for (const word of ['gamPath', 'assertGamPath', 'GAM_EXECUTABLE', 'gam-exec']) {
      expect(code.includes(word), `${f} mentions ${word}`).toBe(false);
    }
    const calls = callFirstArgs(f, text, ['spawn', 'execFile', 'exec', 'spawnSync', 'execFileSync', 'execSync', 'fork']);
    expect(calls.length, `${f} launches nothing?`).toBeGreaterThan(0);
    for (const c of calls) {
      expect(`${f}:${c.line} ${c.name}(${c.arg}, …)`).toBe(`${f}:${c.line} spawn(${EXPECTED_FIRST_ARG[f]}, …)`);
    }
  });
});

// ─── 3. the choke point itself ───────────────────────────────────────────────

/** Does `fn` reach ledger.finish( — directly, or through a local function of runGam (up to three calls deep)? */
function reachesFinish(sf: ts.SourceFile, fn: ts.Node, locals: Map<string, ts.Node>, depth = 0): boolean {
  if (depth > 3) return false;
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isCallExpression(n)) {
      const c = n.expression;
      if (ts.isPropertyAccessExpression(c) && c.name.text === 'finish' && ts.isIdentifier(c.expression) && c.expression.text === 'ledger') {
        found = true;
        return;
      }
      if (ts.isIdentifier(c) && locals.has(c.text) && reachesFinish(sf, locals.get(c.text)!, locals, depth + 1)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(fn);
  return found;
}

describe('L8.3 — gam-exec.ts: one spawn, the start row before it, an end row from close and from error', () => {
  const F = 'src/lib/gam-exec.ts';
  const text = read(F);
  const sf = sourceFile(F, text);

  it('exactly one spawn( outside comments', () => {
    const code = stripComments(F, text);
    const at = [...code.matchAll(/\bspawn\s*\(/g)].map((m) => `${F}:${lineOf(code, m.index!)}`);
    expect(at).toHaveLength(1);
    expect(callFirstArgs(F, text, ['spawn']).map((c) => c.arg)).toEqual(['gamPath']);
  });

  it('inside runGam: `await ledger.start(` comes before spawn(, and both close and error reach ledger.finish(', () => {
    let runGam: ts.FunctionDeclaration | undefined;
    sf.forEachChild((n) => { if (ts.isFunctionDeclaration(n) && n.name?.text === 'runGam') runGam = n; });
    expect(runGam, 'runGam is a top-level function of gam-exec.ts').toBeDefined();
    let startAt = -1;
    let spawnAt = -1;
    const locals = new Map<string, ts.Node>();
    const handlers: Record<string, ts.Node[]> = { close: [], error: [] };
    const visit = (n: ts.Node) => {
      if (ts.isAwaitExpression(n) && ts.isCallExpression(n.expression)) {
        const c = n.expression.expression;
        if (ts.isPropertyAccessExpression(c) && c.name.text === 'start' && ts.isIdentifier(c.expression) && c.expression.text === 'ledger' && startAt < 0) startAt = n.getStart(sf);
      }
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'spawn') spawnAt = n.getStart(sf);
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) locals.set(n.name.text, n.initializer);
      if (ts.isFunctionDeclaration(n) && n.name && n !== runGam) locals.set(n.name.text, n);
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ['on', 'once'].includes(n.expression.name.text)) {
        const ev = n.arguments[0];
        const h = n.arguments[1];
        if (ev && ts.isStringLiteral(ev) && (ev.text === 'close' || ev.text === 'error') && h) handlers[ev.text].push(h);
      }
      ts.forEachChild(n, visit);
    };
    visit(runGam!);
    expect(startAt, '`await ledger.start(` inside runGam').toBeGreaterThan(-1);
    expect(spawnAt, 'spawn( inside runGam').toBeGreaterThan(-1);
    expect(startAt).toBeLessThan(spawnAt);
    // The process's handlers (the output files' 'error' listeners are not the process's).
    const reaches = (k: 'close' | 'error') => handlers[k].some((h) => reachesFinish(sf, h, locals));
    expect(reaches('close'), "the 'close' handler reaches ledger.finish(").toBe(true);
    expect(reaches('error'), "the 'error' handler reaches ledger.finish(").toBe(true);
  });
});

// ─── 4. not vacuous ──────────────────────────────────────────────────────────

describe('L8.4 — not vacuous', () => {
  it('ALLOWED has exactly three entries, and every one exists', () => {
    expect(Object.keys(ALLOWED).sort()).toEqual(['src/lib/ai.ts', 'src/lib/gam-exec.ts', 'src/lib/systemctl.ts']);
    for (const f of Object.keys(ALLOWED)) expect(existsSync(path.join(ROOT, f)), `${f} must exist`).toBe(true);
  });

  it('the scan sees the allowed launchers it exempts (so an empty violation list means something)', () => {
    const files = sources({ tests: false });
    for (const f of ['src/lib/gam-exec.ts', 'src/lib/ai.ts']) {
      expect(files).toContain(f);
      expect(launchHits(f, read(f)).length, f).toBeGreaterThan(0);
    }
    expect(files.length).toBeGreaterThan(100);
  });

  it.each(REROUTED)('%s launches GAM only through gam-exec / gam-read', (f) => {
    expect(existsSync(path.join(ROOT, f)), `${f} must exist`).toBe(true);
    const specs = importsOf(f, read(f));
    const via = specs.filter((s) => /(^|\/)gam-(exec|read)$/.test(s));
    expect(via, `${f} imports neither gam-exec nor gam-read (imports: ${specs.join(', ')})`).not.toEqual([]);
    if (MUST_IMPORT_EXEC.includes(f)) expect(specs.some((s) => /(^|\/)gam-exec$/.test(s)), `${f} must import gam-exec itself`).toBe(true);
    expect(launchHits(f, read(f)).map((h) => `${h.file}:${h.line}: ${h.what}`)).toEqual([]);
  });

  it('gam-exec.ts imports only the path allow-list, the target, the ledger, the context and errText — never gam.ts', () => {
    const specs = importsOf('src/lib/gam-exec.ts', read('src/lib/gam-exec.ts')).filter((s) => s.startsWith('.'));
    expect(specs.sort()).toEqual(['./errors', './exec-path', './gam-context', './gam-ledger', './gam-target']);
  });
});

// ─── 5. no other launcher library ────────────────────────────────────────────

describe('L8.5 — no launcher library in package.json', () => {
  it('no execa, cross-spawn, zx, shelljs or node-pty', () => {
    const pkg = JSON.parse(read('package.json')) as Record<string, Record<string, string> | undefined>;
    const deps = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'].flatMap((k) => Object.keys(pkg[k] ?? {}));
    for (const banned of ['execa', 'cross-spawn', 'zx', 'shelljs', 'node-pty']) expect(deps, banned).not.toContain(banned);
  });
});

// ─── 7. the shell scripts' GAM lines ─────────────────────────────────────────

/**
 * Every line of deploy/*.sh and docker/*.sh that runs GAM (or names its binary), as reviewed for 0.1.37. These run
 * GAM interactively at install time, outside the ledger (map §1 I): their uses show as unledgered until the ledger
 * starts, which is why the reconcile ignores events before gam_ledger_since and starts in measure mode. A new line
 * here is a new GAM use outside the ledger: review it, then add it.
 */
const REVIEWED_SHELL_GAM: ReadonlyArray<{ file: string; line: string; why: string }> = [
  { file: 'deploy/gam-setup.sh', line: 'GAM="$GAM_DIR/gam"', why: 'names the binary; runs nothing' },
  { file: 'deploy/gam-setup.sh', line: 'gam_as() { sudo -u "$APP_USER" -H "$GAM" "$@"; }', why: 'the wrapper: GAM as the warden user' },
  { file: 'deploy/gam-setup.sh', line: 'if [[ -x "$GAM" ]]; then', why: 'tests the binary exists; runs nothing' },
  { file: 'deploy/gam-setup.sh', line: 'log "GAM7 already installed: $("$GAM" version 2>/dev/null | head -1 || echo "$GAM")"', why: 'gam version: no API call' },
  { file: 'deploy/gam-setup.sh', line: '[[ -x "$GAM" ]] || die "GAM7 did not install to ${GAM}"', why: 'tests the binary exists' },
  { file: 'deploy/gam-setup.sh', line: 'gam_as config no_browser true save >/dev/null 2>&1 || true', why: 'GAM config only' },
  { file: 'deploy/gam-setup.sh', line: 'gam_as create project "$ADMIN"', why: 'install: creates the project and the key (interactive)' },
  { file: 'deploy/gam-setup.sh', line: 'if gam_as info domain >/dev/null 2>&1; then', why: 'install: admin OAuth check (no delegation)' },
  { file: 'deploy/gam-setup.sh', line: 'log "already done: $(gam_as info domain 2>/dev/null | grep -i \'Primary Domain\' | head -1)"', why: 'install: admin OAuth read' },
  { file: 'deploy/gam-setup.sh', line: 'gam_as oauth create "$ADMIN"', why: 'install: admin OAuth consent (interactive)' },
  { file: 'deploy/gam-setup.sh', line: 'gam_as info domain >/dev/null || die "admin authorisation did not work — re-run this script"', why: 'install: admin OAuth check' },
  { file: 'deploy/gam-setup.sh', line: 'if gam_as user "$TEST" check serviceaccount >/tmp/warden-gam-check.$$ 2>&1 && ! grep -q \'\\bFAIL\\b\' /tmp/warden-gam-check.$$; then', why: 'install: delegation check as the admin (unledgered, before the ledger starts)' },
  { file: 'deploy/gam-setup.sh', line: 'if gam_as user "$TEST" check serviceaccount >/tmp/warden-gam-check.$$ 2>&1 && ! grep -q \'\\bFAIL\\b\' /tmp/warden-gam-check.$$; then', why: 'install: the same check after the admin authorises' },
  { file: 'deploy/gam-setup.sh', line: 'GAM path for the setup wizard:  ${GAM}', why: 'text shown to the installer' },
  { file: 'deploy/gam-setup.sh', line: 'Re-test any time:               sudo -u ${APP_USER} -H ${GAM} user ${TEST} check serviceaccount', why: 'text shown to the installer (README: use npm run gam instead)' },
  { file: 'deploy/install.sh', line: 'if [[ -x "$GAM_DIR/gam" ]] && sudo -u "$APP_USER" -H "$GAM_DIR/gam" info domain >/dev/null 2>&1; then', why: 'every install/upgrade: admin OAuth check (info domain, no delegation, so no event under the service account)' },
  { file: 'docker/gam-setup.sh', line: 'GAM=/opt/gam7/gam', why: 'names the binary; runs nothing' },
  { file: 'docker/gam-setup.sh', line: 'gam_as() { setpriv --reuid=warden --regid=warden --init-groups -- "$GAM" "$@"; }', why: 'the wrapper (root in the container)' },
  { file: 'docker/gam-setup.sh', line: 'gam_as() { "$GAM" "$@"; }', why: 'the wrapper (already the warden user)' },
  { file: 'docker/gam-setup.sh', line: 'gam_as config no_browser true save >/dev/null 2>&1 || true', why: 'GAM config only' },
  { file: 'docker/gam-setup.sh', line: 'gam_as create project "$ADMIN"', why: 'install: creates the project and the key (interactive)' },
  { file: 'docker/gam-setup.sh', line: 'if gam_as info domain >/dev/null 2>&1; then ok "already done"; else', why: 'install: admin OAuth check' },
  { file: 'docker/gam-setup.sh', line: 'gam_as oauth create "$ADMIN"', why: 'install: admin OAuth consent (interactive)' },
  { file: 'docker/gam-setup.sh', line: 'OUT="$(gam_as user "$ADMIN" check serviceaccount 2>&1 || true)"', why: 'install: delegation check as the admin' },
  { file: 'docker/gam-setup.sh', line: 'echo "  In the setup wizard, the GAM path is: ${GAM}"', why: 'text shown to the installer' }
];

/**
 * A shell line that runs (or names) GAM: the gam_as wrapper, $GAM / ${GAM}, "$GAM_DIR/gam", a path ending /gam (before
 * a space, a quote, ;, ), |, & or the end of the line), or a bare `gam <command>`. Widened in the 0.1.37 review: the
 * first pattern missed install.sh's `"$GAM_DIR/gam" info domain`.
 */
export const SHELL_GAM =
  /\bgam_as\b|\$\{?GAM\b|\$\{?GAM_DIR\}?\/gam\b|\/gam(?=[\s"'`;)|&]|$)|(?:^|[\s;&|(])gam\s+(?:user|users|domains_ns|all|info|print|report|show|oauth|version|update|create|delete|config|select|batch|csv|redirect)\b/;

export function shellGamLines(): Array<{ file: string; lineNo: number; line: string }> {
  const out: Array<{ file: string; lineNo: number; line: string }> = [];
  for (const dir of ['deploy', 'docker']) {
    const abs = path.join(ROOT, dir);
    if (!existsSync(abs)) continue;
    for (const f of readdirSync(abs).filter((x) => x.endsWith('.sh')).sort()) {
      const file = `${dir}/${f}`;
      read(file).split(/\r?\n/).forEach((l, i) => {
        const t = l.trim();
        if (!t.startsWith('#') && SHELL_GAM.test(l)) out.push({ file, lineNo: i + 1, line: t });
      });
    }
  }
  return out;
}

describe('L8.7 — the shell scripts\' GAM lines are the reviewed ones', () => {
  it('the pattern sees every way a shell line can run GAM (self-test), and not a mere mention', () => {
    for (const l of [
      'gam_as info domain',
      '"$GAM" version',
      '${GAM} user x check serviceaccount',
      'sudo -u "$APP_USER" -H "$GAM_DIR/gam" info domain',
      'sudo -u warden ${GAM_DIR}/gam user a@example.org check serviceaccount',
      '"/opt/gam7/gam" user a@example.org show forward',
      'x=$(/opt/gam7/gam info domain)',
      '/opt/gam7/gam;',
      'gam user a@example.org print filters',
      'out=$(gam print alerts)',
      'true && gam info domain'
    ]) expect(SHELL_GAM.test(l), l).toBe(true);
    for (const l of ['log "installing GAM ${GAM_VERSION} to ${GAM_DIR}"', 'tar -xJf "$tmp/gam.tar.xz"', 'echo gamma', 'program=gamut info']) {
      expect(SHELL_GAM.test(l), l).toBe(false);
    }
  });

  it('every line that runs GAM in deploy/*.sh and docker/*.sh is on the reviewed list, and nothing on the list is gone', () => {
    const found = shellGamLines();
    const reviewed = REVIEWED_SHELL_GAM.map((r) => `${r.file}: ${r.line}`).sort();
    const unreviewed = found.filter((x) => !reviewed.includes(`${x.file}: ${x.line}`)).map((x) => `${x.file}:${x.lineNo}: ${x.line}`);
    expect(unreviewed, 'a new GAM line in a shell script — review it (it runs outside the ledger), then add it to REVIEWED_SHELL_GAM').toEqual([]);
    expect(found.map((x) => `${x.file}: ${x.line}`).sort()).toEqual(reviewed);
    for (const r of REVIEWED_SHELL_GAM) expect(r.why.length).toBeGreaterThan(3);
  });
});

// ─── the ledger is append-only ───────────────────────────────────────────────

describe('the GAM run ledger is append-only', () => {
  const all = sources({ tests: true }).filter((f) => f !== SELF);
  const scan = (re: RegExp, keep: (f: string) => boolean) =>
    all.filter(keep).flatMap((f) => {
      const code = stripComments(f, read(f));
      return [...code.matchAll(re)].map((m) => `${f}:${lineOf(code, m.index!)}: ${m[0].replace(/\s+/g, ' ')}`);
    });

  it('no update, updateMany or upsert of WardenGamRun or WardenGamRunEnd anywhere in src/ or scripts/', () => {
    expect(scan(/\bwardenGamRun(?:End)?\s*\.\s*(?:update|updateMany|upsert)\b/g, () => true)).toEqual([]);
    expect(scan(/\bwardenGamRun(?:End)?\s*\[\s*['"`](?:update|updateMany|upsert)['"`]\s*\]/g, () => true)).toEqual([]);
    expect(scan(/\b(?:UPDATE|INSERT\s+INTO\s+\S+\s+ON\s+CONFLICT[^;]*DO\s+UPDATE)\s+"?WardenGamRun(?:End)?"?/gi, () => true)).toEqual([]);
    // Parses every file in src/ and scripts/ (~4 s), close to the 5 s default; slower CI runners flaked.
  }, 30_000);

  it('rows are deleted only by the retention prune', () => {
    expect(scan(/\bwardenGamRun(?:End)?\s*\.\s*(?:delete|deleteMany)\b/g, (f) => f !== 'src/lib/retention.ts' && !/\.test\.ts$/.test(f))).toEqual([]);
    expect(scan(/\bDELETE\s+FROM\s+"?WardenGamRun/gi, () => true)).toEqual([]);
    // Not vacuous: the prune is there.
    expect(read('src/lib/retention.ts')).toMatch(/wardenGamRun\.deleteMany/);
    expect(read('src/lib/retention.ts')).toMatch(/wardenGamRunEnd\.deleteMany/);
  });
});

// ─── 6. behaviour: every public entry point, with spawn and the ledger mocked ─

const hoisted = vi.hoisted(() => {
  const tmp = process.env.TMPDIR || process.env.TEMP || process.env.TMP || '/tmp';
  const logDir = `${tmp.replace(/[\\/]+$/, '')}/warden-launch-guard-${process.pid}`;
  process.env.WARDEN_LOG_DIR = logDir;
  return { logDir, settings: {} as Record<string, unknown> };
});

vi.mock('node:child_process', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:child_process')>();
  const refuse = (name: string) =>
    vi.fn(() => { throw new Error(`${name} is not the GAM launcher — every GAM run goes through runGam (src/lib/gam-exec.ts)`); });
  return {
    ...real, spawn: vi.fn(), execFile: refuse('execFile'), exec: refuse('exec'), spawnSync: refuse('spawnSync'),
    execFileSync: refuse('execFileSync'), execSync: refuse('execSync'), fork: refuse('fork')
  };
});
vi.mock('./gam-ledger', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(), finish: vi.fn() }
}));
vi.mock('./settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./settings')>()),
  getSettings: vi.fn(async () => hoisted.settings)
}));

const GAM = '/opt/gam7/gam';
const MB = 'pat.doe@example.org';
const READ_ARGS = ['user', MB, 'print', 'filters'];

/** A child process the test scripts: 'ok' prints a CSV and exits 0, 'hang' waits to be killed, 'error' fails to start. */
class FakeChild extends EventEmitter {
  stdout = new PassThrough();
  stderr = new PassThrough();
  stdin = null;
  pid = 4242;
  killed = false;
  kill = vi.fn((signal?: string) => {
    if (this.killed) return true;
    this.killed = true;
    setImmediate(() => this.exit(null, (signal ?? 'SIGTERM') as NodeJS.Signals));
    return true;
  });
  exit(code: number | null, signal: NodeJS.Signals | null = null) {
    this.stdout.end();
    this.stderr.end();
    setImmediate(() => this.emit('close', code, signal));
  }
}
type Scenario = 'ok' | 'hang' | 'error';
let scenario: Scenario = 'ok';

function makeChild(): FakeChild {
  const c = new FakeChild();
  setImmediate(() => {
    if (scenario === 'ok') {
      c.stdout.write('User,id,Labels\npat.doe@example.org,abc,TRASH\n');
      c.stderr.write('Getting (1/1)\n');
      c.exit(0);
    } else if (scenario === 'error') {
      c.emit('error', Object.assign(new Error(`spawn ${GAM} ENOENT`), { code: 'ENOENT' }));
      c.exit(-2);
    }
  });
  return c;
}

type Outcome = { settled: boolean; rejected: boolean; value?: unknown; error?: unknown };
const realTick = () => new Promise<void>((r) => setImmediate(r));

/** How long (real time) one call may take to settle before the harness gives up on it. */
const SETTLE_BUDGET_MS = 3000;

/** Run `call`, driving fake timers when asked, until it settles (or give up — a launch with no timeout never does). */
async function outcome(call: () => Promise<unknown>, drive: 'ticks' | 'timers'): Promise<Outcome> {
  const o: Outcome = { settled: false, rejected: false };
  let p: Promise<unknown>;
  try {
    p = call();
  } catch (e) {
    return { settled: true, rejected: true, error: e };
  }
  p.then((v) => { o.settled = true; o.value = v; }, (e) => { o.settled = true; o.rejected = true; o.error = e; });
  const began = performance.now();
  while (!o.settled && performance.now() - began < SETTLE_BUDGET_MS) {
    if (drive === 'timers') await vi.advanceTimersByTimeAsync(7_300_000);
    for (let j = 0; j < 4; j++) await realTick();
  }
  return o;
}

interface Entry {
  name: string;
  file: string;
  call: () => Promise<unknown>;
  /** The call's result says it failed (or it rejected). */
  failed: (o: Outcome) => boolean;
  /** Takes arbitrary argv (for the unknown-shape refusal). */
  raw?: (args: string[]) => Promise<unknown>;
}

const S = {
  gamPath: GAM,
  domains: { staff: 'example.org', students: 'students.example.org' },
  maxToTrashPerMailbox: 25,
  scanTimeoutSeconds: 1800,
  protectedSubjects: [] as string[],
  protectInternalSenders: true,
  sweepWarningLabel: 'Removed by Warden'
};
const Q = 'subject:"Pension review" after:2026/11/01';
const rejectedOr = (pred: (v: never) => boolean) => (o: Outcome) => o.rejected || (o.settled && pred(o.value as never));

const ENTRIES: Entry[] = [
  // The harness's own check: the reference launcher passes every behaviour test below (so a failure elsewhere is the
  // entry point's, never the harness's) — buffered, and to a file under fake timers.
  { name: 'runGam (buffer — the harness self-check)', file: 'src/lib/gam-exec.ts',
    call: async () => (await import('./gam-exec')).runGam(GAM, READ_ARGS, { label: 'guard', timeoutMs: 60_000, stdout: { mode: 'buffer', maxBytes: 1 << 20 }, stderr: 'tail' }),
    raw: async (args) => (await import('./gam-exec')).runGam(GAM, args, { label: 'guard', timeoutMs: 60_000, stdout: { mode: 'buffer', maxBytes: 1 << 20 }, stderr: 'tail' }),
    failed: rejectedOr((v: { code: number | null; timedOut: boolean; spawnError: string | null }) => v.code !== 0 || v.timedOut || !!v.spawnError) },
  { name: 'runGam (file — the harness self-check)', file: 'src/lib/gam-exec.ts',
    call: async () => {
      const { mkdir } = await import('node:fs/promises');
      await mkdir(hoisted.logDir, { recursive: true });
      return (await import('./gam-exec')).runGam(GAM, ['report', 'login', 'start', '2026-12-03T00:00:00.000Z'], {
        label: 'guard', timeoutMs: 60_000, stdout: { mode: 'file', path: `${hoisted.logDir}/self-check.csv` }, stderr: { mode: 'file', path: `${hoisted.logDir}/self-check.log` }
      });
    },
    failed: rejectedOr((v: { code: number | null; timedOut: boolean; spawnError: string | null }) => v.code !== 0 || v.timedOut || !!v.spawnError) },
  { name: 'runScope', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).runScope(S as never, 'staff', Q, 'guard-scope'),
    failed: rejectedOr((v: { completed: boolean }) => v.completed === false) },
  { name: 'runVerify', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).runVerify(S as never, 'staff', Q, 'guard-verify'),
    failed: rejectedOr((v: { completed: boolean }) => v.completed === false) },
  { name: 'runSweepInMailboxes', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).runSweepInMailboxes(S as never, [MB], Q, 'guard-sweep'),
    failed: rejectedOr((v: { completed: boolean }) => v.completed === false) },
  { name: 'labelSwept', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).labelSwept(S as never, [MB], Q),
    failed: rejectedOr((v: { ok: boolean }) => v.ok === false) },
  { name: 'runTrashSelected', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).runTrashSelected(S as never, [{ mailbox: MB, id: 'abc' }]),
    failed: rejectedOr((v: { failures: string[]; trashed: number }) => v.failures.length > 0 || v.trashed === 0) },
  { name: 'verifyTrashedIds', file: 'src/lib/gam.ts', call: async () => (await import('./gam')).verifyTrashedIds(S as never, new Map([[MB, ['abc']]])),
    failed: rejectedOr((v: { unverified: string[] }) => v.unverified.length > 0) },
  { name: 'gamRaw', file: 'src/lib/gam-read.ts', call: async () => (await import('./gam-read')).gamRaw(GAM, READ_ARGS, 60_000),
    raw: async (args) => (await import('./gam-read')).gamRaw(GAM, args, 60_000),
    failed: rejectedOr((v: { code: number; spawnError?: string }) => v.code !== 0 || !!v.spawnError) },
  { name: 'gamRead', file: 'src/lib/gam-read.ts', call: async () => (await import('./gam-read')).gamRead(GAM, READ_ARGS, { label: 'guard read', timeoutMs: 60_000, retries: 0 }),
    raw: async (args) => (await import('./gam-read')).gamRead(GAM, args, { label: 'guard read', timeoutMs: 60_000, retries: 0 }),
    failed: (o) => o.rejected },
  { name: 'messageLabels', file: 'src/lib/gam-mailbox.ts', call: async () => (await import('./gam-mailbox')).messageLabels(GAM, MB, '<abc@mail.example.org>'),
    failed: (o) => o.rejected },
  { name: 'findReplies', file: 'src/lib/gam-mailbox.ts', call: async () => (await import('./gam-mailbox')).findReplies(GAM, MB, 'SV-abc123'),
    failed: (o) => o.rejected },
  { name: 'suspiciousFilters', file: 'src/lib/gam-mailbox.ts', call: async () => (await import('./gam-mailbox')).suspiciousFilters(GAM, MB),
    failed: (o) => o.rejected },
  { name: 'accountScan', file: 'src/lib/gam-mailbox.ts', call: async () => (await import('./gam-mailbox')).accountScan(GAM, MB),
    failed: rejectedOr((v: { ok: boolean }) => v.ok === false) },
  { name: 'runUserAction', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).runUserAction(GAM, MB, 'signout'),
    failed: rejectedOr((v: { ok: boolean }) => v.ok === false) },
  { name: 'runRemoveAction', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).runRemoveAction(GAM, MB, 'forward_off', ''),
    failed: rejectedOr((v: { ok: boolean }) => v.ok === false) },
  { name: 'workspaceAdminRefusal', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).workspaceAdminRefusal(GAM, MB, 'signout', 'ADMIN'),
    // Fails closed: a check that could not run is a refusal (a string), never null.
    failed: rejectedOr((v: string | null) => typeof v === 'string') },
  { name: 'autoContainAdminRefusal', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).autoContainAdminRefusal(GAM, MB),
    failed: rejectedOr((v: string | null) => typeof v === 'string') },
  { name: 'readPersistRaw', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).readPersistRaw(GAM, MB),
    failed: rejectedOr((v: Record<string, { code: number }>) => Object.values(v).some((r) => r.code !== 0)) },
  { name: 'userSuspended', file: 'src/lib/user-actions.ts', call: async () => (await import('./user-actions')).userSuspended(GAM, MB),
    failed: rejectedOr((v: boolean | null) => v === null) },
  { name: 'gamChecks', file: 'src/lib/setup-checks.ts', call: async () => (await import('./setup-checks')).gamChecks({} as never, MB),
    failed: rejectedOr((v: Array<{ ok: boolean }>) => v.some((c) => !c.ok)) },
  { name: "doAccountCheck's capture (gamCapture)", file: 'src/lib/worker.ts',
    call: async () => {
      const capture = (await import('./worker') as Record<string, unknown>).gamCapture;
      if (typeof capture !== 'function') {
        throw new Error('worker.ts must export gamCapture(gamPath, args) — the account check\'s GAM capture — so this guard can drive it');
      }
      return (capture as (g: string, a: string[]) => Promise<unknown>)(GAM, ['user', MB, 'show', 'filters']);
    },
    failed: rejectedOr((v: { exitCode: number }) => v.exitCode !== 0) },
  { name: 'fetchLoginEvents', file: 'src/lib/loginscan.ts', call: async () => (await import('./loginscan')).fetchLoginEvents(GAM, new Date('2026-12-03T00:00:00Z'), 'example.org'),
    failed: (o) => o.rejected }
];

describe('L8.6 — behaviour of every public entry point (spawn and the ledger mocked)', async () => {
  const { spawn } = await import('node:child_process');
  const { ledger } = await import('./gam-ledger');
  const start = vi.mocked(ledger.start);
  const finish = vi.mocked(ledger.finish);
  const spawned = vi.mocked(spawn);

  beforeEach(() => {
    scenario = 'ok';
    spawned.mockReset();
    spawned.mockImplementation((() => makeChild()) as never);
    start.mockReset();
    finish.mockReset();
    let n = 0;
    start.mockImplementation(async () => `guard-run-${++n}`);
    finish.mockResolvedValue(true);
    hoisted.settings = { ...S, oauthWatch: { allowClientIds: [], allowNames: [], flagClasses: ['mailRead', 'mailWrite', 'admin'] } };
    vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });
  afterAll(() => {
    rmSync(hoisted.logDir, { recursive: true, force: true });
  });
  // Load every entry point's module first, so the settle budget measures the run, not the first import.
  beforeAll(async () => {
    await Promise.allSettled([
      import('./gam'), import('./gam-read'), import('./gam-mailbox'), import('./user-actions'), import('./setup-checks'),
      import('./worker'), import('./loginscan'), import('./gam-exec')
    ]);
  }, 60_000);

  /** Every spawn had its own ledger.start before it. */
  const startedBeforeEachSpawn = () =>
    spawned.mock.invocationCallOrder.every((at, i) => start.mock.invocationCallOrder.filter((s) => s < at).length >= i + 1);

  it.each(ENTRIES.map((e) => [`${e.file} ${e.name}`, e] as const))('%s: ledger.start before spawn, one finish per run on close', { timeout: 15_000 }, async (_n, e) => {
    const o = await outcome(e.call, 'ticks');
    expect(o.settled, 'the call never finished').toBe(true);
    expect(spawned.mock.calls.length, `no GAM run reached spawn (${o.rejected ? String((o.error as Error)?.message ?? o.error) : 'resolved'})`).toBeGreaterThan(0);
    expect(startedBeforeEachSpawn(), 'a spawn without its own ledger.start before it').toBe(true);
    expect(finish).toHaveBeenCalledTimes(spawned.mock.calls.length);
    for (const [, end] of finish.mock.calls) expect(end).toMatchObject({ code: 0, timedOut: false, spawnError: null });
  });

  it.each(ENTRIES.map((e) => [`${e.file} ${e.name}`, e] as const))('%s: the timeout kills GAM and is recorded', { timeout: 15_000 }, async (_n, e) => {
    scenario = 'hang';
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    const o = await outcome(e.call, 'timers');
    expect(o.settled, 'the call never finished — a GAM launch without a timeout').toBe(true);
    expect(spawned.mock.calls.length).toBeGreaterThan(0);
    expect(finish).toHaveBeenCalledTimes(spawned.mock.calls.length);
    expect(finish.mock.calls.some(([, end]) => end.timedOut === true && end.code === null)).toBe(true);
    expect(e.failed(o), 'a timed-out run read as a success').toBe(true);
  });

  it.each(ENTRIES.map((e) => [`${e.file} ${e.name}`, e] as const))('%s: a spawn error is one end row and a failure', { timeout: 15_000 }, async (_n, e) => {
    scenario = 'error';
    const o = await outcome(e.call, 'ticks');
    expect(o.settled).toBe(true);
    expect(spawned.mock.calls.length).toBeGreaterThan(0);
    // Exactly one end row per run, though the child emits both 'error' and 'close'.
    expect(finish).toHaveBeenCalledTimes(spawned.mock.calls.length);
    expect(finish.mock.calls.every(([, end]) => typeof end.spawnError === 'string' && end.spawnError.length > 0)).toBe(true);
    expect(e.failed(o), 'a run that never started read as a success').toBe(true);
  });

  it.each(ENTRIES.map((e) => [`${e.file} ${e.name}`, e] as const))('%s: no ledger row, no run (S9)', { timeout: 15_000 }, async (_n, e) => {
    start.mockRejectedValue(new Error('relation "WardenGamRun" does not exist'));
    const o = await outcome(e.call, 'ticks');
    expect(o.settled).toBe(true);
    expect(spawned).not.toHaveBeenCalled();
    expect(start).toHaveBeenCalled();
    expect(e.failed(o), 'a run that could not be recorded read as a success').toBe(true);
  });

  it.each(ENTRIES.filter((e) => e.raw).map((e) => [`${e.file} ${e.name}`, e] as const))('%s: an unknown argument shape is refused without spawning', { timeout: 15_000 }, async (_n, e) => {
    for (const args of [['all', 'users', 'print', 'filters'], ['user', MB, 'print', 'filters', 'todrive'], ['config', 'admin_email', MB, 'info', 'domain']]) {
      const o = await outcome(() => e.raw!(args), 'ticks');
      expect(o.settled).toBe(true);
      expect(o.rejected || e.failed(o), JSON.stringify(args)).toBe(true);
    }
    expect(spawned).not.toHaveBeenCalled();
    expect(start).not.toHaveBeenCalled();
  });

  it('runGam itself: an unknown shape is refused before the ledger and before spawn', async () => {
    const { runGam } = await import('./gam-exec');
    const { GamShapeRefused } = await import('./gam-target');
    await expect(runGam(GAM, ['all', 'users', 'show', 'forward'], { label: 'x', timeoutMs: 1000, stdout: { mode: 'buffer', maxBytes: 1024 }, stderr: 'tail' }))
      .rejects.toBeInstanceOf(GamShapeRefused);
    expect(start).not.toHaveBeenCalled();
    expect(spawned).not.toHaveBeenCalled();
  });
});
