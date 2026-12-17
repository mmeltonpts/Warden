import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { GAM_RUNS_PAGE, canViewGamRuns, gamRunFilters, gamRunsHref, runDuration, runOutcome } from './gam-runs-view';
import { runFiltersWhere } from './gam-ledger';
import { NAV_ITEMS } from './nav';

/**
 * The GAM runs page (/gam-runs, 0.1.37): ADMIN only, only checked filter shapes reach a query, and a run's end is
 * described without ever calling a failure fine. Invented data only (example.org).
 */
const ROOT = path.resolve(__dirname, '..', '..');
const T0 = new Date('2026-12-03T10:00:00Z');
const end = (o: Partial<{ endedAt: Date; code: number | null; signal: string | null; timedOut: boolean; tooLarge: boolean; spawnError: string | null; abandoned: boolean }> = {}) => ({
  endedAt: new Date(T0.getTime() + 4200), code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null, abandoned: false, ...o
});

describe('who may look', () => {
  it('is ADMIN-only: the role rule, the page (ANALYST and RESPONDER are sent away as on every ADMIN page) and the nav entry', () => {
    expect(canViewGamRuns('ADMIN')).toBe(true);
    for (const r of ['RESPONDER', 'ANALYST', '', null, undefined, 'admin']) expect(canViewGamRuns(r as string)).toBe(false);
    const page = readFileSync(path.join(ROOT, 'src', 'app', 'gam-runs', 'page.tsx'), 'utf8');
    expect(page).toMatch(/if \(!user\) redirect\('\/login'\);\s*if \(!canViewGamRuns\(user\.role\)\) redirect\('\/'\);/);
    // Read-only, and nothing (no settings object) is bound into the rendered page.
    expect(page).not.toMatch(/'use server'/);
    expect(page).toContain('<HelpTip id="page.gam-runs"');
    expect(NAV_ITEMS.find((n) => n.href === '/gam-runs')?.min).toBe('ADMIN');
  });
});

describe('the filters', () => {
  it('only accepted shapes reach the query; the rest is ignored and said so', () => {
    const ok = gamRunFilters({ role: 'cli', caller: 'npm run gam', mailbox: ' Pat@Example.org ', mutating: '1', failed: '1', abandoned: '0', before: '2026-12-03T09:00:00.000Z' });
    expect(ok.ignored).toEqual([]);
    expect(ok.filters).toEqual({
      role: 'cli', caller: 'npm run gam', mailbox: 'pat@example.org', mutatingOnly: true, failedOnly: true, before: new Date('2026-12-03T09:00:00.000Z'), take: GAM_RUNS_PAGE
    });
    expect(ok.shown).toEqual({ role: 'cli', caller: 'npm run gam', mailbox: 'pat@example.org', mutating: true, failed: true, abandoned: false });
    const bad = gamRunFilters({ role: 'root', caller: "x'; DROP", mailbox: 'a<b>@example.org', before: 'yesterday' });
    expect(bad.ignored.sort()).toEqual(['caller', 'mailbox', 'page', 'role']);
    expect(bad.filters).toEqual({ take: GAM_RUNS_PAGE });
    expect(gamRunFilters({ role: 'unknown' }).filters.role).toBe('unknown');
  });

  it('the ledger WHERE they make: an address matches its runs, a Directory call on it and a domain run on its domain', () => {
    const w = runFiltersWhere(gamRunFilters({ mailbox: 'pat@example.org', abandoned: '1' }).filters);
    expect(JSON.stringify(w)).toContain('"targetMailboxes":{"has":"pat@example.org"}');
    expect(JSON.stringify(w)).toContain('"targetDomain":"example.org"');
    expect(JSON.stringify(w)).toContain('"abandoned":true');
  });

  it('a link keeps only accepted values, and pages on with `before`', () => {
    expect(gamRunsHref({})).toBe('/gam-runs');
    expect(gamRunsHref({ mailbox: 'pat@example.org', failed: true }, new Date('2026-12-03T09:00:00Z'))).toBe(
      '/gam-runs?mailbox=pat%40example.org&failed=1&before=2026-12-03T09%3A00%3A00.000Z'
    );
  });
});

describe('a run, in words', () => {
  it('how long it took; running and abandoned say so', () => {
    expect(runDuration({ startedAt: T0, end: end() })).toBe('4.2 s');
    expect(runDuration({ startedAt: T0, end: end({ endedAt: new Date(T0.getTime() + 185_000) }) })).toBe('3 min 05 s');
    expect(runDuration({ startedAt: T0, end: end({ endedAt: new Date(T0.getTime() + 3_720_000) }) })).toBe('1 h 02 min');
    expect(runDuration({ startedAt: T0, end: null })).toBe('running');
    expect(runDuration({ startedAt: T0, end: end({ abandoned: true }) })).toBe('—');
  });

  it('how it ended: 0 and 60 are fine; every other end is not — never a failure read as fine', () => {
    const now = new Date(T0.getTime() + 60_000);
    const o = (e: ReturnType<typeof end> | null, timeoutMs = 600_000, at = now) => runOutcome({ startedAt: T0, timeoutMs, end: e }, at);
    expect(o(end())).toEqual({ text: 'exit 0', tone: 'ok' });
    expect(o(end({ code: 60 }))).toEqual({ text: 'exit 60 (nothing matched)', tone: 'ok' });
    expect(o(end({ code: 2 }))).toEqual({ text: 'exit 2', tone: 'warn' });
    expect(o(end({ code: null }))).toEqual({ text: 'no exit code', tone: 'warn' });
    expect(o(end({ code: null, signal: 'SIGKILL' })).tone).toBe('danger');
    expect(o(end({ code: null, timedOut: true, signal: 'SIGKILL' })).text).toBe('timed out after 600 s (killed)');
    expect(o(end({ tooLarge: true, code: null })).tone).toBe('danger');
    expect(o(end({ spawnError: 'ENOENT', code: null })).text).toBe('could not start (ENOENT)');
    expect(o(end({ abandoned: true, code: null })).tone).toBe('danger');
    expect(o(null).tone).toBe('muted');
    expect(o(null, 600_000, new Date(T0.getTime() + 600_000 + 11 * 60_000))).toEqual({ text: 'no end recorded (the abandoned sweep marks it)', tone: 'warn' });
  });
});
