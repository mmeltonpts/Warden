import { describe, it, expect, vi, beforeEach } from 'vitest';
import { execFile, spawn } from 'node:child_process';

/**
 * The gamPath allow-list (S8) at the call sites, not just in the pure function. Each of these
 * spawns the stored path; if the guard ever moved after the spawn — or into a try/catch that
 * resolves — a refused path would quietly read as "no labels", "no filters" or "no sign-ins",
 * and none of exec-path.test.ts would notice. Nothing here spawns anything: child_process is a
 * mock, and every test asserts it was never called.
 */
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  execFile: vi.fn(),
  spawn: vi.fn()
}));

const hoisted = vi.hoisted(() => ({ gamPath: '/tmp/gam' }));
vi.mock('./settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./settings')>()),
  getSettings: vi.fn(async () => ({ gamPath: hoisted.gamPath }))
}));

const { gamChecks } = await import('./setup-checks');
const { messageLabels, findReplies, suspiciousFilters, accountScan } = await import('./gam-mailbox');
const { fetchLoginEvents } = await import('./loginscan');

const REFUSED = ['/tmp/gam', '/bin/bash', '//tmp/gam', '/opt/../tmp/gam', 'gam'];
const MB = 'someone@example.org';

beforeEach(() => {
  vi.mocked(execFile).mockReset();
  vi.mocked(spawn).mockReset();
});

describe('a refused gamPath never spawns, and is a failure — never an empty result', () => {
  it('setup wizard: gamChecks reports one failed "GAM runs" check', async () => {
    for (const p of REFUSED) {
      hoisted.gamPath = p;
      const out = await gamChecks({} as never, MB);
      expect(out).toHaveLength(1);
      expect(out[0]).toMatchObject({ name: 'GAM runs', ok: false });
      expect(out[0].detail).toMatch(/Refusing to run GAM/);
    }
    expect(execFile).not.toHaveBeenCalled();
  });

  it('sign-in verify reads REJECT (so a refused path cannot read as "message hidden" or "no filters")', async () => {
    for (const p of REFUSED) {
      await expect(messageLabels(p, MB, '<x@example.org>')).rejects.toThrow(/Refusing to run GAM/);
      await expect(findReplies(p, MB, 'SV-abc123')).rejects.toThrow(/Refusing to run GAM/);
      await expect(suspiciousFilters(p, MB)).rejects.toThrow(/Refusing to run GAM/);
      await expect(accountScan(p, MB)).rejects.toThrow(/Refusing to run GAM/);
    }
    expect(execFile).not.toHaveBeenCalled();
  });

  it('sign-in scan: fetchLoginEvents throws before spawning (and before making a temp dir)', async () => {
    for (const p of REFUSED) {
      await expect(fetchLoginEvents(p, new Date(), 'example.org')).rejects.toThrow(/Refusing to run GAM/);
    }
    expect(spawn).not.toHaveBeenCalled();
  });
});
