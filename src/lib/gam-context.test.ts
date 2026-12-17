import { describe, it, expect } from 'vitest';
import { withGamContext, withGamCaller, currentGamContext, cliGamContext, normaliseGamContext, isGamRole, GAM_ROLES, UNATTRIBUTED } from './gam-context';

describe('the GAM context (who started a run)', () => {
  it('is undefined outside every entry point, and set inside one — across awaits', async () => {
    expect(currentGamContext()).toBeUndefined();
    const seen = await withGamContext({ role: 'scheduler', caller: 'flagscan' }, async () => {
      await new Promise((r) => setTimeout(r, 1));
      await Promise.resolve();
      return currentGamContext();
    });
    expect(seen).toEqual({ role: 'scheduler', caller: 'flagscan' });
    expect(currentGamContext()).toBeUndefined();
  });

  it('nests: the inner one wins, the outer comes back', async () => {
    await withGamContext({ role: 'scheduler', caller: 'tick' }, async () => {
      await withGamContext({ role: 'worker', caller: 'SWEEP', jobId: 'job-1' }, async () => {
        expect(currentGamContext()).toMatchObject({ role: 'worker', jobId: 'job-1' });
      });
      expect(currentGamContext()).toEqual({ role: 'scheduler', caller: 'tick' });
    });
  });

  it('withGamCaller replaces fields of the current context', async () => {
    await withGamContext({ role: 'web', caller: 'jobs page', operator: 'admin@example.org' }, () =>
      withGamCaller({ caller: 'runUserAction:signout' }, () => {
        expect(currentGamContext()).toEqual({ role: 'web', caller: 'runUserAction:signout', operator: 'admin@example.org' });
      }));
    expect(() => withGamCaller({ caller: 'x' }, () => 1)).toThrow(TypeError);
  });

  it('cleans what it stores: no control characters, bounded, a blank caller is unattributed', () => {
    expect(normaliseGamContext({ role: 'cli', caller: '  gam\n-check\x00 ', operator: 'x'.repeat(500), jobId: '' })).toEqual({
      role: 'cli', caller: 'gam -check', operator: 'x'.repeat(200)
    });
    expect(normaliseGamContext({ role: 'web', caller: '   ' }).caller).toBe(UNATTRIBUTED);
    expect(() => normaliseGamContext({ role: 'root' as never, caller: 'x' })).toThrow(TypeError);
    expect(GAM_ROLES).toEqual(['web', 'worker', 'scheduler', 'cli']);
    expect(isGamRole('worker')).toBe(true);
    expect(isGamRole('admin')).toBe(false);
  });

  it('cliGamContext: --as, then SUDO_USER, then USER, then LOGNAME', () => {
    // --as never replaces the account that really ran it: both are recorded when they differ.
    expect(cliGamContext('gam', ['node', 'gam.ts', '--as', 'jdoe', 'version'], { SUDO_USER: 's', USER: 'warden' })).toEqual({ role: 'cli', caller: 'gam', operator: 'jdoe (sudo s)' });
    expect(cliGamContext('gam', ['node', 'gam.ts', '--as', 'jdoe'], { USER: 'warden' })).toMatchObject({ operator: 'jdoe (user warden)' });
    expect(cliGamContext('gam', ['node', 'gam.ts', '--as', 'jdoe'], { SUDO_USER: 'jdoe', USER: 'warden' })).toMatchObject({ operator: 'jdoe' });
    expect(cliGamContext('gam', ['node', 'gam.ts', '--as=jdoe'], {})).toMatchObject({ operator: 'jdoe' });
    expect(cliGamContext('preflight', ['node', 'preflight.ts'], { SUDO_USER: 'admin1', USER: 'warden' })).toMatchObject({ operator: 'admin1' });
    expect(cliGamContext('preflight', [], { USER: 'warden' })).toMatchObject({ operator: 'warden' });
    expect(cliGamContext('preflight', [], { LOGNAME: 'warden' })).toMatchObject({ operator: 'warden' });
    expect(cliGamContext('preflight', [], {})).toEqual({ role: 'cli', caller: 'preflight' });
  });

  it('is one store per process, pinned to globalThis', () => {
    expect((globalThis as unknown as { wardenGamContext?: unknown }).wardenGamContext).toBeDefined();
  });
});
