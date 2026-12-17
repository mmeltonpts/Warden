import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * src/lib/systemctl.ts (0.1.37): scan-exports' `systemctl show` moved here, one of the three files allowed to start a
 * program (gam-launch-guard.test.ts). Read-only `show` only, both streams drained, a timeout, a minimal environment.
 */
const h = vi.hoisted(() => ({ scenario: 'ok' as 'ok' | 'exit1' | 'error' | 'hang' | 'flood' }));

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (h.scenario === 'error') return void c.emit('error', Object.assign(new Error('spawn systemctl ENOENT'), { code: 'ENOENT' }));
      if (h.scenario === 'hang') return;
      if (h.scenario === 'flood') {
        c.stdout.emit('data', Buffer.alloc(2 * 1024 * 1024, 65));
        return;
      }
      if (h.scenario === 'exit1') c.stderr.emit('data', 'Failed to connect to bus\n');
      else c.stdout.emit('data', 'WARDEN_ALLOW_AUTOCONTAIN=1\n');
      c.emit('close', h.scenario === 'exit1' ? 1 : 0);
    });
    return c;
  })
}));

const { spawn } = await import('node:child_process');
const { systemctl, systemctlEnv, SYSTEMCTL_TIMEOUT_MS } = await import('./systemctl');

const SHOW = ['show', 'warden-loginscan.service', '-p', 'Environment', '--value'];

beforeEach(() => {
  vi.clearAllMocks();
  h.scenario = 'ok';
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe('systemctl — read-only, drained, bounded, never throws', () => {
  it('runs the literal program systemctl with stdin ignored and both streams piped', async () => {
    expect(await systemctl(SHOW)).toEqual({ ok: true, out: 'WARDEN_ALLOW_AUTOCONTAIN=1\n', error: '' });
    const [cmd, args, opts] = vi.mocked(spawn).mock.calls[0] as unknown as [string, string[], { stdio: string[]; env: Record<string, string> }];
    expect(cmd).toBe('systemctl');
    expect(args).toEqual(SHOW);
    expect(opts.stdio).toEqual(['ignore', 'pipe', 'pipe']);
  });

  it('refuses every verb but show without starting anything (it never starts, stops or edits a unit)', async () => {
    for (const args of [['start', 'warden-loginscan.service'], ['restart', 'x'], ['edit', 'x'], [], ['show\0', 'x']]) {
      const r = await systemctl(args);
      expect(r.ok, JSON.stringify(args)).toBe(false);
      expect(r.error).toMatch(/refused/);
    }
    expect(spawn).not.toHaveBeenCalled();
  });

  it('gets a minimal environment: never the bootstrap secrets', async () => {
    vi.stubEnv('DATABASE_URL', 'postgresql://u:p@localhost/x');
    vi.stubEnv('SESSION_SECRET', 's');
    vi.stubEnv('WARDEN_MASTER_KEY', 'k');
    vi.stubEnv('PATH', '/usr/bin:/bin');
    await systemctl(SHOW);
    const env = (vi.mocked(spawn).mock.calls[0][2] as { env: Record<string, string> }).env;
    expect(env.PATH).toBe('/usr/bin:/bin');
    for (const k of ['DATABASE_URL', 'SESSION_SECRET', 'WARDEN_MASTER_KEY']) expect(env[k], k).toBeUndefined();
    expect(Object.keys(systemctlEnv({ PATH: '/bin', FOO: 'x', LANG: 'C' })).sort()).toEqual(['LANG', 'PATH']);
  });

  it('a non-zero exit, a spawn error and an over-size answer are failures with the reason', async () => {
    h.scenario = 'exit1';
    expect(await systemctl(SHOW)).toMatchObject({ ok: false, error: 'exited 1: Failed to connect to bus' });
    h.scenario = 'error';
    expect(await systemctl(SHOW)).toMatchObject({ ok: false, error: expect.stringMatching(/ENOENT/) });
    h.scenario = 'flood';
    expect(await systemctl(SHOW)).toMatchObject({ ok: false, out: '', error: expect.stringMatching(/printed more than/) });
  });

  it('is killed at the timeout and says so', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    h.scenario = 'hang';
    const p = systemctl(SHOW);
    await vi.advanceTimersByTimeAsync(SYSTEMCTL_TIMEOUT_MS);
    expect(await p).toMatchObject({ ok: false, error: 'timed out' });
    const child = vi.mocked(spawn).mock.results[0].value as { kill: ReturnType<typeof vi.fn> };
    expect(child.kill).toHaveBeenCalledWith('SIGKILL');
  });
});
