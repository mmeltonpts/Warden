import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * src/lib/gam-read.ts against a fake GAM: a read is judged by its exit code (and N/N for exit 60),
 * a timeout or a refused path is a failure, a transient error is retried, and stderr is drained.
 * 0.1.37: gamRaw launches through runGam, so the run ledger is stubbed, every argv is a shape
 * gamTarget knows, and a timeout shorter than runGam's 1 s floor is clamped up to it.
 */
type Script = { out?: string; chunks?: Array<string | Buffer>; err?: string; code?: number | null; hang?: boolean; spawnError?: boolean };

const { calls, plan, kills } = vi.hoisted(() => ({
  calls: [] as Array<{ cmd: string; args: string[]; stdio: unknown }>,
  plan: [] as Script[],
  kills: [] as string[]
}));

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((cmd: string, args: string[], opts: { stdio?: unknown }) => {
    calls.push({ cmd, args, stdio: opts?.stdio });
    const step = plan.shift() ?? { code: 0 };
    const c = Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill: vi.fn((sig: string) => {
        kills.push(sig);
        setImmediate(() => c.emit('close', null));
      })
    });
    setImmediate(() => {
      if (step.spawnError) {
        c.emit('error', Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' }));
        return;
      }
      if (step.out) c.stdout.emit('data', step.out);
      for (const ch of step.chunks ?? []) c.stdout.emit('data', ch);
      if (step.err) c.stderr.emit('data', step.err);
      if (!step.hang) c.emit('close', step.code ?? 0);
    });
    return c;
  })
}));

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const { gamRead, gamRaw, gamFailure, stderrTail, GAM_STDOUT_MAX_BYTES } = await import('./gam-read');
const { ledger } = await import('./gam-ledger');
const { spawn } = await import('node:child_process');
const GAM = '/opt/gam7/gam';
/** A domain walk (any argv gamTarget knows will do; the reads here are judged on exit code and stderr). */
const WALK = ['domains_ns', 'example.org', 'print', 'messages', 'query', 'subject:"Pension review"'];

beforeEach(() => {
  calls.length = 0;
  plan.length = 0;
  kills.length = 0;
  vi.mocked(ledger.start).mockClear();
  vi.mocked(ledger.finish).mockClear();
});

describe('gamRead — fails loudly', () => {
  it('returns stdout from a run that exited 0', async () => {
    plan.push({ out: 'alertId,createTime\n', code: 0 });
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'test read', timeoutMs: 5000 })).resolves.toBe('alertId,createTime\n');
    // both streams piped and drained — never an unread stderr pipe
    expect(calls[0].stdio).toEqual(['ignore', 'pipe', 'pipe']);
  });

  it('a non-zero exit REJECTS, naming the exit code and GAM\'s last words', async () => {
    plan.push({ err: 'ERROR: 403: Forbidden - The caller does not have permission\n', code: 1 });
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'Alert Center read', timeoutMs: 5000 })).rejects.toThrow(
      /Alert Center read did not complete — GAM exited 1: ERROR: 403.*not an empty one/
    );
    expect(calls).toHaveLength(1); // a 403 is deterministic: not retried
  });

  it('exit 60 is a completed walk only when the last mailbox was reached (N/N)', async () => {
    plan.push({ out: 'User,id\n', err: 'Got 0 Messages for a@example.org (1/3)\nGot 0 Messages for c@example.org (3/3)\n', code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'walk', timeoutMs: 5000 })).resolves.toBe('User,id\n');
    plan.push({ out: 'User,id\n', err: 'Got 0 Messages for a@example.org (1/3)\n', code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'walk', timeoutMs: 5000 })).rejects.toThrow(/GAM exited 60/);
  });

  it('exit 60 of a ONE-entity read is accepted only on the caller\'s proof from stdout', async () => {
    // Live GAM 7.48 shape: a single-mailbox count that matched nothing — no (N/N) line, exit 60.
    const err = 'Getting all Messages that match query ((x)) for pat@example.org\n\rGot 0 Messages that matched query ((x)) for pat@example.org...\r\n';
    const zero = (out: string) => out === 'User,messages\npat@example.org,0\n';
    plan.push({ out: 'User,messages\npat@example.org,0\n', err, code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 5000, completedNoMatch: zero })).resolves.toBe('User,messages\npat@example.org,0\n');
    // without the proof option: still a failed read, as before
    plan.push({ out: 'User,messages\npat@example.org,0\n', err, code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 5000 })).rejects.toThrow(/GAM exited 60/);
    // the proof says no (output is not the zero row): failed read
    plan.push({ out: 'User,messages\n', err, code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 5000, completedNoMatch: zero })).rejects.toThrow(/GAM exited 60/);
    // a proof that throws is a no
    plan.push({ out: 'User,messages\npat@example.org,0\n', err, code: 60 });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 5000, completedNoMatch: () => { throw new Error('boom'); } })).rejects.toThrow(/GAM exited 60/);
  });

  it('the exit-60 proof is never consulted for another exit code or a timeout', async () => {
    const proof = vi.fn(() => true);
    plan.push({ out: 'User,messages\npat@example.org,0\n', err: 'ERROR: 400: Invalid query\n', code: 1 });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 5000, completedNoMatch: proof })).rejects.toThrow(/GAM exited 1/);
    plan.push({ out: 'User,messages\npat@example.org,0\n', hang: true });
    await expect(gamRead(GAM, WALK, { label: 'count', timeoutMs: 30, completedNoMatch: proof })).rejects.toThrow(/timed out/);
    expect(proof).not.toHaveBeenCalled();
  });

  it('a timeout kills GAM and REJECTS, even though stdout held something', async () => {
    plan.push({ out: 'alertId,createTime\n', hang: true });
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'slow read', timeoutMs: 30 })).rejects.toThrow(/timed out/);
    expect(kills).toEqual(['SIGKILL']);
    expect(calls).toHaveLength(1); // a timeout is never retried
  });

  it('a GAM that cannot be started REJECTS', async () => {
    plan.push({ spawnError: true });
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'read', timeoutMs: 5000 })).rejects.toThrow(/could not be started.*ENOENT/);
  });

  it('a refused GAM path REJECTS before anything is spawned', async () => {
    await expect(gamRead('/tmp/gam', ['print', 'alerts'], { label: 'read', timeoutMs: 5000 })).rejects.toThrow();
    await expect(gamRaw('/bin/bash', ['-c', 'id'], 5000)).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  it('a transient failure is retried, and the retry\'s result is what counts', async () => {
    plan.push({ err: 'ERROR: 503: Service Unavailable - backendError\n', code: 1 }, { out: 'ok\n', code: 0 });
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'read', timeoutMs: 5000, retryDelayMs: 1 })).resolves.toBe('ok\n');
    expect(calls).toHaveLength(2);
  });

  it('a transient failure that persists still REJECTS after the retries', async () => {
    plan.push(
      { err: 'ERROR: 429: rateLimitExceeded\n', code: 1 },
      { err: 'ERROR: 429: rateLimitExceeded\n', code: 1 },
      { err: 'ERROR: 429: rateLimitExceeded\n', code: 1 }
    );
    await expect(gamRead(GAM, ['print', 'alerts'], { label: 'read', timeoutMs: 5000, retryDelayMs: 1 })).rejects.toThrow(/exited 1: ERROR: 429/);
    expect(calls).toHaveLength(3);
  });
});

describe('helpers', () => {
  it('gamFailure is null only for a completed run', () => {
    expect(gamFailure({ out: '', stderr: '', code: 0, timedOut: false }, 1000)).toBeNull();
    expect(gamFailure({ out: '', stderr: '', code: 0, timedOut: true }, 1000)).toMatch(/timed out after 1s/);
    expect(gamFailure({ out: '', stderr: 'boom\n', code: 2, timedOut: false }, 1000)).toBe('GAM exited 2: boom');
  });

  it('stderrTail keeps the last non-blank lines', () => {
    expect(stderrTail('a\n\nb\nc\n\n')).toBe('b c');
    expect(stderrTail('')).toBe('');
  });
});

/**
 * Review finding (0.1.29): gamRaw built all of stdout into one string with no cap. In the web
 * server's job worker, a report past V8's largest string throws inside the 'data' listener, where
 * nothing catches it, and the console exits. Over the cap, GAM is stopped and the read FAILS.
 */
describe('stdout ceiling', () => {
  it('output over maxBytes stops GAM and REJECTS — never parsed short, never retried', async () => {
    plan.push({ chunks: ['name,id.time\n', 'x'.repeat(600), 'y'.repeat(600)], code: 0 });
    await expect(gamRead(GAM, ['report', 'token'], { label: 'token read', timeoutMs: 5000, maxBytes: 1000, retryDelayMs: 1 })).rejects.toThrow(
      /token read did not complete — GAM printed more than 0 MB, so it was stopped and the output was not read/
    );
    expect(kills).toEqual(['SIGKILL']);
    expect(calls).toHaveLength(1);
  });

  it('gamRaw reports tooLarge with no output; under the cap the whole output comes back', async () => {
    plan.push({ chunks: ['a'.repeat(700), 'b'.repeat(700)], code: 0 });
    const big = await gamRaw(GAM, WALK, 5000, { maxBytes: 1000 });
    expect(big).toMatchObject({ tooLarge: true, out: '' });
    expect(gamFailure(big, 5000, 1000)).toMatch(/printed more than/);
    plan.push({ chunks: ['a'.repeat(400), 'b'.repeat(400)], code: 0 });
    const ok = await gamRaw(GAM, WALK, 5000, { maxBytes: 1000 });
    expect(ok.tooLarge).toBeUndefined();
    expect(ok.out).toBe('a'.repeat(400) + 'b'.repeat(400));
  });

  it('a caller cannot raise the cap past the process-wide ceiling', async () => {
    expect(GAM_STDOUT_MAX_BYTES).toBeLessThan(512 * 1024 * 1024);
    plan.push({ out: 'ok\n', code: 0 });
    await expect(gamRaw(GAM, WALK, 5000, { maxBytes: Number.MAX_SAFE_INTEGER })).resolves.toMatchObject({ out: 'ok\n' });
  });

  it('a multi-byte character split across two chunks is decoded whole', async () => {
    const bytes = Buffer.from('name\ncafé ✓\n', 'utf8');
    const cut = bytes.indexOf(0xc3) + 1; // inside the two-byte é
    plan.push({ chunks: [bytes.subarray(0, cut), bytes.subarray(cut)], code: 0 });
    await expect(gamRead(GAM, WALK, { label: 'read', timeoutMs: 5000 })).resolves.toBe('name\ncafé ✓\n');
  });
});

/**
 * 0.1.37: gamRaw is a thin wrapper over runGam (src/lib/gam-exec.ts) — the run ledger's start row before GAM starts,
 * one end row, and GAM never started when the start row cannot be written or the argv is not a shape Warden runs.
 */
describe('gamRaw goes through runGam', () => {
  it('writes the start row before spawning and one end row after; the result shape is unchanged', async () => {
    plan.push({ out: 'User,id\n', err: 'Getting (1/1)\n', code: 0 });
    const r = await gamRaw(GAM, ['user', 'pat@example.org', 'print', 'filters'], 5000);
    expect(r).toEqual({ out: 'User,id\n', stderr: 'Getting (1/1)\n', code: 0, timedOut: false });
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder.at(-1)!);
    expect(vi.mocked(ledger.start).mock.calls[0][0]).toMatchObject({ args: ['user', 'pat@example.org', 'print', 'filters'], target: { targetKind: 'ONE' } });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
  });

  it('a start row that cannot be written REJECTS and nothing is spawned (no record, no run)', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await expect(gamRaw(GAM, WALK, 5000)).rejects.toThrow(/could not be recorded in the run ledger/);
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('connection refused'));
    await expect(gamRead(GAM, WALK, { label: 'read', timeoutMs: 5000 })).rejects.toThrow(/could not be recorded in the run ledger/);
    expect(calls).toHaveLength(0);
  });

  it('an argv shape Warden does not run REJECTS before the ledger and before spawn', async () => {
    await expect(gamRaw(GAM, ['all', 'users', 'print', 'filters'], 5000)).rejects.toThrow(/never part of a Warden command/);
    await expect(gamRead(GAM, ['user', 'pat@example.org', 'print', 'filters', 'todrive'], { label: 'read', timeoutMs: 5000 })).rejects.toThrow();
    expect(calls).toHaveLength(0);
    expect(ledger.start).not.toHaveBeenCalled();
  });

  it('a spawn error carries its code (user-actions maps ENOENT to 127)', async () => {
    plan.push({ spawnError: true });
    const r = await gamRaw(GAM, WALK, 5000);
    expect(r).toMatchObject({ code: -1, spawnError: expect.stringMatching(/ENOENT/), spawnErrorCode: 'ENOENT' });
  });

  it('mergeStderr puts stderr in `out` (the account check\'s blob) and leaves `stderr` empty', async () => {
    plan.push({ out: 'User: pat@example.org, Show 0 Filters\n', err: 'Getting filters\n', code: 0 });
    const r = await gamRaw(GAM, ['user', 'pat@example.org', 'show', 'filters'], 5000, { mergeStderr: true });
    expect(r.out).toBe('User: pat@example.org, Show 0 Filters\nGetting filters\n');
    expect(r.stderr).toBe('');
  });
});
