import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

/**
 * The stdout-flush race (CODEX-REVIEW finding 3). `run()` used to resolve on the child's `close`
 * after awaiting only the stderr stream; the stdout CSV could still be short of its tail when
 * the verify read it. These tests drive `captureToFiles` with node itself as the "GAM" and
 * require the captured file to be byte-complete every time.
 *
 * 0.1.37: captureToFiles runs through runGam, which only starts the allow-listed GAM, with an argv
 * gamTarget knows, after the run ledger's start row. So that node can stand in for GAM here, the path
 * check passes and the argv is classified as a plain read (the real checks have their own tests:
 * exec-path.test.ts, gam-target.test.ts, gam-exec.test.ts); the ledger is stubbed. The process, its
 * pipes and the two files are real.
 */
vi.mock('./exec-path', async (o) => ({ ...(await o<typeof import('./exec-path')>()), assertSafeExecutable: vi.fn() }));
vi.mock('./gam-target', async (o) => {
  const real = await o<typeof import('./gam-target')>();
  return { ...real, gamTarget: vi.fn(() => real.gamTarget(['version'])) };
});
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const { captureToFiles } = await import('./gam');
const { ledger } = await import('./gam-ledger');
const node = process.execPath;
const HEADER = 'User,threadId,id,From,Subject\n';
const child = (lines: number, code: number) =>
  `const n=${lines};let s='';for(let i=0;i<n;i++)s+='u'+i+'@example.org,t'+i+',id'+i+',x@y.test,Subject '+i+'\\n';` +
  `process.stdout.write(${JSON.stringify(HEADER)}+s,()=>{process.stderr.write('Getting all Messages for u@example.org (10/10)\\n',()=>process.exit(${code}))});`;

let dir = '';
beforeAll(async () => { dir = await mkdtemp(path.join(tmpdir(), 'warden-capture-')); });
afterAll(async () => { await rm(dir, { recursive: true, force: true }); });

describe('captureToFiles', () => {
  it('resolves only once stdout AND stderr are fully on disk — 20 runs, every row present', async () => {
    const lines = 20_000;
    for (let i = 0; i < 20; i++) {
      const out = path.join(dir, `run${i}.csv`);
      const err = path.join(dir, `run${i}.log`);
      const r = await captureToFiles(node, ['-e', child(lines, 0)], out, err, 60_000);
      expect(r).toEqual({ exitCode: 0, timedOut: false });
      const text = await readFile(out, 'utf8');
      const rows = text.split('\n').filter(Boolean);
      expect(rows).toHaveLength(lines + 1);
      expect(rows[rows.length - 1]).toBe(`u${lines - 1}@example.org,t${lines - 1},id${lines - 1},x@y.test,Subject ${lines - 1}`);
      expect(await readFile(err, 'utf8')).toMatch(/\(10\/10\)\s*$/);
    }
  }, 120_000);

  it('passes the exit code through (60 is NO_ENTITIES_FOUND, decided by the caller)', async () => {
    const r = await captureToFiles(node, ['-e', child(1, 60)], path.join(dir, 'x60.csv'), path.join(dir, 'x60.log'), 60_000);
    expect(r).toEqual({ exitCode: 60, timedOut: false });
  });

  it('kills a child that outlives the timeout and reports it', async () => {
    // 300 ms is under runGam's 1 s floor, so the kill comes at 1 s.
    const r = await captureToFiles(node, ['-e', 'setTimeout(()=>{}, 30000)'], path.join(dir, 't.csv'), path.join(dir, 't.log'), 300);
    expect(r.timedOut).toBe(true);
  }, 15_000);

  it('rejects when the program cannot be spawned, instead of resolving with empty files', async () => {
    await expect(
      captureToFiles(path.join(dir, 'no-such-binary'), [], path.join(dir, 'n.csv'), path.join(dir, 'n.log'), 5_000)
    ).rejects.toBeTruthy();
  });

  it('rejects when the output file cannot be written, instead of a silently shorter file', async () => {
    await expect(
      captureToFiles(node, ['-e', child(10, 0)], path.join(dir, 'missing-dir', 'o.csv'), path.join(dir, 'o.log'), 60_000)
    ).rejects.toBeTruthy();
  });

  it('every capture is ledgered: one start row before it runs, one end row after (0.1.37)', async () => {
    vi.mocked(ledger.start).mockClear();
    vi.mocked(ledger.finish).mockClear();
    await captureToFiles(node, ['-e', child(3, 0)], path.join(dir, 'l.csv'), path.join(dir, 'l.log'), 60_000);
    expect(ledger.start).toHaveBeenCalledTimes(1);
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ code: 0, timedOut: false, spawnError: null });
  });

  it('a start row that cannot be written REJECTS and the program never runs (no record, no run)', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('database unavailable'));
    const out = path.join(dir, 'never.csv');
    await expect(
      captureToFiles(node, ['-e', `require('fs').writeFileSync(${JSON.stringify(path.join(dir, 'ran.txt'))}, 'x')`], out, path.join(dir, 'never.log'), 60_000)
    ).rejects.toThrow(/could not be recorded in the run ledger/);
    await expect(readFile(path.join(dir, 'ran.txt'), 'utf8')).rejects.toBeTruthy();
  });
});
