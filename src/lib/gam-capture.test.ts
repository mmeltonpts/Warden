import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { captureToFiles } from './gam';

/**
 * The stdout-flush race (CODEX-REVIEW finding 3). `run()` used to resolve on the child's `close`
 * after awaiting only the stderr stream; the stdout CSV could still be short of its tail when
 * the verify read it. These tests drive `captureToFiles` with node itself as the "GAM" and
 * require the captured file to be byte-complete every time.
 */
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
});
