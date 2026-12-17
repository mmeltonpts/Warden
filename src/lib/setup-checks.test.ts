import { describe, it, expect, vi, beforeEach } from 'vitest';
import { spawn } from 'node:child_process';
import { extractDwdLink, gamChecks } from './setup-checks';
import { ledger } from './gam-ledger';
import { fakeGamChild, type FakeGamRun } from './gam-fake.fixtures';

// gamChecks (0.1.37) runs GAM through gamRaw → runGam: spawn plays a scripted GAM per command, the run ledger is
// stubbed, and Settings name the installed GAM.
vi.mock('node:child_process', async (o) => ({ ...(await o<typeof import('node:child_process')>()), spawn: vi.fn() }));
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));
vi.mock('./settings', async (o) => ({
  ...(await o<typeof import('./settings')>()),
  getSettings: vi.fn(async () => ({ gamPath: '/opt/gam7/gam', domains: { staff: 'example.edu', students: '' } }))
}));

/**
 * Regression: GAM 7.x prints its own shortener (gam-shortn.appspot.com) for the domain-wide
 * delegation authorization, not the admin.google.com URL the wizard used to match. The
 * wizard showed the DWD failure with NO clickable link on every district running current
 * GAM. Both forms must be captured; the output shape below is GAM 7.48's verbatim (with an
 * invented mailbox).
 */
describe('extractDwdLink', () => {
  const modern = [
    'Domain-wide Delegation authentication:, User: alex@example.edu, Scope: 1',
    '  https://www.googleapis.com/auth/gmail.readonly                            FAIL',
    'Some scopes FAILED or should be DISABLED!',
    'To update authorization, please go to the following link in your browser:',
    '',
    '    https://gam-shortn.appspot.com/yqnmk3',
    '',
    'You will be directed to the Google Workspace admin console...'
  ].join('\n');

  const legacy = [
    'The service account is not authorized for all scopes. Please authorize at:',
    '  https://admin.google.com/ac/owl/domainwidedelegation?clientScopeToAdd=https%3A%2F%2Fmail.google.com%2F&clientIdToAdd=123456789&overwriteClientId=true',
    'then wait and retry.'
  ].join('\n');

  const allPass = [
    'Domain-wide Delegation authentication:, User: alex@example.edu, Scopes: 42',
    '  https://mail.google.com/   PASS (1/42)',
    'All scopes PASSED!'
  ].join('\n');

  it('captures the modern GAM shortener link', () => {
    expect(extractDwdLink(modern)).toBe('https://gam-shortn.appspot.com/yqnmk3');
  });

  it('still captures the legacy admin.google.com link', () => {
    expect(extractDwdLink(legacy)).toBe(
      'https://admin.google.com/ac/owl/domainwidedelegation?clientScopeToAdd=https%3A%2F%2Fmail.google.com%2F&clientIdToAdd=123456789&overwriteClientId=true'
    );
  });

  it('returns undefined when every scope already passed (no link to show)', () => {
    expect(extractDwdLink(allPass)).toBeUndefined();
  });

  it('does not capture trailing prose or whitespace', () => {
    const link = extractDwdLink(modern)!;
    expect(link.endsWith('yqnmk3')).toBe(true);
    expect(/\s/.test(link)).toBe(false);
  });
});

describe('gamChecks — the wizard\'s GAM test through runGam (0.1.37)', () => {
  let byCmd: Record<string, FakeGamRun>;
  beforeEach(() => {
    byCmd = {
      version: { code: 0, stdout: 'GAM 7.48.00 - https://github.com/GAM-team/GAM\n' },
      domain: { code: 0, stdout: 'Primary Domain: example.edu\n' },
      serviceaccount: { code: 0, stdout: 'All scopes PASSED!\n' }
    };
    vi.mocked(spawn).mockReset();
    vi.mocked(spawn).mockImplementation(((_c: string, args: string[]) => fakeGamChild(byCmd[args[args.length - 1]] ?? { code: 2 })) as never);
    vi.mocked(ledger.start).mockClear();
  });

  it('three checks, each a ledgered run, in setup order', async () => {
    const out = await gamChecks({} as never, 'alex@example.edu');
    expect(out.map((c) => c.ok)).toEqual([true, true, true]);
    expect(vi.mocked(spawn).mock.calls.map((c) => (c[1] as string[]).join(' '))).toEqual(['version', 'info domain', 'user alex@example.edu check serviceaccount']);
    expect(ledger.start).toHaveBeenCalledTimes(3);
  });

  it('a GAM that is not there says so (no exit code), and stops', async () => {
    byCmd.version = { error: { code: 'ENOENT' } };
    const out = await gamChecks({} as never, 'alex@example.edu');
    expect(out).toEqual([{ name: 'GAM runs', ok: false, detail: 'cannot execute /opt/gam7/gam — not found' }]);
  });

  it('a start row the run ledger cannot write is a failed check with the reason, never a crash — and GAM never ran', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    const out = await gamChecks({} as never, 'alex@example.edu');
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ name: 'GAM runs', ok: false, detail: expect.stringMatching(/run ledger/) });
    expect(spawn).not.toHaveBeenCalled();
  });

  it('a failed delegation check keeps its authorization link', async () => {
    byCmd.serviceaccount = { code: 0, stdout: '  https://mail.google.com/   FAIL (1/42)\n    https://gam-shortn.appspot.com/abc123\n' };
    const out = await gamChecks({} as never, 'alex@example.edu');
    expect(out[2]).toMatchObject({ ok: false, link: 'https://gam-shortn.appspot.com/abc123' });
  });
});
