import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  gamArgsForAction, isResponseAction, passwordFromOutput, RESPONSE_ACTIONS, gamArgsForRemove, isRemoveKind,
  responseRoleAllowed, mailboxDomainKey, checkTarget, MAX_MAILBOX_LENGTH, accountCheckMailbox,
  bindResponseTarget, removalTargetFound, parseAdminStatus, parsePrimaryEmail, adminCheckRefusal, DELEGATED_ADMIN_CONTAINMENT,
  type AccountCheckJobLike
} from './response-actions';
import { execFile } from 'node:child_process';
import { workspaceAdminRefusal, runUserAction } from './user-actions';

// GAM is never spawned by these tests: execFile is a mock (vi.mock is hoisted above the
// imports) that replays canned GAM output.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  execFile: vi.fn()
}));

describe('gamArgsForRemove (kill persistence)', () => {
  const m = 'victim@example.org';
  it('builds the delete/forward commands for each kind', () => {
    expect(gamArgsForRemove('filter', m, 'ANe1Bmg-abc_123')).toEqual(['user', m, 'delete', 'filter', 'ANe1Bmg-abc_123']);
    expect(gamArgsForRemove('forwardingaddress', m, 'Attacker@Evil.test')).toEqual(['user', m, 'delete', 'forwardingaddress', 'attacker@evil.test']);
    expect(gamArgsForRemove('delegate', m, 'spy@evil.test')).toEqual(['user', m, 'delete', 'delegate', 'spy@evil.test']);
    expect(gamArgsForRemove('forward_off', m, '')).toEqual(['user', m, 'forward', 'off']);
  });

  it('rejects a bad mailbox, a bad filter id, or a non-email target', () => {
    expect(gamArgsForRemove('filter', 'not-an-email', 'abc')).toBeNull();
    expect(gamArgsForRemove('filter', m, 'has space')).toBeNull();
    expect(gamArgsForRemove('forwardingaddress', m, 'not-an-email')).toBeNull();
    expect(gamArgsForRemove('delegate', m, '')).toBeNull();
  });

  it('isRemoveKind guards the kind', () => {
    expect(isRemoveKind('filter')).toBe(true);
    expect(isRemoveKind('forward_off')).toBe(true);
    expect(isRemoveKind('suspend')).toBe(false);
    expect(isRemoveKind(null)).toBe(false);
  });
});

describe('response action argument builder', () => {
  const m = 'jane.doe@example.org';
  it('maps each action to its exact GAM command', () => {
    expect(gamArgsForAction('signout', m)).toEqual(['user', m, 'signout']);
    expect(gamArgsForAction('deprovision', m)).toEqual(['user', m, 'deprovision']);
    expect(gamArgsForAction('reset', m)).toEqual(['update', 'user', m, 'password', 'random', 'changepassword', 'on']);
    expect(gamArgsForAction('suspend', m)).toEqual(['update', 'user', m, 'suspended', 'on']);
    expect(gamArgsForAction('unsuspend', m)).toEqual(['update', 'user', m, 'suspended', 'off']);
  });

  it('refuses a mailbox that is not a real address', () => {
    expect(gamArgsForAction('suspend', 'jane.doe')).toBeNull();
    expect(gamArgsForAction('suspend', 'rm -rf /; user@x')).toBeNull();
    expect(gamArgsForAction('suspend', '')).toBeNull();
  });

  it('lower-cases the mailbox', () => {
    // ['update','user', <mailbox>, 'suspended','on'] — the mailbox is index 2.
    expect(gamArgsForAction('suspend', 'Jane.Doe@Example.org')![2]).toBe('jane.doe@example.org');
    expect(gamArgsForAction('signout', 'Jane.Doe@Example.org')![1]).toBe('jane.doe@example.org');
  });

  it('validates action names', () => {
    expect(isResponseAction('suspend')).toBe(true);
    expect(isResponseAction('delete')).toBe(false);
    expect(isResponseAction(null)).toBe(false);
  });

  it('every action has a definition', () => {
    for (const k of ['signout', 'deprovision', 'reset', 'suspend', 'unsuspend'] as const) {
      expect(RESPONSE_ACTIONS[k].label).toBeTruthy();
    }
  });

  it('reads the generated password from reset output', () => {
    expect(passwordFromOutput('User: jane@example.org, Password: Xy7-kf2Qa9, Must Change Password: True')).toBe('Xy7-kf2Qa9');
    expect(passwordFromOutput('User: jane@example.org, Suspended: True')).toBeNull();
  });

  it('isResponseAction takes own keys only, never prototype names', () => {
    expect(isResponseAction('toString')).toBe(false);
    expect(isResponseAction('constructor')).toBe(false);
    expect(isResponseAction('__proto__')).toBe(false);
  });
});

// ─── S1: who may act, and on which account ─────────────────────────────────────

const DOMAINS = { staff: 'example.org', students: 'students.example.org' };

describe('responseRoleAllowed (S1: reset and un-suspend are ADMIN-only, ANALYST never)', () => {
  it('ANALYST may run nothing', () => {
    for (const a of ['signout', 'deprovision', 'reset', 'suspend', 'unsuspend', 'remove'] as const) {
      expect(responseRoleAllowed('ANALYST', a)).toBe(false);
    }
  });
  it('RESPONDER may sign out, revoke, suspend and remove persistence — but not reset or un-suspend', () => {
    for (const a of ['signout', 'deprovision', 'suspend', 'remove'] as const) {
      expect(responseRoleAllowed('RESPONDER', a)).toBe(true);
    }
    expect(responseRoleAllowed('RESPONDER', 'reset')).toBe(false);
    // Un-suspend would let a stolen RESPONDER session undo a containment while the attacker
    // still holds the password (a RESPONDER cannot reset it).
    expect(responseRoleAllowed('RESPONDER', 'unsuspend')).toBe(false);
  });
  it('ADMIN may run everything, including reset', () => {
    for (const a of ['signout', 'deprovision', 'reset', 'suspend', 'unsuspend', 'remove'] as const) {
      expect(responseRoleAllowed('ADMIN', a)).toBe(true);
    }
  });
  it('an unknown role or action is refused', () => {
    expect(responseRoleAllowed('', 'signout')).toBe(false);
    expect(responseRoleAllowed('constructor', 'signout')).toBe(false);
    expect(responseRoleAllowed('admin', 'signout')).toBe(false); // case matters; roles are enum values
    expect(responseRoleAllowed('ADMIN', 'delete' as never)).toBe(false);
    expect(responseRoleAllowed('ADMIN', 'toString' as never)).toBe(false);
  });
  it('the registry says reset and un-suspend are ADMIN, and the containment actions are not', () => {
    expect(RESPONSE_ACTIONS.reset.minRole).toBe('ADMIN');
    expect(RESPONSE_ACTIONS.unsuspend.minRole).toBe('ADMIN');
    expect(RESPONSE_ACTIONS.signout.minRole).toBe('RESPONDER');
    expect(RESPONSE_ACTIONS.deprovision.minRole).toBe('RESPONDER');
    expect(RESPONSE_ACTIONS.suspend.minRole).toBe('RESPONDER');
  });
});

describe('mailboxDomainKey (S1: exact domain match, not substring)', () => {
  it('matches each configured domain exactly, case-insensitively', () => {
    expect(mailboxDomainKey('jane@example.org', DOMAINS)).toBe('staff');
    expect(mailboxDomainKey('Jane@EXAMPLE.ORG', DOMAINS)).toBe('staff');
    expect(mailboxDomainKey('kid@students.example.org', DOMAINS)).toBe('students');
  });
  it('refuses look-alikes a substring or suffix test would accept', () => {
    expect(mailboxDomainKey('x@evil-example.org', DOMAINS)).toBeNull();
    expect(mailboxDomainKey('x@example.org.attacker.test', DOMAINS)).toBeNull();
    expect(mailboxDomainKey('x@sub.example.org', DOMAINS)).toBeNull();
    expect(mailboxDomainKey('x@example.org@attacker.test', DOMAINS)).toBeNull();
    expect(mailboxDomainKey('example.org', DOMAINS)).toBeNull();
  });
  it('ignores blank domains and tolerates a configured leading @ or whitespace', () => {
    expect(mailboxDomainKey('x@example.org', { staff: '', students: '' })).toBeNull();
    expect(mailboxDomainKey('x@', { staff: '', students: '' })).toBeNull();
    expect(mailboxDomainKey('x@example.org', { staff: ' @Example.org ', students: '' })).toBe('staff');
  });
});

describe('checkTarget (S1: what /accounts will check and the panel will act on)', () => {
  it('accepts an in-domain address and normalises it', () => {
    expect(checkTarget('  Jane.Doe@Example.org ', DOMAINS)).toEqual({ ok: true, mailbox: 'jane.doe@example.org', domainKey: 'staff' });
    expect(checkTarget('kid@students.example.org', DOMAINS)).toEqual({ ok: true, mailbox: 'kid@students.example.org', domainKey: 'students' });
  });
  it('refuses a bare username, a non-string and an out-of-domain address', () => {
    expect(checkTarget('jsmith', DOMAINS)).toEqual({ ok: false, error: 'email' });
    expect(checkTarget(null, DOMAINS)).toEqual({ ok: false, error: 'email' });
    expect(checkTarget('admin@other.example.net', DOMAINS)).toEqual({ ok: false, error: 'domain' });
  });
  it('caps the length before anything else', () => {
    const long = `${'a'.repeat(MAX_MAILBOX_LENGTH)}@example.org`;
    expect(checkTarget(long, DOMAINS)).toEqual({ ok: false, error: 'long' });
    const fits = `${'a'.repeat(MAX_MAILBOX_LENGTH - '@example.org'.length)}@example.org`;
    expect(checkTarget(fits, DOMAINS).ok).toBe(true);
  });
});

describe('accountCheckMailbox (S1: the target comes from the job record)', () => {
  const base = { kind: 'ACCOUNT_CHECK', query: null as string | null, argsJson: null as string | null };
  it('reads query, or argsJson.user when there is no query', () => {
    expect(accountCheckMailbox({ ...base, query: 'Jane@example.org' })).toBe('jane@example.org');
    expect(accountCheckMailbox({ ...base, argsJson: JSON.stringify({ user: 'jane@example.org' }) })).toBe('jane@example.org');
    expect(accountCheckMailbox({ ...base, query: 'jane@example.org', argsJson: JSON.stringify({ user: 'JANE@example.org' }) })).toBe('jane@example.org');
  });
  it('refuses a record that disagrees with itself', () => {
    expect(accountCheckMailbox({ ...base, query: 'jane@example.org', argsJson: JSON.stringify({ user: 'boss@example.org' }) })).toBe('');
  });
  it('is empty for another job kind, bad JSON, a non-string user, or no job', () => {
    expect(accountCheckMailbox({ ...base, kind: 'SCOPE', query: 'jane@example.org' })).toBe('');
    expect(accountCheckMailbox({ ...base, argsJson: '{not json' })).toBe('');
    expect(accountCheckMailbox({ ...base, argsJson: JSON.stringify({ user: ['jane@example.org'] }) })).toBe('');
    expect(accountCheckMailbox({ ...base, argsJson: 'null' })).toBe('');
    expect(accountCheckMailbox(null)).toBe('');
  });
});

describe('bindResponseTarget (S1: job-bound target, typed confirm must equal it)', () => {
  const job = (over: Partial<AccountCheckJobLike> = {}): AccountCheckJobLike => ({
    kind: 'ACCOUNT_CHECK', status: 'DONE', query: 'jane@example.org',
    argsJson: JSON.stringify({ user: 'jane@example.org' }), ...over
  });

  it('binds to the job mailbox when the confirmation matches it', () => {
    expect(bindResponseTarget(job(), ' Jane@Example.org ', DOMAINS)).toEqual({ ok: true, mailbox: 'jane@example.org', domainKey: 'staff' });
    expect(bindResponseTarget(job({ status: 'INCOMPLETE' }), 'jane@example.org', DOMAINS).ok).toBe(true);
  });
  it('the typed value cannot redirect the action to another account', () => {
    // The old bug: post mailbox=boss@ and confirm=boss@ and they "matched".
    expect(bindResponseTarget(job(), 'boss@example.org', DOMAINS)).toEqual({ ok: false, error: 'respconfirm' });
    expect(bindResponseTarget(job(), '', DOMAINS)).toEqual({ ok: false, error: 'respconfirm' });
    expect(bindResponseTarget(job(), null, DOMAINS)).toEqual({ ok: false, error: 'respconfirm' });
  });
  it('refuses a missing job, another kind, or a check that has not finished', () => {
    expect(bindResponseTarget(null, 'jane@example.org', DOMAINS)).toEqual({ ok: false, error: 'respjob' });
    expect(bindResponseTarget(job({ kind: 'SCOPE' }), 'jane@example.org', DOMAINS)).toEqual({ ok: false, error: 'respjob' });
    for (const status of ['QUEUED', 'RUNNING', 'ERROR', 'REFUSED', 'CANCELLED']) {
      expect(bindResponseTarget(job({ status }), 'jane@example.org', DOMAINS)).toEqual({ ok: false, error: 'respjob' });
    }
  });
  it('refuses a job with no usable mailbox, or a self-contradicting one', () => {
    expect(bindResponseTarget(job({ query: null, argsJson: null }), '', DOMAINS)).toEqual({ ok: false, error: 'respjob' });
    expect(bindResponseTarget(job({ argsJson: JSON.stringify({ user: 'boss@example.org' }) }), 'jane@example.org', DOMAINS))
      .toEqual({ ok: false, error: 'respjob' });
  });
  it('refuses an account outside the configured domains even when confirmed', () => {
    const out = job({ query: 'admin@other.example.net', argsJson: JSON.stringify({ user: 'admin@other.example.net' }) });
    expect(bindResponseTarget(out, 'admin@other.example.net', DOMAINS)).toEqual({ ok: false, error: 'respdomain' });
  });
});

describe('removalTargetFound (S1: only remove what the check found)', () => {
  const items = [
    { kind: 'filter', target: 'ANe1Bmg-abc_123' },
    { kind: 'delegate', target: 'Spy@Example.net' },
    { kind: 'forwardingaddress', target: 'drop@example.net' },
    { kind: 'forward_off', target: '' }
  ];
  it('accepts an item the check listed', () => {
    expect(removalTargetFound(items, 'filter', 'ANe1Bmg-abc_123')).toBe(true);
    expect(removalTargetFound(items, 'delegate', 'spy@example.net')).toBe(true);
    expect(removalTargetFound(items, 'forwardingaddress', ' DROP@example.net ')).toBe(true);
    expect(removalTargetFound(items, 'forward_off', 'anything')).toBe(true);
  });
  it('refuses anything else', () => {
    expect(removalTargetFound(items, 'filter', 'ane1bmg-abc_123')).toBe(false); // filter ids are case-sensitive
    expect(removalTargetFound(items, 'delegate', 'assistant@example.org')).toBe(false);
    expect(removalTargetFound(items, 'delegate', 'drop@example.net')).toBe(false); // right address, wrong kind
    expect(removalTargetFound([], 'forward_off', '')).toBe(false);
  });
});

// ─── S1: never act on a Workspace admin, and fail closed ───────────────────────

const infoOut = (sup: string, del: string) =>
  'User: someone@example.org\n' +
  '    Is a Guest User: False\n' +
  `    Is a Super Admin: ${sup}\n` +
  `    Is Delegated Admin: ${del}\n` +
  '    Account Suspended: False\n';

describe('parseAdminStatus', () => {
  it('reads both flags from GAM 7 info user output', () => {
    expect(parseAdminStatus(infoOut('False', 'False'))).toEqual({ superAdmin: false, delegatedAdmin: false });
    expect(parseAdminStatus(infoOut('True', 'False'))).toEqual({ superAdmin: true, delegatedAdmin: false });
    expect(parseAdminStatus(infoOut('False', 'True'))).toEqual({ superAdmin: false, delegatedAdmin: true });
  });
  it('handles CRLF output', () => {
    expect(parseAdminStatus(infoOut('True', 'False').replace(/\n/g, '\r\n'))).toEqual({ superAdmin: true, delegatedAdmin: false });
  });
  it('is null when either line is missing or unreadable — never "not an admin"', () => {
    expect(parseAdminStatus('User: x@example.org, Does not exist')).toBeNull();
    expect(parseAdminStatus('')).toBeNull();
    expect(parseAdminStatus('User: x@example.org\n    Is a Super Admin: False\n')).toBeNull();
    expect(parseAdminStatus('User: x@example.org\n    Is Delegated Admin: False\n')).toBeNull();
    expect(parseAdminStatus(infoOut('Maybe', 'False'))).toBeNull();
  });
  it('only reads anchored lines, and any True wins over a stray False', () => {
    expect(parseAdminStatus('    Full Name: Is a Super Admin: False\n    Is Delegated Admin: False\n')).toBeNull();
    const twice = infoOut('True', 'False') + '    Is a Super Admin: False\n';
    expect(parseAdminStatus(twice)?.superAdmin).toBe(true);
  });
});

const ALL_ACTIONS = ['signout', 'deprovision', 'reset', 'suspend', 'unsuspend', 'remove'] as const;
const ALL_ROLES = ['ANALYST', 'RESPONDER', 'ADMIN'] as const;

describe('adminCheckRefusal (fail closed)', () => {
  const m = 'someone@example.org';
  it('passes an account positively confirmed as neither kind of admin', () => {
    expect(adminCheckRefusal(m, { code: 0, stdout: infoOut('False', 'False') }, 'signout', 'RESPONDER')).toBeNull();
    expect(adminCheckRefusal(m, { code: 0, stdout: infoOut('False', 'False') }, 'reset', 'ADMIN')).toBeNull();
  });
  it('refuses a super admin for every action and every Warden role, ADMIN included', () => {
    for (const a of ALL_ACTIONS) {
      for (const role of ALL_ROLES) {
        expect(adminCheckRefusal(m, { code: 0, stdout: infoOut('True', 'False') }, a, role)).toMatch(/super admin/);
        // Both flags set: super admin still wins over the delegated-admin containment rule.
        expect(adminCheckRefusal(m, { code: 0, stdout: infoOut('True', 'True') }, a, role)).toMatch(/super admin/);
      }
    }
  });
  it('refuses when GAM failed, including a user that does not exist (exit 56)', () => {
    const r = adminCheckRefusal(m, { code: 56, stdout: '', out: 'User: someone@example.org, Does not exist' }, 'suspend', 'ADMIN');
    expect(r).toMatch(/could not confirm/);
    expect(r).toMatch(/exit 56/);
    expect(r).toMatch(/Does not exist/);
    // A refused gamPath surfaces as a failed run (126) and is a refusal too.
    expect(adminCheckRefusal(m, { code: 126, stdout: '', out: 'Refusing to run GAM: …' }, 'suspend', 'ADMIN')).toMatch(/could not confirm/);
  });
  it('refuses on a timeout, even if partial output looked clean', () => {
    expect(adminCheckRefusal(m, { code: -1, timedOut: true, stdout: infoOut('False', 'False') }, 'signout', 'ADMIN')).toMatch(/timed out/);
  });
  it('refuses exit 0 with output it cannot read', () => {
    expect(adminCheckRefusal(m, { code: 0, stdout: 'User: someone@example.org\n' }, 'signout', 'ADMIN')).toMatch(/did not report/);
  });
});

describe('adminCheckRefusal: the account GAM resolved must be the bound mailbox (aliases)', () => {
  const m = 'someone@example.org';
  const asPrimary = (primary: string) => infoOut('False', 'False').replace('User: someone@example.org', `User: ${primary}`);

  it('reads the User: header, case-insensitively, ignoring a (i/n) counter', () => {
    expect(parsePrimaryEmail(infoOut('False', 'False'))).toBe('someone@example.org');
    expect(parsePrimaryEmail(asPrimary('Someone@Example.org (1/1)'))).toBe('someone@example.org');
    expect(parsePrimaryEmail('    Is a Super Admin: False\n')).toBeNull();
    // Two headers naming different accounts: which one the flags describe is a guess.
    expect(parsePrimaryEmail(infoOut('False', 'False') + 'User: other@example.org\n')).toBeNull();
  });
  it('passes when GAM describes the bound mailbox itself', () => {
    expect(adminCheckRefusal(m, { code: 0, stdout: asPrimary('Someone@Example.org') }, 'suspend', 'RESPONDER')).toBeNull();
  });
  it('refuses an alias whose primary is another account — in a configured domain or not', () => {
    expect(adminCheckRefusal(m, { code: 0, stdout: asPrimary('svc@example.net') }, 'suspend', 'ADMIN')).toMatch(/alias of svc@example\.net/);
    expect(adminCheckRefusal(m, { code: 0, stdout: asPrimary('real.person@example.org') }, 'signout', 'ADMIN')).toMatch(/alias of/);
  });
  it('fails closed when the User: line is missing', () => {
    const noHeader = infoOut('False', 'False').replace('User: someone@example.org\n', '');
    expect(adminCheckRefusal(m, { code: 0, stdout: noHeader }, 'signout', 'ADMIN')).toMatch(/did not say which account/);
  });
});

describe('adminCheckRefusal: a delegated admin may be contained, by a Warden ADMIN only', () => {
  const m = 'someone@example.org';
  const delegated = { code: 0, stdout: infoOut('False', 'True') };

  it('the containment list is exactly the actions that hand over no credential and restore no access', () => {
    expect([...DELEGATED_ADMIN_CONTAINMENT].sort()).toEqual(['deprovision', 'remove', 'signout', 'suspend']);
  });
  it('a Warden ADMIN may sign out, revoke, suspend and remove persistence', () => {
    for (const a of ['signout', 'deprovision', 'suspend', 'remove'] as const) {
      expect(adminCheckRefusal(m, delegated, a, 'ADMIN')).toBeNull();
    }
  });
  it('nobody may reset or un-suspend one from here, ADMIN included', () => {
    for (const a of ['reset', 'unsuspend'] as const) {
      for (const role of ALL_ROLES) {
        expect(adminCheckRefusal(m, delegated, a, role)).toMatch(/delegated admin.*never resets/);
      }
    }
  });
  it('RESPONDER, ANALYST and an unknown role are refused even the containment actions', () => {
    for (const a of ['signout', 'deprovision', 'suspend', 'remove'] as const) {
      for (const role of ['RESPONDER', 'ANALYST', '', 'admin']) {
        expect(adminCheckRefusal(m, delegated, a, role)).toMatch(/Only a Warden ADMIN/);
      }
    }
  });
  it('an unknown action is refused, never passed', () => {
    expect(adminCheckRefusal(m, delegated, 'delete' as never, 'ADMIN')).toMatch(/Refused/);
    expect(adminCheckRefusal(m, delegated, 'toString' as never, 'ADMIN')).toMatch(/Refused/);
  });
  it('the fail-closed refusals do not depend on role either', () => {
    expect(adminCheckRefusal(m, { code: -1, timedOut: true, stdout: delegated.stdout }, 'signout', 'ADMIN')).toMatch(/timed out/);
    expect(adminCheckRefusal(m, { code: 0, stdout: 'User: someone@example.org\n    Is Delegated Admin: True\n' }, 'signout', 'ADMIN'))
      .toMatch(/did not report/);
  });
});

describe('workspaceAdminRefusal (GAM runner, mocked — nothing is spawned)', () => {
  type Cb = (err: unknown, stdout: string, stderr: string) => void;
  const mockExec = vi.mocked(execFile) as unknown as { mockImplementation: (f: (...a: unknown[]) => unknown) => void; mock: { calls: unknown[][] }; mockReset: () => void };
  const replay = (err: unknown, stdout: string, stderr = '') =>
    mockExec.mockImplementation((...a: unknown[]) => { (a[3] as Cb)(err, stdout, stderr); return {}; });
  const GAM = '/opt/gam7/gam';

  // Block body: a function returned from beforeEach is run by vitest as a teardown hook.
  beforeEach(() => { mockExec.mockReset(); });

  it('runs `info user <mailbox> quick` with a timeout and passes a non-admin', async () => {
    replay(null, infoOut('False', 'False'));
    expect(await workspaceAdminRefusal(GAM, ' Someone@Example.org ', 'signout', 'RESPONDER')).toBeNull();
    const [file, args, opts] = mockExec.mock.calls[0];
    expect(file).toBe(GAM);
    expect(args).toEqual(['info', 'user', 'someone@example.org', 'quick']);
    expect((opts as { timeout?: number }).timeout).toBeGreaterThan(0);
  });
  it('refuses a super admin, even to a Warden ADMIN', async () => {
    replay(null, infoOut('True', 'False'));
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'suspend', 'ADMIN')).toMatch(/super admin/);
  });
  it('passes the action and role through for a delegated admin', async () => {
    replay(null, infoOut('False', 'True'));
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'suspend', 'ADMIN')).toBeNull();
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'suspend', 'RESPONDER')).toMatch(/Only a Warden ADMIN/);
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'reset', 'ADMIN')).toMatch(/never resets/);
  });
  it('refuses a nonexistent user (exit 56)', async () => {
    replay(Object.assign(new Error('Command failed'), { code: 56 }), '', 'User: someone@example.org, Does not exist');
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'signout', 'ADMIN')).toMatch(/exit 56/);
  });
  it('refuses when GAM is killed at the timeout', async () => {
    replay(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM', code: null }), '');
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'signout', 'ADMIN')).toMatch(/timed out/);
  });
  it('refuses when GAM cannot be executed', async () => {
    replay(Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' }), '');
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'signout', 'ADMIN')).toMatch(/could not confirm/);
  });
  it('does not parse stderr as the admin flags', async () => {
    replay(null, 'User: someone@example.org\n', infoOut('False', 'False'));
    expect(await workspaceAdminRefusal(GAM, 'someone@example.org', 'signout', 'ADMIN')).toMatch(/did not report/);
  });
  it('refuses an invalid address without spawning anything', async () => {
    expect(await workspaceAdminRefusal(GAM, 'not-an-address', 'signout', 'ADMIN')).toMatch(/not a valid address/);
    expect(mockExec.mock.calls.length).toBe(0);
  });
  it('vets gamPath before every spawn (assertGamPath) — a refused path never runs', async () => {
    replay(null, infoOut('False', 'False'));
    expect(await workspaceAdminRefusal('/tmp/gam', 'someone@example.org', 'signout', 'ADMIN')).toMatch(/could not confirm/);
    expect((await runUserAction('/tmp/gam', 'someone@example.org', 'signout')).ok).toBe(false);
    expect((await runUserAction('gam', 'someone@example.org', 'reset')).ok).toBe(false);
    expect(mockExec.mock.calls.length).toBe(0);
  });
});
