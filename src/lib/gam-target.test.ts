import { describe, it, expect } from 'vitest';
import {
  gamTarget, gamShapeReason, gamTargetSummary, GamShapeRefused, isGamShapeRefused, GAM_KNOWN_SHAPES, GAM_TARGET_MAX_LIST,
  GAM_REPORT_APPS
} from './gam-target';
import {
  scopeArgs, sweepArgs, verifyQuery, ACCOUNT_CHECKS, trashIdsArgs, labelIdsArgs, verifyIdsArgs, DEFAULT_PROTECTED_SUBJECTS,
  type GamSettings
} from './gam';
import { readArgs } from './admin-dependency';
import { countArgs } from './forward-exposure';
import { domainLogArgs } from './scan-history';
import { keyLogArgs } from './key-watch';
import { gamArgsForAction, gamArgsForRemove } from './response-actions';

/**
 * Every argv shape Warden builds (map §1, re-derived from the call sites of v0.1.36), each classified the way the
 * reconcile needs it. Where the call site exports its builder, the case is built with it — a builder that changes
 * shape fails here, not on the box.
 */
const S: GamSettings = {
  gamPath: '/opt/gam7/gam',
  domains: { staff: 'example.org', students: 'students.example.org' },
  maxToTrashPerMailbox: 25,
  scanTimeoutSeconds: 1800,
  protectedSubjects: [...DEFAULT_PROTECTED_SUBJECTS],
  protectInternalSenders: true
};
const MB = 'pat.doe@example.org';
const MB2 = 'lee.roe@example.org';
const ISO = '2026-12-01T00:00:00.000Z';
const ISO2 = '2026-12-01T04:00:00.000Z';
const LABEL = 'Removed by Warden';

const ONE = (m: string, mutating = false) => ({ targetKind: 'ONE', targetMailboxes: [m], apiClass: 'dwd', mutating });
const LIST = (ms: string[], mutating = false) => ({ targetKind: 'LIST', targetMailboxes: ms, apiClass: 'dwd', mutating });
const DOMAIN = (d: string) => ({ targetKind: 'DOMAIN', targetDomain: d, targetMailboxes: [], apiClass: 'dwd', mutating: false });
const DIR = (m: string, mutating = false) => ({ targetKind: 'NONE', targetMailboxes: [], directoryTarget: m, apiClass: 'admin-oauth', mutating });
const NONE = { targetKind: 'NONE', targetMailboxes: [], apiClass: 'admin-oauth', mutating: false };

type Case = { site: string; args: string[] | null; want: Record<string, unknown> };

const CASES: Case[] = [
  // ── A. gam.ts shared layer ──
  { site: 'gam.ts scopeArgs (runScope, staff)', args: scopeArgs(S, 'staff', 'subject:"Pension review" after:2026/11/01'), want: DOMAIN('example.org') },
  { site: 'gam.ts scopeArgs (runScope, students)', args: scopeArgs(S, 'students', 'subject:"x"'), want: DOMAIN('students.example.org') },
  { site: 'gam.ts runVerify', args: ['domains_ns', 'example.org', 'print', 'messages', 'query', verifyQuery(S, 'subject:"x"'), 'headers', 'From,Subject', 'showlabels'], want: DOMAIN('example.org') },
  { site: 'gam.ts sweepArgs (runSweepInMailboxes)', args: sweepArgs(S, [MB, MB2], 'subject:"Pension review" after:2026/11/01'), want: LIST([MB, MB2], true) },
  { site: 'gam.ts labelSwept create label', args: ['users', `${MB},${MB2}`, 'create', 'label', LABEL], want: LIST([MB, MB2], true) },
  { site: 'gam.ts labelSwept labelsettings', args: ['users', `${MB},${MB2}`, 'update', 'labelsettings', LABEL, 'backgroundcolor', '#cc3a21', 'textcolor', '#ffffff'], want: LIST([MB, MB2], true) },
  { site: 'gam.ts labelSwept modify', args: ['users', `${MB},${MB2}`, 'modify', 'messages', 'query', 'subject:"x" in:trash', 'addlabel', LABEL, 'doit', 'max_to_modify', '25'], want: LIST([MB, MB2], true) },
  { site: 'gam.ts runTrashSelected create label', args: ['user', MB, 'create', 'label', LABEL], want: ONE(MB, true) },
  { site: 'gam.ts runTrashSelected labelsettings', args: ['user', MB, 'update', 'labelsettings', LABEL, 'backgroundcolor', '#cc3a21', 'textcolor', '#ffffff'], want: ONE(MB, true) },
  { site: 'gam.ts labelIdsArgs', args: labelIdsArgs(MB, ['18c0a1b2c3d4e5f6', 'abc_DEF-1'], LABEL), want: ONE(MB, true) },
  { site: 'gam.ts trashIdsArgs', args: trashIdsArgs(MB, ['18c0a1b2c3d4e5f6']), want: ONE(MB, true) },
  { site: 'gam.ts verifyIdsArgs (verifyTrashedIds)', args: verifyIdsArgs(MB, ['18c0a1b2c3d4e5f6']), want: ONE(MB) },
  // ── F. worker doAccountCheck (ACCOUNT_CHECKS) ── (below, one case per check)
  // ── B. gam-read.ts callers ──
  { site: 'admin-dependency readArgs token', args: readArgs('token', MB, 30), want: NONE },
  { site: 'admin-dependency readArgs admin (userisactor)', args: readArgs('admin', MB, 30), want: NONE },
  { site: 'admin-dependency readArgs login', args: readArgs('login', MB, 30), want: NONE },
  { site: 'admin-dependency readArgs grants (user print tokens)', args: readArgs('grants', MB, 30), want: DIR(MB) },
  { site: 'admin-dependency readArgs groups', args: readArgs('groups', MB, 30), want: NONE },
  { site: 'forward-exposure countArgs', args: countArgs(MB, 'after:2026/11/01 before:2026/12/01 "IEP"'), want: ONE(MB) },
  { site: 'scan-history readAccountHistory user_accounts', args: ['report', 'user_accounts', 'user', MB, 'start', ISO], want: NONE },
  { site: 'scan-history readAccountHistory token', args: ['report', 'token', 'user', MB, 'start', ISO, 'event', 'authorize'], want: NONE },
  { site: 'scan-history readAccountHistory admin (0.1.38, P3)', args: ['report', 'admin', 'user', MB, 'start', ISO], want: NONE },
  { site: 'scan-history domainLogArgs', args: domainLogArgs('123456789012345678901', new Date(ISO)), want: NONE },
  { site: 'ingest-alerts print alerts', args: ['print', 'alerts', 'filter', 'createTime >= "2026-11-24T00:00:00Z"'], want: { targetKind: 'ADMIN', targetMailboxes: [], apiClass: 'dwd', mutating: false } },
  { site: 'ingest-alerts body fetch', args: ['user', MB, 'show', 'messages', 'query', 'rfc822msgid:abc@mail.example.org in:anywhere', 'showbody'], want: ONE(MB) },
  { site: 'hunt-iocs', args: ['domains_ns', 'example.org', 'print', 'messages', 'query', '("lure") newer_than:45d in:anywhere', 'headers', 'From,To,Subject,Date'], want: DOMAIN('example.org') },
  { site: 'scan-oauth-grants readAuthorizeLog', args: ['report', 'token', 'start', ISO, 'event', 'authorize'], want: NONE },
  { site: 'scan-oauth-grants readAuthorizeLog (dry-run slice)', args: ['report', 'token', 'start', ISO, 'end', ISO2, 'event', 'authorize'], want: NONE },
  { site: 'scan-adminlog report admin', args: ['report', 'admin', 'start', ISO], want: NONE },
  { site: 'scan-adminlog report user_accounts', args: ['report', 'user_accounts', 'start', ISO], want: NONE },
  { site: 'scan-adminlog break-glass login', args: ['report', 'login', 'user', MB, 'start', ISO], want: NONE },
  { site: 'scan-adminlog break-glass token', args: ['report', 'token', 'user', MB, 'start', ISO], want: NONE },
  { site: 'scan-adminlog role holders', args: ['print', 'users', 'query', 'isAdmin=true', 'fields', 'primaryemail'], want: NONE },
  { site: 'scan-keys inventory', args: ['show', 'sakeys'], want: { targetKind: 'SA', targetMailboxes: [], apiClass: 'sa', mutating: false } },
  { site: 'scan-keys keyLogArgs', args: keyLogArgs('123456789012345678901', new Date(ISO)), want: NONE },
  { site: 'scan-keys keyLogArgs (slice)', args: keyLogArgs('1234567890-abcdefghij.apps.googleusercontent.com', new Date(ISO), new Date(ISO2)), want: NONE },
  { site: 'key watch (L5) gam admin account', args: ['oauth', 'info'], want: NONE },
  // ── C. gam-mailbox.ts ──
  { site: 'gam-mailbox messageLabels', args: ['user', MB, 'print', 'messages', 'query', 'rfc822msgid:abc@mail.example.org in:anywhere', 'showlabels'], want: ONE(MB) },
  { site: 'gam-mailbox findReplies', args: ['user', MB2, 'print', 'messages', 'query', '"SV-abc123" newer_than:4d in:anywhere -from:me', 'headers', 'From,Subject,Date', 'showbody'], want: ONE(MB2) },
  { site: 'gam-mailbox suspiciousFilters / accountScan filters', args: ['user', MB, 'print', 'filters'], want: ONE(MB) },
  { site: 'gam-mailbox accountScan forward', args: ['user', MB, 'show', 'forward'], want: ONE(MB) },
  { site: 'gam-mailbox accountScan forwardingaddresses', args: ['user', MB, 'show', 'forwardingaddresses'], want: ONE(MB) },
  { site: 'gam-mailbox accountScan delegates', args: ['user', MB, 'show', 'delegates'], want: ONE(MB) },
  { site: 'gam-mailbox accountScan tokens (Directory)', args: ['user', MB, 'show', 'tokens'], want: DIR(MB) },
  // ── D. user-actions.ts ──
  { site: 'user-actions signout', args: gamArgsForAction('signout', MB), want: DIR(MB, true) },
  { site: 'user-actions deprovision', args: gamArgsForAction('deprovision', MB), want: DIR(MB, true) },
  { site: 'user-actions reset', args: gamArgsForAction('reset', MB), want: DIR(MB, true) },
  { site: 'user-actions suspend', args: gamArgsForAction('suspend', MB), want: DIR(MB, true) },
  { site: 'user-actions unsuspend', args: gamArgsForAction('unsuspend', MB), want: DIR(MB, true) },
  { site: 'user-actions remove filter', args: gamArgsForRemove('filter', MB, 'ANe1BmhXyZ'), want: ONE(MB, true) },
  { site: 'user-actions remove forwardingaddress', args: gamArgsForRemove('forwardingaddress', MB, 'out@example.net'), want: ONE(MB, true) },
  { site: 'user-actions remove delegate', args: gamArgsForRemove('delegate', MB, 'helper@example.org'), want: ONE(MB, true) },
  { site: 'user-actions forward off', args: gamArgsForRemove('forward_off', MB, ''), want: ONE(MB, true) },
  { site: 'user-actions workspaceAdminRefusal', args: ['info', 'user', MB, 'quick'], want: DIR(MB) },
  { site: 'user-actions readPersistRaw forward', args: ['user', MB, 'show', 'forward'], want: ONE(MB) },
  { site: 'user-actions readPersistRaw addresses', args: ['user', MB, 'print', 'forwardingaddresses'], want: ONE(MB) },
  { site: 'user-actions readPersistRaw delegates', args: ['user', MB, 'print', 'delegates'], want: ONE(MB) },
  { site: 'user-actions userSuspended', args: ['info', 'user', MB, 'fields', 'suspended'], want: DIR(MB) },
  // ── E. setup-checks.ts ──
  { site: 'setup-checks version', args: ['version'], want: { targetKind: 'NONE', targetMailboxes: [], apiClass: 'none', mutating: false } },
  { site: 'setup-checks info domain', args: ['info', 'domain'], want: NONE },
  { site: 'setup-checks check serviceaccount', args: ['user', MB, 'check', 'serviceaccount'], want: ONE(MB) },
  // ── G. loginscan.ts ──
  { site: 'loginscan fetchLoginEvents', args: ['report', 'login', 'start', ISO], want: NONE },
  // ── H. scripts ──
  { site: 'scan-logins resolveGrant', args: ['report', 'token', 'user', MB, 'start', ISO, 'end', ISO2, 'event', 'authorize'], want: NONE },
  { site: 'ingest-reports scan', args: ['domains_ns', 'example.org', 'print', 'messages', 'query', '(to:phishing@example.org) newer_than:7d', 'headers', 'From,To,Subject,Date'], want: DOMAIN('example.org') },
  { site: 'ingest-reports body', args: ['user', MB, 'show', 'messages', 'ids', '18c0a1b2c3d4e5f6', 'showbody'], want: ONE(MB) },
  { site: 'sync-quarantine', args: ['report', 'gmail', 'start', ISO, 'end', ISO2], want: NONE },
  { site: 'scan-admins print admins', args: ['print', 'admins'], want: NONE },
  { site: 'scan-admins print adminroles', args: ['print', 'adminroles', 'privileges'], want: NONE },
  { site: 'scan-admins group members', args: ['print', 'group-members', 'group', 'it-admins@example.org', 'recursive', 'fields', 'email,role,type,status'], want: NONE },
  { site: 'scan-admins users query', args: ['print', 'users', 'query', 'isDelegatedAdmin=true', 'fields', 'primaryemail,suspended,isEnrolledIn2Sv'], want: NONE },
  { site: 'scan-admins all users', args: ['print', 'users', 'fields', 'primaryemail,suspended,isEnrolledIn2Sv'], want: NONE },
  { site: 'scan-admins dormant token', args: ['report', 'token', 'user', MB, 'start', '-30d'], want: NONE },
  { site: 'scan-exfil sent mail', args: ['user', MB, 'print', 'messages', 'query', 'in:sent after:1764547200', 'headers', 'To,Cc'], want: ONE(MB) },
  { site: 'scan-exports contacts', args: ['report', 'contacts', 'start', ISO], want: NONE },
  { site: 'scan-exports takeout', args: ['report', 'takeout', 'start', ISO], want: NONE },
  { site: 'scan-forwarding forwardingaddresses', args: ['domains_ns', 'example.org', 'print', 'forwardingaddresses'], want: DOMAIN('example.org') },
  { site: 'scan-forwarding delegates', args: ['domains_ns', 'students.example.org', 'print', 'delegates'], want: DOMAIN('students.example.org') },
  { site: 'scan-forwarding forward', args: ['domains_ns', 'example.org', 'show', 'forward'], want: DOMAIN('example.org') },
  { site: 'queue-student-vpn', args: ['info', 'user', 'kid@students.example.org', 'fields', 'orgunitpath,organizations'], want: DIR('kid@students.example.org') },
  { site: 'preflight info domain', args: ['info', 'domain'], want: NONE },
  { site: 'preflight info group', args: ['info', 'group', 'phishing@example.org'], want: NONE },
  { site: 'gam-check version', args: ['version'], want: { targetKind: 'NONE', apiClass: 'none' } },
  ...ACCOUNT_CHECKS.map((c): Case => {
    const directory = c.name === 'asps' || c.name === 'tokens';
    return { site: `worker doAccountCheck ${c.name}`, args: c.args(MB), want: directory ? DIR(MB) : ONE(MB) };
  })
];

describe('gamTarget — every shape Warden builds', () => {
  it.each(CASES.map((c) => [c.site, c] as const))('%s', (_site, c) => {
    expect(c.args, 'the builder refused its own example — fix the case').not.toBeNull();
    const t = gamTarget(c.args!);
    expect(t).toMatchObject(c.want);
    if (c.want.targetKind !== 'DOMAIN') expect(t.targetDomain).toBeUndefined();
    if (!('directoryTarget' in c.want)) expect(t.directoryTarget).toBeUndefined();
    // Every shape it accepts is in the documented list.
    expect(GAM_KNOWN_SHAPES.map((k) => k.id), t.shape).toContain(t.shape.startsWith('report ') ? 'report <app>' : t.shape);
  });

  it('lower-cases and de-duplicates mailboxes; the shape and summary never carry the argv', () => {
    const t = gamTarget(['users', 'Pat.Doe@Example.ORG,pat.doe@example.org,LEE.roe@example.org', 'print', 'messages', 'query', 'x']);
    expect(t.targetMailboxes).toEqual([MB, MB2]);
    expect(gamTargetSummary(t)).toBe('LIST 2 mailboxes');
    expect(gamTargetSummary(gamTarget(['user', 'Pat.Doe@Example.ORG', 'show', 'forward']))).toBe(`ONE ${MB}`);
    expect(gamTargetSummary(gamTarget(['domains_ns', 'Example.ORG', 'print', 'delegates']))).toBe('DOMAIN example.org');
    expect(gamTargetSummary(gamTarget(['update', 'user', 'Pat.Doe@Example.ORG', 'suspended', 'on']))).toBe(`NONE (Directory: ${MB})`);
    expect(gamTargetSummary(gamTarget(['print', 'alerts']))).toMatch(/^ADMIN/);
    expect(gamTargetSummary(gamTarget(['show', 'sakeys']))).toMatch(/^SA/);
    expect(gamTargetSummary(gamTarget(['report', 'login', 'start', ISO]))).toBe('NONE');
  });

  it('a value in a value position is a value, even when it reads like a keyword', () => {
    expect(gamTarget(['user', MB, 'print', 'messages', 'query', 'todrive', 'headers', 'doit']).mutating).toBe(false);
    expect(gamTarget(['report', 'token', 'filter', 'client_id==123456789012345678901', 'start', '-1d']).shape).toBe('report token');
  });

  it('a LIST of exactly the maximum is accepted', () => {
    const many = Array.from({ length: GAM_TARGET_MAX_LIST }, (_, i) => `u${i}@example.org`);
    expect(gamTarget(['users', many.join(','), 'trash', 'messages', 'query', 'subject:"x"', 'doit', 'max_to_trash', '50']).targetMailboxes).toHaveLength(GAM_TARGET_MAX_LIST);
  });
});

describe('gamTarget — mutating verbs', () => {
  const mutating: Array<[string, string[]]> = [
    ['trash', ['user', MB, 'trash', 'messages', 'ids', 'abc', 'doit']],
    ['trash (query, users)', ['users', MB, 'trash', 'messages', 'query', 'subject:"x"', 'doit', 'max_to_trash', '50']],
    ['modify', ['user', MB, 'modify', 'messages', 'ids', 'abc', 'addlabel', LABEL, 'doit']],
    ['delete filter', ['user', MB, 'delete', 'filter', 'ANe1BmhXyZ']],
    ['delete forwardingaddress', ['user', MB, 'delete', 'forwardingaddress', 'out@example.net']],
    ['delete delegate', ['user', MB, 'delete', 'delegate', 'helper@example.org']],
    ['forward off', ['user', MB, 'forward', 'off']],
    ['update user (password)', ['update', 'user', MB, 'password', 'random', 'changepassword', 'on']],
    ['update user (suspend)', ['update', 'user', MB, 'suspended', 'on']],
    ['signout', ['user', MB, 'signout']],
    ['deprovision', ['user', MB, 'deprovision']],
    ['create label', ['user', MB, 'create', 'label', LABEL]],
    ['update labelsettings', ['user', MB, 'update', 'labelsettings', LABEL, 'textcolor', '#ffffff']]
  ];
  it.each(mutating)('%s is mutating', (_n, args) => {
    expect(gamTarget(args).mutating).toBe(true);
  });

  it('every documented shape says whether it mutates, and the reads say false', () => {
    const muts = GAM_KNOWN_SHAPES.filter((s) => s.mutating).map((s) => s.id).sort();
    expect(muts).toEqual([
      'update user', 'user create label', 'user delete delegate', 'user delete filter', 'user delete forwardingaddress',
      'user deprovision', 'user forward off', 'user modify messages', 'user signout', 'user trash messages',
      'user update labelsettings', 'users create label', 'users modify messages', 'users trash messages', 'users update labelsettings'
    ].sort());
    // No domain-wide mutation exists to accept.
    expect(GAM_KNOWN_SHAPES.filter((s) => s.targetKind === 'DOMAIN' && s.mutating)).toEqual([]);
  });
});

describe('gamTarget — refusals (fail closed: an unknown shape never runs)', () => {
  const many = Array.from({ length: GAM_TARGET_MAX_LIST + 1 }, (_, i) => `u${i}@example.org`).join(',');
  const refused: Array<[string, unknown[], RegExp]> = [
    ['empty', [], /empty/],
    ['not text', ['user', 5 as unknown as string, 'show', 'forward'], /not text/],
    ['a NUL', ['user', `${MB}\0`, 'show', 'forward'], /NUL/],
    ['all users', ['all', 'users', 'print', 'messages', 'query', 'x'], /all users/],
    ['ou', ['ou', '/Staff', 'print', 'filters'], /`ou`/],
    ['ou_and_children', ['ou_and_children', '/Staff', 'show', 'forward'], /ou_and_children/],
    ['group', ['group', 'staff@example.org', 'print', 'messages'], /`group`/],
    ['group_users', ['group_users', 'staff@example.org', 'print', 'messages'], /group_users/],
    ['file', ['file', 'users.txt', 'print', 'messages'], /`file`/],
    ['csv', ['csv', 'users.csv', 'gam', 'user', '~email', 'show', 'forward'], /csv/],
    ['csvfile', ['csvfile', 'users.csv:email', 'show', 'forward'], /csvfile/],
    ['query entity', ['query', 'orgUnitPath=/', 'print', 'filters'], /query/],
    ['config prefix', ['config', 'admin_email', 'other@example.org', 'user', MB, 'show', 'forward'], /config/],
    ['select prefix', ['select', 'other', 'user', MB, 'show', 'forward'], /select/],
    ['redirect prefix', ['redirect', 'csv', '-', 'print', 'users'], /redirect/],
    ['batch', ['batch', 'cmds.txt'], /batch/],
    ['loop', ['loop', 'users.csv', 'gam', 'info', 'user', '~email'], /loop/],
    ['create project', ['create', 'project', MB], /create/],
    ['oauth create', ['oauth', 'create', MB], /oauth/],
    ['oauth info showsecret', ['oauth', 'info', 'showsecret'], /showsecret/],
    ['oauth delete', ['oauth', 'delete'], /oauth/],
    ['version check', ['version', 'check'], /not an option/],
    ['show sakeys all', ['show', 'sakeys', 'all'], /not an option/],
    ['an unknown top command', ['print', 'courses'], /not a command/],
    ['a usage report', ['report', 'users', 'user', MB], /activity report/],
    ['report with no app', ['report'], /needs a value/],
    ['user with nothing', ['user', MB], /not a command|nothing/],
    ['user alone', ['user'], /nothing after/],
    ['bare user name', ['user', 'jdoe', 'show', 'forward'], /plain email/],
    ['uid form', ['user', 'uid:123', 'show', 'forward'], /plain email/],
    ['two users in user', ['user', `${MB},${MB2}`, 'show', 'forward'], /plain email/],
    ['angle address', ['user', `<${MB}>`, 'show', 'forward'], /plain email/],
    ['users empty', ['users', '', 'print', 'filters'], /empty list|plain email/],
    ['users with a blank entry', ['users', `${MB},,${MB2}`, 'create', 'label', LABEL], /plain email/],
    ['users with a space', ['users', `${MB}, ${MB2}`, 'create', 'label', LABEL], /plain email/],
    ['users over the maximum', ['users', many, 'trash', 'messages', 'query', 'subject:"x"', 'doit'], /over the 500/],
    ['domains_ns list', ['domains_ns', 'example.org,students.example.org', 'print', 'messages'], /plain domain/],
    ['domains_ns not a domain', ['domains_ns', 'example', 'print', 'messages'], /plain domain/],
    ['domain-wide trash', ['domains_ns', 'example.org', 'trash', 'messages', 'query', 'subject:"x"', 'doit'], /every mailbox in a domain/],
    ['domain-wide modify', ['domains_ns', 'example.org', 'modify', 'messages', 'query', 'x', 'addlabel', LABEL], /every mailbox in a domain/],
    ['domain-wide forward off', ['domains_ns', 'example.org', 'forward', 'off'], /every mailbox in a domain/],
    ['domain-wide filters (not a Warden shape)', ['domains_ns', 'example.org', 'print', 'filters'], /not a command Warden runs on a `domains_ns`/],
    ['users signout', ['users', `${MB},${MB2}`, 'signout'], /not a command Warden runs on a `users`/],
    ['an unknown gmail verb', ['user', MB, 'delete', 'messages', 'query', 'x', 'doit'], /not a command/],
    ['an unknown option', ['user', MB, 'print', 'messages', 'query', 'x', 'max_to_delete', '5'], /not an option/],
    ['todrive', ['user', MB, 'print', 'filters', 'todrive'], /todrive/],
    ['todrive on a report', ['report', 'login', 'start', ISO, 'todrive'], /todrive/],
    ['a repeated option', ['users', MB, 'trash', 'messages', 'query', 'x', 'doit', 'max_to_trash', '50', 'max_to_trash', '0'], /twice/],
    ['max_to_trash 0 (no limit)', ['user', MB, 'trash', 'messages', 'query', 'x', 'doit', 'max_to_trash', '0'], /at least 1/],
    ['max_to_modify not a number', ['user', MB, 'modify', 'messages', 'query', 'x', 'max_to_modify', 'all'], /at least 1/],
    ['an option with no value', ['user', MB, 'print', 'messages', 'query'], /no value/],
    ['trash with neither query nor ids', ['user', MB, 'trash', 'messages', 'doit'], /needs query or ids/],
    ['a password literal', ['update', 'user', MB, 'password', 'Hunter2!'], /never a password/],
    ['update user with nothing', ['update', 'user', MB], /nothing to change/],
    ['update user admin', ['update', 'user', MB, 'admin', 'on'], /not an option/],
    ['suspended maybe', ['update', 'user', MB, 'suspended', 'maybe'], /on or off/],
    ['info user not an address', ['info', 'user', 'jdoe', 'quick'], /email address/],
    ['delete delegate not an address', ['user', MB, 'delete', 'delegate', 'helper'], /email address/],
    ['create label with no name', ['user', MB, 'create', 'label'], /needs a value/],
    ['upper-case keyword', ['USER', MB, 'show', 'forward'], /not a command/],
    ['underscore-free alias', ['domainsns', 'example.org', 'print', 'messages'], /not a command/],
    ['upper-case verb', ['user', MB, 'Show', 'Forward'], /not a command/],
    ['too many arguments', ['user', MB, 'print', 'messages', ...Array.from({ length: 200 }, () => 'showlabels')], /more than 200/]
  ];

  it.each(refused)('%s', (_n, args, why) => {
    let caught: unknown;
    try {
      gamTarget(args);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(GamShapeRefused);
    expect(isGamShapeRefused(caught)).toBe(true);
    expect((caught as GamShapeRefused).code).toBe('GAM_SHAPE_REFUSED');
    expect((caught as GamShapeRefused).reason).toMatch(why);
    expect((caught as Error).message).toMatch(/refused before it ran/);
    expect(gamShapeReason(args)).toBe((caught as GamShapeRefused).reason);
  });

  it('a refusal never quotes a mailbox list or a query back (they go to logs)', () => {
    const r = gamShapeReason(['users', many, 'trash', 'messages', 'query', 'subject:"secret lure"', 'doit']);
    expect(r).not.toMatch(/u1@example\.org/);
    expect(gamShapeReason(['update', 'user', MB, 'password', 'Hunter2!'])).not.toMatch(/Hunter2/);
  });

  it('isGamShapeRefused never throws, whatever it is given', () => {
    const evil = new Proxy({}, { get() { throw new Error('getter'); } });
    expect(isGamShapeRefused(evil)).toBe(false);
    expect(isGamShapeRefused(null)).toBe(false);
    expect(isGamShapeRefused({ code: 'GAM_SHAPE_REFUSED' })).toBe(true);
  });
});

describe('GAM_KNOWN_SHAPES (documentation)', () => {
  it('lists every report app, ids are unique and every row is described', () => {
    const ids = GAM_KNOWN_SHAPES.map((s) => s.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const s of GAM_KNOWN_SHAPES) {
      expect(s.syntax.length).toBeGreaterThan(3);
      expect(s.usedBy.length).toBeGreaterThan(3);
    }
    expect(GAM_REPORT_APPS).toEqual(expect.arrayContaining(['login', 'token', 'admin', 'user_accounts', 'gmail', 'contacts', 'takeout']));
    expect(GAM_KNOWN_SHAPES.find((s) => s.id === 'print alerts')).toMatchObject({ targetKind: 'ADMIN', apiClass: 'dwd' });
    expect(GAM_KNOWN_SHAPES.find((s) => s.id === 'show sakeys')).toMatchObject({ targetKind: 'SA', apiClass: 'sa' });
    expect(GAM_KNOWN_SHAPES.find((s) => s.id === 'oauth info')).toMatchObject({ targetKind: 'NONE', apiClass: 'admin-oauth' });
    expect(GAM_KNOWN_SHAPES.find((s) => s.id === 'version')).toMatchObject({ targetKind: 'NONE', apiClass: 'none' });
    // Nothing tracked names a real district: the documentation rows are generic.
    expect(JSON.stringify(GAM_KNOWN_SHAPES)).not.toMatch(/@(?!example\.)[a-z0-9-]+\.[a-z]/i);
  });
});
