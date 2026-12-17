/**
 * How CLAUDE.md's Documentation rule is enforced: this fails when a nav page, a detector's finding
 * kind, a triage state, a job status or a response action has no help entry; when a page's heading
 * has no "?"; when a settings field has no help text; and when any help text carries district data.
 *
 * Adding a page, a finding kind or an action? Add its entry to src/lib/help.ts (and a HelpTip where
 * the operator sees it). Adding a setting? Give the field a `help:` string in src/lib/settings.ts.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import path from 'node:path';
import {
  WardenRiskState, WardenReportState, WardenAlertState, WardenVerifyState, WardenStudentNoticeState,
  WardenJobStatus, WardenJobKind, WardenPersistKind, WardenIocKind
} from '@prisma/client';
import {
  HELP, HELP_SECTIONS, RUNBOOK_SECTIONS, helpEntry, helpId, matchingHelpIds, pageHelpId, reasonHelpId, runbookAnchor,
  type HelpEntry
} from './help';
import { NAV_ITEMS } from './nav';
import { FIELDS } from './settings';
import { BLURB } from './settings-form';
import { settingsHelpEntries } from './help-settings';
import { STANDING_KINDS, CHANGE_KINDS } from './admin-audit';
import { DEPENDENCY_VERDICTS, MANUAL_ITEMS } from './admin-dependency';
import { RESPONSE_ACTIONS, type RemoveKind } from './response-actions';
import { EXPORT_DECISION_DISPLAY } from './export-watch';
import type { AutoScanResult } from './flag-close';
import type { VerifyVerdict } from './verify';
import { flagsFromAccountCheck, type AccountCheckReport } from './gam';
import { assessRisk, buildBaseline, type RawLoginEvent, type NetVerdict, type AppGrant } from './baseline';
import { collapseByNetwork } from './loginscan';
import { blastReasons } from './exfil';
import { selectGrantFlags } from './oauth-grants';
import { HEALTH_KINDS } from './health';
import { DEST_CLASSES } from './forwarding-watch';
import { POSTURE_KINDS, POSTURE_STATES } from './posture';
import { BULK_CLOSE_SCORE_CAP, BULK_MIN_AGE_FLOOR_DAYS } from './flag-close';
import { BULK_CLOSED_MIN_RETENTION_DAYS } from './retention';
import { BULK_REOPEN_DAYS } from './bulk-reopen';
import { BULK_PREVIEW_MINUTES, BACKLOG_MIN_AGE_DAYS, BACKLOG_NOTE_MIN, PERSON_SCAN_STALE_DAYS } from './bulk-close';
import { accountChangesFrom, authorizationsFrom } from './scan-history';
import { ALLOWLIST_COOL_OFF_HOURS } from './oauth-clients';
import { HISTORY_LOOKBACK_DAYS, PRIOR_MIN_AFTER_SIGNIN_HOURS } from './scan-record';
import { RECHECK_MAX_ATTEMPTS, RECHECK_MIN_AGE_HOURS } from './recheck';
import { KEY_ALARM_KINDS, KEY_ALARM_REASON, KEY_NOTICE_KINDS, splitKeyUses, unledgeredAlarms } from './key-watch';
import { PERSON_DISMISS_MAX, PERSON_DISMISS_OLD_DAYS, PERSON_NOTE_MIN } from './person-dismiss';

const ROOT = path.resolve(__dirname, '..', '..');
const APP = path.join(ROOT, 'src', 'app');
const TABLE = HELP as Readonly<Record<string, HelpEntry>>;
const ids = Object.keys(TABLE);

const has = (id: string) => helpEntry(id) !== null;
const missing = (wanted: readonly string[]) => wanted.filter((id) => !has(id));

describe('every nav page explains itself', () => {
  it('has a pages entry for every nav item', () => {
    const want = NAV_ITEMS.map((n) => pageHelpId(n.href));
    expect(missing(want)).toEqual([]);
    for (const id of want) expect(TABLE[id].section).toBe('pages');
  });

  it('puts a "?" on every nav page heading', () => {
    const without: string[] = [];
    for (const n of NAV_ITEMS) {
      const file = path.join(APP, n.href.slice(1), 'page.tsx');
      expect(existsSync(file), `${n.href} has no page.tsx`).toBe(true);
      if (!readFileSync(file, 'utf8').includes(`<HelpTip id="${pageHelpId(n.href)}"`)) without.push(n.href);
    }
    expect(without).toEqual([]);
  });

  it('every top-level page is in the nav, or is a known sign-in page', () => {
    const NOT_IN_NAV = new Set(['login', 'setup', 'password', 'api']);
    const nav = new Set(NAV_ITEMS.map((n) => n.href.slice(1)));
    const pages = readdirSync(APP).filter((d) => statSync(path.join(APP, d)).isDirectory() && existsSync(path.join(APP, d, 'page.tsx')));
    expect(pages.filter((d) => !nav.has(d) && !NOT_IN_NAV.has(d))).toEqual([]);
  });

  it('the sidebar renders the shared nav list', () => {
    const nav = readFileSync(path.join(ROOT, 'src', 'components', 'Nav.tsx'), 'utf8');
    expect(nav).toContain("from '@/lib/nav'");
    expect(nav).not.toMatch(/href: '\/[a-z]/);
  });

  it('the detail pages have their own entries', () => {
    expect(missing(['page.job', 'page.report', 'page.alert'])).toEqual([]);
  });
});

describe('every finding kind, state and action the console shows has an entry', () => {
  const each = (prefix: string, values: readonly string[]) => missing(values.map((v) => `${prefix}${v}`));

  it('triage states (risk, report, alert, grant and forward flags)', () => {
    const states = new Set([
      ...Object.values(WardenRiskState), ...Object.values(WardenReportState), ...Object.values(WardenAlertState)
    ]);
    expect(each('verdict.', [...states])).toEqual([]);
    expect(missing(['states.flags', 'states.reports', 'states.alerts'])).toEqual([]);
  });

  it('sign-in verification states and outcomes, student notices', () => {
    expect(each('verify.', Object.values(WardenVerifyState))).toEqual([]);
    const outcomes: Record<VerifyVerdict, true> = { ALARM: true, REVIEW: true, CLEAR: true };
    expect(each('verify-outcome.', Object.keys(outcomes))).toEqual([]);
    expect(each('student.', Object.values(WardenStudentNoticeState))).toEqual([]);
  });

  it('jobs: every status and kind', () => {
    expect(each('job.', Object.values(WardenJobStatus))).toEqual([]);
    expect(each('jobkind.', Object.values(WardenJobKind))).toEqual([]);
  });

  it('forwarding kinds and destinations, indicators', () => {
    expect(each('persist.', Object.values(WardenPersistKind))).toEqual([]);
    expect(missing(['forward.external', 'forward.internal'])).toEqual([]);
    expect(each('ioc.', Object.values(WardenIocKind))).toEqual([]);
  });

  it('forward destination classes, the tabs and Measure exposure (0.1.31)', () => {
    expect(each('forward.class.', [...DEST_CLASSES, 'unclassified'])).toEqual([]);
    expect(missing(['forward.classes', 'forward.exposure', 'action.forward-exposure', 'jobkind.FORWARD_EXPOSURE'])).toEqual([]);
    // Read-only: the button must not claim to change Google, and it says it reads counts only.
    expect(TABLE['action.forward-exposure'].changesGoogle).toBeUndefined();
    expect(TABLE['action.forward-exposure'].body).toMatch(/changes nothing in Google/);
    expect(TABLE['forward.exposure'].body).toMatch(/upper bound/i);
    expect(TABLE['forward.exposure'].body).toMatch(/never zero/i);
    expect(TABLE['action.forward-exposure'].who).toMatch(/RESPONDER or ADMIN/);
  });

  it('data-export decisions: every value the page can show', () => {
    expect(each('export.', Object.keys(EXPORT_DECISION_DISPLAY))).toEqual([]);
  });

  it('admin-rights findings and tiers', () => {
    expect(each('admin.', [...STANDING_KINDS, ...CHANGE_KINDS])).toEqual([]);
    expect(each('admin.tier.', ['1', '2', '3', '4'])).toEqual([]);
  });

  it('dependency check: every verdict, every manual item and both buttons', () => {
    expect(each('admin.dependency.', DEPENDENCY_VERDICTS)).toEqual([]);
    expect(each('admin.dependency.manual.', MANUAL_ITEMS.map((m) => m.key))).toEqual([]);
    expect(missing(['action.admin-dependency-check', 'action.admin-dependency-manual', 'jobkind.ADMIN_DEPENDENCY'])).toEqual([]);
    // Read-only: neither button changes Google, and the help must not say it does.
    expect(TABLE['action.admin-dependency-check'].changesGoogle).toBeUndefined();
    expect(TABLE['action.admin-dependency-manual'].changesGoogle).toBeUndefined();
    for (const id of ids.filter((i) => i.startsWith('admin.dependency.'))) expect(TABLE[id].body, id).not.toMatch(/unused(?!")/i);
  });

  it('scheduler health: every watchdog condition, the card, the ping, the watchdog and the job states (0.1.30)', () => {
    expect(each('health.', HEALTH_KINDS)).toEqual([]);
    expect(missing(['health.card', 'health.ping', 'health.watchdog', 'health.states'])).toEqual([]);
    for (const k of HEALTH_KINDS) expect(TABLE[`health.${k}`].runbook, k).toBe('quiet');
  });

  it('host posture: every check kind and state, on the posture runbook section (0.1.31)', () => {
    expect(each('posture.', POSTURE_KINDS)).toEqual([]);
    expect(each('posture.state.', POSTURE_STATES)).toEqual([]);
    expect(missing(['page.posture'])).toEqual([]);
    for (const k of POSTURE_KINDS) expect(TABLE[`posture.${k}`].runbook, k).toBe('posture');
    // "Could not check" must never read as a pass.
    expect(TABLE['posture.state.unknown'].body).toMatch(/not a pass/i);
  });

  it('flag auto-scan results and account-check verdicts', () => {
    // Records over the union types, so adding a member fails tsc here until it gets help.
    const scan: Record<AutoScanResult, true> = { CLEAN: true, FOUND: true, RETRY: true, UNCHECKED: true, HELD: true };
    expect(each('scan.', Object.keys(scan))).toEqual([]);
    const verdicts: Record<AccountCheckReport['verdict'], true> = { clean: true, review: true, inconclusive: true };
    expect(each('account.', Object.keys(verdicts))).toEqual([]);
  });

  it('every account action that changes Google says what it changes, who may use it and how to undo it', () => {
    const removes: Record<RemoveKind, true> = { filter: true, forwardingaddress: true, delegate: true, forward_off: true };
    const want = [
      ...Object.keys(RESPONSE_ACTIONS).map((k) => `action.${k}`),
      ...Object.keys(removes).map((k) => `action.remove-${k}`),
      'action.sweep', 'action.trash-selected', 'action.auto-suspend', 'action.verify-email', 'action.student-notice'
    ];
    expect(missing(want)).toEqual([]);
    for (const id of want) expect(TABLE[id].changesGoogle, id).toBe(true);
  });

  it('every action entry has who and undo', () => {
    for (const id of ids.filter((i) => TABLE[i].section === 'actions')) {
      expect(TABLE[id].who, `${id}.who`).toBeTruthy();
      expect(TABLE[id].undo, `${id}.undo`).toBeTruthy();
    }
  });
});

describe('0.1.32: the Where column, region filters, the backlog scan and the bulk paths', () => {
  const where = ['queue.where', 'queue.region-filter', 'queue.not-located', 'queue.group-by-person', 'risk.region-filter', 'risk.group-by-account', 'risk.backlog-scan'];
  const bulk = [
    'action.bulk-close-preview', 'action.bulk-close-confirm', 'action.reopen-batch', 'action.bulk-spotcheck',
    'action.release-bulk-owned', 'action.acknowledge-all', 'action.dismiss-students', 'action.investigate'
  ];

  it('every new id the pages use exists, with a runbook section where there is a procedure', () => {
    expect(missing([...where, ...bulk, 'scan.legacy-found', 'scanfinding.account-changed', 'scanfinding.app-authorized'])).toEqual([]);
    for (const id of ['queue.where', 'queue.region-filter', 'queue.not-located', 'risk.region-filter']) expect(TABLE[id].runbook, id).toBe('where');
    for (const id of ['action.bulk-close-preview', 'action.bulk-close-confirm', 'action.reopen-batch', 'action.bulk-spotcheck', 'risk.backlog-scan']) {
      expect(TABLE[id].runbook, id).toBe('backlog');
    }
  });

  it('none of the bulk paths claims to change Google, and each says how to undo it', () => {
    for (const id of bulk) {
      expect(TABLE[id].changesGoogle, id).toBeUndefined();
      expect(TABLE[id].section, id).toBe('actions');
    }
    for (const id of ['action.bulk-close-confirm', 'action.acknowledge-all', 'action.dismiss-students']) {
      expect(TABLE[id].undo, id).toMatch(/Reopen batch/);
    }
  });

  it('a location is never described as evidence, and region never makes a flag closable', () => {
    expect(TABLE['queue.where'].body).toMatch(/not where the person was/);
    expect(TABLE['queue.where'].body).toMatch(/never evidence/);
    expect(TABLE['risk.region-filter'].body).toMatch(/never makes a flag closable/);
    expect(TABLE['action.bulk-close-preview'].body).toMatch(/Region only narrows/);
    for (const id of [...where, ...bulk]) expect(TABLE[id].body, id).not.toMatch(/home region[^.]*(safe|trusted|lower)/i);
  });

  it('Acknowledge all and the students card describe the tightened, id-bound behaviour', () => {
    for (const id of ['action.acknowledge-all', 'action.dismiss-students']) {
      const b = TABLE[id].body;
      expect(b, id).toMatch(/only the (student )?flags listed on this page/);
      expect(b, id).toMatch(/confirmed compromise/);
      expect(b, id).toMatch(/someone else owns/);
      // Review of 0.1.35: a re-check turns HELD flags clean, so the exclusion named the timing-proof clean too.
      // 0.1.38 (P1): 'prior' closes like 'service' on its receipts; what stays out is a basis that no longer holds.
      expect(b, id).toMatch(/found something or could not check \(now or ever\), is held or retrying, or is clean on a basis that no longer holds/);
      expect(b, id).not.toMatch(/clean only on basis prior/);
      expect(b, id).toMatch(/batch with every (flag )?id/);
      expect(TABLE[id].who, id).toBe('RESPONDER or ADMIN.');
    }
    // The old wording ("including ones not shown on this page") must not come back.
    expect(TABLE['action.acknowledge-all'].body).not.toMatch(/including ones not shown/);
  });

  it('Investigate all no longer claims ownership; the release says what it gives back', () => {
    expect(TABLE['action.investigate'].body).toMatch(/does not make you their owner/);
    expect(TABLE['action.investigate'].body).toMatch(/system:bulk-investigate/);
    expect(TABLE['action.release-bulk-owned'].body).toMatch(/Nothing is closed/);
  });

  it('the numbers in the help are the code\'s constants', () => {
    expect(TABLE['verdict.BENIGN'].body).toMatch(new RegExp(`at least ${BULK_CLOSED_MIN_RETENTION_DAYS} days after the close`));
    expect(TABLE['verdict.BENIGN'].body).toMatch(/retention counts from the close/);
    expect(TABLE['verdict.BENIGN'].body).toMatch(new RegExp(`last ${BULK_REOPEN_DAYS} days`));
    expect(TABLE['action.reopen-batch'].body).toMatch(new RegExp(`last ${BULK_REOPEN_DAYS} days`));
    expect(TABLE['action.bulk-close-confirm'].undo).toMatch(new RegExp(`at least ${BULK_CLOSED_MIN_RETENTION_DAYS} days`));
    expect(TABLE['action.bulk-close-preview'].body).toMatch(new RegExp(`under ${BULK_CLOSE_SCORE_CAP} `));
    expect(TABLE['action.bulk-close-preview'].body).toMatch(new RegExp(`${BULK_MIN_AGE_FLOOR_DAYS}\\+ days old`));
    expect(TABLE['action.bulk-close-preview'].undo).toMatch(new RegExp(`${BULK_PREVIEW_MINUTES} minutes`));
    expect(TABLE['action.bulk-close-confirm'].who).toMatch(new RegExp(`${BULK_PREVIEW_MINUTES} minutes`));
  });

  it('the history findings the version 2 auto-scan writes each have exactly one entry', () => {
    const from = new Date('2026-10-12T15:00:00Z');
    const mb = 'pat.example@example.org';
    const ua = [
      'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type',
      `2sv_enroll,USER,${mb},100000000000000000003,user_accounts,C00example,2026-11-01T10:00:00Z,-7,198.51.100.8,2sv_change`
    ].join('\n');
    const tok = [
      'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope',
      `authorize,${mb},111,Example Reader,333.apps.example,WEB,token,C1,2026-11-03T09:00:00Z,uq,203.0.113.5,https://mail.google.com/`
    ].join('\n');
    const lines = [...accountChangesFrom(ua, from).findings, ...authorizationsFrom(tok, from).findings];
    expect(lines).toHaveLength(2);
    for (const l of lines) expect(matchingHelpIds(`Auto-scan FOUND: ${l}`, 'scanfinding.'), l).toHaveLength(1);
    expect(matchingHelpIds(lines[0], 'scanfinding.')).toEqual(['scanfinding.account-changed']);
    expect(matchingHelpIds(lines[1], 'scanfinding.')).toEqual(['scanfinding.app-authorized']);
  });
});

describe('0.1.34: listed apps, client-ID classes, the cool-off and the app lines on Sign-in risk', () => {
  const ids034 = ['grant.listed', 'grant.allowlist', 'action.client-class', 'scan.app-lines', 'risk.allowlist-cooloff'];

  it('every new id exists, says where it is worked, and the class switch says who and how to undo', () => {
    expect(missing(ids034)).toEqual([]);
    for (const id of ['grant.listed', 'grant.allowlist', 'action.client-class']) expect(TABLE[id].runbook, id).toBe('grants');
    expect(TABLE['risk.allowlist-cooloff'].runbook).toBe('backlog');
    expect(TABLE['action.client-class'].who).toBe('ADMIN only.');
    expect(TABLE['action.client-class'].changesGoogle).toBeUndefined();
    expect(TABLE['action.client-class'].undo).toMatch(/to public at once/);
  });

  it('the cool-off in the help is the code constant, and it never says a removal waits', () => {
    for (const id of ['risk.allowlist-cooloff', 'action.client-class', 'action.allowlist-app']) {
      expect(TABLE[id].body, id).toMatch(new RegExp(`${ALLOWLIST_COOL_OFF_HOURS} hours`));
    }
    expect(TABLE['risk.allowlist-cooloff'].body).toMatch(/Removing an app or making it public has no wait/);
  });

  it('allow-listing never closes a sign-in flag (0.1.35: it queues a re-check), and a name never allows', () => {
    expect(TABLE['action.allowlist-app'].body).toMatch(/closes no sign-in flag: it queues a fresh check/);
    expect(TABLE['scan.FOUND'].body).toMatch(/Allow-listing the app queues a re-check, never a close/);
    expect(TABLE['scan.app-lines'].body).toMatch(/never allows an app/);
    expect(TABLE['scan.app-lines'].body).toMatch(/Display only/);
    expect(TABLE['grant.allowlist'].body).toMatch(/names only: they never allow an app/);
  });

  it('the listed-grant reason the monitor writes has its entry', () => {
    const now = new Date('2026-11-20T15:00:00Z');
    const flags = selectGrantFlags(
      [{ mailbox: 'pat.example@example.org', ts: now, appName: 'Example Phone Mail', clientId: '555.apps.example', clientType: 'NATIVE_IOS', scopes: ['https://mail.google.com/'], ip: '203.0.113.9' }],
      { clientIds: new Set(['555.apps.example']), namePatterns: [] }
    );
    expect(flags[0].listed).toBe(true);
    expect(flags[0].reasons.filter((r) => !reasonHelpId(r, 'grant.'))).toEqual([]);
    expect(flags[0].reasons.map((r) => reasonHelpId(r, 'grant.'))).toContain('grant.listed');
  });
});

describe('0.1.34: the one-time backlog close', () => {
  const backlogIds = ['action.backlog-close-preview', 'action.backlog-close-confirm'];

  it('both buttons have entries in the backlog runbook section, ADMIN only, changing nothing in Google', () => {
    expect(missing(backlogIds)).toEqual([]);
    for (const id of backlogIds) {
      expect(TABLE[id].section, id).toBe('actions');
      expect(TABLE[id].runbook, id).toBe('backlog');
      expect(TABLE[id].changesGoogle, id).toBeUndefined();
      expect(TABLE[id].who, id).toMatch(/^ADMIN only/);
    }
    expect(TABLE['action.backlog-close-confirm'].body).toMatch(/Nothing changes in Google/);
    expect(TABLE['action.backlog-close-preview'].body).toMatch(/Closes nothing/);
  });

  it('says plainly that it is not individually reviewed and that the sign-in is not judged, and how to undo it', () => {
    expect(TABLE['action.backlog-close-confirm'].body).toMatch(/one-time, admin-accepted — not individually reviewed/);
    expect(TABLE['action.backlog-close-preview'].body).toMatch(/The sign-in itself is not judged/);
    expect(TABLE['action.backlog-close-confirm'].undo).toMatch(/Reopen batch/);
    expect(TABLE['action.backlog-close-confirm'].undo).toMatch(/back to Investigating/);
  });

  it('the numbers in the help are the code\'s constants', () => {
    expect(TABLE['action.backlog-close-preview'].body).toMatch(new RegExp(`${BACKLOG_MIN_AGE_DAYS}\\+ days old`));
    expect(TABLE['action.backlog-close-preview'].undo).toMatch(new RegExp(`${BULK_PREVIEW_MINUTES} minutes`));
    expect(TABLE['action.backlog-close-confirm'].who).toMatch(new RegExp(`within ${BULK_PREVIEW_MINUTES} minutes`));
    expect(TABLE['action.backlog-close-confirm'].who).toMatch(new RegExp(`at least ${BACKLOG_NOTE_MIN} characters`));
    expect(TABLE['action.backlog-close-confirm'].who).toMatch(new RegExp(`${ALLOWLIST_COOL_OFF_HOURS}-hour wait`));
    expect(TABLE['action.backlog-close-preview'].who).toMatch(new RegExp(`${ALLOWLIST_COOL_OFF_HOURS} hours`));
    expect(TABLE['action.backlog-close-confirm'].undo).toMatch(new RegExp(`at least ${BULK_CLOSED_MIN_RETENTION_DAYS} days`));
  });
});

describe('0.1.34 (C10): the Acknowledge-all skips and the per-person review card', () => {
  it('the review card has its entry in the backlog runbook section: RESPONDER or ADMIN, nothing in Google, undone with Reopen batch', () => {
    expect(missing(['action.person-review'])).toEqual([]);
    const e = TABLE['action.person-review'];
    expect(e.section).toBe('actions');
    expect(e.runbook).toBe('backlog');
    expect(e.changesGoogle).toBeUndefined();
    expect(e.who).toBe('RESPONDER or ADMIN.');
    expect(e.undo).toMatch(/Reopen batch/);
    expect(e.undo).toMatch(/back to Investigating/);
    expect(e.undo).toMatch(new RegExp(`at least ${BULK_CLOSED_MIN_RETENTION_DAYS} days`));
    expect(e.body).toMatch(/Nothing changes in Google/);
  });

  it('says every refusal and the tick rule, with the code constant', () => {
    const b = TABLE['action.person-review'].body;
    expect(b).toMatch(new RegExp(`last ${PERSON_SCAN_STALE_DAYS} days`));
    expect(b).toMatch(/"I checked this account myself"/);
    for (const re of [/retrying/, /confirmed compromise/, /another person/, /region filter/, /only when the page shows all of them/, /nothing closes/]) expect(b).toMatch(re);
  });

  it('Acknowledge all and the students card name the two new skips, and the card its strong-reason count', () => {
    for (const id of ['action.acknowledge-all', 'action.dismiss-students']) {
      expect(TABLE[id].body, id).toMatch(/an account with a confirmed compromise or later activity/);
    }
    expect(TABLE['action.acknowledge-all'].body).toMatch(/later Google-suspicious sign-in/);
    expect(TABLE['action.acknowledge-all'].body).toMatch(/relay-MFA or Google-suspicious reason/);
  });

  it('Group by account no longer says it is display only, and points at the review card', () => {
    expect(TABLE['risk.group-by-account'].body).not.toMatch(/Display only/);
    expect(TABLE['risk.group-by-account'].body).toMatch(/review card/);
    expect(TABLE['queue.group-by-person'].body).toMatch(/review card/);
  });
});

describe('0.1.35: the structured record, the re-check and the timing test', () => {
  const ids035 = ['scan.clean-basis', 'scan.recheck', 'action.recheck-all'];

  it('every new id exists, with its runbook section; the button is ADMIN only and changes nothing in Google', () => {
    expect(missing(ids035)).toEqual([]);
    expect(TABLE['scan.clean-basis'].runbook).toBe('signin');
    // Review of 0.1.35: both point at the re-check section itself, not the whole backlog chapter.
    expect(TABLE['scan.recheck'].runbook).toBe('recheck');
    expect(TABLE['action.recheck-all'].runbook).toBe('recheck');
    expect(TABLE['action.recheck-all'].section).toBe('actions');
    expect(TABLE['action.recheck-all'].who).toBe('ADMIN only.');
    expect(TABLE['action.recheck-all'].changesGoogle).toBeUndefined();
    // Review of 0.1.35: the button only queues, but a re-check that turns a New flag clean (none / service) can lead to
    // an auto-close — the help says both, and the undo says where to reopen one.
    expect(TABLE['action.recheck-all'].body).toMatch(/The button only stamps a request/);
    expect(TABLE['action.recheck-all'].body).toMatch(/auto-closed/);
    expect(TABLE['action.recheck-all'].undo).toMatch(/flag_autoclose_clean/);
    expect(TABLE['scan.recheck'].body).toMatch(/Queuing closes nothing, but .* may be auto-closed/);
    expect(TABLE['action.recheck-all'].body).toMatch(/staff unless student scanning is on/);
  });

  it('review of 0.1.35: the findings and verification entries say what a clean rests on, and the backlog line the bulk-close-only rescan', () => {
    expect(TABLE['scan.CLEAN'].body).toMatch(/Clean because: none, service or prior/);
    // 0.1.38 (P1): 'prior' closes like 'service'.
    expect(TABLE['scan.CLEAN'].body).toMatch(/basis none, service or prior/);
    expect(TABLE['scan.HELD'].body).toMatch(/to a read at least a day after it/);
    expect(TABLE['verify-outcome.CLEAR'].body).toMatch(/no public app on the client-ID allow-list/);
    expect(TABLE['verify-outcome.CLEAR'].body).toMatch(/basis none, service or prior/);
    expect(TABLE['risk.backlog-scan'].body).toMatch(/rescanned only while bulk close is on/);
    expect(TABLE['action.bulk-close-preview'].body).toMatch(/basis none, service or prior, still true today/);
    expect(TABLE['scan.clean-basis'].body).toMatch(/the scanned-flag close and the backlog close/);
    expect(TABLE['action.client-class'].undo).toMatch(/re-read today's class and skip them/);
  });

  it('no help entry still promises "a later release", or says sign-in flags are not re-checked yet', () => {
    for (const id of ids) {
      expect(TABLE[id].body, id).not.toMatch(/a later release|not re-checked yet|\(coming\)/);
    }
  });

  it('the numbers in the help are the code\'s constants', () => {
    expect(RECHECK_MIN_AGE_HOURS).toBe(PRIOR_MIN_AFTER_SIGNIN_HOURS);
    for (const id of ['scan.HELD', 'scan.clean-basis']) expect(TABLE[id].body, id).toMatch(new RegExp(`${HISTORY_LOOKBACK_DAYS} days before the sign-in|${HISTORY_LOOKBACK_DAYS} days before it`));
    expect(TABLE['scan.clean-basis'].body).toMatch(new RegExp(`${PRIOR_MIN_AFTER_SIGNIN_HOURS}\\+ hours after`));
    expect(TABLE['scan.recheck'].body).toMatch(new RegExp(`${RECHECK_MIN_AGE_HOURS} hours after the sign-in`));
    expect(TABLE['scan.recheck'].body).toMatch(new RegExp(`${RECHECK_MAX_ATTEMPTS} tries`));
    expect(TABLE['action.recheck-all'].body).toMatch(new RegExp(`${RECHECK_MAX_ATTEMPTS} tries`));
    expect(TABLE['action.recheck-all'].body).toMatch(new RegExp(`${RECHECK_MIN_AGE_HOURS}\\+ hours after its sign-in`));
  });

  it('service never holds, prior never closes without a person, and the class switch and allow-list queue re-checks and close none', () => {
    expect(TABLE['scan.HELD'].body).toMatch(/Neither a district service app nor a district service-account key used from the district network holds one/);
    // 0.1.38 (P1): 'prior' now closes like 'service', once the read behind it is a day old.
    expect(TABLE['scan.HELD'].body).toMatch(/only from a known network for the user: then clean, basis prior/);
    expect(TABLE['scan.clean-basis'].body).toMatch(/prior closes like service/);
    expect(TABLE['action.client-class'].body).toMatch(/queues a fresh check .* and closes none/);
    expect(TABLE['grant.allowlist'].body).toMatch(/it never holds a flag/);
    expect(TABLE['action.backlog-close-preview'].body).toMatch(/version-3 record/);
  });
});

describe('0.1.36: the key watch, District apps, the gamkey posture check and the backlog UX', () => {
  const ids036 = ['grant.trace', 'grant.key-detail', 'keywatch.egress-suggestion', 'posture.gamkey', 'scanfinding.district-key'];
  const OWN = '100000000000000000001';
  const at = new Date('2026-12-03T15:00:00Z');
  const ev = (mailbox: string, ip: string | null, min = 0) => ({
    mailbox, ts: new Date(at.getTime() + min * 60_000), appName: 'Example GAM project', clientId: OWN, clientType: '', scopes: ['https://mail.google.com/'], ip
  });

  it('every new id exists, on the key watch runbook section (posture on its own)', () => {
    expect(missing(ids036)).toEqual([]);
    expect(runbookAnchor(RUNBOOK_SECTIONS.keywatch)).toBe('10-a-district-google-key-used-from-outside-the-district-network-key-watch');
    for (const id of ['grant.trace', 'grant.key-detail', 'keywatch.egress-suggestion', 'scanfinding.district-key']) expect(TABLE[id].runbook, id).toBe('keywatch');
    expect(TABLE['posture.gamkey'].runbook).toBe('posture');
  });

  it('every key-watch alarm kind and every key notice has an entry on the key watch section (the lists the code exports)', () => {
    expect(each036('grant.key-', KEY_ALARM_KINDS)).toEqual([]);
    expect(each036('keynotice.', KEY_NOTICE_KINDS)).toEqual([]);
    for (const k of KEY_ALARM_KINDS) {
      // 0.1.37: the unledgered alarm is the GAM run ledger's, with its own runbook section.
      expect(TABLE[`grant.key-${k}`].runbook, k).toBe(k === 'unledgered' ? 'ledger' : 'keywatch');
      // The alarm's first reason starts with the code's own words, and that entry is the one it gets.
      expect(reasonHelpId(`${KEY_ALARM_REASON[k]} — "Example GAM project" (client ${OWN}), x`, 'grant.'), k).toBe(`grant.key-${k}`);
    }
    // 0.1.37: the systemic unledgered-use notice is the GAM run ledger's, with its own runbook section.
    for (const k of KEY_NOTICE_KINDS) expect(TABLE[`keynotice.${k}`].runbook, k).toBe(k === 'unledgered-systemic' ? 'ledger' : 'keywatch');
    expect(TABLE['keynotice.inventory-new-key'].body).toMatch(/Critical/);
    expect(TABLE['keynotice.own-key-changed'].body).toMatch(/Critical/);
  });

  it('every reason line the key watch writes on an alarm has a grant.* entry (both kinds, once and many times, one and many mailboxes)', () => {
    const egress = { prefixes: ['203.0.113.'] };
    const key = { clientId: OWN, own: 'service-account' as const };
    const split = splitKeyUses([
      ev('pat.example@example.org', '198.51.100.7'), ev('pat.example@example.org', '198.51.100.8', 5), ev('sam.example@example.org', null),
      ev('lee.example@example.org', '203.0.113.9')
    ], key, egress);
    expect(split.alarms.map((a) => a.keyAlarm).sort()).toEqual(['no-ip', 'off-network']);
    const one = splitKeyUses([ev('kim.example@example.org', '198.51.100.7'), ev('ash.example@example.org', '198.51.100.7')], key, egress);
    const reasons = [...split.alarms, ...one.alarms].flatMap((a) => a.reasons);
    expect(reasons.some((r) => /^The same key was used /.test(r))).toBe(true);
    expect(reasons.some((r) => /^On this mailbox only in this window$/.test(r))).toBe(true);
    expect(reasons.filter((r) => !reasonHelpId(r, 'grant.'))).toEqual([]);
  });

  it('the District apps tab, the key alarm and the trace say what they are, and no help says service apps are not recorded', () => {
    expect(TABLE['grant.trace'].body).toMatch(/never flags/);
    expect(TABLE['grant.trace'].body).toMatch(/No buttons/);
    expect(TABLE['grant.trace'].body).toMatch(/is a key-watch alarm instead \(unchecked here during an egress mismatch\)/);
    expect(TABLE['grant.key-off-network'].body).toMatch(/allow-listing never clears it/);
    expect(TABLE['grant.listed'].body).toMatch(/District apps tab/);
    expect(TABLE['grant.allowlist'].body).toMatch(/its uses are kept on District apps/);
    for (const id of ids) expect(TABLE[id].body, id).not.toMatch(/service apps? (?:are|is) not recorded|no longer recorded/i);
    expect(TABLE['keywatch.egress-suggestion'].body).toMatch(/A suggestion only/);
    // It never claims to list a missed way out: those are alarms (review of 0.1.36).
    expect(TABLE['keywatch.egress-suggestion'].body).toMatch(/a missed way out .* shows as alarms, or in scan-keys\.ts --dry-run/);
    expect(TABLE['openwork.grant'].body).toMatch(/key-watch alarm/);
  });

  it('the posture check reads the database only, and the critical state names the key cases', () => {
    expect(TABLE['posture.gamkey'].body).toMatch(/from the database only \(never a key file\)/);
    expect(TABLE['page.posture'].body).toMatch(/no key file is opened/);
    expect(TABLE['posture.state.critical'].body).toMatch(/an open key-watch alarm or a key added to Warden's service account/);
  });

  it('the cool-off: the buttons stay, greyed out, saying when they are available (K8)', () => {
    expect(TABLE['risk.allowlist-cooloff'].body).toMatch(/greyed out, with "Available at" and the time/);
    expect(TABLE['risk.allowlist-cooloff'].body).not.toMatch(/the card says when/);
    for (const id of ['action.bulk-close-preview', 'action.backlog-close-preview']) {
      expect(TABLE[id].who, id).toMatch(/the greyed-out button says when it is available/);
      expect(TABLE[id].who, id).not.toMatch(/the card says when/);
    }
  });

  it('the scan entries mention district keys; the break-glass rule is in the admin activity entry', () => {
    expect(TABLE['scan.HELD'].body).toMatch(/district service-account key used from the district network/);
    expect(TABLE['scan.FOUND'].body).toMatch(/a district key used from outside the district network/);
    expect(TABLE['scan.app-lines'].body).toMatch(/District service-account keys used from the district network are a count, set aside/);
    expect(TABLE['scanfinding.district-key'].body).toMatch(/an OAuth client's are judged like any app/);
    expect(TABLE['adminlog.critical'].body).toMatch(/Warden's own service account on a break-glass account is routine only from the district network/);
  });

  it('the district-key FOUND finding the history read writes has exactly one entry', () => {
    const csv = [
      'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope',
      `authorize,pat.example@example.org,111,Example GAM project,${OWN},,token,C1,2026-11-03T09:00:00Z,uq,198.51.100.7,https://mail.google.com/`
    ].join('\n');
    const r = authorizationsFrom(csv, new Date('2026-10-12T15:00:00Z'), { districtKeys: { keys: [{ clientId: OWN, own: 'service-account' }], egress: ['203.0.113.'] } });
    const line = r.findings.find((l) => /DISTRICT KEY/.test(l));
    expect(line).toBeTruthy();
    expect(matchingHelpIds(`Auto-scan FOUND: ${line}`, 'scanfinding.')).toEqual(['scanfinding.district-key']);
  });
});

describe('0.1.37: the GAM run ledger — the page, the reconcile, the alarm, the posture check, running GAM by hand', () => {
  const ids037 = [
    'page.gam-runs', 'gamruns.reconcile', 'gamledger.jobruns', 'grant.key-unledgered', 'grant.key-unledgered-detail', 'grant.trace-unledgered',
    'posture.gamledger', 'start.gam-by-hand'
  ];
  const OWN = '100000000000000000001';

  it('every new id exists, on the ledger runbook section (posture on its own)', () => {
    expect(missing(ids037)).toEqual([]);
    expect(runbookAnchor(RUNBOOK_SECTIONS.ledger)).toBe('11-a-use-of-wardens-own-key-that-no-gam-run-explains-gam-run-ledger');
    for (const id of ids037.filter((x) => x !== 'posture.gamledger')) expect(TABLE[id].runbook, id).toBe('ledger');
    expect(TABLE['posture.gamledger'].runbook).toBe('posture');
    expect(TABLE['page.gam-runs'].section).toBe('pages');
  });

  it('every reason line of an unledgered alarm has a grant.* entry, and the first line gets the alarm\'s own', () => {
    const key = { clientId: OWN, own: 'service-account' as const };
    const ev = (mailbox: string, min: number) => ({
      mailbox, ts: new Date(Date.UTC(2026, 11, 3, 15, min)), appName: 'Example GAM project', clientId: OWN, clientType: '', scopes: ['https://mail.google.com/'], ip: '203.0.113.9'
    });
    const alarms = [
      ...unledgeredAlarms([ev('pat.example@example.org', 0), ev('pat.example@example.org', 5), ev('sam.example@example.org', 1)], key, { prefixes: ['203.0.113.'] }),
      ...unledgeredAlarms([ev('kim.example@example.org', 2)], key, { prefixes: ['203.0.113.'] })
    ];
    const reasons = alarms.flatMap((a) => a.reasons);
    expect(reasons.filter((r) => !reasonHelpId(r, 'grant.'))).toEqual([]);
    expect(reasonHelpId(alarms[0].reasons[0], 'grant.')).toBe('grant.key-unledgered');
    expect(reasonHelpId(alarms[0].reasons[4], 'grant.')).toBe('grant.key-unledgered-detail');
  });

  it('the alarm, the page and the hand-run entry say what they are, plainly', () => {
    expect(TABLE['grant.key-unledgered'].body).toMatch(/Someone on the network may hold a copy of the key, or someone ran GAM on the box by hand without npm run gam/);
    expect(TABLE['grant.key-unledgered'].body).toMatch(/Alarm mode only/);
    expect(TABLE['page.gam-runs'].body).toMatch(/ADMIN only/);
    expect(TABLE['page.gam-runs'].body).toMatch(/recorded before GAM starts/);
    expect(TABLE['gamruns.reconcile'].body).toMatch(/never "nothing unexplained"/);
    expect(TABLE['start.gam-by-hand'].body).toMatch(/npm run gam -- <arguments>/);
    expect(TABLE['posture.gamledger'].body).toMatch(/from the database only/);
    expect(TABLE['posture.state.critical'].body).toMatch(/Warden's own key used with no GAM run to explain it/);
    expect(TABLE['openwork.grant'].body).toMatch(/no GAM run to explain it/);
  });
});

/** `each`, for the 0.1.36 block (declared at module level so the block reads like the others). */
function each036(prefix: string, values: readonly string[]): string[] {
  return missing(values.map((v) => `${prefix}${v}`));
}

describe('free-text findings: every line a detector writes has an entry', () => {
  const now = new Date('2026-11-20T15:00:00Z');
  const home = { mailbox: 'pat.example@example.org', eventName: 'login_success' };
  const history: RawLoginEvent[] = Array.from({ length: 30 }, (_, i) => ({
    ...home, ts: new Date(Date.UTC(2026, 9, 1 + (i % 25), 13)), ip: '198.51.100.7', asn: '64496', geo: 'US-IN', challenge: 'none'
  }));
  const baseline = buildBaseline(home.mailbox, history);
  const event = (e: Partial<RawLoginEvent> = {}): RawLoginEvent =>
    ({ ...home, ts: now, ip: '203.0.113.9', asn: '64500', geo: 'US-OH', challenge: 'none', ...e }) as RawLoginEvent;
  const score = (e: Partial<RawLoginEvent> = {}, net?: NetVerdict | null, grant?: AppGrant | null, b: typeof baseline | null = baseline, recent: RawLoginEvent[] = []) =>
    assessRisk(event(e), b as typeof baseline, recent, net, 50, ['US'], grant).reasons;

  it('sign-in risk reasons, from the real scorer, collapse and mass-mail watch', () => {
    const app = 'Allowing an app access to Google data';
    const earlier = event({ ts: new Date(now.getTime() - 5 * 60_000), geo: 'US-IN' });
    const reasons = [
      ...score(),
      ...score({ suspicious: true }),
      ...score({ geo: 'NG-LA' }),
      ...score({ geo: 'NG-LA' }, { klass: 'anonymizer', org: 'Example Relay' }),
      ...score({}, { klass: 'anonymizer', org: 'Example Relay' }),
      ...score({}, { klass: 'residential', org: 'Example ISP', onDistrictNetwork: true }),
      ...score({ asn: '13335' }, { klass: 'residential', org: 'Example Cable' }),
      ...score({ asn: '174' }),
      ...score({ challenge: 'idv_preregistered_phone' }),
      ...score({ challenge: 'passkey' }),
      ...score({ sensitive: 'Access sensitive Gmail action (filter creation)' }),
      ...score({ sensitive: app }, null, { name: 'Example Mail', mailAccess: true }),
      ...score({ sensitive: app }, null, { name: 'Example Quiz', mailAccess: false }),
      // 0.1.31 scope classes: read-only mail, admin, sign-in only (with its scopes), Drive, unclassified.
      ...score({ sensitive: app }, null, { name: 'Example Reader', mailAccess: true, scopes: ['https://www.googleapis.com/auth/gmail.readonly'] }),
      ...score({ sensitive: app }, null, { name: 'Example Console', mailAccess: false, scopes: ['https://www.googleapis.com/auth/admin.directory.user'] }),
      ...score({ sensitive: app }, null, { name: 'Example Sign-in', mailAccess: false, scopes: ['openid', 'email'] }),
      ...score({ sensitive: app }, null, { name: 'Example Drive', mailAccess: false, scopes: ['https://www.googleapis.com/auth/drive'] }),
      ...score({ sensitive: app }, null, { name: 'Example Class', mailAccess: false, scopes: ['https://www.googleapis.com/auth/classroom.courses'] }),
      ...score({ sensitive: app }),
      ...score({}, null, null, null),
      ...score({}, null, null, baseline, [earlier]),
      ...collapseByNetwork([
        { ts: now, score: 50, reasons: score(), ip: '203.0.113.9' },
        { ts: new Date(now.getTime() - 60_000), score: 50, reasons: score(), ip: '203.0.113.10' }
      ])[0].reasons,
      ...blastReasons({ messages: 140, recipients: ['a@example.net', 'b@example.com'], external: ['a@example.net', 'b@example.com'] }, 6, 'a sign-in risk flag'),
      'Imported from incident history'
    ];
    // Every reason the scorer can write was produced above (the travel and collapse ones included).
    expect(reasons.some((r) => /^Region changed/.test(r))).toBe(true);
    expect(reasons.some((r) => /collapsed to one flag$/.test(r))).toBe(true);
    const unexplained = [...new Set(reasons)].filter((r) => !reasonHelpId(r));
    expect(unexplained).toEqual([]);
  });

  it('every reason entry is reachable: something the scorer writes matches it', () => {
    // A reason entry whose wording the scorer no longer writes is stale help.
    const samples = [
      'Google flagged this sign-in as suspicious', 'Sign-in located OUTSIDE US (NG-LA)',
      'Sign-in from the district network — on site, behind the firewall', 'New network for this user (203.0.113.0/24)',
      'New network (203.0.113.0/24) — expected, this is a VPN exit node', 'New ASN for this user (AS64500)',
      'New region for this user (US-OH)', 'New ASN and region not scored separately — a VPN changes both by design',
      'No baseline yet for this mailbox — score is advisory', 'Relayable MFA challenge (sms) passed from an unfamiliar network',
      'Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices',
      'AS13335 is shared infrastructure, but this netblock is registered to a consumer ISP (Example) — not scored as hosting',
      'Sign-in from hosting/VPN infrastructure (AS174), not a consumer ISP', 'Sensitive Gmail action at sign-in: filter',
      'App granted mail access at this sign-in: X', 'App granted access at this sign-in: X — sign-in/identity only, no mail access',
      'App granted access at this sign-in: X — can read every Drive file; not scored (scopes: drive)',
      'An app was granted access at this sign-in — could not resolve which app from the token log',
      'Region changed US-IN → US-OH in 5 min', 'Authenticated with a passkey/security key — cannot be relayed',
      '2 sign-ins from this network in this scan — collapsed to one flag', 'Sent 3 messages to 2 recipients (1 external) in the last 6h',
      'This mailbox was already flagged: x', 'External recipients include: a@example.net', 'Imported from incident history'
    ];
    const reached = new Set(samples.map((s) => reasonHelpId(s)));
    expect(ids.filter((i) => i.startsWith('reason.') && !reached.has(i as never))).toEqual([]);
  });

  it('OAuth-grant reasons', () => {
    const flags = selectGrantFlags(
      [
        { mailbox: 'pat.example@example.org', ts: now, appName: 'Example Mailer', clientId: '111.apps.example', clientType: 'WEB', scopes: ['https://mail.google.com/'], ip: null },
        // The same app re-authorized for Drive in the same window: one merged flag (review), and its reason has help.
        { mailbox: 'pat.example@example.org', ts: new Date(now.getTime() + 300_000), appName: 'Example Mailer', clientId: '111.apps.example', clientType: 'WEB', scopes: ['https://www.googleapis.com/auth/drive'], ip: null },
        { mailbox: 'sam.example@example.org', ts: now, appName: 'Example Suite', clientId: '222.apps.example', clientType: 'WEB', scopes: ['https://mail.google.com/'], ip: null },
        { mailbox: 'lee.example@example.org', ts: now, appName: 'Example Suite', clientId: '222.apps.example', clientType: 'WEB', scopes: ['https://mail.google.com/'], ip: null },
        // 0.1.31: a Drive-only grant is recorded only; an app copying an allowed NAME is flagged and says so (G3).
        { mailbox: 'kim.example@example.org', ts: now, appName: 'Example Backup', clientId: '333.apps.example', clientType: 'WEB', scopes: ['https://www.googleapis.com/auth/drive'], ip: null },
        { mailbox: 'kim.example@example.org', ts: now, appName: 'Outlook Sync Example', clientId: '444.apps.example', clientType: 'WEB', scopes: ['https://www.googleapis.com/auth/gmail.readonly'], ip: null }
      ] as never,
      { clientIds: new Set(), namePatterns: ['Outlook'] }
    );
    const reasons = flags.flatMap((f) => f.reasons);
    expect(reasons.length).toBeGreaterThanOrEqual(12);
    expect(reasons.some((r) => /^Recorded only — /.test(r))).toBe(true);
    expect(reasons.some((r) => /^App name matches the allow-list entry /.test(r))).toBe(true);
    expect(reasons.some((r) => /^Authorized 2 times in this window/.test(r))).toBe(true);
    expect(reasons.filter((r) => !reasonHelpId(r, 'grant.'))).toEqual([]);
  });

  it('auto-scan and account-check finding labels', () => {
    const labels = flagsFromAccountCheck(
      'Show 2 Filters\nForward Enabled: True\nShow 1 Forwarding Addresses\nShow 1 Delegates\nShow 1 Application Specific\nhttps://mail.google.com/'
    );
    expect(labels.length).toBe(6);
    const line = `Auto-scan FOUND: ${[...labels, 'FILTER HIDES SECURITY MAIL: x', 'FILTER FORWARDS OUTSIDE THE DISTRICT: y'].join('; ')}`;
    const found = matchingHelpIds(line, 'scanfinding.');
    expect(found.length).toBe(8);
    for (const l of [...labels, 'FILTER HIDES SECURITY MAIL', 'FILTER FORWARDS OUTSIDE THE DISTRICT']) {
      expect(matchingHelpIds(l, 'scanfinding.').length, l).toBeGreaterThan(0);
    }
    // 0.1.31: an app with admin or cloud access (or a flagged Drive / contacts class) not on the allow-list.
    const admin = flagsFromAccountCheck('https://www.googleapis.com/auth/admin.directory.user');
    expect(admin).toEqual(['OAUTH ADMIN OR DATA SCOPES (1 distinct — review the apps)']);
    expect(matchingHelpIds(admin[0], 'scanfinding.')).toEqual(['scanfinding.oauth-data']);
  });
});

describe('the "?" ids written in pages exist', () => {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const d of readdirSync(dir)) {
      const p = path.join(dir, d);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith('.tsx')) files.push(p);
    }
  };
  walk(APP);
  walk(path.join(ROOT, 'src', 'components'));

  it('every literal HelpTip id and helpId() template prefix resolves', () => {
    const bad: string[] = [];
    for (const f of files) {
      const src = readFileSync(f, 'utf8');
      for (const m of src.matchAll(/<HelpTip\s+id="([^"]+)"/g)) if (!has(m[1])) bad.push(`${path.basename(f)}: ${m[1]}`);
      for (const m of src.matchAll(/id=\{'([^']+)'\}/g)) if (!has(m[1])) bad.push(`${path.basename(f)}: ${m[1]}`);
      for (const m of src.matchAll(/['"]((?:forward|grant|alert|verify|student|action|admin|account|scan|job|jobkind|export|edr|states|posture|queue|risk)\.[A-Za-z0-9_.-]+)['"]/g)) {
        if (!has(m[1])) bad.push(`${path.basename(f)}: ${m[1]}`);
      }
      // A template id: the static prefix must belong to at least one entry.
      for (const m of src.matchAll(/`((?:[a-z-]+\.)+)\$\{/g)) {
        if (/^(?:page|setting)\./.test(m[1]) || !/^(?:verdict|verify|student|job|jobkind|persist|ioc|admin|account|scan|export|action|alert|reason|grant|states|posture|queue|risk)\./.test(m[1])) continue;
        if (!ids.some((i) => i.startsWith(m[1]))) bad.push(`${path.basename(f)}: ${m[1]}…`);
      }
    }
    expect(bad).toEqual([]);
  });

  it('helpId() returns null rather than throwing for an unknown id', () => {
    expect(helpId('verdict.NOT_A_STATE')).toBeNull();
    expect(helpEntry(undefined)).toBeNull();
    expect(helpEntry('__proto__')).toBeNull();
  });
});

describe('settings: every field has help, and the guide shows exactly that text', () => {
  it('no settings field lacks help', () => {
    const none = FIELDS.filter((f) => !('help' in f) || typeof f.help !== 'string' || !f.help.trim()).map((f) => f.key);
    expect(none).toEqual([]);
  });

  it('the guide lists every field once, with its label and help', () => {
    const entries = settingsHelpEntries();
    expect(entries.length).toBe(FIELDS.length);
    for (const f of FIELDS) {
      const e = entries.find((x) => x.key === f.key)!;
      expect(e.title).toBe(f.label);
      expect(e.body).toBe((f as { help?: string }).help);
    }
  });
});

describe('0.1.38: the person dismiss and the scoped cool-off', () => {
  it('the person dismiss has its own entry and runbook section: ADMIN only, the code constants, every refusal', () => {
    expect(missing(['action.person-dismiss'])).toEqual([]);
    const e = TABLE['action.person-dismiss'];
    expect(e.section).toBe('actions');
    expect(e.runbook).toBe('dismiss');
    expect(RUNBOOK_SECTIONS.dismiss).toBe('Close selected flags as benign (person dismiss, 0.1.38)');
    expect(e.changesGoogle).toBeUndefined();
    expect(e.who).toMatch(/^ADMIN only/);
    expect(e.who).toMatch(new RegExp(`within ${BULK_PREVIEW_MINUTES} minutes`));
    expect(e.body).toMatch(new RegExp(`At most ${PERSON_DISMISS_MAX}`));
    expect(e.body).toMatch(new RegExp(`a note of at least ${PERSON_NOTE_MIN} characters`));
    expect(e.body).toMatch(new RegExp(`Select old and clean: ${PERSON_DISMISS_OLD_DAYS}\\+ days old`));
    for (const re of [/confirmed compromise/, /key-watch alarm/, /denied or hidden verification/, /another person/, /region view/, /changed flag is skipped/]) {
      expect(e.body).toMatch(re);
    }
    expect(e.body).toMatch(/Not held by the cool-off: recorded and emailed/);
    expect(e.body).toMatch(/Nothing changes in Google/);
    expect(e.undo).toMatch(/Reopen batch/);
    expect(e.undo).toMatch(/back to Investigating/);
    expect(e.undo).toMatch(new RegExp(`at least ${BULK_CLOSED_MIN_RETENTION_DAYS} days`));
  });

  it('the cool-off help says an app addition holds only the flags whose scan saw it, and the global loosenings still refuse', () => {
    const b = TABLE['risk.allowlist-cooloff'].body;
    expect(b).toMatch(/holds, for 24 hours, only the flags whose scan saw it/);
    expect(b).toMatch(/every other flag can close/);
    expect(b).toMatch(/refuses the bulk and backlog closes for 24 hours/);
    for (const re of [/district network or keys/, /key watch off/, /run ledger's mode down/, /ignore list/, /cannot read app by app/]) expect(b).toMatch(re);
    for (const id of ['action.allowlist-app', 'action.client-class']) {
      expect(TABLE[id].body, id).toMatch(/hold the flags whose scan saw it|holds the flags whose scan saw it/);
      expect(TABLE[id].body, id).not.toMatch(/stops the bulk/);
    }
    for (const id of ['action.bulk-close-preview', 'action.backlog-close-preview']) {
      expect(TABLE[id].who, id).toMatch(/holds only the flags whose scan saw it/);
    }
    for (const id of ['action.bulk-close-confirm', 'action.backlog-close-confirm']) {
      expect(TABLE[id].who, id).toMatch(/A flag whose scan saw an app added .* stays open/);
    }
  });
});

describe('entries are well-formed', () => {
  it('has a title, a short plain body and a known section', () => {
    const sections = new Set(HELP_SECTIONS.map((s) => s.id));
    for (const id of ids) {
      const e = TABLE[id];
      expect(e.title.trim(), id).not.toBe('');
      expect(e.body.trim(), id).not.toBe('');
      expect(e.body.length, `${id} is too long for a tip`).toBeLessThanOrEqual(620);
      expect(sections.has(e.section), id).toBe(true);
      expect(e.section, id).not.toBe('settings');
      if (e.href) expect(e.href.startsWith('/'), id).toBe(true);
    }
  });

  it('every runbook reference is still a section of docs/RUNBOOK.md', () => {
    const runbook = readFileSync(path.join(ROOT, 'docs', 'RUNBOOK.md'), 'utf8');
    // A section or (0.1.35: the re-check) a sub-section — GitHub anchors both the same way.
    const headings = runbook.split('\n').filter((l) => /^#{2,3} /.test(l)).map((l) => l.replace(/^#{2,3} /, '').trim());
    for (const h of Object.values(RUNBOOK_SECTIONS)) expect(headings, h).toContain(h);
    expect(runbookAnchor(RUNBOOK_SECTIONS.recheck)).toBe('re-check-found-and-held-flags-0135');
    expect(runbookAnchor(RUNBOOK_SECTIONS.signin)).toBe('3-a-risky-sign-in-sign-in-risk-queue');
  });
});

describe('no district data in any help text', () => {
  const texts: Array<[string, string]> = [
    ...ids.flatMap((id): Array<[string, string]> => {
      const e = TABLE[id];
      return [[id, [e.title, e.body, e.who ?? '', e.undo ?? '', e.href ?? '', e.group ?? ''].join(' • ')]];
    }),
    ...FIELDS.map((f): [string, string] => [`setting.${f.key}`, `${f.label} • ${(f as { help?: string }).help ?? ''}`]),
    ...Object.entries(BLURB).map(([k, v]): [string, string] => [`blurb.${k}`, v]),
    ...HELP_SECTIONS.map((s): [string, string] => [`section.${s.id}`, `${s.title} ${s.blurb}`])
  ];

  // Generic rules only. This file is tracked and the repository is public, so it must not carry the
  // identifiers it guards against (CLAUDE.md: no district data in code, comments, tests or docs).
  // A district's own denylist — its name, domain, address ranges — lives in the gitignored private/
  // directory (private/district-identifiers.json, a JSON array of case-insensitive substrings) and
  // is checked too when that file is present.
  const DOC_IP = /^(?:192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.)/;
  const EXAMPLE_DOMAIN = /(?:^|\.)example\.(?:org|edu|net|com)$/i;
  // Public services the help may name; anything else that looks like a host name must be example.*.
  // healthchecks.io / hc-ping.com: the outside-heartbeat service the Health settings name as the example (0.1.30).
  const PUBLIC_HOSTS = /(?:^|\.)(?:google\.com|googleapis\.com|googleusercontent\.com|gmail\.com|abuse\.ch|knowbe4\.com|crowdstrike\.com|github\.com|microsoft\.com|apple\.com|healthchecks\.io|hc-ping\.com)$/i;
  const HOST = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|org|net|edu|gov|us|io|info|biz|co|uk|ca|me|app|dev|school|email|cloud)\b/gi;
  const ADDRESS = /[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})/g;

  function problems(id: string, t: string, denylist: readonly string[] = []): string[] {
    const bad: string[] = [];
    for (const m of t.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\./g)) if (!DOC_IP.test(m[0])) bad.push(`${id}: ${m[0]}`);
    for (const m of t.matchAll(ADDRESS)) if (!EXAMPLE_DOMAIN.test(m[1])) bad.push(`${id}: ${m[0]}`);
    for (const m of t.matchAll(HOST)) {
      if (!EXAMPLE_DOMAIN.test(m[0]) && !PUBLIC_HOSTS.test(m[0])) bad.push(`${id}: ${m[0]}`);
    }
    const lower = t.toLowerCase();
    for (const d of denylist) if (d && lower.includes(d)) bad.push(`${id}: a private/district-identifiers.json entry`);
    return bad;
  }

  /** The district's own identifiers, from the gitignored private/ directory — never from this file. */
  function privateDenylist(): string[] {
    const p = path.join(ROOT, 'private', 'district-identifiers.json');
    if (!existsSync(p)) return [];
    const v = JSON.parse(readFileSync(p, 'utf8')) as unknown;
    if (!Array.isArray(v)) throw new Error('private/district-identifiers.json must be a JSON array of strings');
    return v.filter((x): x is string => typeof x === 'string').map((x) => x.trim().toLowerCase()).filter((x) => x.length >= 3);
  }

  it('names no non-example address, host name or non-documentation address range', () => {
    const deny = privateDenylist();
    expect(texts.flatMap(([id, t]) => problems(id, t, deny))).toEqual([]);
  });

  it('the scanner itself catches the patterns it is meant to', () => {
    const probe = (t: string, deny: readonly string[] = []) => problems('probe', t, deny).length > 0;
    expect(probe('mail.example.k12.zz.us')).toBe(true);
    expect(probe('ask pat@northfield-schools.org')).toBe(true);
    expect(probe('from 10.20.30.40')).toBe(true);
    expect(probe('see northfield.edu')).toBe(true);
    expect(probe('Northfield High', ['northfield high'])).toBe(true);
    expect(probe('203.0.113.9 and 198.51.100.7')).toBe(false);
    expect(probe('pat@example.org on mail.example.edu, alerts from accounts.google.com')).toBe(false);
    expect(probe('settings.ts and e.g. flagScan.autoCloseMaxScore')).toBe(false);
  });
});
