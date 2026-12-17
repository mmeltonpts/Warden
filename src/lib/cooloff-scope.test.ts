/**
 * 0.1.38 (P5): which flags an allow-list or service-list addition holds — only those whose scan saw the app, fail
 * closed on anything unreadable, never one whose record judged the app prior (P1). Invented client IDs and
 * example.org mailboxes only.
 */
import { describe, it, expect, vi } from 'vitest';
import { COOL_OFF_HOLD_PREFIX, flagDependsOn, listedWithinCoolOff, scopedCoolOffCounts, scopedCoolOffHold } from './cooloff-scope';
import { coolOffFrom, scopedCoolOffHoldText, type CoolOff } from './oauth-clients';

const NOW = new Date('2026-12-04T12:00:00Z');
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3600_000);
const C = '111111111111-exampleaaaa';
const C_FULL = `${C}.apps.googleusercontent.com`;
const OTHER = '222222222222-examplebbbb';

/** A minimal, strictly readable version-3 record. */
function record(o: { findings?: unknown[]; authorized?: Record<string, string>; judged?: unknown[]; truncated?: boolean } = {}): string {
  return JSON.stringify({
    v: 3, scanStart: hoursAgo(30).toISOString(), complete: true, truncated: o.truncated ?? false,
    reads: { account: true, tokens: true, accountChanges: true, authorizations: true }, failed: [],
    window: { wantedFrom: null, readFrom: null, findingFrom: null, to: null, clamped: false },
    findings: o.findings ?? [],
    ...(o.authorized ? { authorized: o.authorized } : {}),
    ...(o.judged ? { judged: o.judged } : {})
  });
}
const v3 = (o: Parameters<typeof record>[0] = {}, extra: Record<string, unknown> = {}) =>
  ({ scanVersion: 3, scanFindings: record(o), heldEverClientIds: '[]', notes: null, ...extra });

const finding = (id: string) => ({ kind: 'unlisted-mail-app', source: 'tokens', clientIds: [id], apps: [{ clientId: id, name: 'Example Mail', source: 'tokens', classes: ['mailRead'], flagged: true, scopes: ['https://mail.google.com/'] }] });

describe('flagDependsOn — the flag\'s scan saw the app', () => {
  it('a flag that never saw the app does not depend on it', () => {
    expect(flagDependsOn(v3(), C)).toBe(false);
    expect(flagDependsOn(v3({ findings: [finding(OTHER)], authorized: { [OTHER]: hoursAgo(40).toISOString() } }), C)).toBe(false);
    expect(flagDependsOn({ scanVersion: 2, notes: '[auto-scan] CLEAN — nothing found', scanFindings: null, heldEverClientIds: null }, C)).toBe(false);
  });

  it('held (ever), found, authorized in the read, named in the notes or the held list: it depends — in any spelling', () => {
    expect(flagDependsOn(v3({}, { heldEverClientIds: JSON.stringify([C]) }), C_FULL)).toBe(true);
    expect(flagDependsOn(v3({ findings: [finding(C)] }), C)).toBe(true);
    expect(flagDependsOn(v3({ authorized: { [C]: hoursAgo(40).toISOString() } }), C.toUpperCase())).toBe(true);
    expect(flagDependsOn(v3({}, { notes: `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Example Mail (${C_FULL}): can read every email` }), C)).toBe(true);
    expect(flagDependsOn(v3({}, { heldApps: JSON.stringify({ v: 3, apps: [{ clientId: C }], truncated: false }) }), C)).toBe(true);
    // A version-2 flag: only its notes.
    expect(flagDependsOn({ scanVersion: 2, notes: `[auto-scan] HELD … Example Mail (${C})`, scanFindings: null, heldEverClientIds: null }, C)).toBe(true);
  });

  it('fail closed: an unreadable or cut held-ever list, an unreadable or cut version-3 record, no client ID', () => {
    expect(flagDependsOn(v3({}, { heldEverClientIds: '{"cut":true,"ids":[]}' }), C)).toBe(true);
    expect(flagDependsOn(v3({}, { heldEverClientIds: 'not json' }), C)).toBe(true);
    expect(flagDependsOn({ scanVersion: 3, scanFindings: '{"v":3,"broken":true}', heldEverClientIds: '[]', notes: null }, C)).toBe(true);
    expect(flagDependsOn(v3({ truncated: true }), C)).toBe(true);
    expect(flagDependsOn(v3(), '')).toBe(true);
  });

  it('P1: an app the latest record judged PROVEN-PRIOR or REAUTH-KNOWN is not a dependency — unless it is also a finding or held', () => {
    const judged = [{ clientId: C, name: 'Example Mail', standing: 'proven-prior', receipt: `Example Mail (${C}): held since before the sign-in` }];
    const notes = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Example Mail (${C_FULL}): can read every email`;
    expect(flagDependsOn(v3({ judged, authorized: { [C]: hoursAgo(400).toISOString() } }, { notes }), C)).toBe(false);
    expect(flagDependsOn(v3({ judged, findings: [finding(C)] }), C)).toBe(true);
    // Review of 0.1.38: the scan puts every app it found into heldEverClientIds before P1 judges it — a judged app there
    // is still not a dependency (the receipt, not the list, clears it)…
    expect(flagDependsOn(v3({ judged }, { heldEverClientIds: JSON.stringify([C]) }), C)).toBe(false);
    // …unless the record's allow-listed apps name it, or the held list is unreadable or cut.
    expect(flagDependsOn(v3({ judged }, { heldEverClientIds: JSON.stringify([C]), heldApps: JSON.stringify({ v: 3, apps: [{ clientId: C }], truncated: false }) }), C)).toBe(true);
    expect(flagDependsOn(v3({ judged }, { heldEverClientIds: '{"cut":true,"ids":[]}' }), C)).toBe(true);
  });
});

describe('scopedCoolOffHold — only what the change affects', () => {
  const added = (h: number, id: string) => ({ ts: hoursAgo(h), action: 'settings_update', detail: `oauthWatch.allowClientIds: 1 client ID → 2 client IDs (added ${id})` });

  it('a dependent flag is held, named and timed; an independent one is not', () => {
    const c = coolOffFrom([added(2, C_FULL)], NOW, 24);
    expect(c.active).toBe(false);
    const dep = v3({ findings: [finding(C)] });
    const h = scopedCoolOffHold(dep, c, NOW);
    expect(h).toMatchObject({ key: `${COOL_OFF_HOLD_PREFIX}${C}`, app: { clientId: C, name: 'Example Mail' } });
    expect(h!.text).toBe(scopedCoolOffHoldText(c.scoped![0]));
    expect(h!.text).toMatch(new RegExp(`^held until .* because ${C} was allow-listed `));
    expect(scopedCoolOffHold(v3({ findings: [finding(OTHER)] }), c, NOW)).toBeNull();
  });

  it('no loosening, a lifted one, or none passed: never a hold', () => {
    const dep = v3({ findings: [finding(C)] });
    expect(scopedCoolOffHold(dep, coolOffFrom([], NOW, 24), NOW)).toBeNull();
    expect(scopedCoolOffHold(dep, coolOffFrom([added(25, C)], NOW, 24), NOW)).toBeNull();
    expect(scopedCoolOffHold(dep, null, NOW)).toBeNull();
    const c = coolOffFrom([added(2, C)], NOW, 24);
    expect(scopedCoolOffHold(dep, c, new Date(c.scoped![0].until.getTime()))).toBeNull();
  });

  it('several apps: the newest addition the flag depends on holds it', () => {
    const c = coolOffFrom([added(5, C), added(1, OTHER)], NOW, 24);
    const both = v3({ findings: [finding(C), finding(OTHER)] });
    expect(scopedCoolOffHold(both, c, NOW)?.key).toBe(`${COOL_OFF_HOLD_PREFIX}${OTHER}`);
    expect(scopedCoolOffHold(v3({ findings: [finding(C)] }), c, NOW)?.key).toBe(`${COOL_OFF_HOLD_PREFIX}${C}`);
  });
});

describe('scopedCoolOffCounts — the cards\' numbers', () => {
  const c: CoolOff = coolOffFrom([{ ts: hoursAgo(2), action: 'grant:allowlist', target: C_FULL, detail: 'x' }], NOW, 24);

  it('counts the open flags that depend on each app; reads only open flags', async () => {
    const rows = [v3({ findings: [finding(C)] }), v3(), v3({}, { heldEverClientIds: JSON.stringify([C]) })];
    const db = { wardenRiskFlag: { findMany: vi.fn(async () => rows) } };
    const n = await scopedCoolOffCounts(db as never, c, NOW);
    expect(n?.get(C)).toBe(2);
    expect((db.wardenRiskFlag.findMany.mock.calls[0] as unknown as [{ where: unknown }])[0].where).toEqual({ state: { in: ['NEW', 'INVESTIGATING'] } });
  });

  it('nothing to count, or a read that failed: null (the sentence then says which flags, not how many)', async () => {
    const db = { wardenRiskFlag: { findMany: vi.fn(async () => { throw new Error('db down'); }) } };
    expect(await scopedCoolOffCounts(db as never, c, NOW)).toBeNull();
    expect(await scopedCoolOffCounts(db as never, coolOffFrom([], NOW, 24), NOW)).toBeNull();
    expect(db.wardenRiskFlag.findMany).toHaveBeenCalledTimes(1);
  });
});

describe('listedWithinCoolOff — the mailbox-since gates\' service rows (review of 0.1.38)', () => {
  it('an app added within a cool-off still in force is listed within it; after the wait, or another app, it is not', () => {
    const c = coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: `oauthWatch.serviceClientIds: 0 client IDs → 1 client ID (added ${C_FULL})` }], NOW, 24);
    expect(listedWithinCoolOff(c, C_FULL, NOW)).toBe(true);
    expect(listedWithinCoolOff(c, C.toUpperCase(), NOW)).toBe(true);
    expect(listedWithinCoolOff(c, '999999999999-otherexample', NOW)).toBe(false);
    expect(listedWithinCoolOff(c, C, new Date(NOW.getTime() + 23 * 3_600_000))).toBe(false);
    expect(listedWithinCoolOff(null, C, NOW)).toBe(false);
  });
});
