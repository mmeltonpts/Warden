/**
 * An in-memory stand-in for the tables the needs-a-human queue reads (src/lib/open-work.ts), for the
 * open-work and digest tests. Invented data only: example.org / example.net, documentation names.
 *
 * `findMany` and `count` honour a Prisma-style `where` (equality, null, in / notIn / not / startsWith /
 * lte / gte, OR / AND, and `{ some: {} }` on a counted relation) — unless `ignoreWhere` is set, in which
 * case every row comes back and only the code's own isOpen predicates stand between a closed item and
 * the queue. `groupBy` (the region chips, 0.1.32) always honours the where, and records each call's
 * arguments, like `findMany`, in `calls` so a test can read what the code asked for. `updateMany` applies the where and the data in one synchronous step, so two concurrent
 * conditional writes race the way two database transactions on one row do: the first wins.
 */
import { GAPS_KEY } from './admin-log';

type Row = Record<string, unknown>;
type Where = Record<string, unknown> | undefined;

export function matches(row: Row, where: Where): boolean {
  for (const [k, v] of Object.entries(where ?? {})) {
    if (k === 'AND') {
      if (!(v as Where[]).every((w) => matches(row, w))) return false;
      continue;
    }
    if (k === 'OR') {
      if (!(v as Where[]).some((w) => matches(row, w))) return false;
      continue;
    }
    const val = row[k];
    if (v === null) {
      if (val !== null && val !== undefined) return false;
      continue;
    }
    if (v instanceof Date) {
      if (!(val instanceof Date) || val.getTime() !== v.getTime()) return false;
      continue;
    }
    if (typeof v === 'object') {
      const o = v as Record<string, unknown>;
      if ('some' in o) {
        const n = ((row._count as Record<string, number> | undefined)?.[k]) ?? 0;
        if (n <= 0) return false;
        continue;
      }
      if ('in' in o && !(o.in as unknown[]).includes(val)) return false;
      if ('notIn' in o && (o.notIn as unknown[]).includes(val)) return false;
      if ('not' in o) {
        if (o.not === null ? val === null || val === undefined : val === o.not) return false;
      }
      if ('startsWith' in o && !(typeof val === 'string' && val.startsWith(String(o.startsWith)))) return false;
      if ('lte' in o && !(val instanceof Date && val.getTime() <= (o.lte as Date).getTime())) return false;
      if ('gte' in o && !(val instanceof Date && val.getTime() >= (o.gte as Date).getTime())) return false;
      continue;
    }
    if (val !== v) return false;
  }
  return true;
}

export interface FakeTable {
  rows: Row[];
  failWith?: Error;
  /** Every findMany / groupBy call's arguments, in order. */
  calls: Array<{ op: 'findMany' | 'groupBy'; args: Record<string, unknown> }>;
  findMany: (a?: { where?: Where; take?: number }) => Promise<Row[]>;
  groupBy: (a: { by: string[]; where?: Where }) => Promise<Row[]>;
  count: (a?: { where?: Where }) => Promise<number>;
  updateMany: (a: { where: Where; data: Row }) => Promise<{ count: number }>;
  findUnique: (a: { where: Row }) => Promise<Row | null>;
}

export function table(rows: Row[], opts: { ignoreWhere?: () => boolean } = {}): FakeTable {
  const t: FakeTable = {
    rows,
    calls: [],
    findMany: async (a) => {
      t.calls.push({ op: 'findMany', args: (a ?? {}) as Record<string, unknown> });
      if (t.failWith) throw t.failWith;
      const hit = opts.ignoreWhere?.() ? [...t.rows] : t.rows.filter((r) => matches(r, a?.where));
      return a?.take ? hit.slice(0, a.take) : hit;
    },
    groupBy: async (a) => {
      t.calls.push({ op: 'groupBy', args: a as unknown as Record<string, unknown> });
      if (t.failWith) throw t.failWith;
      const groups = new Map<string, { keys: Row; n: number }>();
      for (const r of t.rows.filter((x) => matches(x, a.where))) {
        const keys = Object.fromEntries(a.by.map((k) => [k, r[k] ?? null]));
        const id = JSON.stringify(keys);
        const g = groups.get(id) ?? { keys, n: 0 };
        g.n++;
        groups.set(id, g);
      }
      return [...groups.values()].map((g) => ({ ...g.keys, _count: { _all: g.n } }));
    },
    count: async (a) => {
      if (t.failWith) throw t.failWith;
      return t.rows.filter((r) => matches(r, a?.where)).length;
    },
    updateMany: async (a) => {
      if (t.failWith) throw t.failWith;
      let n = 0;
      for (const r of t.rows) {
        if (matches(r, a.where)) {
          Object.assign(r, a.data);
          n++;
        }
      }
      return { count: n };
    },
    findUnique: async (a) => {
      if (t.failWith) throw t.failWith;
      return t.rows.find((r) => Object.entries(a.where).every(([k, v]) => r[k] === v)) ?? null;
    }
  };
  return t;
}

export function settingTable(initial: Record<string, string> = {}) {
  const store = new Map(Object.entries(initial));
  return {
    store,
    failWrites: false,
    findUnique: async ({ where: { key } }: { where: { key: string } }) => (store.has(key) ? { key, value: store.get(key)! } : null),
    upsert: async function (this: { failWrites: boolean }, { where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) {
      if (this.failWrites) throw new Error('database unavailable');
      store.set(key, store.has(key) ? update.value : create.value);
      return { key, value: store.get(key)! };
    }
  };
}

export const NOW = new Date('2026-11-20T15:00:00Z');
export const hoursAgo = (h: number, now: Date = NOW) => new Date(now.getTime() - h * 3_600_000);

/** One open and at least one closed item of every kind. */
export function seedRows(now: Date = NOW) {
  const own = { owner: null, ownedAt: null };
  return {
    // 0.1.32 Where columns. r-new was raised before 0.1.32 (no stored owner: the RDAP cache below fills
    // it, "looked up later"); r-sys has no location and a hosting ASN on the list.
    risk: [
      { id: 'r-new', mailbox: 'pat.example@example.org', score: 70, reasons: '["New network for this user (203.0.113.0/24)"]', state: 'NEW', scanResult: null, createdAt: hoursAgo(30, now),
        geo: 'US-OH', asn: '64500', ip: '203.0.113.10', netOrg: null, netClass: null, suspicious: false, ...own },
      { id: 'r-sys', mailbox: 'lee.example@example.org', score: 85, reasons: '["Sensitive Gmail action at sign-in: filter"]', state: 'INVESTIGATING', scanResult: 'FOUND', createdAt: hoursAgo(5, now),
        geo: null, asn: '174', ip: '198.51.100.7', netOrg: 'Example Transit', netClass: 'unknown', suspicious: true, owner: 'system:flagscan', ownedAt: hoursAgo(4, now) },
      { id: 'r-benign', mailbox: 'sam.example@example.org', score: 55, reasons: '[]', state: 'BENIGN', scanResult: 'CLEAN', createdAt: hoursAgo(100, now),
        geo: 'US-OH', asn: '64500', ip: '203.0.113.20', netOrg: 'Example Cable', netClass: 'residential', suspicious: false, ...own },
      { id: 'r-confirmed', mailbox: 'kim.example@example.org', score: 95, reasons: '[]', state: 'CONFIRMED_COMPROMISE', scanResult: null, createdAt: hoursAgo(200, now),
        geo: 'US-NM', asn: '64501', ip: '192.0.2.30', netOrg: null, netClass: null, suspicious: true, ...own }
    ],
    // The RDAP cache (WardenNetwork), keyed by netKey(ip).
    network: [
      { netKey: '203.0.113.', prefix: '203.0.113.0/24', name: 'EXAMPLE-CABLE-NET', org: 'Example Cable', cc: 'US', source: 'cache', sampleIp: '203.0.113.1', fetchedAt: hoursAgo(1000, now) }
    ],
    grant: [
      { id: 'g-new', mailbox: 'pat.example@example.org', appName: 'Example Mailer', fanOut: 1, state: 'NEW', createdAt: hoursAgo(2, now), notifiedAt: null, recordOnly: false, classes: '["mailRead","mailWrite"]', nameMatch: null, ...own },
      { id: 'g-benign', mailbox: 'sam.example@example.org', appName: 'Example Suite', fanOut: 40, state: 'BENIGN', createdAt: hoursAgo(50, now), notifiedAt: hoursAgo(50, now), recordOnly: false, classes: null, nameMatch: null, ...own },
      // 0.1.31: a Drive-only grant kept for measurement — never a person's work, however old.
      { id: 'g-recorded', mailbox: 'lee.example@example.org', appName: 'Example Drive Backup', fanOut: 1, state: 'NEW', createdAt: hoursAgo(300, now), notifiedAt: null, recordOnly: true, classes: '["driveFull"]', nameMatch: null, ...own },
      // Review G3: an app whose NAME matches the allow-list but whose client ID does not is still on the queue.
      { id: 'g-name', mailbox: 'kim.example@example.org', appName: 'Outlook Sync Example', fanOut: 1, state: 'NEW', createdAt: hoursAgo(3, now), notifiedAt: null, recordOnly: false, classes: '["mailRead"]', nameMatch: 'Outlook', ...own }
    ],
    forward: [
      { id: 'f-ext', mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true, state: 'NEW', active: true, firstSeen: hoursAgo(60, now), lastSeen: hoursAgo(1, now), remediatedAt: null, ...own },
      { id: 'f-gone', mailbox: 'lee.example@example.org', kind: 'forward', target: 'old@example.net', external: true, state: 'NEW', active: false, firstSeen: hoursAgo(90, now), lastSeen: hoursAgo(80, now), remediatedAt: null, ...own },
      { id: 'f-benign', mailbox: 'sam.example@example.org', kind: 'delegate', target: 'aide@example.net', external: true, state: 'BENIGN', active: true, firstSeen: hoursAgo(90, now), lastSeen: hoursAgo(1, now), remediatedAt: null, ...own },
      { id: 'f-back', mailbox: 'kim.example@example.org', kind: 'forwardingaddress', target: 'helper@example.org', external: false, state: 'NEW', active: true, firstSeen: hoursAgo(500, now), lastSeen: hoursAgo(1, now), remediatedAt: hoursAgo(10, now), ...own },
      { id: 'f-internal', mailbox: 'kim.example@example.org', kind: 'delegate', target: 'office@example.org', external: false, state: 'NEW', active: true, firstSeen: hoursAgo(500, now), lastSeen: hoursAgo(1, now), remediatedAt: null, ...own }
    ],
    export: [
      { id: 'e-alert', mailbox: 'pat.example@example.org', name: 'export_contacts', decision: 'alert', reviewed: false, createdAt: hoursAgo(80, now), ...own },
      { id: 'e-ignore', mailbox: 'lee.example@example.org', name: 'export_contacts', decision: 'ignore', reviewed: false, createdAt: hoursAgo(80, now), ...own },
      { id: 'e-reviewed', mailbox: 'sam.example@example.org', name: 'STARTED_USER_TAKEOUT', decision: 'alert', reviewed: true, createdAt: hoursAgo(80, now), ...own }
    ],
    adminfinding: [
      { id: 'a-open', kind: 'no-2sv', severity: 'high', principal: 'admin.one@example.org', detail: 'Admin without 2-Step', reviewed: false, resolvedAt: null, firstSeen: hoursAgo(10, now), ...own },
      { id: 'a-resolved', kind: 'no-2sv', severity: 'high', principal: 'admin.two@example.org', detail: 'x', reviewed: false, resolvedAt: hoursAgo(1, now), firstSeen: hoursAgo(10, now), ...own },
      { id: 'a-reviewed', kind: 'dormant', severity: 'medium', principal: 'admin.three@example.org', detail: 'x', reviewed: true, resolvedAt: null, firstSeen: hoursAgo(10, now), ...own }
    ],
    adminevent: [
      { id: 'ev-crit', severity: 'critical', name: 'GRANT_ADMIN_PRIVILEGE', actor: 'admin.one@example.org', target: 'new.admin@example.org', reason: 'A user was made a super admin', reviewedAt: null, createdAt: hoursAgo(5, now), ...own },
      { id: 'ev-done', severity: 'high', name: 'CHANGE_PASSWORD', actor: 'admin.one@example.org', target: null, reason: 'x', reviewedAt: hoursAgo(1, now), createdAt: hoursAgo(5, now), ...own }
    ],
    verify: [
      // Sent for a sign-in through a hosting exit (r-sys: AS174, on the hosting/VPN list): the ASN and class come from that flag.
      { id: 'v-denied', mailbox: 'pat.example@example.org', state: 'DENIED', outcome: 'ALARM', netOrg: 'Example Relay', geo: 'US-OH', riskFlagId: 'r-sys', sentAt: hoursAgo(3, now), closedAt: hoursAgo(2, now), handledAt: null, ...own },
      { id: 'v-handled', mailbox: 'lee.example@example.org', state: 'HIDDEN', outcome: 'ALARM', netOrg: null, geo: null, sentAt: hoursAgo(30, now), closedAt: hoursAgo(29, now), handledAt: hoursAgo(20, now), ...own },
      { id: 'v-review', mailbox: 'sam.example@example.org', state: 'EXPIRED', outcome: 'REVIEW', netOrg: null, geo: null, sentAt: hoursAgo(8, now), closedAt: hoursAgo(7, now), handledAt: null, ...own },
      { id: 'v-clear', mailbox: 'kim.example@example.org', state: 'EXPIRED', outcome: 'CLEAR', netOrg: null, geo: null, sentAt: hoursAgo(8, now), closedAt: hoursAgo(7, now), handledAt: null, ...own },
      { id: 'v-sent', mailbox: 'kim.example@example.org', state: 'SENT', outcome: null, netOrg: null, geo: null, sentAt: hoursAgo(0.1, now), closedAt: null, handledAt: null, ...own },
      { id: 'v-error', mailbox: 'lee.example@example.org', state: 'ERROR', outcome: null, netOrg: null, geo: null, sentAt: hoursAgo(1, now), closedAt: null, handledAt: null, ...own },
      { id: 'v-yes', mailbox: 'sam.example@example.org', state: 'CONFIRMED_YES', outcome: 'CLEAR', netOrg: null, geo: null, sentAt: hoursAgo(8, now), closedAt: hoursAgo(7, now), handledAt: null, ...own }
    ],
    job: [
      { id: 'j-sweep', kind: 'SWEEP', status: 'INCOMPLETE', query: 'subject:"Invoice overdue"', summary: 'PARTIAL SWEEP', createdAt: hoursAgo(40, now), finishedAt: hoursAgo(39, now), handledAt: null, _count: { findings: 0 }, dependencyItems: [], ...own },
      { id: 'j-survivors', kind: 'VERIFY', status: 'DONE', query: 'subject:"Invoice overdue"', summary: '2 copies STILL PRESENT', createdAt: hoursAgo(38, now), finishedAt: hoursAgo(38, now), handledAt: null, _count: { findings: 2 }, dependencyItems: [], ...own },
      { id: 'j-clean', kind: 'VERIFY', status: 'DONE', query: 'x', summary: 'CLEAN', createdAt: hoursAgo(38, now), finishedAt: hoursAgo(38, now), handledAt: null, _count: { findings: 0 }, dependencyItems: [], ...own },
      { id: 'j-scope', kind: 'SCOPE', status: 'DONE', query: 'x', summary: '3 messages', createdAt: hoursAgo(38, now), finishedAt: hoursAgo(38, now), handledAt: null, _count: { findings: 3 }, dependencyItems: [], ...own },
      { id: 'j-handled', kind: 'SWEEP', status: 'ERROR', query: 'x', summary: 'x', createdAt: hoursAgo(38, now), finishedAt: hoursAgo(38, now), handledAt: hoursAgo(30, now), _count: { findings: 0 }, dependencyItems: [], ...own },
      { id: 'd-old', kind: 'ADMIN_DEPENDENCY', status: 'DONE', query: 'svc.sync@example.org', summary: 'x', createdAt: hoursAgo(300, now), finishedAt: hoursAgo(300, now), handledAt: null, _count: { findings: 0 }, dependencyItems: [], ...own },
      { id: 'd-new', kind: 'ADMIN_DEPENDENCY', status: 'DONE', query: 'svc.sync@example.org', summary: 'x', createdAt: hoursAgo(20, now), finishedAt: hoursAgo(20, now), handledAt: null, _count: { findings: 0 },
        dependencyItems: [{ item: 'saml', state: 'clear', checkedBy: 'it.lead@example.org', checkedAt: hoursAgo(19, now) }], ...own },
      { id: 'd-done', kind: 'ADMIN_DEPENDENCY', status: 'DONE', query: 'old.admin@example.org', summary: 'x', createdAt: hoursAgo(20, now), finishedAt: hoursAgo(20, now), handledAt: null, _count: { findings: 0 },
        dependencyItems: ['saml', 'alert-rules', 'sync-tools', 'api-user', 'smtp-relay'].map((item) => ({ item, state: 'clear', checkedBy: 'it.lead@example.org', checkedAt: hoursAgo(19, now) })), ...own }
    ],
    hunt: [
      { id: 'h1', iocValue: 'evil.example.net', kind: 'PAYLOAD_HOST', surface: 'report', mailbox: 'pat.example@example.org', subject: 'Invoice', ts: hoursAgo(100, now), reviewedAt: null, notified: true, ...own },
      { id: 'h2', iocValue: 'evil.example.net', kind: 'PAYLOAD_HOST', surface: 'report', mailbox: 'lee.example@example.org', subject: 'Invoice', ts: hoursAgo(90, now), reviewedAt: null, notified: true, ...own },
      { id: 'h3', iocValue: 'other.example.net', kind: 'PAYLOAD_HOST', surface: 'report', mailbox: 'sam.example@example.org', subject: 'x', ts: hoursAgo(90, now), reviewedAt: hoursAgo(1, now), notified: true, ...own }
    ],
    gaps: JSON.stringify([{ source: 'admin', from: '2026-11-18T00:00:00.000Z', to: '2026-11-19T00:00:00.000Z', recordedAt: hoursAgo(26, now).toISOString() }])
  };
}

/** A fake database over seedRows. `ignoreWhere.on` makes every findMany return every row. */
export function fakeDb(now: Date = NOW) {
  const seed = seedRows(now);
  const ignoreWhere = { on: false };
  const iw = { ignoreWhere: () => ignoreWhere.on };
  const setting = settingTable({ [GAPS_KEY]: seed.gaps });
  const db = {
    wardenRiskFlag: table(seed.risk, iw),
    wardenGrantFlag: table(seed.grant, iw),
    wardenForwardItem: table(seed.forward, iw),
    wardenExportEvent: table(seed.export, iw),
    wardenAdminFinding: table(seed.adminfinding, iw),
    wardenAdminEvent: table(seed.adminevent, iw),
    wardenSignInVerify: table(seed.verify, iw),
    wardenJob: table(seed.job, iw),
    wardenIocHit: table(seed.hunt, iw),
    wardenNetwork: table(seed.network),
    wardenSetting: setting
  };
  return { db, ignoreWhere, setting };
}
