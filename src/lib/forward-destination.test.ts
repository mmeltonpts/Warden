import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  classifyDestination, destinationDomain, domainUnder, normaliseDomain, destSeverity, effectiveDestClass, itemReasons,
  forwardWatchOptions, forwardWatchSettingsProblem, sensitiveTermProblem, sharedSuffixProblem, districtDomainOf,
  DEFAULT_CONSUMER_DOMAINS, MAX_SENSITIVE_TERMS, DEST_CLASSES, DEST_LABEL,
  type DestinationLists
} from './forwarding-watch';
import { DEFAULTS, FIELDS } from './settings';
import { forwardDigest } from './mailer';
import { forwardItem, OPEN_WORK_HOUR_KEYS, openWorkSettingsProblem } from './open-work';

/**
 * Roadmap R9 (0.1.31): every external forward used to get the same "critical" line. The watch now
 * sorts each destination — internal, partner, personal, other — and raises it by class. Every domain
 * and address here is invented (example.org / example.net / example.com) or a public freemail product
 * domain from the shipped default list.
 */
const LISTS: DestinationLists = {
  domains: ['example.org', 'students.example.org'],
  partnerDomains: ['coop.example.net'],
  consumerDomains: ['gmail.com', 'outlook.com']
};
/** A staff mailbox's forward, unless another mailbox is given. */
const STAFF = 'lee.staff@example.org';
const STUDENT = 'kid@students.example.org';
const cls = (a: unknown, l: DestinationLists = LISTS, mailbox = STAFF) => classifyDestination(a, l, mailbox);

describe('classifyDestination — where a forward points', () => {
  it('the mailbox\'s own district domain and its subdomains are internal', () => {
    expect(cls('pat@example.org')).toBe('internal');
    expect(cls('pat@mail.example.org')).toBe('internal');
    expect(cls('other.kid@students.example.org', LISTS, STUDENT)).toBe('internal');
  });

  it('another district domain is crossDomain, never internal: staff into the student domain, or the reverse (review)', () => {
    // The student domain is a subdomain of the staff domain here; the most specific district domain wins.
    expect(cls('pat@students.example.org')).toBe('crossDomain');
    expect(cls('teacher@example.org', LISTS, STUDENT)).toBe('crossDomain');
    // Separate domains, students not scanned: a staff forward into the student domain is still not internal.
    const separate: DestinationLists = { ...LISTS, domains: ['example.org', 'students.example.net'] };
    expect(cls('kid@students.example.net', separate)).toBe('crossDomain');
    expect(cls('kid@mail.students.example.net', separate)).toBe('crossDomain');
    // One shared domain for both: every district address is internal.
    expect(cls('kid@example.org', { ...LISTS, domains: ['example.org', 'example.org'] })).toBe('internal');
    expect(districtDomainOf('a.students.example.org', LISTS.domains)).toBe('students.example.org');
    expect(districtDomainOf('example.net', LISTS.domains)).toBeNull();
    // A mailbox Warden cannot place in a district domain never makes a district target internal.
    expect(cls('pat@example.org', LISTS, 'not-an-address')).toBe('crossDomain');
    // Raised high, with its own tab, label and reason.
    expect(destSeverity('crossDomain')).toBe('high');
    expect(DEST_CLASSES).toContain('crossDomain');
    expect(DEST_LABEL.crossDomain).toBe('Another district domain');
    expect(itemReasons({ mailbox: STAFF, kind: 'forward', target: 'kid@students.example.net', external: true, destClass: 'crossDomain' }).join(' '))
      .toMatch(/ANOTHER DISTRICT DOMAIN \(students\.example\.net is one of the district's domains, but not this mailbox's own/);
  });

  it('a partner domain, exact or a subdomain on a dot boundary, is partner', () => {
    expect(cls('casework@coop.example.net')).toBe('partner');
    expect(cls('casework@mail.coop.example.net')).toBe('partner');
  });

  it('a personal-mail provider is personal', () => {
    expect(cls('someone@gmail.com')).toBe('personal');
    expect(cls('someone@outlook.com')).toBe('personal');
  });

  it('anything else outside the district is other', () => {
    expect(cls('drop@attacker.example.com')).toBe('other');
    expect(cls('x@example.net')).toBe('other');
  });

  it('look-alike domains do not match: the boundary is a dot, and the entry must be the end', () => {
    expect(cls('x@evilcoop.example.net')).toBe('other'); // no dot before "coop"
    expect(cls('x@coop.example.net.attacker.example.com')).toBe('other'); // partner domain as a prefix
    expect(cls('x@notexample.org')).toBe('other'); // not the district
    expect(cls('x@example.org.attacker.example.com')).toBe('other');
    expect(cls('x@gmail.com.example.net')).toBe('other'); // a freemail name as a prefix
    expect(cls('x@fakegmail.com')).toBe('other');
  });

  it('is case-insensitive and tolerant of surrounding whitespace and a trailing dot', () => {
    expect(cls('  Pat@Example.ORG  ')).toBe('internal');
    expect(cls('pat@example.org', LISTS, '  Lee.Staff@EXAMPLE.org ')).toBe('internal');
    expect(cls('casework@COOP.example.net.')).toBe('partner');
    expect(cls('someone@GMAIL.COM')).toBe('personal');
    // …and so are the configured lists.
    expect(cls('a@coop.example.net', { ...LISTS, partnerDomains: ['  @Coop.Example.NET. '] })).toBe('partner');
  });

  it('an address Warden cannot read is other — never internal', () => {
    for (const bad of ['', '   ', 'not-an-address', '@example.org', 'pat@', 'a@b@example.org', 'pat @example.org',
      'Pat <pat@example.org>', 'pat@exa mple.org', 'pat@example', 'pat@-example.org', 'pat@example..org', 'pat@exam_ple.org']) {
      expect(cls(bad), JSON.stringify(bad)).toBe('other');
    }
    expect(cls(null)).toBe('other');
    expect(cls(undefined)).toBe('other');
    expect(cls(42)).toBe('other');
  });

  it('order: internal wins over a list that names it; partner wins over personal', () => {
    expect(cls('pat@example.org', { ...LISTS, partnerDomains: ['example.org'], consumerDomains: ['example.org'] })).toBe('internal');
    expect(cls('x@shared.example.net', { ...LISTS, partnerDomains: ['shared.example.net'], consumerDomains: ['example.net'] })).toBe('partner');
  });

  it('an unusable list entry matches nothing rather than everything', () => {
    expect(cls('x@example.net', { ...LISTS, partnerDomains: ['', ' ', '.', '*', 'net'] })).toBe('other');
    expect(normaliseDomain('net')).toBeNull();
    expect(normaliseDomain('*.example.org')).toBeNull();
    expect(domainUnder('a.example.org', ['', 'example.org'])).toBe('example.org');
  });

  it('destinationDomain reads one address only', () => {
    expect(destinationDomain('pat@Example.org.')).toBe('example.org');
    expect(destinationDomain('a,b@example.org')).toBeNull();
    expect(destinationDomain('x'.repeat(400) + '@example.org')).toBeNull();
  });
});

describe('severity by class', () => {
  it('personal high, partner medium, other critical, internal info', () => {
    expect(destSeverity('personal')).toBe('high');
    expect(destSeverity('partner')).toBe('medium');
    expect(destSeverity('other')).toBe('critical');
    expect(destSeverity('internal')).toBe('info');
  });

  it('a row not sorted yet is raised as before: external critical', () => {
    expect(destSeverity(null, true)).toBe('critical');
    expect(destSeverity(undefined, false)).toBe('info');
    expect(effectiveDestClass({ destClass: null, external: true })).toBe('other');
    expect(effectiveDestClass({ destClass: 'bogus', external: false })).toBe('internal');
    expect(effectiveDestClass({ destClass: 'partner', external: true })).toBe('partner');
  });

  it('the reasons say the class and how loud it is', () => {
    const base = { mailbox: 'pat@example.org', kind: 'forward' as const };
    expect(itemReasons({ ...base, target: 'me@gmail.com', external: true, destClass: 'personal' }).join(' '))
      .toMatch(/PERSONAL email \(gmail\.com is a personal-mail provider\) — high/);
    expect(itemReasons({ ...base, target: 'c@coop.example.net', external: true, destClass: 'partner' }).join(' '))
      .toMatch(/PARTNER agency \(coop\.example\.net is on the partner list\) — medium/);
    expect(itemReasons({ ...base, target: 'd@example.com', external: true, destClass: 'other' }).join(' '))
      .toMatch(/OUTSIDE the district, not a known partner or personal-mail provider — critical/);
    // No class given (an old caller): read from `external`, as before.
    expect(itemReasons({ ...base, target: 'd@example.com', external: true }).join(' ')).toMatch(/OUTSIDE the district/);
  });
});

describe('Forwarding watch settings', () => {
  it('ship the generic freemail list, blank partner and terms, 30 days — every field with help', () => {
    expect(DEFAULTS.forwardWatch.consumerDomains).toEqual([...DEFAULT_CONSUMER_DOMAINS]);
    expect(DEFAULTS.forwardWatch.consumerDomains).toContain('gmail.com');
    expect(DEFAULTS.forwardWatch.consumerDomains).toHaveLength(25);
    expect(DEFAULTS.forwardWatch.partnerDomains).toEqual([]);
    expect(DEFAULTS.forwardWatch.sensitiveTerms).toEqual([]);
    expect(DEFAULTS.forwardWatch.exposureDays).toBe(30);
    expect(DEFAULTS.openWork.forwardPartnerHours).toBe(72);
    for (const k of ['forwardWatch.consumerDomains', 'forwardWatch.partnerDomains', 'forwardWatch.sensitiveTerms', 'forwardWatch.exposureDays', 'openWork.forwardPartnerHours']) {
      const f = FIELDS.find((x) => x.key === k);
      expect(f, k).toBeDefined();
      expect((f as { help?: string }).help?.length ?? 0, k).toBeGreaterThan(40);
    }
    // Every default entry is a usable domain.
    for (const d of DEFAULT_CONSUMER_DOMAINS) expect(normaliseDomain(d), d).toBe(d);
  });

  it('sensitive terms: letters, digits, spaces, hyphens and periods; at most 40 characters', () => {
    for (const ok of ['IEP', '504 plan', 'Section 504', 'spec-ed', 'Dr. Example', 'A'.repeat(40)]) expect(sensitiveTermProblem(ok), ok).toBeNull();
    for (const bad of ['', '   ', 'IEP"', '"IEP', 'IEP OR x', 'a:b', 'from:x', '(IEP)', 'IEP*', 'ÏEP', 'IEP​', 'a'.repeat(41), '-', '. -', 'x\\y']) {
      if (bad === 'IEP OR x') {
        // Letters and spaces only: allowed, because it is searched as ONE quoted phrase, never as an OR.
        expect(sensitiveTermProblem(bad)).toBeNull();
        continue;
      }
      expect(sensitiveTermProblem(bad), JSON.stringify(bad)).not.toBeNull();
    }
  });

  it('refuses bad terms, too many terms, bad domains, a provider on the partner list and an out-of-range window', () => {
    const p = (fw: Record<string, unknown>) => forwardWatchSettingsProblem({ forwardWatch: fw });
    expect(p({ sensitiveTerms: ['IEP', '504 plan'] })).toBeNull();
    expect(p({ sensitiveTerms: ['IEP") OR ("x'] })).toMatch(/sensitiveTerms/);
    expect(p({ sensitiveTerms: Array.from({ length: MAX_SENSITIVE_TERMS + 1 }, (_, i) => `term${i}`) })).toMatch(/more than 20/);
    expect(p({ sensitiveTerms: 'IEP' })).toMatch(/must be a list/);
    expect(p({ partnerDomains: ['coop.example.net'] })).toBeNull();
    expect(p({ partnerDomains: ['coop example.net'] })).toMatch(/not a plain domain/);
    expect(p({ partnerDomains: ['example'] })).toMatch(/not a plain domain/);
    expect(p({ consumerDomains: ['gmail.com', 'https://example.net'] })).toMatch(/not a plain domain/);
    expect(p({ consumerDomains: ['gmail.com'], partnerDomains: ['gmail.com'] })).toMatch(/personal-mail provider/);
    expect(p({ consumerDomains: ['example.net'], partnerDomains: ['coop.example.net'] })).toMatch(/personal-mail provider/);
    expect(p({ consumerDomains: [], partnerDomains: [] })).toBeNull();
    // A shared registry suffix is not one agency: every district under it would become a "partner" (review).
    for (const shared of ['k12.ca.us', 'ca.us', 'pvt.k12.ca.us', 'co.uk', 'sch.uk', 'edu.au', 'fed.us']) {
      expect(p({ partnerDomains: ['coop.example.net', shared] }), shared).toMatch(/registry suffix shared by many organisations/);
      expect(sharedSuffixProblem(shared), shared).not.toBeNull();
    }
    for (const own of ['coop.example.net', 'district.k12.ca.us', 'example.co.uk', 'example.edu', 'example.org']) {
      expect(sharedSuffixProblem(own), own).toBeNull();
    }
    for (const ok of [1, 30, 365]) expect(p({ exposureDays: ok })).toBeNull();
    for (const bad of [0, -1, 366, 1.5, 'x']) expect(p({ exposureDays: bad }), String(bad)).toMatch(/exposureDays/);
    expect(forwardWatchSettingsProblem({ other: 1 })).toBeNull();
  });

  it('the partner SLA is validated like the other Open work limits', () => {
    expect(OPEN_WORK_HOUR_KEYS).toContain('forwardPartnerHours');
    expect(openWorkSettingsProblem({ openWork: { forwardPartnerHours: 0 } })).toMatch(/forwardPartnerHours/);
    expect(openWorkSettingsProblem({ openWork: { forwardPartnerHours: 72 } })).toBeNull();
  });

  it('forwardWatchOptions normalises the stored values and falls back safely', () => {
    // A stored shared suffix (a row written before Settings refused one) downgrades nothing.
    expect(forwardWatchOptions({ partnerDomains: ['k12.ca.us', 'coop.example.net'] }).partnerDomains).toEqual(['coop.example.net']);
    const o = forwardWatchOptions({
      consumerDomains: [' GMAIL.com. ', 'bad domain'], partnerDomains: ['@Coop.Example.net'],
      sensitiveTerms: ['  IEP ', 'iep', '504   plan', ''], exposureDays: 500
    });
    expect(o.consumerDomains).toEqual(['gmail.com']);
    expect(o.partnerDomains).toEqual(['coop.example.net']);
    expect(o.sensitiveTerms).toEqual(['IEP', '504 plan']);
    expect(o.exposureDays).toBe(30);
    // Unset lists: the default providers, no partners, no terms.
    const d = forwardWatchOptions({});
    expect(d.consumerDomains).toEqual([...DEFAULT_CONSUMER_DOMAINS]);
    expect(d.partnerDomains).toEqual([]);
    expect(d.sensitiveTerms).toEqual([]);
    expect(forwardWatchOptions(null).exposureDays).toBe(30);
  });
});

describe('the digest email raises each line by class', () => {
  const item = (target: string, destClass: 'personal' | 'partner' | 'other' | null, readded = false) => ({
    mailbox: `${target.split('@')[0]}.staff@example.org`, kind: 'forward', target, reasons: ['why'], destClass, readded
  });

  it('critical first, then high, then medium — each line says its severity and class', () => {
    const m = forwardDigest([item('c@coop.example.net', 'partner'), item('me@gmail.com', 'personal'), item('d@example.com', 'other')], 'https://warden.example.org');
    const iOther = m.text.indexOf('CRITICAL · other outside address');
    const iPersonal = m.text.indexOf('HIGH · personal email');
    const iPartner = m.text.indexOf('MEDIUM · partner agency');
    expect(iOther).toBeGreaterThanOrEqual(0);
    expect(iPersonal).toBeGreaterThan(iOther);
    expect(iPartner).toBeGreaterThan(iPersonal);
    expect(m.text).toMatch(/By destination: 1 to an unknown outside address \(critical\), 1 to personal email \(high\), 1 to a partner agency \(medium\)/);
  });

  it('a forward into another district domain is high and counted as such', () => {
    const m = forwardDigest([
      { ...item('d@example.com', 'other') },
      { mailbox: 'lee.staff@example.org', kind: 'forward', target: 'kid@students.example.net', reasons: ['why'], destClass: 'crossDomain' as const, readded: false }
    ], 'https://warden.example.org');
    expect(m.text).toMatch(/HIGH · another district domain · forward → kid@students\.example\.net/);
    expect(m.text).toMatch(/1 into another district domain \(high\)/);
  });

  it('a line with no class, or one back after removal, stays critical', () => {
    const m = forwardDigest([item('d@example.com', null), item('me@gmail.com', 'personal', true)], 'https://warden.example.org');
    expect(m.text).toMatch(/CRITICAL · outside the district · forward → d@example\.com/);
    expect(m.text).toMatch(/CRITICAL · back after removal · forward → me@gmail\.com/);
  });

  it('a single item names its class in the subject', () => {
    expect(forwardDigest([item('me@gmail.com', 'personal')], 'https://warden.example.org').subject).toMatch(/external forward \(personal email\) on me\.staff/);
  });
});

describe('Needs a human: the title carries the class; a partner forward has its own limit', () => {
  const now = new Date('2026-11-20T12:00:00Z');
  const ctx = { s: { openWork: { ...DEFAULTS.openWork } }, now };
  const row = (over: Record<string, unknown> = {}) => ({
    id: 'f1', mailbox: 'pat@example.org', kind: 'forward', target: 'me@gmail.com', external: true, state: 'NEW', active: true,
    firstSeen: new Date('2026-11-19T12:00:00Z'), lastSeen: now, remediatedAt: null, owner: null, ownedAt: null, destClass: 'personal', ...over
  });

  it('personal: high, the forward limit', () => {
    const it = forwardItem(row(), ctx);
    expect(it.title).toBe('Personal email (high): forward → me@gmail.com');
    expect(it.slaHours).toBe(24);
  });

  it('partner: medium, the partner limit', () => {
    const it = forwardItem(row({ target: 'c@coop.example.net', destClass: 'partner' }), ctx);
    expect(it.title).toBe('Partner agency (medium): forward → c@coop.example.net');
    expect(it.slaHours).toBe(72);
  });

  it('other: critical; a row not sorted yet says so and keeps the forward limit', () => {
    expect(forwardItem(row({ target: 'd@example.com', destClass: 'other' }), ctx).title).toBe('Other outside address (critical): forward → d@example.com');
    const unsorted = forwardItem(row({ target: 'd@example.com', destClass: null }), ctx);
    expect(unsorted.title).toBe('External, not sorted yet (critical): forward → d@example.com');
    expect(unsorted.slaHours).toBe(24);
  });

  it('a partner forward that came back after Warden removed it uses the short limit', () => {
    const it = forwardItem(row({ target: 'c@coop.example.net', destClass: 'partner', remediatedAt: new Date('2026-11-20T08:00:00Z') }), ctx);
    expect(it.title).toMatch(/^Back after Warden removed it/);
    expect(it.slaHours).toBe(24);
  });
});

describe('migration 20261207_forward_dest_class', () => {
  const root = path.resolve(__dirname, '..', '..');
  const sql = readFileSync(path.join(root, 'prisma', 'migrations', '20261207_forward_dest_class', 'migration.sql'), 'utf8');
  const code = sql.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n');
  const schema = readFileSync(path.join(root, 'prisma', 'schema.prisma'), 'utf8');

  it('is additive: one enum value, one nullable column, nothing dropped, nothing rewritten', () => {
    expect(code).toMatch(/ALTER TYPE "WardenJobKind" ADD VALUE IF NOT EXISTS 'FORWARD_EXPOSURE';/);
    expect(code).toMatch(/ALTER TABLE "WardenForwardItem" ADD COLUMN "destClass" TEXT;/);
    expect(code).not.toMatch(/\b(?:DROP|DELETE|TRUNCATE|NOT NULL|RENAME)\b/i);
    // The new enum value is not USED in the transaction that adds it (Postgres refuses that).
    expect(code).not.toMatch(/\b(?:INSERT|UPDATE)\b/i);
    expect(code.match(/FORWARD_EXPOSURE/g)).toHaveLength(1);
  });

  it('matches the schema', () => {
    expect(schema).toMatch(/enum WardenJobKind \{[\s\S]*?\bFORWARD_EXPOSURE\b[\s\S]*?\}/);
    expect(schema).toMatch(/model WardenForwardItem \{[\s\S]*?\bdestClass\s+String\?[\s\S]*?\}/);
  });
});
