import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { SCOPE_CLASSES, classesOfScope, scopeClasses, storeClasses } from './scope-classes';

/**
 * prisma/migrations/20261206_grant_scope_classes (roadmap R7, 0.1.31): additive only, and its backfill
 * classifies existing grant flags exactly as src/lib/scope-classes.ts would. There is no database here,
 * so the SQL's own mapping table, prefix rule and class order are read out of the file and the backfill
 * is replayed over invented stored rows. Change one side without the other and this fails.
 */
const SQL = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'migrations', '20261206_grant_scope_classes', 'migration.sql'), 'utf8');
const AUTH = 'https://www.googleapis.com/auth/';

function block(name: string): string {
  const start = SQL.indexOf(`${name} (`);
  expect(start, name).toBeGreaterThan(-1);
  const end = SQL.indexOf('\n),', start);
  return SQL.slice(start, end);
}

/** scope_class (scope, cls) rows. */
const MAP: Array<[string, string]> = [...block('scope_class').matchAll(/\('([^']*)', '([A-Za-z]+)'\)/g)].map((m) => [m[1], m[2]]);
/** class_order (cls, ord) rows. */
const ORDER: Array<[string, number]> = [...block('class_order').matchAll(/\('([A-Za-z]+)', (\d+)\)/g)].map((m) => [m[1], Number(m[2])]);
/** The admin prefix rule, as the SQL writes it (POSIX regex; the same syntax in JS for this pattern). */
const PREFIX = new RegExp(SQL.match(/s\.scope ~ '([^']+)' THEN 'admin'/)![1]);
/** The element extractor regexp_matches uses. */
const ELEMENT = new RegExp(SQL.match(/regexp_matches\(g\."scopes", '([^']+)', 'g'\)/)![1], 'g');

/** The backfill, replayed: the classes string the UPDATE writes for one stored scopes value, or null (left NULL). */
function backfill(stored: string): string | null {
  const scopes = [...stored.matchAll(ELEMENT)].map((m) => m[1]).filter((s) => s.trim() !== '').map((s) => s.trim().toLowerCase());
  if (!scopes.length) return null;
  const classes = new Set<string>();
  for (const s of scopes) {
    const hits = MAP.filter(([scope]) => scope === s).map(([, c]) => c);
    if (hits.length) hits.forEach((c) => classes.add(c));
    else classes.add(PREFIX.test(s) ? 'admin' : 'other');
  }
  const ord = new Map(ORDER);
  return '[' + [...classes].sort((a, b) => ord.get(a)! - ord.get(b)!).map((c) => `"${c}"`).join(',') + ']';
}

describe('migration 20261206_grant_scope_classes', () => {
  it('is additive: three new columns (recordOnly defaults false) and one index, nothing dropped or rewritten but the backfill', () => {
    expect(SQL).toMatch(/ALTER TABLE "WardenGrantFlag" ADD COLUMN "classes" TEXT;/);
    expect(SQL).toMatch(/ALTER TABLE "WardenGrantFlag" ADD COLUMN "recordOnly" BOOLEAN NOT NULL DEFAULT false;/);
    expect(SQL).toMatch(/ALTER TABLE "WardenGrantFlag" ADD COLUMN "nameMatch" TEXT;/);
    expect(SQL).toMatch(/CREATE INDEX "WardenGrantFlag_recordOnly_state_idx" ON "WardenGrantFlag"\("recordOnly", "state"\);/);
    const code = SQL.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n');
    expect(code).not.toMatch(/\bDROP\b|\bDELETE\b|::jsonb|::json\b/i);
    // The only UPDATE sets classes, and only where it is still NULL.
    expect(code.match(/\bUPDATE\b/g)).toHaveLength(1);
    expect(code).toMatch(/SET "classes" = agg\.classes\s+FROM agg\s+WHERE g\."id" = agg\."id" AND g\."classes" IS NULL;/);
  });

  it('its class order is the classifier\'s', () => {
    expect(ORDER.sort((a, b) => a[1] - b[1]).map(([c]) => c)).toEqual([...SCOPE_CLASSES]);
  });

  it('every row of its mapping table agrees with classesOfScope, and every known scope is in it', () => {
    const bySql = new Map<string, Set<string>>();
    for (const [s, c] of MAP) bySql.set(s, (bySql.get(s) ?? new Set()).add(c));
    for (const [s, cs] of bySql) expect([...cs].sort(), s).toEqual([...classesOfScope(s)].sort());
    const known = [
      'https://mail.google.com/', 'https://mail.google.com', 'mail.google.com', 'openid', 'email', 'profile',
      ...['gmail.modify', 'gmail.settings.basic', 'gmail.settings.sharing', 'gmail.compose', 'gmail.send', 'gmail.insert', 'gmail.labels',
        'gmail.readonly', 'gmail.metadata', 'script.send_mail', 'gmail.addons.current.action.compose',
        'gmail.addons.current.message.action', 'gmail.addons.current.message.metadata', 'gmail.addons.current.message.readonly', 'drive', 'drive.readonly', 'contacts', 'contacts.readonly', 'contacts.other.readonly',
        'directory.readonly', 'cloud-platform', 'cloud-platform.read-only', 'ediscovery', 'ediscovery.readonly', 'userinfo.email',
        'userinfo.profile'].flatMap((n) => [n, AUTH + n])
    ];
    for (const s of known) expect(bySql.has(s), s).toBe(true);
  });

  it('its admin prefix rule matches admin.* and apps.* (full and short) and nothing else', () => {
    for (const s of [AUTH + 'admin.directory.user', 'admin.reports.audit.readonly', AUTH + 'apps.alerts']) {
      expect(PREFIX.test(s), s).toBe(true);
      expect(classesOfScope(s)).toEqual(['admin']);
    }
    for (const s of [AUTH + 'administrator', AUTH + 'appsheet', 'https://evil.example.net/auth/admin.x', AUTH + 'drive']) expect(PREFIX.test(s), s).toBe(false);
  });

  it('the backfill writes exactly what the scan now stores, and leaves unreadable rows NULL ("not classified")', () => {
    const rows = [
      // What 0.1.30 and earlier stored: only the scopes the old mail regex matched.
      '["https://mail.google.com/"]',
      '["https://mail.google.com/","https://www.googleapis.com/auth/gmail.modify"]',
      '["https://www.googleapis.com/auth/gmail.settings.basic","https://www.googleapis.com/auth/gmail.send"]',
      '["https://www.googleapis.com/auth/gmail.labels"]',
      // Anything else a row might hold.
      '["openid","https://www.googleapis.com/auth/drive","https://www.googleapis.com/auth/classroom.courses"]',
      '["https://www.googleapis.com/auth/admin.directory.user.readonly","HTTPS://WWW.GOOGLEAPIS.COM/AUTH/GMAIL.READONLY"]'
    ];
    for (const r of rows) expect(backfill(r), r).toBe(storeClasses(scopeClasses(JSON.parse(r) as string[])));
    expect(backfill('[]')).toBeNull();
    expect(backfill('not json at all')).toBeNull();
    expect(backfill('')).toBeNull();
  });
});
