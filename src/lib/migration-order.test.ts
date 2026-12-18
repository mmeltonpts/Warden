import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * A fresh install applies every migration in one `prisma migrate deploy`, in the byte order of
 * the directory names. An install that has been upgraded release by release applied them in the
 * order they were written. The two differ whenever a name sorts before a migration it needs, and
 * then the fresh install stops at that migration while every existing install keeps working.
 *
 * That happened (fixed in 0.1.48): `20260923_alert_states` altered "WardenAlert" before
 * `20260923_alerts` created it, and three migrations altered "WardenReport" before
 * `20260923_reports` created it. Every `docker compose up` and `install.sh` on an empty database
 * failed at its first migrate, for three months, without one test noticing.
 *
 * This reads the SQL the way the fresh install runs it: every table or type a migration names
 * must be created by a migration that sorts before it, or earlier in the same file.
 */

const MIGRATIONS = path.join(process.cwd(), 'prisma', 'migrations');

/** Prisma's order: directory names compared byte by byte (ASCII, so code units agree). */
export function prismaOrder(names: string[]): string[] {
  return [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** Comments and string literals removed, so a name in either is never read as a use. */
export function stripSql(sql: string, keepStrings = false): string {
  let out = '';
  for (let i = 0; i < sql.length; ) {
    const c = sql[i];
    if (c === '-' && sql[i + 1] === '-') {
      while (i < sql.length && sql[i] !== '\n') { out += ' '; i++; }
    } else if (c === '/' && sql[i + 1] === '*') {
      const end = sql.indexOf('*/', i + 2);
      const stop = end === -1 ? sql.length : end + 2;
      out += sql.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else if (c === "'") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === "'" && sql[j + 1] === "'") { j += 2; continue; }
        if (sql[j] === "'") { j++; break; }
        j++;
      }
      out += keepStrings ? sql.slice(i, j) : ' '.repeat(j - i);
      i = j;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const CREATES = /\bCREATE\s+(?:TABLE(?:\s+IF\s+NOT\s+EXISTS)?|TYPE)\s+"([^"]+)"/gi;

interface Migration { name: string; sql: string; creates: Map<string, number> }

export function readMigrations(dir: string, names?: string[]): Migration[] {
  const dirs = names ?? readdirSync(dir).filter((n) => statSync(path.join(dir, n)).isDirectory());
  return prismaOrder(dirs).map((name) => {
    const sql = stripSql(readFileSync(path.join(dir, name, 'migration.sql'), 'utf8'));
    const creates = new Map<string, number>();
    for (const m of sql.matchAll(CREATES)) if (!creates.has(m[1])) creates.set(m[1], m.index!);
    return { name, sql, creates };
  });
}

/** Every use of a table or type before the migration that creates it, in fresh-install order. */
export function orderViolations(migrations: Migration[]): string[] {
  const creator = new Map<string, string>();
  for (const m of migrations) for (const obj of m.creates.keys()) if (!creator.has(obj)) creator.set(obj, m.name);
  const done = new Set<string>();
  const out: string[] = [];
  for (const m of migrations) {
    for (const use of m.sql.matchAll(/"([^"]+)"/g)) {
      const obj = use[1];
      if (!creator.has(obj) || done.has(obj)) continue;
      const here = m.creates.get(obj);
      if (here !== undefined && here <= use.index!) continue;
      out.push(`${m.name} uses "${obj}" before ${creator.get(obj)} creates it`);
    }
    for (const obj of m.creates.keys()) done.add(obj);
  }
  return [...new Set(out)];
}

/** The enum labels a fresh install ends with: each CREATE TYPE … AS ENUM, then each ADD VALUE, in order. */
export function freshEnums(dir: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const STMT = /\bCREATE\s+TYPE\s+"([^"]+)"\s+AS\s+ENUM\s*\(([^)]*)\)|\bALTER\s+TYPE\s+"([^"]+)"\s+([^;]*);/gi;
  for (const { name } of readMigrations(dir)) {
    const sql = stripSql(readFileSync(path.join(dir, name, 'migration.sql'), 'utf8'), true);
    for (const m of sql.matchAll(STMT)) {
      if (m[1]) { out[m[1]] = [...m[2].matchAll(/'([^']*)'/g)].map((v) => v[1]); continue; }
      const add = /^ADD\s+VALUE\s+(IF\s+NOT\s+EXISTS\s+)?'([^']+)'(?:\s+(BEFORE|AFTER)\s+'([^']+)')?\s*$/i.exec(m[4].trim());
      if (!add) throw new Error(`${name}: ALTER TYPE "${m[3]}" ${m[4].trim()} — teach freshEnums this form`);
      const list = out[m[3]];
      if (!list) throw new Error(`${name}: ALTER TYPE "${m[3]}" before it is created`);
      if (list.includes(add[2])) continue;
      const at = add[3] ? list.indexOf(add[4]) + (add[3].toUpperCase() === 'AFTER' ? 1 : 0) : list.length;
      list.splice(at, 0, add[2]);
    }
  }
  return out;
}

/** schema.prisma's enums: name → database labels (a value's @map, when it has one). */
export function schemaEnums(schema: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const m of schema.matchAll(/^enum\s+(\w+)\s*\{([^}]*)\}/gm)) {
    out[m[1]] = m[2].split('\n')
      .map((l) => l.replace(/\/\/.*$/, '').trim())
      .filter((l) => l && !l.startsWith('@@'))
      .map((l) => /@map\("([^"]+)"\)/.exec(l)?.[1] ?? l.split(/\s+/)[0]);
  }
  return out;
}

describe('migration order (a fresh install applies them by name)', () => {
  it('every table or type is created before any migration uses it', () => {
    expect(orderViolations(readMigrations(MIGRATIONS))).toEqual([]);
  });

  it('every migration directory has its SQL', () => {
    const dirs = readdirSync(MIGRATIONS).filter((n) => statSync(path.join(MIGRATIONS, n)).isDirectory());
    expect(dirs.length).toBeGreaterThan(40);
    for (const d of dirs) expect(existsSync(path.join(MIGRATIONS, d, 'migration.sql')), d).toBe(true);
  });

  // 0.1.48 moved two migrations to names that sort first. Existing installs run the moved ones a
  // second time under the new names, and keep (and may still hold, from a copied-over tree) the old.
  it.each([
    ['20260923_reports', '20260923_0_reports', 'WardenReport'],
    ['20260923_alerts', '20260923_1_alerts', 'WardenAlert'],
  ])('%s does nothing now, and %s creates only when "%s" is missing', (oldName, newName, table) => {
    const read = (n: string) => stripSql(readFileSync(path.join(MIGRATIONS, n, 'migration.sql'), 'utf8'));
    expect(read(oldName).trim()).toBe('SELECT 1;');
    const moved = readFileSync(path.join(MIGRATIONS, newName, 'migration.sql'), 'utf8');
    const guard = moved.indexOf(`IF to_regclass('"${table}"') IS NULL THEN`);
    expect(guard).toBeGreaterThan(0);
    // Nothing runs outside the guard: before it only the DO, after END IF only the block's end.
    const code = read(newName);
    expect(code.slice(0, code.indexOf('IF to_regclass')).replace(/\s+/g, ' ').trim()).toBe('DO $$ BEGIN');
    expect(code.slice(code.lastIndexOf('END IF;')).replace(/\s+/g, ' ').trim()).toBe('END IF; END $$;');
  });

  it('20260928_job_cancel does nothing now, and 20260928_job_withdraw adds CANCELLED only if missing', () => {
    const read = (n: string) => readFileSync(path.join(MIGRATIONS, n, 'migration.sql'), 'utf8');
    expect(stripSql(read('20260928_job_cancel')).trim()).toBe('SELECT 1;');
    // The one statement, with its value: IF NOT EXISTS is what makes the second run a no-op.
    expect(stripSql(read('20260928_job_withdraw')).replace(/\s+/g, ' ').trim())
      .toBe('ALTER TYPE "WardenJobStatus" ADD VALUE IF NOT EXISTS ;');
    expect(read('20260928_job_withdraw')).toContain(`ADD VALUE IF NOT EXISTS 'CANCELLED';`);
  });

  it('a fresh install has every enum value schema.prisma names, in the order upgraded installs have them', () => {
    const fresh = freshEnums(MIGRATIONS);
    const prisma = schemaEnums(readFileSync(path.join(process.cwd(), 'prisma', 'schema.prisma'), 'utf8'));
    expect(Object.keys(fresh).sort()).toEqual(Object.keys(prisma).sort());
    for (const [name, values] of Object.entries(prisma)) expect([...fresh[name]].sort(), name).toEqual([...values].sort());
    // schema.prisma's order is not the database's (Prisma appends a new value wherever it is
    // written); the database's is the order the values were added, release by release.
    expect(fresh.WardenJobStatus).toEqual(['QUEUED', 'RUNNING', 'DONE', 'ERROR', 'REFUSED', 'INCOMPLETE', 'CANCELLED']);
  });

  it('sorts by bytes, as Prisma does: "_" before letters, a prefix before a longer name', () => {
    expect(prismaOrder(['20260923_alerts', '20260923_alert_states', '20260923_0_reports', '0_init']))
      .toEqual(['0_init', '20260923_0_reports', '20260923_alert_states', '20260923_alerts']);
  });

  it('catches a use before the create, and ignores names in comments and strings', () => {
    const mk = (name: string, sql: string): Migration => {
      const s = stripSql(sql);
      const creates = new Map<string, number>();
      for (const m of s.matchAll(CREATES)) if (!creates.has(m[1])) creates.set(m[1], m.index!);
      return { name, sql: s, creates };
    };
    const bad = [
      mk('1_a', 'ALTER TABLE "T" ADD COLUMN "x" TEXT;'),
      mk('2_b', 'CREATE TABLE "T" ("id" TEXT);'),
    ];
    expect(orderViolations(bad)).toEqual(['1_a uses "T" before 2_b creates it']);
    const ok = [
      mk('1_a', `-- ALTER TABLE "T"\nSELECT 'ALTER TABLE "T"';`),
      mk('2_b', 'CREATE TYPE "E" AS ENUM (\'A\'); CREATE TABLE "T" ("e" "E");'),
      mk('3_c', 'ALTER TABLE "T" ADD COLUMN "y" TEXT;'),
    ];
    expect(orderViolations(ok)).toEqual([]);
    // Within one file, a use above the create is still a use before it.
    expect(orderViolations([mk('1_a', 'ALTER TABLE "T" ADD "z" TEXT; CREATE TABLE "T" ("id" TEXT);')]))
      .toEqual(['1_a uses "T" before 1_a creates it']);
  });
});
