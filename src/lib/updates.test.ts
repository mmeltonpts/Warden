import { describe, it, expect } from 'vitest';
import {
  compareVersions,
  normalizeVersion,
  selectLatestRelease,
  isNewer,
  checkForUpdate,
  type GithubRelease
} from './updates';

describe('normalizeVersion', () => {
  it('strips a leading v and whitespace', () => {
    expect(normalizeVersion('v0.1.22')).toBe('0.1.22');
    expect(normalizeVersion('  V1.2.3 ')).toBe('1.2.3');
    expect(normalizeVersion(undefined)).toBe('');
  });
});

describe('compareVersions', () => {
  it('orders by numeric parts', () => {
    expect(compareVersions('0.1.22', '0.1.21')).toBe(1);
    expect(compareVersions('0.1.9', '0.1.10')).toBe(-1); // not string order
    expect(compareVersions('1.0.0', '0.9.9')).toBe(1);
    expect(compareVersions('0.1.22', '0.1.22')).toBe(0);
  });
  it('handles differing lengths', () => {
    expect(compareVersions('0.1', '0.1.0')).toBe(0);
    expect(compareVersions('0.1.1', '0.1')).toBe(1);
  });
  it('sorts a pre-release below its release', () => {
    expect(compareVersions('1.0.0', '1.0.0-rc1')).toBe(1);
    expect(compareVersions('1.0.0-rc2', '1.0.0-rc1')).toBe(1);
  });
});

const rel = (tag: string, extra: Partial<GithubRelease> = {}): GithubRelease => ({
  tag_name: tag,
  name: `Warden ${tag}`,
  body: `notes for ${tag}`,
  html_url: `https://github.com/x/y/releases/tag/${tag}`,
  published_at: '2026-10-06T00:00:00Z',
  prerelease: true,
  draft: false,
  ...extra
});

describe('selectLatestRelease', () => {
  it('returns the highest version regardless of list order', () => {
    const r = selectLatestRelease([rel('v0.1.20'), rel('v0.1.22'), rel('v0.1.9')]);
    expect(r?.version).toBe('0.1.22');
    expect(r?.tag).toBe('v0.1.22');
    expect(r?.notes).toContain('notes for v0.1.22');
  });
  it('skips drafts', () => {
    const r = selectLatestRelease([rel('v0.2.0', { draft: true }), rel('v0.1.22')]);
    expect(r?.version).toBe('0.1.22');
  });
  it('includes pre-releases by default (the whole v0.* line is pre-release)', () => {
    const r = selectLatestRelease([rel('v0.1.22', { prerelease: true })]);
    expect(r?.version).toBe('0.1.22');
  });
  it('can exclude pre-releases when asked', () => {
    const r = selectLatestRelease([rel('v0.1.22', { prerelease: true })], { includePrerelease: false });
    expect(r).toBeNull();
  });
  it('returns null for an empty or missing list', () => {
    expect(selectLatestRelease([])).toBeNull();
    expect(selectLatestRelease(null)).toBeNull();
  });
});

describe('isNewer', () => {
  it('is true only when the latest release outranks current', () => {
    const latest = selectLatestRelease([rel('v0.1.22')]);
    expect(isNewer('0.1.21', latest)).toBe(true);
    expect(isNewer('0.1.22', latest)).toBe(false);
    expect(isNewer('0.2.0', latest)).toBe(false);
    expect(isNewer('0.1.0', null)).toBe(false);
  });
});

describe('checkForUpdate', () => {
  it('reports a newer version from a stubbed fetch', async () => {
    const fetchImpl = (async () =>
      new Response(JSON.stringify([rel('v0.1.22'), rel('v0.1.21')]), { status: 200 })) as unknown as typeof fetch;
    const r = await checkForUpdate('mmeltonpts/Warden', { current: '0.1.21', fetchImpl });
    expect(r.newer).toBe(true);
    expect(r.latest?.version).toBe('0.1.22');
    expect(r.error).toBeUndefined();
  });
  it('never throws on a network failure', async () => {
    const fetchImpl = (async () => {
      throw new Error('getaddrinfo ENOTFOUND');
    }) as unknown as typeof fetch;
    const r = await checkForUpdate('mmeltonpts/Warden', { current: '0.1.21', fetchImpl });
    expect(r.newer).toBe(false);
    expect(r.latest).toBeNull();
    expect(r.error).toMatch(/Could not reach GitHub/);
  });
  it('surfaces a non-2xx as an error, not a throw', async () => {
    const fetchImpl = (async () => new Response('rate limited', { status: 403 })) as unknown as typeof fetch;
    const r = await checkForUpdate('mmeltonpts/Warden', { current: '0.1.21', fetchImpl });
    expect(r.error).toMatch(/403/);
    expect(r.newer).toBe(false);
  });
  it('rejects a malformed repo without calling fetch', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('[]', { status: 200 });
    }) as unknown as typeof fetch;
    const r = await checkForUpdate('not-a-repo', { fetchImpl });
    expect(called).toBe(false);
    expect(r.error).toMatch(/Invalid repo/);
  });
});
