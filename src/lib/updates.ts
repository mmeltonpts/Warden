/**
 * Opt-in update check.
 *
 * Warden is an intranet tool that makes no outbound calls except the ones an operator turns
 * on (RDAP, threat feeds, the integrations). This is one more of those, and it is OFF by
 * default: when enabled, a scheduled job asks the public GitHub Releases API whether a newer
 * Warden has shipped, caches the answer, and the console offers to show WHAT CHANGED before an
 * admin upgrades. It never upgrades anything — upgrading is a root action on the host (git +
 * warden-deploy, or a Docker pull), the same posture as mail deletion. See the /updates page.
 *
 * Everything that makes a decision here is a pure function (compareVersions, selectLatestRelease,
 * isNewer) and unit-tested. The one IO function, checkForUpdate, never throws: an air-gapped or
 * offline box returns an `error` string and the console keeps working.
 */
import { WARDEN_VERSION } from './version';

/** The slice of the GitHub release object we use. */
export interface GithubRelease {
  tag_name?: string;
  name?: string | null;
  body?: string | null;
  html_url?: string;
  draft?: boolean;
  prerelease?: boolean;
  published_at?: string | null;
}

export interface ReleaseInfo {
  version: string; // normalised, no leading "v"
  tag: string; // raw tag, e.g. "v0.1.22"
  name: string;
  notes: string; // the release body (a changelog, rendered on the /updates page)
  htmlUrl: string;
  publishedAt: string | null;
  prerelease: boolean;
}

export interface UpdateCheck {
  current: string;
  latest: ReleaseInfo | null;
  newer: boolean;
  checkedAt: string; // ISO
  error?: string;
}

/** Strip a leading v and surrounding whitespace: "v0.1.22" -> "0.1.22". */
export function normalizeVersion(v: string | null | undefined): string {
  return String(v ?? '').trim().replace(/^v/i, '');
}

/**
 * Compare two version strings numerically, part by part. Returns >0 if a is newer, <0 if
 * older, 0 if equal. A pre-release suffix (0.1.22-rc1) sorts BELOW the same release
 * (0.1.22), matching semver intuition; anything we cannot parse sorts as 0.
 */
export function compareVersions(a: string, b: string): number {
  const parse = (s: string) => {
    const [core, pre] = normalizeVersion(s).split('-', 2);
    const nums = core.split('.').map((n) => parseInt(n, 10)).map((n) => (Number.isFinite(n) ? n : 0));
    return { nums, pre: pre ?? '' };
  };
  const x = parse(a);
  const y = parse(b);
  const len = Math.max(x.nums.length, y.nums.length);
  for (let i = 0; i < len; i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  // Equal cores: no pre-release outranks a pre-release (1.0.0 > 1.0.0-rc1).
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre > y.pre ? 1 : -1;
}

/**
 * Pick the newest usable release from a GitHub releases list.
 *
 * Drafts are always skipped. Pre-releases are INCLUDED by default and deliberately: every
 * Warden release so far is a pre-release (the v0.* line), so excluding them would mean the
 * check never finds an update. A 1.0+ district that only wants stable releases can pass
 * includePrerelease:false.
 */
export function selectLatestRelease(
  releases: GithubRelease[] | null | undefined,
  opts: { includePrerelease?: boolean } = {}
): ReleaseInfo | null {
  const includePrerelease = opts.includePrerelease ?? true;
  const usable = (releases ?? [])
    .filter((r) => r && r.tag_name && !r.draft && (includePrerelease || !r.prerelease))
    .map((r) => ({
      version: normalizeVersion(r.tag_name),
      tag: String(r.tag_name),
      name: (r.name && r.name.trim()) || String(r.tag_name),
      notes: (r.body ?? '').trim(),
      htmlUrl: r.html_url ?? '',
      publishedAt: r.published_at ?? null,
      prerelease: Boolean(r.prerelease)
    }))
    .sort((a, b) => compareVersions(b.version, a.version));
  return usable[0] ?? null;
}

/** Is `latest` strictly newer than the running version? */
export function isNewer(current: string, latest: ReleaseInfo | null): boolean {
  return !!latest && compareVersions(latest.version, current) > 0;
}

/**
 * Ask GitHub whether a newer Warden exists. Never throws: a timeout, a non-2xx, or no network
 * all resolve to an UpdateCheck carrying an `error` string and `newer:false`.
 *
 * `repo` is "owner/name" (default mmeltonpts/Warden — a fork can point this at its upstream to
 * track Warden, or at itself). Unauthenticated; the releases endpoint allows it within the
 * public rate limit, which a once-a-day check never approaches.
 */
export async function checkForUpdate(
  repo: string,
  opts: {
    current?: string;
    timeoutMs?: number;
    includePrerelease?: boolean;
    fetchImpl?: typeof fetch;
  } = {}
): Promise<UpdateCheck> {
  const current = normalizeVersion(opts.current ?? WARDEN_VERSION);
  const checkedAt = new Date().toISOString();
  const doFetch = opts.fetchImpl ?? fetch;
  const cleanRepo = repo.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\/+$/, '');
  if (!/^[\w.-]+\/[\w.-]+$/.test(cleanRepo)) {
    return { current, latest: null, newer: false, checkedAt, error: `Invalid repo "${repo}"` };
  }
  const url = `https://api.github.com/repos/${cleanRepo}/releases?per_page=15`;
  try {
    const res = await doFetch(url, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Warden-update-check' },
      signal: AbortSignal.timeout(opts.timeoutMs ?? 8000)
    });
    if (!res.ok) {
      return { current, latest: null, newer: false, checkedAt, error: `GitHub returned ${res.status}` };
    }
    const arr = (await res.json()) as GithubRelease[];
    const latest = selectLatestRelease(arr, { includePrerelease: opts.includePrerelease });
    return { current, latest, newer: isNewer(current, latest), checkedAt };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return { current, latest: null, newer: false, checkedAt, error: `Could not reach GitHub: ${msg}` };
  }
}
