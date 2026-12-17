/**
 * One-time server-side handoff for a secret that must be displayed exactly once.
 *
 * WHY THIS EXISTS
 *
 * The Users page generated a password, then redirected with it in the query string:
 *
 *     redirect('/users?' + new URLSearchParams({ created: email, pw: password, … }))
 *
 * while the screen it landed on said the password "is stored only as a bcrypt hash —
 * nobody, including an admin, can recover it later". That sentence was false the moment it
 * rendered. A URL reaches browser history, the `Referer` header of any outbound link on
 * that page, the nginx access log, and the Next.js server log — and it stays there for as
 * long as logs are retained. For a console that can trash mail across 7,697 mailboxes, the
 * bootstrap credential being greppable in `/var/log` is not a small thing.
 *
 * Now the URL carries an opaque token and the secret never leaves this process. The token
 * is useless after one read.
 *
 * DELIBERATE LIMITS
 *
 * In-memory, so a restart loses pending secrets. That is the correct trade: the failure
 * mode is "the admin resets the password again", which costs a click. Persisting it would
 * mean writing plaintext credentials to disk to avoid a minor inconvenience.
 *
 * Pinned to `globalThis` because module instances are not reliably shared between route
 * handlers and server actions in this runtime — the same reason the job worker is pinned.
 * A second module instance here would mean the page looks up a token the action stored in
 * a different Map and silently finds nothing.
 */

interface Entry {
  value: string;
  /** The Warden user the secret was issued to; nobody else can read it, or burn it. */
  owner: string;
  expiresAt: number;
  /** Set by the first read; the entry is gone READ_GRACE_MS later. */
  firstReadAt?: number;
}

const KEY = Symbol.for('warden.onetime');
type Store = Map<string, Entry>;

function store(): Store {
  const g = globalThis as unknown as Record<symbol, Store | undefined>;
  if (!g[KEY]) g[KEY] = new Map<string, Entry>();
  return g[KEY]!;
}

/** Five minutes is far longer than "read the screen" and far shorter than "walk away". */
const TTL_MS = 5 * 60_000;

/**
 * How long a read secret stays readable by its owner (0.1.39).
 *
 * A server action that redirects does not hand the browser a page to fetch: Next renders the
 * redirect target ITSELF, on the server, with the operator's cookies (`createRedirectRenderResult`
 * in `next/dist/server/app-render/action-handler.js`), and when that pre-render cannot be used the
 * browser loads the page again. A strictly single-read token was spent by the invisible render, and
 * the page the admin actually saw said the password "has already been shown" — every time. Live,
 * 2026-12-07: two resets of one account, two new passwords, neither displayed, the account's owner
 * signed out and emailed twice.
 *
 * The grace window covers that second render and nothing else. What single-use protected against is
 * a token leaked through a URL (history, Referer, an access log) — that is now covered by `owner`,
 * which refuses the token to anyone but the user it was issued to, without consuming it.
 */
export const READ_GRACE_MS = 15_000;

function sweepExpired(s: Store, now: number) {
  for (const [k, v] of s) {
    if (v.expiresAt <= now || (v.firstReadAt !== undefined && now - v.firstReadAt > READ_GRACE_MS)) s.delete(k);
  }
}

/**
 * Hold a secret for `owner` (the signed-in Warden user's id) and return the token that retrieves
 * it. The token is safe to put in a URL: it is short-lived, reveals nothing on its own, and is
 * useless to anyone but its owner.
 */
export function holdOnce(value: string, owner: string): string {
  if (!owner) throw new Error('holdOnce: a secret must be held for a signed-in user');
  const s = store();
  const now = Date.now();
  sweepExpired(s, now);
  // 32 hex chars from the platform CSPRNG. Not a counter, not a timestamp — a token that
  // can be guessed is the same bug wearing a different hat.
  const token = crypto.randomUUID().replace(/-/g, '');
  s.set(token, { value, owner, expiresAt: now + TTL_MS });
  return token;
}

/**
 * Retrieve a secret for `owner`. Returns null for an unknown or expired token, another user's
 * token (which is left untouched), or a token first read more than READ_GRACE_MS ago — a refresh
 * of the page after that must not show the password a second time.
 */
export function takeOnce(token: string | undefined | null, owner: string | undefined | null): string | null {
  if (!token || !owner) return null;
  const s = store();
  const now = Date.now();
  sweepExpired(s, now);
  const hit = s.get(token);
  if (!hit || hit.owner !== owner) return null;
  if (hit.firstReadAt === undefined) hit.firstReadAt = now;
  return hit.value;
}
