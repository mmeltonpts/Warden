import { NextRequest, NextResponse } from 'next/server';

/**
 * Fail-closed backstop.
 *
 * Authorization is enforced server-side inside every page and action (currentUser /
 * requireRole), which is the real gate. But that is opt-in per route: a new page that forgets
 * the check would be reachable by anyone on the network. This proxy makes the default
 * "deny": a request with no session cookie never reaches anything but the public paths.
 *
 * It only checks for the PRESENCE of the cookie — it does not validate the session (that needs
 * the database and happens in currentUser). An expired or forged cookie still gets past here
 * and is rejected by the page; what this stops is the no-credentials-at-all case.
 *
 * Next's proxy (called middleware before Next 16, when it ran on the edge runtime; it now runs in the
 * Node.js process). Still no database and no app modules here: it runs ahead of every request,
 * session or not, and stays small enough to read at a glance.
 */
const SESSION_COOKIE = 'warden_session';

// Reachable without a session: the sign-in and first-run setup pages (and anything under them),
// and the auth endpoints (logout). Everything else requires a cookie.
const PUBLIC_PREFIXES = ['/login', '/setup'];

export function isPublicPath(pathname: string): boolean {
  if (PUBLIC_PREFIXES.some((p) => pathname === p || pathname.startsWith(p + '/'))) return true;
  if (pathname.startsWith('/api/auth/')) return true;
  return false;
}

/**
 * Reachable without a session for a GET only, by EXACT path (0.1.33): the console's public TLS
 * certificate (src/app/api/tls/certificate). Every TLS handshake already sends it, and admins meet the
 * browser's certificate warning before they can sign in — the sign-in page links here. No prefix, no
 * other method. Must equal TLS_CERT_DOWNLOAD_PATH in lib/tls-cert.ts (not imported, so this file stays free
 * of app modules).
 */
const PUBLIC_GET_PATHS: readonly string[] = ['/api/tls/certificate'];

export function isPublicGet(method: string, pathname: string): boolean {
  return method === 'GET' && PUBLIC_GET_PATHS.includes(pathname);
}

/**
 * The pathname, stamped on every request this proxy passes through, for currentUser():
 * server components cannot otherwise tell which page they render, and an account that must
 * change its password may reach only /password (security review S5). `set` OVERWRITES a
 * client-sent value, which is what makes it trustworthy — and why the matcher below no longer
 * skips dotted paths, where a client-supplied header would have reached the page untouched.
 * Must equal REQUEST_PATH_HEADER in lib/auth.ts (not imported, so this file stays free of app modules).
 */
export const PATH_HEADER = 'x-warden-path';

function pass(req: NextRequest): NextResponse {
  const h = new Headers(req.headers);
  h.set(PATH_HEADER, req.nextUrl.pathname);
  return NextResponse.next({ request: { headers: h } });
}

export function proxy(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (isPublicPath(pathname) || isPublicGet(req.method, pathname)) return pass(req);
  if (req.cookies.get(SESSION_COOKIE)?.value) return pass(req);

  // No session cookie. API routes get a JSON 401 (never an HTML redirect); pages go to /login.
  if (pathname.startsWith('/api/')) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  // Redirect to /login on the SAME host the browser actually used — your base URL — not the
  // loopback address this server binds to. The proxy must redirect to an absolute URL (a relative
  // Location throws here), and `req.nextUrl` carries the bind host (localhost:3006), which is a
  // dead end from any other machine. nginx forwards the real host as X-Forwarded-Host / Host
  // ($http_host, port preserved), so we build the absolute URL from that. This can't read the
  // consoleUrl setting (no database here), but the forwarded host is that same address.
  const fwdHost = req.headers.get('x-forwarded-host') ?? req.headers.get('host');
  const proto = req.headers.get('x-forwarded-proto') ?? req.nextUrl.protocol.replace(':', '');
  const loginUrl = fwdHost ? new URL('/login', `${proto}://${fwdHost}`) : new URL('/login', req.nextUrl.origin);
  return NextResponse.redirect(loginUrl);
}

export const config = {
  // Apply to everything except Next's own static assets. Dotted final segments used to be
  // skipped as "static files", but this app serves none (there is no public/ directory) and
  // a dynamic id can contain a dot (/alerts/<id>) — such a page then got neither the cookie
  // backstop nor a trustworthy PATH_HEADER.
  matcher: ['/((?!_next/static|_next/image|favicon.ico|robots.txt).*)']
};
