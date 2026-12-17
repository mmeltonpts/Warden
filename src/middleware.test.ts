import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { isPublicGet, isPublicPath, middleware, PATH_HEADER, config } from './middleware';
import { TLS_CERT_DOWNLOAD_PATH } from './lib/tls-cert';

// NextResponse.next({ request: { headers } }) hands overridden request headers to the server
// as `x-middleware-request-<name>` response headers.
const forwarded = (res: Response) => res.headers.get(`x-middleware-request-${PATH_HEADER}`);
const req = (path: string, h: Record<string, string> = {}) => new NextRequest(`http://localhost:3006${path}`, { headers: h });

describe('middleware: path header for the forced password change', () => {
  it('stamps the real pathname on a signed-in request, overwriting a client-sent value', () => {
    const res = middleware(req('/users', { cookie: 'warden_session=x', [PATH_HEADER]: '/password' }));
    expect(forwarded(res)).toBe('/users');
  });

  it('stamps public paths too, so the login page knows where it is', () => {
    expect(forwarded(middleware(req('/login', { [PATH_HEADER]: '/password' })))).toBe('/login');
  });

  it('still redirects a cookie-less page request and 401s a cookie-less API call', () => {
    expect(middleware(req('/password')).status).toBe(307);
    expect(middleware(req('/api/pulse')).status).toBe(401);
  });

  it('runs on dotted paths, where a skipped middleware would let a spoofed header through', () => {
    const re = new RegExp(`^${config.matcher[0]}$`);
    expect(re.test('/alerts/abc.def')).toBe(true);
    expect(re.test('/password')).toBe(true);
    expect(re.test('/_next/static/chunks/main.js')).toBe(false);
  });
});

describe('fail-closed middleware: public paths', () => {
  it('allows the sign-in, setup, and auth paths without a session', () => {
    expect(isPublicPath('/login')).toBe(true);
    expect(isPublicPath('/setup')).toBe(true);
    expect(isPublicPath('/setup/anything')).toBe(true);
    expect(isPublicPath('/api/auth/logout')).toBe(true);
  });

  it('requires a session for every console route, including pulse', () => {
    for (const p of ['/', '/risk', '/jobs/abc', '/accounts', '/audit', '/settings', '/api/pulse']) {
      expect(isPublicPath(p)).toBe(false);
    }
  });

  it('does not treat a lookalike as public', () => {
    expect(isPublicPath('/loginhack')).toBe(false);
    expect(isPublicPath('/api/authhack')).toBe(false);
  });
});

describe('fail-closed middleware: the public certificate download (0.1.33)', () => {
  it('lets a cookie-less GET of exactly the certificate path through, path header stamped', () => {
    const res = middleware(req('/api/tls/certificate', { [PATH_HEADER]: '/password' }));
    expect(res.status).toBe(200);
    expect(forwarded(res)).toBe('/api/tls/certificate');
    expect(isPublicGet('GET', '/api/tls/certificate')).toBe(true);
    expect(TLS_CERT_DOWNLOAD_PATH).toBe('/api/tls/certificate');
  });

  it('only GET, only the exact path: no other method, prefix, suffix or lookalike', () => {
    for (const m of ['POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'get']) expect(isPublicGet(m, '/api/tls/certificate'), m).toBe(false);
    for (const p of ['/api/tls', '/api/tls/', '/api/tls/certificate/', '/api/tls/certificate/x', '/api/tls/certificatex', '/api/tls/key', '/trust']) {
      expect(isPublicGet('GET', p), p).toBe(false);
      expect(isPublicPath(p), p).toBe(false);
    }
    const post = middleware(new NextRequest('http://localhost:3006/api/tls/certificate', { method: 'POST' }));
    expect(post.status).toBe(401);
    expect(middleware(req('/api/tls/certificate/x')).status).toBe(401);
    // The page about it needs a session like every other page.
    expect(middleware(req('/trust')).status).toBe(307);
  });
});
