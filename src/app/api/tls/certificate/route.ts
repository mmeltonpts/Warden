/**
 * The console's PUBLIC TLS certificate, as a download (0.1.33) — for admins to install as trusted so
 * the browser stops warning (directions on /trust and, short, on the sign-in page).
 *
 * Reachable WITHOUT a session (src/proxy.ts: exact path, GET only), because every TLS handshake already
 * sends this certificate and people meet the warning before they can sign in. What it serves is the
 * certificate blocks of the file nginx's `ssl_certificate` names, re-encoded from what node:crypto
 * parsed (src/lib/tls-cert.ts): a file with any private-key marker, no certificate, a block that is
 * not one or over 256 KB is refused. Never cached, no path in any answer, nothing logged from the file.
 */
import { consoleCertificate } from '@/lib/tls-cert-host';
import { certificateResponse } from '@/lib/tls-cert';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(): Promise<Response> {
  const cert = await consoleCertificate();
  if (!cert.ok && cert.refused) console.warn(`[tls] certificate download refused: ${cert.why}`);
  return certificateResponse(cert);
}
