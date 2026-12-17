/**
 * The real reader for src/lib/tls-cert.ts: the nginx site Host posture reads (HOST_PATHS.nginxSite)
 * and the same bounded, regular-file-only reader (posture-host.ts readSmallText), as the warden user.
 * Server-only. Read-only: two small root-owned, non-secret files, nothing else.
 */
import { HOST_PATHS } from './runtime';
import { readSmallText } from './posture-host';
import { loadConsoleCertificateWithin, type ConsoleCert } from './tls-cert';

/** How long the sign-in page, /trust or the download waits for the files before saying "not available". */
export const CONSOLE_CERT_TIMEOUT_MS = 3_000;

/** This host's console certificate. Never throws, never hangs past CONSOLE_CERT_TIMEOUT_MS. */
export function consoleCertificate(): Promise<ConsoleCert> {
  return loadConsoleCertificateWithin(
    { nginxSite: HOST_PATHS.nginxSite, readText: (p, max) => readSmallText(p, max) },
    CONSOLE_CERT_TIMEOUT_MS
  );
}
