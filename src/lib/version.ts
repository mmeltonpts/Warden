/**
 * The running Warden version, read from package.json at build time.
 *
 * Server-only — do not import from a client component (it would pull package.json into the
 * browser bundle). The update checker (src/lib/updates.ts) compares this against the newest
 * GitHub release; the /updates page and the layout banner show it.
 */
import pkg from '../../package.json';

export const WARDEN_VERSION: string = (pkg as { version?: string }).version ?? '0.0.0';
