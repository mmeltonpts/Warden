/**
 * Next runs this once per server process. Starting the worker here (rather than in a
 * route handler) means it runs whether or not anyone has loaded a page — a queued
 * sweep must not wait for a browser. The scheduler watchdog starts here for the same reason.
 *
 * startWorker() and startWatchdog() are idempotent and pin to globalThis; see src/lib/worker.ts
 * and src/lib/watchdog.ts.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { startWorker } = await import('./lib/worker');
    startWorker();

    // The scheduler watchdog (0.1.30): notices when the scheduler — a separate process on a systemd
    // timer — stops, hangs, skips a job or keeps failing one, and emails once when that starts and once
    // when it clears (posting the critical ones to the webhook, if set, whether or not email is on).
    // Idempotent and pinned to globalThis like the worker; each pass is claimed, so several console
    // processes still act once. Every pass stamps the `_watchdog` row: the scheduler's outside ping
    // says "/fail" when it goes stale, so a console that is down is noticed outside the tenant too.
    // See src/lib/watchdog.ts. Not during `next build`: its first pass (a few seconds after start)
    // would query a database the build has no URL for.
    if (process.env.NEXT_PHASE !== 'phase-production-build') {
      const { startWatchdog } = await import('./lib/watchdog');
      startWatchdog();
    }

    // Pin the display zone once for this server process so every page renders timestamps in
    // the district's local time. Read from Settings; a change takes effect on the next
    // restart. Best-effort — a settings read failing must never stop the worker from starting.
    try {
      const { prisma } = await import('./lib/db');
      const { getSettings } = await import('./lib/settings');
      const { setDefaultTz } = await import('./lib/time');
      const s = await getSettings(prisma);
      setDefaultTz(s.timezone);
    } catch {
      /* fall back to host zone */
    }
  }
}
