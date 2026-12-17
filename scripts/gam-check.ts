/**
 * Verify this host can actually drive GAM before an incident depends on it.
 *   sudo -u warden npx tsx scripts/gam-check.ts [--as <your name>]      (npm run gam-check)
 *
 * Both GAM runs go through the ledgered launcher (src/lib/gam-read.ts gamRaw → src/lib/gam-exec.ts), as role 'cli'
 * with the person from --as / SUDO_USER / USER, each with a timeout (0.1.37: `version` had none, and both runs used to
 * block the event loop with spawnSync). The run ledger is in the database, which this check already needs for the
 * GAM path: a run that cannot be recorded is not started, and the check FAILS saying so.
 */
import { PrismaClient } from '@prisma/client';
import { getSettings } from '../src/lib/settings';
import { assertGamPath } from '../src/lib/gam';
import { gamRaw, stderrTail, type GamRawResult } from '../src/lib/gam-read';
import { errText } from '../src/lib/errors';
import { currentDestructiveGate } from '../src/lib/app-env';
import { runByHand } from './cli-context';

const prisma = new PrismaClient();

/** `gam version` prints and exits at once. */
export const VERSION_TIMEOUT_MS = 30_000;
/** `gam info domain` is one admin API call. */
export const DOMAIN_TIMEOUT_MS = 60_000;
/** Neither prints more than a few KB. */
const MAX_BYTES = 1024 * 1024;

async function main() {
  const s = await getSettings(prisma);
  console.log(`gam path: ${s.gamPath}`);

  // gamPath is an ADMIN-editable setting: the same allow-list as the console applies here, so
  // a repointed path is reported as a failure instead of being executed.
  try {
    assertGamPath(s.gamPath);
  } catch (e) {
    console.error(`  FAIL — ${errText(e)}`);
    process.exitCode = 1;
    return;
  }

  let v: GamRawResult;
  try {
    v = await gamRaw(s.gamPath, ['version'], VERSION_TIMEOUT_MS, { maxBytes: MAX_BYTES, label: 'gam-check: version' });
  } catch (e) {
    // The path was refused, or the run could not be recorded in the GAM run ledger (so GAM was not started).
    console.error(`  FAIL — ${errText(e)}`);
    process.exitCode = 1;
    return;
  }
  if (v.spawnError) {
    console.error(`  FAIL — cannot execute: ${v.spawnError}`);
    process.exitCode = 1;
    return;
  }
  if (v.timedOut || v.code !== 0) {
    console.error(`  FAIL — gam version ${v.timedOut ? `timed out after ${VERSION_TIMEOUT_MS / 1000}s` : `exited ${v.code}`}${stderrTail(v.stderr) ? `: ${stderrTail(v.stderr)}` : ''}`);
    process.exitCode = 1;
    return;
  }
  console.log(`  ${v.out.split('\n')[0]}`);

  let d: GamRawResult;
  try {
    d = await gamRaw(s.gamPath, ['info', 'domain'], DOMAIN_TIMEOUT_MS, { maxBytes: MAX_BYTES, label: 'gam-check: info domain' });
  } catch (e) {
    console.log('  domain access: FAIL');
    console.error(`  ${errText(e)}`);
    process.exitCode = 1;
    return;
  }
  const ok = d.code === 0 && !d.timedOut && !d.spawnError && !d.tooLarge;
  console.log(`  domain access: ${ok ? 'OK' : 'FAIL'}`);
  if (!ok) {
    if (d.timedOut) console.error(`  gam info domain timed out after ${DOMAIN_TIMEOUT_MS / 1000}s`);
    else if (d.spawnError) console.error(`  gam info domain could not be started: ${d.spawnError}`);
    console.error((d.stderr || d.out || '').split('\n').slice(0, 5).join('\n'));
    process.exitCode = 1;
    return;
  }
  const gate = currentDestructiveGate();
  console.log(
    `  destructive ops: ${gate.allowed ? 'ENABLED' : gate.closedBy === 'app-env' ? `REFUSED — ${gate.reason}` : 'disabled (sweeps refused)'}`
  );
}

// CLI entry point only (npm run gam-check). Importing this module (the tests do) runs nothing.
if (process.argv[1]?.includes('gam-check')) {
  runByHand('gam-check', () => main())
    .catch((e) => {
      console.error(`  FAIL — ${errText(e)}`);
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}

export { main as runGamCheck };
