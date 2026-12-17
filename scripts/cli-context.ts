/**
 * By-hand scripts and the GAM run ledger (0.1.37).
 *
 * Every GAM run is recorded in the run ledger with who started it (src/lib/gam-context.ts). The scheduler sets role
 * 'scheduler' per job key (scripts/tick.ts); a script a person runs from a shell sets role 'cli', the script's name as
 * the caller, and the operator from `--as <name>` (or `--as=<name>`), else SUDO_USER, else USER — cliGamContext. A
 * launch with no context is still recorded (as `unattributed`), never refused: attribution is evidence, not a gate.
 *
 * This module is not a script and runs nothing when imported.
 */
import { withGamContext, cliGamContext } from '../src/lib/gam-context';
import { prisma as ledgerDb } from '../src/lib/db';

/**
 * A script's own arguments with `--as <name>` / `--as=<name>` taken out, for the scripts whose argument parser
 * refuses anything it does not know (cliGamContext reads `--as` from process.argv itself). A trailing `--as` with no
 * name is dropped too: the operator then comes from SUDO_USER / USER.
 */
export function withoutAsFlag(argv: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--as') {
      i++;
      continue;
    }
    if (typeof a === 'string' && a.startsWith('--as=')) continue;
    out.push(a);
  }
  return out;
}

/**
 * Run a by-hand script's work with the 'cli' GAM context, then close the ledger's database connection (the ledger
 * writes through the shared client in src/lib/db.ts, not the script's own). Resolves or rejects as `fn` does.
 */
export async function runByHand<T>(script: string, fn: () => Promise<T>, argv: readonly string[] = process.argv): Promise<T> {
  try {
    return await withGamContext(cliGamContext(script, argv), fn);
  } finally {
    await ledgerDb.$disconnect().catch(() => undefined);
  }
}
