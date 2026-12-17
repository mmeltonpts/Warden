/**
 * The key watch's stored state, read the same way by everyone (0.1.36): the Settings page and the setup wizard
 * (refusing Warden's own keys as district keys), the OAuth grant watch (leaving district-key events to the key
 * watch), and the posture check, the flag scan and the admin activity watch (district keys, egress). The pure
 * readers are in src/lib/key-watch.ts; these add the database read and never throw — a row that cannot be read
 * is 'unreadable', which every caller treats as "not known", never as "none".
 */
import type { Prisma, PrismaClient } from '@prisma/client';
import {
  KEY_INVENTORY_ROW, OWN_KEYS_ROW, districtKeys, ownKeyIds, parseInventoryRow, parseOwnKeysRow, keyWatchEgress,
  type DistrictKey, type Egress, type KeyInventoryRow, type KeyWatchSettings, type OwnKeysRow
} from './key-watch';
import { knownNativeClientIds } from './oauth-clients';
import { errText } from './errors';

type Db = Pick<PrismaClient, 'wardenSetting'> | Pick<Prisma.TransactionClient, 'wardenSetting'>;
type KeysDb = PrismaClient | Prisma.TransactionClient;

/** The `own_gam_keys` row: null = never written, 'unreadable' = the row or the read failed. Never throws. */
export async function readOwnKeysRow(db: Db): Promise<OwnKeysRow | null | 'unreadable'> {
  try {
    const row = await db.wardenSetting.findUnique({ where: { key: OWN_KEYS_ROW } });
    return parseOwnKeysRow(row?.value);
  } catch (e) {
    console.error(`[warden] could not read the ${OWN_KEYS_ROW} row: ${errText(e)}`);
    return 'unreadable';
  }
}

/** The `gam_key_inventory` row: null = never written, 'unreadable' = the row or the read failed. Never throws. */
export async function readKeyInventoryRow(db: Db): Promise<KeyInventoryRow | null | 'unreadable'> {
  try {
    const row = await db.wardenSetting.findUnique({ where: { key: KEY_INVENTORY_ROW } });
    return parseInventoryRow(row?.value);
  } catch (e) {
    console.error(`[warden] could not read the ${KEY_INVENTORY_ROW} row: ${errText(e)}`);
    return 'unreadable';
  }
}

/** Warden's own key IDs as stored, or null when they are not known (never read, or unreadable). */
export async function storedOwnKeyIds(db: Db): Promise<string[] | null> {
  const row = await readOwnKeysRow(db);
  return row && row !== 'unreadable' ? ownKeyIds(row) : null;
}

/** The settings the district-key view needs. */
export interface KeyWatchSettingsView {
  districtIpPrefix?: string | null;
  keyWatch?: Partial<KeyWatchSettings> | null;
}

/**
 * Every district key now (Warden's own, from the stored row, then the listed ones), whether the key watch is on,
 * and the egress it checks against. `ownKnown` false = the own-key row is missing or unreadable: only the listed keys
 * are district keys then (a caller that partitions must leave Warden's own key to its usual path). A listed key
 * Google has since reported as an app on a device is left out (key-watch.ts districtKeys, with knownNativeClientIds);
 * only a service-account key's on-network uses are ever set aside (setsAsideKey), so the evidence being unreadable
 * keeps the listed keys — that only adds checks.
 */
export async function districtKeysNow(db: KeysDb, s: KeyWatchSettingsView): Promise<{
  enabled: boolean;
  keys: DistrictKey[];
  ownKnown: boolean;
  own: OwnKeysRow | null | 'unreadable';
  egress: Egress;
}> {
  const own = await readOwnKeysRow(db);
  const native = await knownNativeClientIds(db);
  const kw = s.keyWatch ?? {};
  return {
    enabled: kw.enabled !== false,
    keys: districtKeys(own, kw.districtClientIds ?? [], kw.alertOnUseClientIds ?? [], native),
    ownKnown: !!own && own !== 'unreadable' && !!own.serviceClientId,
    own,
    egress: keyWatchEgress(kw.egressPrefixes ?? [], s.districtIpPrefix ?? '')
  };
}
