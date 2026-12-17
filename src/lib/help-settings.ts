/**
 * The help guide's Settings entries, built from the settings field definitions themselves (label +
 * `help:` in src/lib/settings.ts) so the guide and the Settings form can never say different things.
 * Server-only: settings.ts pulls in crypto and GAM. The "?" beside each field on the Settings page
 * renders the same label and help (src/components/SettingsFields.tsx).
 */
import { FIELDS } from './settings';
import { SECTIONS, BLURB, sectionOf } from './settings-form';
import { settingHelpId } from './help';

export interface SettingHelp {
  id: string;
  key: string;
  title: string;
  body: string;
  /** The Settings tab the field is on. */
  group: string;
  href: string;
}

/** The Settings page URL for one tab. */
export function settingsTabHref(section: string): string {
  return `/settings?tab=${encodeURIComponent(section)}`;
}

/** Every settings field, in Settings-tab order, with its label and help text. */
export function settingsHelpEntries(): SettingHelp[] {
  const out: SettingHelp[] = [];
  for (const section of SECTIONS) {
    for (const f of FIELDS) {
      if (sectionOf(f) !== section) continue;
      const help = 'help' in f && typeof f.help === 'string' ? f.help : '';
      out.push({ id: settingHelpId(f.key), key: f.key, title: f.label, body: help, group: section, href: settingsTabHref(section) });
    }
  }
  return out;
}

/** One line per Settings tab, for the guide's group headings. */
export function settingsSectionBlurb(section: string): string {
  return BLURB[section] ?? '';
}
