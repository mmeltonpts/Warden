import { redirect } from 'next/navigation';
import { currentUser } from '@/lib/auth';
import { HELP, HELP_SECTIONS, RUNBOOK_SECTIONS, type HelpEntry } from '@/lib/help';
import { NAV_ITEMS } from '@/lib/nav';
import { settingsHelpEntries, settingsSectionBlurb } from '@/lib/help-settings';
import { HelpTip } from '@/components/HelpTip';
import { HelpGuide, type GuideEntry, type GuideSection } from './HelpGuide';

export const dynamic = 'force-dynamic';

/**
 * The help guide. Every "?" in the console links here (/help#<id>), and every entry comes from the
 * same registry the icons read (src/lib/help.ts) — the Settings section from the settings field
 * definitions themselves — so the guide and the icons cannot disagree. Any signed-in role may read
 * it; it holds no data, only explanations.
 */
export default async function HelpPage() {
  const user = await currentUser();
  if (!user) redirect('/login');

  const minRole = new Map<string, string>(NAV_ITEMS.map((n) => [`page.${n.href.slice(1)}`, n.min]));

  const toGuide = (id: string, e: HelpEntry): GuideEntry => ({
    id,
    title: e.title,
    body: e.body,
    href: e.href,
    runbook: e.runbook ? RUNBOOK_SECTIONS[e.runbook] : undefined,
    who: e.who,
    undo: e.undo,
    changesGoogle: e.section === 'actions' ? !!e.changesGoogle : undefined,
    minRole: minRole.get(id)
  });

  const sections: GuideSection[] = HELP_SECTIONS.map((sec) => {
    if (sec.id === 'settings') {
      const groups = new Map<string, GuideEntry[]>();
      for (const s of settingsHelpEntries()) {
        const list = groups.get(s.group) ?? [];
        list.push({ id: s.id, title: s.title, body: s.body, href: s.href, hrefLabel: `Settings → ${s.group}` });
        groups.set(s.group, list);
      }
      return {
        ...sec,
        groups: [...groups.entries()].map(([title, entries]) => ({ title, blurb: settingsSectionBlurb(title), entries }))
      };
    }
    const groups = new Map<string, GuideEntry[]>();
    for (const [id, e] of Object.entries(HELP) as Array<[string, HelpEntry]>) {
      if (e.section !== sec.id) continue;
      const g = e.group ?? sec.title;
      const list = groups.get(g) ?? [];
      list.push(toGuide(id, e));
      groups.set(g, list);
    }
    return { ...sec, groups: [...groups.entries()].map(([title, entries]) => ({ title, entries })) };
  });

  return (
    <div className="max-w-6xl space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">
          Help guide <HelpTip id="page.help" />
        </h1>
        <p className="text-sm text-text-muted">
          What every page, finding, button and setting in this console means. The same text opens from the
          small &ldquo;?&rdquo; beside each of them. Step-by-step incident procedures are in the runbook
          (<span className="mono">docs/RUNBOOK.md</span> in the Warden install directory).
        </p>
      </header>
      <HelpGuide sections={sections} />
    </div>
  );
}
