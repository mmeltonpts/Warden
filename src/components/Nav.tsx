'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import {
  ShieldAlert, Search, ListChecks, UserSearch, ScrollText, Settings, LogOut, Users, Inbox, GraduationCap, Siren, ShieldBan, Laptop, MailCheck, KeyRound, Forward, Bot, ArrowUpCircle, Gavel, LockKeyhole, Download, UserCog, CircleHelp, Activity, ListTodo, ShieldCheck, FileBadge, Terminal
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { NAV_ITEMS, type NavHref } from '@/lib/nav';

/** The icon for each nav page. The list itself is src/lib/nav.ts, which the help guide and its test read too. */
const ICONS: Record<NavHref, LucideIcon> = {
  '/queue': ListTodo,
  '/risk': ShieldAlert,
  '/reports': Inbox,
  '/alerts': Siren,
  '/edr': Laptop,
  '/grants': KeyRound,
  '/forwarding': Forward,
  '/exports': Download,
  '/admins': UserCog,
  '/admin-activity': Activity,
  '/rules': Gavel,
  '/verify': MailCheck,
  '/quarantine': ShieldBan,
  '/assistant': Bot,
  '/scope': Search,
  '/jobs': ListChecks,
  '/accounts': UserSearch,
  '/audit': ScrollText,
  '/knowbe4': GraduationCap,
  '/users': Users,
  '/updates': ArrowUpCircle,
  '/posture': ShieldCheck,
  '/gam-runs': Terminal,
  '/settings': Settings,
  '/trust': FileBadge,
  '/help': CircleHelp
};

const ITEMS = NAV_ITEMS.map((i) => ({ ...i, icon: ICONS[i.href] }));

const RANK: Record<string, number> = { ANALYST: 1, RESPONDER: 2, ADMIN: 3 };

export function Nav({
  role,
  displayName,
  counts,
  levels,
  unreadable = false,
  brandName = 'Warden',
  tagline = 'incident response',
  restricted = false
}: {
  role: string;
  displayName: string;
  /** Open-item counts per href, so a queue filling up is visible from any page. */
  counts?: Record<string, number>;
  /** Age of the oldest open item per href: amber past its SLA, red past twice it (src/lib/open-work.ts navLevels). */
  levels?: Record<string, 'amber' | 'red'>;
  /** A source of the needs-a-human queue could not be read (the /queue badge is red). */
  unreadable?: boolean;
  /** Product name and tagline, set in Settings → Branding so a district can rebrand the console. */
  brandName?: string;
  tagline?: string;
  /**
   * The account must replace an admin-issued password first. Every other page would bounce
   * back to /password, so only the footer (Change password / Sign out) is shown.
   */
  restricted?: boolean;
}) {
  // Without this every link rendered identically, so after a ten-minute interruption the
  // only way to tell Reports from Alerts — near-identical screens — was the h1.
  const pathname = usePathname();

  return (
    <nav className="flex w-52 shrink-0 flex-col border-r bg-bg-nav">
      <div className="border-b px-4 py-4">
        <div className="text-sm font-semibold tracking-wide">{brandName.toUpperCase()}</div>
        <div className="text-xs text-text-muted">{tagline}</div>
      </div>

      <div className="flex-1 space-y-0.5 p-2">
        {ITEMS.filter((i) => !restricted && RANK[role] >= RANK[i.min]).map(({ href, label, icon: Icon }) => {
          const active = pathname === href || pathname.startsWith(href + '/');
          const n = counts?.[href] ?? 0;
          // Amber: an item behind this page has waited past its SLA; red: past twice it (src/lib/open-work.ts).
          const lvl = levels?.[href];
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? 'page' : undefined}
              className={`flex items-center gap-2.5 rounded px-3 py-2 text-sm hover:bg-bg-elevated hover:text-text-primary ${
                active ? 'bg-bg-elevated font-medium text-text-primary' : 'text-text-muted'
              }`}
            >
              <Icon size={16} />
              <span className="flex-1">{label}</span>
              {(n > 0 || lvl) && (
                <span
                  className={`pill ${lvl === 'red' ? 'pill-critical' : lvl === 'amber' ? 'pill-high' : 'pill-muted'} text-xs`}
                  title={
                    lvl === 'red'
                      ? unreadable && href === '/queue'
                        ? 'Some open work could not be read — see the Needs a human page'
                        : 'Something here has waited more than twice its time limit (Settings → Open work)'
                      : lvl === 'amber'
                        ? 'Something here has waited longer than its time limit (Settings → Open work)'
                        : undefined
                  }
                >
                  {n > 0 ? n : '!'}
                </span>
              )}
            </Link>
          );
        })}
      </div>

      <div className="border-t p-3 text-xs">
        <div className="truncate font-medium">{displayName}</div>
        <div className="mb-2 text-text-muted">{role}</div>
        {/* Every role can change its own password; until this existed nobody could (S5). */}
        <Link
          href="/password"
          aria-current={pathname === '/password' ? 'page' : undefined}
          className={`mb-1.5 flex items-center gap-1.5 hover:text-text-primary ${
            pathname === '/password' ? 'font-medium text-text-primary' : 'text-text-muted'
          }`}
        >
          <LockKeyhole size={13} /> Change password
        </Link>
        <form action="/api/auth/logout" method="post">
          <button className="flex items-center gap-1.5 text-text-muted hover:text-text-primary">
            <LogOut size={13} /> Sign out
          </button>
        </form>
      </div>
    </nav>
  );
}
