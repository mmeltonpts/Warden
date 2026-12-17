/**
 * The console's navigation, as data: the sidebar (src/components/Nav.tsx) renders it with icons, and
 * the help guide and help.test.ts read it, so a page added to the nav without a help entry fails a
 * test. `min` is the lowest role that sees the link; each page enforces its own role server-side.
 */
export const NAV_ITEMS = [
  { href: '/queue', label: 'Needs a human', min: 'ANALYST' },
  { href: '/risk', label: 'Risk', min: 'ANALYST' },
  { href: '/reports', label: 'Reports', min: 'ANALYST' },
  { href: '/alerts', label: 'Alerts', min: 'ANALYST' },
  { href: '/edr', label: 'Endpoints', min: 'RESPONDER' },
  { href: '/grants', label: 'OAuth grants', min: 'ANALYST' },
  { href: '/forwarding', label: 'Forwarding', min: 'ANALYST' },
  { href: '/exports', label: 'Data exports', min: 'ANALYST' },
  { href: '/admins', label: 'Admin rights', min: 'ANALYST' },
  { href: '/admin-activity', label: 'Admin activity', min: 'ANALYST' },
  { href: '/rules', label: 'Rules', min: 'ADMIN' },
  { href: '/verify', label: 'Verify', min: 'RESPONDER' },
  { href: '/quarantine', label: 'Quarantine', min: 'ADMIN' },
  { href: '/assistant', label: 'Assistant', min: 'ADMIN' },
  { href: '/scope', label: 'Scope', min: 'ANALYST' },
  { href: '/jobs', label: 'Jobs', min: 'ANALYST' },
  { href: '/accounts', label: 'Accounts', min: 'ANALYST' },
  { href: '/audit', label: 'Audit', min: 'ANALYST' },
  { href: '/knowbe4', label: 'KnowBe4', min: 'ANALYST' },
  { href: '/users', label: 'Users', min: 'ADMIN' },
  { href: '/updates', label: 'Updates', min: 'ADMIN' },
  { href: '/posture', label: 'Host posture', min: 'ADMIN' },
  { href: '/gam-runs', label: 'GAM runs', min: 'ADMIN' },
  { href: '/settings', label: 'Settings', min: 'ADMIN' },
  { href: '/trust', label: 'Trust certificate', min: 'ANALYST' },
  { href: '/help', label: 'Help', min: 'ANALYST' }
] as const;

export type NavHref = (typeof NAV_ITEMS)[number]['href'];
export type NavRole = 'ANALYST' | 'RESPONDER' | 'ADMIN';

export const NAV_RANK: Record<NavRole, number> = { ANALYST: 1, RESPONDER: 2, ADMIN: 3 };
