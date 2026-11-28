/**
 * Optional Claude triage.
 *
 * Warden runs the Claude Code CLI as a subprocess under the `warden` system user,
 * using that user's own Claude Code session. There is no API key.
 *
 * Consequences of that choice, handled here rather than discovered at 22:00:
 *
 *   - The session expires. When it does, every call in this file fails and the
 *     console falls back to manual triage. Nothing else in Warden is affected:
 *     scope, sweep, verify and account-check never touch this module.
 *   - Re-authenticating needs an interactive browser flow on a headless box:
 *       ssh -L 8765:localhost:8765 warden-host
 *       sudo -u warden -H claude   # then follow the URL
 *   - Calls are serialised. Concurrency against one interactive session is a good
 *     way to get rate-limited mid-incident.
 *
 * Everything here is advisory. A model verdict never gates a sweep — a human does.
 */
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { errText } from './errors';
import { executableReason, AI_ALLOWED_DIRS, type ExecutablePolicy } from './exec-path';

export type AiStatus = 'ok' | 'disabled' | 'unavailable' | 'timeout' | 'bad_output';

export interface AiResult<T> {
  status: AiStatus;
  data?: T;
  raw?: string;
  error?: string;
}

export interface AiSettings {
  enabled: boolean;
  /** Which agent CLI to run: 'claude' (default) or 'codex'. Drives the effective command. */
  engine?: string;
  command: string[]; // custom override; only argv[0] (the program) is used, e.g. ["/usr/local/bin/claude"]
  timeoutSeconds: number;
}

/**
 * The arguments Warden runs each engine with. FIXED — not a default an admin can edit.
 *
 * The binary allow-list below used to be described as closing the path from a stolen ADMIN
 * session to host code execution. It did not, while the flags were free: `claude -p {prompt}
 * --dangerously-skip-permissions` passes a basename check, and after that every phishing body
 * handed to triage is attacker-authored instruction text for an agent with a shell, running as
 * the warden user. So the flags are pinned here, and they pin the CLI down as well:
 *
 *   claude  `--tools ""` disables every built-in tool (the model can only answer);
 *           `--setting-sources user` ignores project/local settings that could re-enable them;
 *           `--strict-mcp-config` loads no MCP servers. Verified against Claude Code 2.1.283 on
 *           the live box, 2026-10-14.
 *   codex   `--sandbox read-only` (no writes, no network); `--skip-git-repo-check` because the
 *           working directory below is deliberately not a repository.
 *
 * The working directory and environment are pinned in `invoke` for the same reason.
 *
 * The PROMPT is not an argument. It used to be substituted into argv as `{prompt}` — a report
 * body of up to 6,000 characters, or the assistant's snapshot of district data — and argv is
 * world-readable on Linux (`ps`, /proc/<pid>/cmdline) for as long as the CLI runs. `invoke`
 * writes it to the child's stdin instead: `claude -p` with no positional prompt reads stdin,
 * and `codex exec -` reads its prompt from stdin.
 */
export const AI_FIXED_ARGS: Record<string, string[]> = {
  claude: ['-p', '--output-format', 'json', '--tools', '', '--setting-sources', 'user', '--strict-mcp-config'],
  codex: ['exec', '--sandbox', 'read-only', '--skip-git-repo-check', '-']
};

/** The default program per engine; a custom `ai.command` may replace only the program. */
export const AI_DEFAULT_COMMANDS: Record<string, string[]> = {
  claude: ['claude', ...AI_FIXED_ARGS.claude],
  codex: ['codex', ...AI_FIXED_ARGS.codex]
};

/**
 * The command Warden actually runs. Driven by the chosen engine, so an admin only has to pick
 * claude vs codex. A custom `command` contributes ONLY its program (argv[0]) — for an install
 * outside PATH — and only when that program's basename matches the engine, so switching the
 * engine can never leave a stale `claude …` pointed at codex. Its remaining arguments are
 * ignored: the flags are part of the privilege boundary, not a tuning knob.
 */
export function resolveAiCommand(s: AiSettings): string[] {
  const engine = s.engine === 'codex' ? 'codex' : 'claude';
  const cmd = s.command ?? [];
  const bin = String(cmd[0] ?? '').trim();
  const base = bin.replace(/\\/g, '/').split('/').pop();
  if (bin && base === engine) return [bin, ...AI_FIXED_ARGS[engine]];
  return AI_DEFAULT_COMMANDS[engine];
}

/**
 * The programs the AI command may launch. The command is spawned directly (no shell), so the
 * PROGRAM is restricted to a supported agent CLI — Anthropic's Claude Code (`claude`) or OpenAI's
 * Codex (`codex`). Anything else (/bin/sh, curl, …) would be host code execution as the warden
 * user, which holds the GAM key. This is one layer; AI_FIXED_ARGS and the spawn options in
 * `invoke` are the others.
 *
 * The NAME alone is not enough: a basename check accepted /tmp/claude, which is any program
 * at all that someone managed to save under that name. So the program must also be a bare
 * `claude`/`codex` resolved through the service's PATH (set by the unit file, not a setting),
 * or an absolute, canonical path inside an install directory — see exec-path.ts.
 */
export const AI_ALLOWED_BINARIES = ['claude', 'codex'] as const;
export const AI_EXECUTABLE: ExecutablePolicy = {
  name: 'AI command',
  basenames: AI_ALLOWED_BINARIES,
  allowedDirs: AI_ALLOWED_DIRS,
  allowBareName: true
};
export function aiCommandReason(command: string[] | undefined, platform?: NodeJS.Platform): string | null {
  const bin = String(command?.[0] ?? '').trim();
  if (!bin) return 'No AI command is set.';
  const base = bin.replace(/\\/g, '/').split('/').pop() ?? bin;
  if (!(AI_ALLOWED_BINARIES as readonly string[]).includes(base)) {
    return `AI command must run a supported agent CLI (${AI_ALLOWED_BINARIES.join(' or ')}), not "${base}". The flags are fixed; only the program's location can be set.`;
  }
  return executableReason(bin, { ...AI_EXECUTABLE, platform });
}

/** One at a time. See note above. */
let chain: Promise<unknown> = Promise.resolve();
function serialise<T>(fn: () => Promise<T>): Promise<T> {
  const next = chain.then(fn, fn);
  chain = next.catch(() => undefined);
  return next as Promise<T>;
}

/**
 * Where the CLI runs: an empty directory of its own, never the app tree. An agent CLI reads
 * instruction files and settings from its working directory, so running it in /opt/warden
 * loaded the repository CLAUDE.md as context and would have honoured a `.claude/settings.json`
 * there — a place an ADMIN-editable setting must never be able to reach. It sits under HOME
 * (/var/lib/warden on the box: the service's one writable path) and is created on first use.
 */
export function aiWorkingDir(): string {
  const dir = process.env.WARDEN_AI_CWD || path.join(process.env.HOME || os.homedir(), 'ai-cwd');
  try { mkdirSync(dir, { recursive: true }); } catch { /* spawn reports a missing cwd itself */ }
  return dir;
}

/**
 * What the CLI inherits: not the service environment. `EnvironmentFile=/opt/warden/.env` puts
 * DATABASE_URL, WARDEN_MASTER_KEY and SESSION_SECRET in this process. A child that cannot run
 * tools has no use for them, and a child that somehow could must not have them. Pass-through is
 * an allow-list: what the CLIs need to start and to authenticate, nothing of Warden's.
 */
export const AI_ENV_PASSTHROUGH = [
  'PATH', 'HOME', 'LANG', 'LC_ALL', 'TERM', 'TMPDIR', 'TZ', 'NODE_ENV',
  'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'CLAUDE_CONFIG_DIR', 'CODEX_HOME',
  'ANTHROPIC_API_KEY', 'OPENAI_API_KEY',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
  // A Windows dev box: the CLI cannot start without these.
  'SYSTEMROOT', 'SystemRoot', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'COMSPEC', 'PATHEXT'
] as const;
export function aiEnv(from: Record<string, string | undefined> = process.env): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const k of AI_ENV_PASSTHROUGH) if (from[k] !== undefined) out[k] = from[k];
  return out;
}

async function invoke(settings: AiSettings, prompt: string): Promise<AiResult<string>> {
  if (!settings.enabled) return { status: 'disabled' };

  // The engine (claude|codex) picks the command; a custom one is used only if its program matches.
  const command = resolveAiCommand(settings);
  // The program is allow-listed by name AND location (aiCommandReason). A disallowed one never spawns.
  const reason = aiCommandReason(command);
  if (reason) return { status: 'unavailable', error: reason };

  // The argv is fixed and carries no prompt: anyone on the host can read a process's argv.
  const [bin, ...args] = command;

  return new Promise((resolve) => {
    let child;
    try {
      // stdin is a pipe because the prompt is written to it (see AI_FIXED_ARGS); stdout and
      // stderr are both drained below, never left as unread pipes.
      child = spawn(bin, args, { stdio: ['pipe', 'pipe', 'pipe'], cwd: aiWorkingDir(), env: aiEnv() as NodeJS.ProcessEnv });
    } catch (e) {
      return resolve({ status: 'unavailable', error: `cannot spawn ${bin}: ${errText(e)}` });
    }

    let out = '';
    let err = '';
    let pipeErr = '';
    let done = false;

    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      child.kill('SIGKILL');
      resolve({ status: 'timeout' });
    }, settings.timeoutSeconds * 1000);

    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));

    // A CLI that exits before reading its whole prompt (an expired session, a rejected flag)
    // makes the stdin write fail with EPIPE. Unhandled, that 'error' event crashes the server;
    // handled, it still means the model never saw the full prompt (or we never saw the full
    // reply), so an exit 0 after it is reported as a failure — never as an answer.
    const pipes: Array<[string, NodeJS.EventEmitter]> = [['stdin', child.stdin], ['stdout', child.stdout], ['stderr', child.stderr]];
    for (const [name, s] of pipes) {
      s.on('error', (e: unknown) => {
        if (!pipeErr) pipeErr = `${name}: ${errText(e)}`;
      });
    }
    try {
      child.stdin.end(prompt, 'utf8');
    } catch (e) {
      if (!pipeErr) pipeErr = `stdin: ${errText(e)}`;
    }

    child.on('error', (e) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ status: 'unavailable', error: `cannot spawn ${bin}: ${errText(e)}` });
    });

    child.on('close', (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (code !== 0) {
        // Most often: the session expired. Surfaced to the UI as "AI unavailable".
        return resolve({ status: 'unavailable', error: err.slice(0, 500) || `exit ${code}` });
      }
      if (pipeErr) return resolve({ status: 'unavailable', error: `prompt/reply pipe failed (${pipeErr})` });
      resolve({ status: 'ok', raw: out });
    });
  });
}

function extractJson<T>(raw: string): T | undefined {
  // `claude -p --output-format json` wraps the reply; the model's own JSON may also
  // arrive fenced. Try the envelope first, then the first balanced object.
  try {
    const env = JSON.parse(raw);
    const inner = typeof env?.result === 'string' ? env.result : undefined;
    if (inner) {
      const m = inner.match(/\{[\s\S]*\}/);
      if (m) return JSON.parse(m[0]) as T;
    }
    if (env && typeof env === 'object' && !('result' in env)) return env as T;
  } catch {
    /* fall through */
  }
  const m = raw.match(/\{[\s\S]*\}/);
  if (m) {
    try {
      return JSON.parse(m[0]) as T;
    } catch {
      /* ignore */
    }
  }
  return undefined;
}

// ─── triage ──────────────────────────────────────────────────────────────────

export interface TriageVerdict {
  isPhish: boolean;
  confidence: 'low' | 'medium' | 'high';
  reasoning: string;
  payloadHosts: string[];
  lureStrings: string[];
  impersonates?: string;
  suggestedScopeQuery?: string;
}

const TRIAGE_PROMPT = (headers: string, body: string) => `
You are triaging one email for a K-12 school district's incident response console.

Reply with ONLY a JSON object, no prose, matching:
{"isPhish":bool,"confidence":"low"|"medium"|"high","reasoning":"one sentence",
 "payloadHosts":["host"],"lureStrings":["distinctive phrase"],
 "impersonates":"brand or person, omit if none",
 "suggestedScopeQuery":"a Gmail search that finds siblings of this message"}

Rules that matter here:
- SPF/DKIM/DMARC passing means NOTHING. Every confirmed attack against this district
  came from a genuinely compromised, fully authenticated partner-district account.
- Decode redirect wrappers (google.com/url?q=, click-trackers) and report the FINAL
  host in payloadHosts, not the wrapper.
- suggestedScopeQuery must NOT scope on sender alone — a sender-only sweep deletes a
  partner's legitimate mail. Prefer a distinctive lure phrase, optionally with subject.
- Gmail search cannot reliably match a bare domain inside a URL, so do not build
  suggestedScopeQuery out of a payload host.

HEADERS:
${headers}

BODY:
${body.slice(0, 6000)}
`.trim();

export function triageMessage(
  settings: AiSettings,
  headers: string,
  body: string
): Promise<AiResult<TriageVerdict>> {
  return serialise(async () => {
    const r = await invoke(settings, TRIAGE_PROMPT(headers, body));
    if (r.status !== 'ok') return { status: r.status, error: r.error, raw: r.raw };
    const data = extractJson<TriageVerdict>(r.raw ?? '');
    return data
      ? { status: 'ok' as const, data, raw: r.raw }
      : { status: 'bad_output' as const, raw: r.raw };
  });
}

// ─── advisory drafting ───────────────────────────────────────────────────────

export function draftAdvisory(
  settings: AiSettings,
  facts: string
): Promise<AiResult<string>> {
  const prompt = `
Draft a short peer advisory for a school-technology peer mailing list about
an active phishing campaign. Plain text, no preamble. Lead with what it looks like,
then indicators, then what a peer should run to check their own tenant.
State plainly that the sending accounts are legitimate compromised district mailboxes
and that SPF/DKIM/DMARC all pass, because that is the part peers get wrong.

FACTS:
${facts}
`.trim();

  return serialise(async () => {
    const r = await invoke(settings, prompt);
    if (r.status !== 'ok') return r;
    try {
      const env = JSON.parse(r.raw ?? '');
      if (typeof env?.result === 'string') return { status: 'ok', data: env.result };
    } catch {
      /* not an envelope */
    }
    return { status: 'ok', data: r.raw };
  });
}

// ─── interactive assistant ───────────────────────────────────────────────────

/**
 * A sweep Claude PROPOSES. It is never executed here. The /assistant page turns it into a
 * "Load into Sweep" button that drops the operator into the normal sweep flow — dry-run,
 * assertSweepSafe, typed confirm, trash-not-delete. Claude's only job is to pre-fill a SAFE
 * scope; the guard rails downstream are what make it safe, exactly as for a hand-typed sweep.
 */
export interface ProposedSweep {
  kind: 'sweep';
  query: string; // a Gmail search, subject/lure-anchored, never sender-only
  rationale: string;
}

/**
 * A gateway / mail-flow rule Claude proposes to STOP a campaign at the edge — the fix when
 * blocking senders one by one cannot keep up (a rotating-sender snowshoe like the pension-poach
 * case). Not applied by anyone here: it is saved to the Rules catalog for an admin to apply in
 * the Google Admin console. `spec` is the concrete steps/conditions to enter there.
 */
export interface ProposedRule {
  name: string;
  spec: string;
  rationale?: string;
}

export interface AssistantReply {
  answer: string; // the chat answer, plain prose
  proposal?: ProposedSweep; // present only when a cleanup is the obvious next step
  rule?: ProposedRule; // present only when a gateway rule is the right prevention
}

const ASSISTANT_PROMPT = (context: string, question: string) => `
You are Claude, assisting a K-12 school district's incident responder INSIDE the Warden
console. Answer the question concisely and practically. You cannot mutate anything — a human
acts on what you say — but when a "WARDEN STATE" snapshot appears below, it is REAL, read-only
data about this district and is authoritative for what Warden has recorded: answer from it, and
never claim you have no access when it is present. For live mailbox contents that are not in the
snapshot, say what a read-only scan would check (and, if the context says you may offer a scan,
propose a safe scope query for it).

If, and only if, the question is about cleaning up a mail campaign that is clearly unwanted,
you MAY propose ONE sweep. The sweep is not executed by you — it is handed to the operator as
a pre-filled action that still goes through Warden's dry-run and typed confirmation. So the
proposed query MUST be safe:
- NEVER scope on sender alone. A sender-only sweep deletes a partner's legitimate mail and
  Warden refuses it outright. Anchor on a distinctive SUBJECT or lure phrase.
- Exclude internal senders so responders' own warnings are never caught (e.g. add
  -from:<your staff domain> when you can infer it from the context).
- Gmail cannot reliably match a bare domain inside a URL, so do not build the query from a
  payload host.
Omit the proposal entirely for anything that is not a clear-cut mail cleanup.

You MAY also propose a GATEWAY RULE when prevention — not just cleanup — is what is needed: a
campaign that rotates its sender (many throwaway domains, one message each) cannot be stopped by
blocking senders, so the fix is a Google Admin content-compliance rule. The rule is not applied by
you; it is saved to the Rules catalog for an admin to enter in the Admin console. Offer one only
when it is clearly warranted. When you do:
- Match the campaign's THEME plus a distinctive HOOK (e.g. the topic words AND a booking-link or
  "schedule a call" pattern), NOT one exact subject phrase — attackers rotate the wording, so a
  single-phrase rule goes stale within days.
- Include an allow-list BYPASS for the legitimate senders that share that theme, so real mail is
  never quarantined.
- Format the "spec" as clear NUMBERED STEPS, each on its own line (use real line breaks "\n"),
  plain text — no Markdown symbols — so it is readable, not one long paragraph.

Reply with ONLY a JSON object, no prose outside it:
{"answer":"your answer in plain sentences",
 "proposal":{"kind":"sweep","query":"a safe Gmail search","rationale":"one sentence"},
 "rule":{"name":"short rule name","spec":"the concrete Google Admin content-compliance steps/conditions + action","rationale":"one sentence"}}
Omit "proposal" when there is no clean sweep to offer, and omit "rule" when no gateway rule is warranted.

${context ? `CONTEXT the operator attached (read-only):\n${context.slice(0, 8000)}\n\n` : ''}QUESTION:
${question.slice(0, 4000)}
`.trim();

/**
 * One turn of the interactive assistant. Serialised like every other call against the single
 * Claude session. Returns the prose answer and, when it fits, a sweep the UI can hand to the
 * gated flow. A reply that is not valid JSON is still shown to the operator as plain text
 * (bad_output carries the raw), because a useful answer should not be lost to a format slip.
 */
export function askAssistant(
  settings: AiSettings,
  question: string,
  context = ''
): Promise<AiResult<AssistantReply>> {
  return serialise(async () => {
    const r = await invoke(settings, ASSISTANT_PROMPT(context, question));
    if (r.status !== 'ok') return { status: r.status, error: r.error, raw: r.raw };
    const data = extractJson<AssistantReply>(r.raw ?? '');
    if (data && typeof data.answer === 'string') {
      // Drop a malformed proposal/rule rather than surface a half-built action.
      const p = data.proposal;
      const proposal =
        p && p.kind === 'sweep' && typeof p.query === 'string' && p.query.trim()
          ? { kind: 'sweep' as const, query: p.query.trim(), rationale: String(p.rationale ?? '') }
          : undefined;
      const rr = data.rule;
      const rule =
        rr && typeof rr.name === 'string' && rr.name.trim() && typeof rr.spec === 'string' && rr.spec.trim()
          ? { name: rr.name.trim(), spec: rr.spec.trim(), rationale: String(rr.rationale ?? '') }
          : undefined;
      return { status: 'ok' as const, data: { answer: data.answer, proposal, rule }, raw: r.raw };
    }
    // Fall back to the envelope's plain text so the operator still gets the answer.
    try {
      const env = JSON.parse(r.raw ?? '');
      if (typeof env?.result === 'string') return { status: 'ok', data: { answer: env.result }, raw: r.raw };
    } catch {
      /* not an envelope */
    }
    return { status: 'bad_output', raw: r.raw };
  });
}

/** Cheap liveness probe for the Settings page. */
export async function aiHealth(settings: AiSettings): Promise<AiResult<string>> {
  if (!settings.enabled) return { status: 'disabled' };
  const r = await serialise(() =>
    invoke({ ...settings, timeoutSeconds: 30 }, 'Reply with exactly: OK')
  );
  return r;
}

/**
 * Turn a stored report body into what Claude should read: the message as a person sees
 * it, followed by every link Warden extracted.
 *
 * WHY: the prompt keeps the first 6,000 characters of the body. Sent as raw HTML, a
 * phishing kit's inline CSS — `font-variant-numeric: normal; font-kerning: auto; …` on
 * every element — used up the whole budget before the call-to-action. On 2026-09-30
 * Claude correctly said it "was cut off before any link" and returned no payload host
 * for a message whose entire point was its Open button.
 *
 * Links go FIRST, because they are the evidence and they are short. They come from the
 * ingest's extractor, which has already unwrapped redirect wrappers, so they are better
 * than anything Claude could pull out of the HTML itself.
 */
export function triageBody(bodyText: string, payloadUrls: string[]): string {
  const text = bodyText
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    // Keep link targets visible inline, so "Open" becomes "Open [https://…]".
    .replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, '$2 [$1]')
    .replace(/<br\s*\/?>|<\/(p|div|tr|h\d|li|table)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&rsquo;|&lsquo;/g, "'")
    .replace(/&bull;/g, '•')
    .replace(/&[a-z]+;/gi, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n')
    .trim();

  const links = [...new Set(payloadUrls)].slice(0, 25);
  const head = links.length
    ? `LINKS EXTRACTED BY WARDEN (redirect wrappers already unwrapped):\n${links.map((l) => `- ${l}`).join('\n')}\n\nMESSAGE TEXT:\n`
    : 'MESSAGE TEXT:\n';
  return head + text;
}
