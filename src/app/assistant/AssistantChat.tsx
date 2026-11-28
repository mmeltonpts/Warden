'use client';

import { useState, useRef, useEffect } from 'react';
import { Bot, User, ArrowRight, Copy, Check } from 'lucide-react';
import { askAction, runReadonlyScan, saveRule, type AssistantResponse } from './actions';
import type { ProposedSweep, ProposedRule } from '@/lib/ai';

interface Turn {
  role: 'you' | 'claude';
  text: string;
  proposal?: ProposedSweep;
  rule?: ProposedRule;
  note?: string; // a status note shown in muted text (timeout, session expired, …)
}

const STATUS_NOTE: Record<string, string> = {
  disabled: 'Claude triage is turned off. Enable it in Settings → Claude.',
  unavailable: 'Claude is unavailable — the CLI session may have expired on the host.',
  timeout: 'Claude timed out. Try a shorter question.',
  bad_output: 'Claude replied, but not in the expected format — showing its raw answer.'
};

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn px-2 py-1 text-xs"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard blocked; ignore */
        }
      }}
    >
      {done ? <Check size={12} /> : <Copy size={12} />} {done ? 'Copied' : 'Copy query'}
    </button>
  );
}

function ScanButton({ query }: { query: string }) {
  const [state, setState] = useState<'idle' | 'running' | 'done' | 'error'>('idle');
  const [jobId, setJobId] = useState('');
  const [err, setErr] = useState('');
  if (state === 'done') {
    return (
      <a className="btn px-2 py-1 text-xs" href={`/jobs/${jobId}`}>
        Scan started → view job <ArrowRight size={12} />
      </a>
    );
  }
  return (
    <>
      <button
        type="button"
        className="btn btn-primary px-2 py-1 text-xs"
        disabled={state === 'running'}
        onClick={async () => {
          setState('running');
          const r = await runReadonlyScan(query).catch(() => ({ error: 'request failed' }));
          if ('jobId' in r && r.jobId) { setJobId(r.jobId); setState('done'); }
          else { setErr(('error' in r && r.error) || 'failed'); setState('error'); }
        }}
      >
        {state === 'running' ? 'Starting…' : 'Run read-only scan now'}
      </button>
      {state === 'error' && <span style={{ color: 'rgb(var(--danger))' }}>{err}</span>}
    </>
  );
}

function RuleProposal({ r }: { r: ProposedRule }) {
  const [state, setState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  const [err, setErr] = useState('');
  return (
    <div className="mt-2 rounded border p-3 text-xs" style={{ borderColor: 'rgb(var(--accent) / 0.6)' }}>
      <div className="mb-1 font-medium">Proposed gateway rule — {r.name}</div>
      {r.rationale && <p className="mb-2 text-text-muted">{r.rationale}</p>}
      <pre className="mb-2 max-h-72 overflow-auto whitespace-pre-wrap rounded border bg-bg-elevated p-2">{r.spec}</pre>
      {state === 'saved' ? (
        <a className="btn px-2 py-1 text-xs" href="/rules">Saved → open Rules <ArrowRight size={12} /></a>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-primary px-2 py-1 text-xs"
            disabled={state === 'saving'}
            onClick={async () => {
              setState('saving');
              const res = await saveRule(r.name, r.spec, r.rationale || '').catch(() => ({ error: 'request failed' }));
              if ('id' in res && res.id) setState('saved');
              else { setErr(('error' in res && res.error) || 'failed'); setState('error'); }
            }}
          >
            {state === 'saving' ? 'Saving…' : 'Save to Rules'}
          </button>
          <span className="text-text-muted">You apply it in Google Admin; Warden tracks the status.</span>
          {state === 'error' && <span style={{ color: 'rgb(var(--danger))' }}>{err}</span>}
        </div>
      )}
    </div>
  );
}

function Proposal({ p, level }: { p: ProposedSweep; level: string }) {
  return (
    <div className="mt-2 rounded border p-3 text-xs" style={{ borderColor: 'rgb(var(--accent) / 0.6)' }}>
      <div className="mb-1 font-medium">Proposed query</div>
      {p.rationale && <p className="mb-2 text-text-muted">{p.rationale}</p>}
      <pre className="mb-2 overflow-auto rounded border bg-bg-elevated p-2 mono">{p.query}</pre>
      <div className="flex flex-wrap items-center gap-2">
        {level === 'investigate' && <ScanButton query={p.query} />}
        <a className="btn px-2 py-1 text-xs" href={`/scope?query=${encodeURIComponent(p.query)}`}>
          Load into Sweep (dry-run first) <ArrowRight size={12} />
        </a>
        <CopyButton text={p.query} />
        <span className="text-text-muted">Read-only until you confirm. A sweep needs the dry-run and your typed confirmation.</span>
      </div>
    </div>
  );
}

export function AssistantChat({ aiEnabled, level = 'read' }: { aiEnabled: boolean; level?: string }) {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState('');
  const [context, setContext] = useState('');
  const [showContext, setShowContext] = useState(false);
  const [pending, setPending] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [turns, pending]);

  async function send() {
    const q = input.trim();
    if (!q || pending) return;
    setTurns((t) => [...t, { role: 'you', text: q }]);
    setInput('');
    setPending(true);
    let res: AssistantResponse;
    try {
      res = await askAction(q, context);
    } catch {
      res = { status: 'unavailable', error: 'The request failed.' };
    }
    const text = res.answer ?? res.raw ?? res.error ?? '(no answer)';
    const note = res.status !== 'ok' ? (STATUS_NOTE[res.status] ?? res.error) : undefined;
    setTurns((t) => [...t, { role: 'claude', text, proposal: res.proposal, rule: res.rule, note }]);
    setPending(false);
  }

  return (
    <div className="flex flex-col gap-3">
      {!aiEnabled && (
        <div className="card text-sm">
          Claude triage is off. Turn it on in{' '}
          <a href="/settings?tab=Claude" className="underline">Settings &rarr; Claude</a>{' '}
          (it runs the Claude Code CLI signed in as the <span className="mono">warden</span> user — no API key).
        </div>
      )}

      <div className="min-h-[18rem] space-y-3 rounded border bg-bg-surface p-4">
        {turns.length === 0 && (
          <div className="text-sm text-text-muted">
            Ask about an incident, a report, sign-in flags, or a campaign to clean up. Claude is
            advisory — it can draft a sweep, but you run it. Example:{' '}
            <em>&ldquo;146 staff got a &lsquo;Retirement Benefits Meeting&rsquo; email from throwaway
            domains — how do I clean it up safely?&rdquo;</em>
          </div>
        )}
        {turns.map((t, i) => (
          <div key={i} className="flex gap-2.5 text-sm">
            <div className="mt-0.5 shrink-0 text-text-muted">
              {t.role === 'you' ? <User size={16} /> : <Bot size={16} />}
            </div>
            <div className="min-w-0 flex-1">
              <div className="whitespace-pre-wrap break-words">{t.text}</div>
              {t.note && <div className="mt-1 text-xs text-text-muted">{t.note}</div>}
              {t.proposal && <Proposal p={t.proposal} level={level} />}
              {t.rule && <RuleProposal r={t.rule} />}
            </div>
          </div>
        ))}
        {pending && <div className="flex gap-2.5 text-sm text-text-muted"><Bot size={16} /> thinking…</div>}
        <div ref={endRef} />
      </div>

      <div className="space-y-2">
        <button
          type="button"
          className="text-xs text-text-muted underline"
          onClick={() => setShowContext((v) => !v)}
        >
          {showContext ? 'Hide context' : 'Add context (optional)'}
        </button>
        {showContext && (
          <textarea
            value={context}
            onChange={(e) => setContext(e.target.value)}
            rows={4}
            placeholder="Paste read-only context for Claude: a report body, a list of flagged mailboxes, sender addresses, your notes…"
            className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm"
          />
        )}
        <div className="flex items-end gap-2">
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                void send();
              }
            }}
            rows={2}
            disabled={!aiEnabled}
            placeholder={aiEnabled ? 'Ask Claude…  (Ctrl/⌘+Enter to send)' : 'Enable Claude in Settings first'}
            className="min-h-[2.5rem] flex-1 rounded border bg-bg-elevated px-3 py-2 text-sm"
          />
          <button className="btn btn-primary" disabled={!aiEnabled || pending || !input.trim()} onClick={() => void send()}>
            Send
          </button>
        </div>
      </div>
    </div>
  );
}
