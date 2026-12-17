/**
 * The deploy key is not root (R10, 0.1.31) — read as text, since the scripts only run as root on a
 * real host. What must hold:
 *   - the sudoers entry deploy/grant-deploy.sh writes names the deploy script and nothing else: no
 *     `install … /etc/systemd/system`, no setup-tls.sh, no daemon-reload;
 *   - the root-owned deploy script it writes never executes anything from the app or staging tree
 *     ($APP_DIR/deploy/render-nginx.sh above all), and carries the 0.1.31 marker the posture page reads;
 *   - BACK-COMPAT: deploy scripts installed before 0.1.31 run "$APP_DIR/deploy/render-nginx.sh" as root
 *     until root re-runs grant-deploy.sh, so that file, conf.sh and the template must still exist and
 *     still render the same site — and the plain deploy/nginx-warden.conf an even older script copies
 *     over nginx must still not exist.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { DEPLOY_FORMAT_MARKER } from './posture';

const DEPLOY = path.resolve(__dirname, '..', '..', 'deploy');
const read = (f: string) => readFileSync(path.join(DEPLOY, f), 'utf8');
const grant = read('grant-deploy.sh');

/** The body of the first quoted or unquoted heredoc started by a line matching `opener`. */
function heredoc(src: string, opener: RegExp): string {
  const lines = src.split('\n');
  const start = lines.findIndex((l) => opener.test(l));
  expect(start, String(opener)).toBeGreaterThanOrEqual(0);
  const tag = /<<-?'?([A-Z_]+)'?\s*$/.exec(lines[start])?.[1];
  expect(tag, String(opener)).toBeTruthy();
  const end = lines.findIndex((l, i) => i > start && l === tag);
  expect(end, `${tag} terminator`).toBeGreaterThan(start);
  return lines.slice(start + 1, end).join('\n');
}

/** Lines that are code, not comments. */
const code = (s: string) => s.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));

describe('grant-deploy.sh: the sudoers entry', () => {
  const sudoers = heredoc(grant, /^cat >"\$WORK\/sudoers" <<EOF$/);

  it('no longer lets the agent install unit files, run setup-tls.sh or daemon-reload as root', () => {
    expect(sudoers).not.toContain('/etc/systemd/system');
    expect(sudoers).not.toContain('setup-tls.sh');
    expect(sudoers).not.toContain('daemon-reload');
    expect(sudoers).not.toMatch(/\binstall\b/);
    expect(sudoers).not.toContain('/bin/bash');
  });

  it('grants exactly one command: the root-owned deploy script', () => {
    const grants = code(sudoers);
    expect(grants).toEqual(['${AGENT_USER} ALL=(root) NOPASSWD: ${DEPLOY_SCRIPT}']);
    expect(grant).toMatch(/^DEPLOY_SCRIPT="\/usr\/local\/sbin\/warden-deploy"$/m);
    // No other sudoers line anywhere in the script (a second heredoc, an echo >>).
    expect(code(grant).filter((l) => /NOPASSWD/.test(l))).toEqual(grants);
  });

  it('validates before installing, and never leaves the old entry half-replaced', () => {
    const v = grant.indexOf('visudo -cf "$WORK/sudoers"');
    const inst = grant.indexOf('install -o root -g root -m 0440 "$WORK/sudoers" /etc/sudoers.d/warden-agent-deploy');
    expect(v).toBeGreaterThan(0);
    expect(inst).toBeGreaterThan(v);
    expect(grant).not.toMatch(/cat\s*>\s*\/etc\/sudoers\.d/);
  });
});

describe('grant-deploy.sh: the root-owned deploy script it writes', () => {
  const head = heredoc(grant, /<<'DEPLOY_HEAD'$/);
  const main = heredoc(grant, /<<'DEPLOY_MAIN'$/);
  const script = `${head}\n${main}`;

  it('no longer executes $APP_DIR/deploy/render-nginx.sh (or anything from the app or staging tree) as root', () => {
    expect(script).not.toContain('$APP_DIR/deploy/render-nginx.sh');
    expect(script).not.toMatch(/\$APP_DIR\/deploy\//);
    expect(script).not.toMatch(/\$STAGE_DIR\/deploy\//);
    expect(script).not.toMatch(/\/opt\/warden\/deploy\//);
    // Every bash/sh/source it runs as root is its own embedded copy.
    const runs = code(main).filter((l) => /(^|[;&|]\s*)(bash|sh|source|\.)\s+["$/]/.test(l.trim()) && !/sudo -u "\$APP_USER"/.test(l));
    expect(runs.length).toBeGreaterThan(0);
    for (const l of runs) expect(l, l).toMatch(/\$EMBED_DIR\//);
    expect(main).toContain('bash "$EMBED_DIR/render-nginx.sh"');
  });

  it('installs only its own copies of the unit files, and unpacks the tree as the warden user', () => {
    expect(main).toMatch(/embedded_file "\$unit" >"\$EMBED_DIR\/\$unit"/);
    expect(main).toMatch(/install -o root -g root -m 0644 "\$EMBED_DIR\/\$unit" "\$UNIT_DIR\/\$unit"/);
    expect(main).not.toMatch(/install[^\n]*\$(APP_DIR|STAGE_DIR)[^\n]*\/etc\/systemd/);
    expect(main).toMatch(/\| sudo -u "\$APP_USER" tar -C "\$APP_DIR" --no-same-owner -xf -/);
    expect(main).not.toMatch(/^\s*chown -R/m);
    // The installer's .env is never taken from the staged tree.
    expect(main).toMatch(/--exclude \.env /);
  });

  it('root never reads or checks the staging directory: the agent\'s own account does (review: a symlink swapped in after a check)', () => {
    expect(head).toMatch(/^AGENT_USER="warden-agent"$/m);
    const touches = code(main).filter((l) => l.includes('$STAGE_DIR'));
    expect(touches.length).toBeGreaterThanOrEqual(2);
    for (const l of touches) {
      // Either the agent runs it, or it is only text in a message.
      expect(/sudo -u "\$AGENT_USER" /.test(l) || /^\s*echo "[^"]*\$STAGE_DIR[^"]*";?/.test(l.replace(/^.*\|\|\s*\{\s*/, '')), l).toBe(true);
    }
    expect(main).toMatch(/sudo -u "\$AGENT_USER" test -f "\$STAGE_DIR\/package\.json"/);
    expect(main).toMatch(/sudo -u "\$AGENT_USER" tar -C "\$STAGE_DIR" [^\n]*-cf - \. \\\n\s*\| sudo -u "\$APP_USER" tar -C "\$APP_DIR" --no-same-owner -xf -/);
    expect(main).not.toMatch(/^\s*tar -C "\$STAGE_DIR"/m);
    expect(main).not.toMatch(/\[\[ -[a-z] "\$STAGE_DIR/);
    // grant-deploy.sh itself creates the directory as the agent, never chowns a path the agent controls.
    const top = code(grant.slice(0, grant.indexOf("<<'DEPLOY_HEAD'")));
    for (const l of top.filter((x) => x.includes('$STAGE_DIR') || x.includes('${STAGE_DIR}'))) {
      expect(/sudo -u "\$AGENT_USER" /.test(l) || /^\s*(STAGE_DIR=|log |warn |"\$APP_DIR"\|)/.test(l), l).toBe(true);
    }
    expect(grant).toMatch(/sudo -u "\$AGENT_USER" mkdir -p "\$STAGE_DIR"/);
    expect(grant).not.toMatch(/install -d [^\n]*"\$STAGE_DIR"/);
  });

  it('saves an installed unit before replacing it', () => {
    const save = main.indexOf('cp -a "$UNIT_DIR/$unit" "$BACKUP"');
    const inst = main.indexOf('install -o root -g root -m 0644 "$EMBED_DIR/$unit" "$UNIT_DIR/$unit"');
    expect(save).toBeGreaterThan(0);
    expect(inst).toBeGreaterThan(save);
    expect(head).toMatch(/^UNIT_BACKUP_DIR="\/var\/backups\/warden-units"$/m);
    expect(main).toMatch(/install -d -o root -g root -m 0700 "\$UNIT_BACKUP_DIR"/);
  });

  it('carries the marker the Host posture page reads, and takes no arguments', () => {
    expect(head).toContain(DEPLOY_FORMAT_MARKER);
    expect(main).toMatch(/\[\[ \$# -eq 0 \]\] \|\| \{ echo "warden-deploy takes no arguments"/);
  });

  it('embeds the renderer, conf.sh, the template and the three unit files, checked byte for byte', () => {
    expect(grant).toMatch(/^EMBED=\(render-nginx\.sh conf\.sh nginx-warden\.conf\.template warden-web\.service warden-loginscan\.service warden-loginscan\.timer\)$/m);
    for (const f of ['render-nginx.sh', 'conf.sh', 'nginx-warden.conf.template', 'warden-web.service', 'warden-loginscan.service', 'warden-loginscan.timer']) {
      expect(existsSync(path.join(DEPLOY, f)), f).toBe(true);
      // Embeddable: LF endings, a final newline, and never the delimiter line.
      const t = read(f);
      expect(t.includes('\r'), `${f} has CRLF`).toBe(false);
      expect(t.endsWith('\n'), `${f} final newline`).toBe(true);
      expect(t.split('\n')).not.toContain('__WARDEN_EMBEDDED_FILE_END__');
    }
    expect(grant).toMatch(/cmp -s - "\$HERE\/\$f"/);
    expect(grant).toMatch(/bash -n "\$WORK\/warden-deploy"/);
  });
});

describe('grant-deploy.sh: what root is shown before it trusts the files (review)', () => {
  it('prints the sha256 of itself and of every embedded file, and how each unit differs from the installed one', () => {
    expect(grant).toMatch(/for f in grant-deploy\.sh "\$\{EMBED\[@\]\}"; do\n\s*printf '    %s  %s\\n' "\$\(sha256sum "\$HERE\/\$f" \| awk '\{print \$1\}'\)" "\$f"/);
    expect(grant).toMatch(/diff -u "\$UNIT_DIR\/\$u" "\$HERE\/\$u"/);
    expect(grant).toMatch(/^UNITS=\(warden-web\.service warden-loginscan\.service warden-loginscan\.timer\)$/m);
  });

  it('--check prints and exits before anything is created or installed', () => {
    const exitAt = grant.indexOf('if [[ "$MODE" == check ]]; then');
    expect(exitAt).toBeGreaterThan(0);
    const before = code(grant.slice(0, exitAt)).filter((l) => l.trim() !== 'MODE="install"').join('\n');
    expect(before).not.toMatch(/\b(install|mkdir|cp|chown|chmod|visudo|systemctl)\b/);
    expect(grant.slice(exitAt, exitAt + 400)).toMatch(/exit 0/);
    expect(grant).toMatch(/--check\) MODE="check"/);
  });

  it('never tells root to trust /opt/warden: the header says to use a copy obtained independently', () => {
    expect(grant).toMatch(/never from \/opt\/warden or the agent's staging directory, and never\n# from a copy of them/);
  });
});

describe('setup-tls.sh: refuses on a host the installer did not set up (review)', () => {
  it('stops before load_conf, save_conf or the renderer when /etc/warden/install.conf is missing', () => {
    const tls = read('setup-tls.sh');
    const guard = tls.indexOf('[[ -f "$WARDEN_CONF" ]] || die');
    expect(guard).toBeGreaterThan(0);
    for (const later of ['\nload_conf', '\nsave_conf', 'bash "$HERE/render-nginx.sh"']) {
      expect(tls.indexOf(later), later).toBeGreaterThan(guard);
    }
    // install.sh writes install.conf before it calls setup-tls.sh, so a fresh install still works.
    const inst = read('install.sh');
    expect(inst.indexOf('\nsave_conf')).toBeGreaterThan(0);
    expect(inst.indexOf('setup-tls.sh" selfsigned')).toBeGreaterThan(inst.indexOf('\nsave_conf'));
  });
});

describe('back-compat: what a pre-0.1.31 deploy script expects from the tree', () => {
  it('deploy/render-nginx.sh still exists and still renders from conf.sh and the template', () => {
    expect(existsSync(path.join(DEPLOY, 'render-nginx.sh'))).toBe(true);
    const r = read('render-nginx.sh');
    expect(r.startsWith('#!/usr/bin/env bash\n')).toBe(true);
    for (const line of [
      'HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      '. "$HERE/conf.sh"',
      'load_conf',
      'TEMPLATE="$HERE/nginx-warden.conf.template"',
      'SITE=/etc/nginx/sites-available/warden',
      'if nginx -t >/dev/null 2>&1; then'
    ]) expect(r.split('\n'), line).toContain(line);
    expect(existsSync(path.join(DEPLOY, 'conf.sh'))).toBe(true);
    expect(existsSync(path.join(DEPLOY, 'nginx-warden.conf.template'))).toBe(true);
    expect(r).toMatch(/used ONLY for deploy scripts|ONLY for deploy scripts/i);
  });

  it('ships no plain deploy/nginx-warden.conf (an older deploy script copies it over nginx)', () => {
    expect(existsSync(path.join(DEPLOY, 'nginx-warden.conf'))).toBe(false);
  });

  it('install.sh installs unit files from the tree root runs it from, not the warden-writable copy', () => {
    const inst = read('install.sh');
    expect(inst).toMatch(/install -m 0644 "\$SRC\/deploy\/warden-web\.service"/);
    expect(inst).not.toMatch(/install -m 0644 "\$APP_DIR\/deploy\//);
  });

  it('every deploy script has LF endings (a CRLF shebang or set line breaks strict mode)', () => {
    for (const f of ['grant-deploy.sh', 'render-nginx.sh', 'setup-tls.sh', 'install.sh', 'conf.sh', 'agent-access.sh']) {
      expect(read(f).includes('\r'), f).toBe(false);
    }
  });
});
