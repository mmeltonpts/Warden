#!/usr/bin/env bash
#
# Grant warden-agent the ability to deploy Warden without a human in the loop.
#
#   sudo bash /root/warden-<version>/deploy/grant-deploy.sh --check   prints, installs nothing
#   sudo bash /root/warden-<version>/deploy/grant-deploy.sh           installs
#
# Run it from a copy of the release that root obtained INDEPENDENTLY of the deploy agent: a checkout of
# the release from your own git remote, or the deploy/ directory copied from the workstation you build
# releases on with your own account — never from /opt/warden or the agent's staging directory, and never
# from a copy of them. Both are written by whoever holds the deploy key, and copying them as root does
# not change who wrote them. Seven files matter, not one: this script and the six it copies INTO the
# root-owned deploy script it installs (render-nginx.sh, conf.sh, nginx-warden.conf.template,
# warden-web.service, warden-loginscan.service, warden-loginscan.timer) — what you run here is what root
# runs and installs at every deploy until you run it again. A unit file with `User=root`, an
# `ExecStartPre=+…` line or an `Environment=WARDEN_…` gate in it is root, or a host gate, for whoever
# wrote it. So: run it with --check first; it prints the sha256 of all seven files and how each unit
# differs from the one installed. Compare the hashes with `sha256sum` of the same files on the copy you
# trust, read every unit diff, and only then run it without --check.
#
# Run it ONCE, and again after an upgrade whose release notes say the systemd units or the nginx
# template changed: since 0.1.31 a deploy can no longer change them.
#
# ── What this grants, stated plainly ───────────────────────────────────────
#
# It installs a root-owned deploy script at /usr/local/sbin/warden-deploy that warden-agent may
# run with sudo. That script runs `npm ci` and `next build` as the `warden` user.
#
# npm lifecycle scripts execute arbitrary code. So in practice this grants:
#       warden-agent  ->  code execution as `warden`
# and `warden` must be able to read /var/lib/warden/.gam/oauth2service.json, because that
# is the credential the application exists to use.
#
# Therefore: the earlier "denied: GAM credential" entry is no longer a real
# boundary. Anyone holding this key can reach domain-wide delegation by way of
# the app user. That is inherent to letting an agent deploy this app at all,
# not something a cleverer sudoers file fixes.
#
# It is a reasonable trade only when the workstation holding the agent's key
# already holds equivalent access (for example its own GAM credential with the
# same domain-wide delegation), so the marginal exposure is small. On a
# workstation that does NOT, this is a poor trade — deploy by hand instead.
#
# ── What it does NOT grant: root ────────────────────────────────────────────
#
# Before 0.1.31 it did, in three ways, although this header said it did not:
#   * the sudoers let the agent `install` unit files it had staged into /etc/systemd/system. A unit
#     with User=root runs whatever the agent wrote, as root, at the next restart — and a unit sets
#     its own environment, so it could also hand itself the host gates (WARDEN_ALLOW_DESTRUCTIVE,
#     the sweep limits, auto-contain) that exist because only root can set them;
#   * the sudoers let the agent run a staged deploy/setup-tls.sh as root;
#   * the deploy script ran $APP_DIR/deploy/render-nginx.sh — a file in the tree the agent had just
#     staged — as root.
# All three are gone. The deploy script now carries its own copies of the three unit files, the
# nginx template and the nginx renderer, written into it HERE, when root runs this script; it
# installs those copies, and it runs nothing from the staged tree or /opt/warden as root, and never
# even READS the staging directory as root (the agent's own account checks and archives it — it sits in
# the agent's home, and a symlink swapped in there would otherwise have root archive /etc or /root
# into /opt/warden; the warden user unpacks it; npm, prisma and next run as the warden user). So
# changing a unit file or the nginx template takes root: run this script again. Changing TLS takes
# root too: a person runs deploy/setup-tls.sh.
#
# The only root command left to the agent is the deploy script itself, which takes no arguments.
# (deploy/agent-access.sh separately lets it see and restart warden-web and read its journal.) It
# cannot open a root shell, manage users, rewrite its own sudoers entry or the deploy script, or
# change a host gate (the root-owned drop-ins).
#
# When a deploy replaces an installed unit (because the copy carried here differs), it first saves the
# installed one in /var/backups/warden-units/<unit>.<UTC time> (root-only) and logs the path.
#
# Check:   sudo -l -U warden-agent | grep -E 'systemd/system|setup-tls|daemon-reload'   prints nothing
#          and the console's Host posture page shows "Deploy key" OK.
# Revoke:  sudo rm /etc/sudoers.d/warden-agent-deploy /usr/local/sbin/warden-deploy

set -euo pipefail

AGENT_USER="warden-agent"
APP_USER="warden"
APP_DIR="/opt/warden"
STAGE_DIR="/home/${AGENT_USER}/staging"
DEPLOY_SCRIPT="/usr/local/sbin/warden-deploy"
UNIT_DIR="/etc/systemd/system"
UNITS=(warden-web.service warden-loginscan.service warden-loginscan.timer)
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!! \033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mXX \033[0m %s\n' "$*" >&2; exit 1; }

MODE="install"
case "${1:-}" in
  "") ;;
  --check) MODE="check" ;;
  *) die "usage: $0 [--check]   (--check prints the hashes and unit differences and installs nothing)" ;;
esac

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
id -u "$AGENT_USER" >/dev/null 2>&1 || die "run deploy/agent-access.sh first"

# ── the files the deploy script carries ─────────────────────────────────────
# Copied byte for byte. deploy/render-nginx.sh stays in the tree for install.sh, setup-tls.sh and
# deploy scripts installed before 0.1.31; the copy embedded here is the one a 0.1.31 deploy runs.
EMBED=(render-nginx.sh conf.sh nginx-warden.conf.template warden-web.service warden-loginscan.service warden-loginscan.timer)
DELIM="__WARDEN_EMBEDDED_FILE_END__"
for f in "${EMBED[@]}"; do
  src="$HERE/$f"
  [[ -f "$src" && ! -L "$src" ]] || die "missing $src — run this from a complete Warden tree"
  if grep -q $'\r' "$src"; then die "$src has Windows (CRLF) line endings — check the tree out with LF endings"; fi
  if grep -qxF "$DELIM" "$src"; then die "$src contains the line $DELIM — cannot embed it"; fi
  [[ -z "$(tail -c1 "$src")" ]] || die "$src does not end with a newline — cannot embed it byte for byte"
done
case "$HERE" in
  "$APP_DIR"|"$APP_DIR"/*|/home/*)
    warn "running from ${HERE}, which a non-root user — the deploy agent — can write. The files below"
    warn "become part of a root-owned script: use a copy root obtained independently (see the header)." ;;
esac
# Ownership only says who wrote the copy, and a root `cp -r` makes every copy root's whoever wrote the
# original — so this warning firing means "read them", and it NOT firing proves nothing. The hashes
# below, compared with a copy you trust, are the check.
NOT_ROOT="$(for f in "${EMBED[@]}"; do [[ "$(stat -c %U "$HERE/$f")" == root ]] || printf ' %s' "$f"; done)"
[[ -z "$NOT_ROOT" ]] || warn "not owned by root:${NOT_ROOT} — someone else wrote these; read them before trusting this script"

# What root is about to trust, so it can be compared with a copy obtained some other way.
log "the files this installs into the root-owned deploy script (sha256 — compare each with"
log "sha256sum deploy/<file> on a copy of the release you trust; they must be identical):"
for f in grant-deploy.sh "${EMBED[@]}"; do
  printf '    %s  %s\n' "$(sha256sum "$HERE/$f" | awk '{print $1}')" "$f"
done
log "systemd units: what the next deploy will change in ${UNIT_DIR} (read every difference):"
for u in "${UNITS[@]}"; do
  if [[ ! -e "$UNIT_DIR/$u" ]]; then
    printf '    %s: not installed — the next deploy installs this copy\n' "$u"
  elif cmp -s "$HERE/$u" "$UNIT_DIR/$u"; then
    printf '    %s: same as the installed one\n' "$u"
  else
    printf '    %s: DIFFERS — the next deploy replaces the installed one (saving it in /var/backups/warden-units):\n' "$u"
    diff -u "$UNIT_DIR/$u" "$HERE/$u" | sed 's/^/      /' || true
  fi
done
if [[ "$MODE" == check ]]; then
  log "--check: nothing was installed or changed. Run it again without --check once the hashes match and"
  log "you have read every unit difference above."
  exit 0
fi

# Made BY THE AGENT, in its own home: root running `install -d -o …` on a path the agent controls
# would chown and chmod whatever a symlink planted there points at (/etc, say) as root.
log "creating staging directory ${STAGE_DIR} (as ${AGENT_USER})"
sudo -u "$AGENT_USER" mkdir -p "$STAGE_DIR"

# ── the deploy script ───────────────────────────────────────────────────────
# Root-owned and NOT writable by warden-agent — otherwise the agent could edit
# it and hand itself a root shell, which would make the whole exercise theatre.
log "writing ${DEPLOY_SCRIPT} (embedding: ${EMBED[*]})"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/head.sh" <<'DEPLOY_HEAD'
#!/usr/bin/env bash
# Deploy Warden from the agent staging directory. Root-owned, and written by
# deploy/grant-deploy.sh: re-run that, as root, to change anything in it.
#
# WARDEN_DEPLOY_FORMAT=2 (Warden 0.1.31). This script carries its own copies of the systemd units,
# the nginx template and the nginx renderer (embedded_file, below), copied in when root last ran
# grant-deploy.sh. It runs NOTHING from the staged tree or /opt/warden as root, and never reads the
# staged tree as root: the agent's own account archives it and the warden user unpacks it, npm, prisma
# and next run as the warden user, and every program root runs is this script, an embedded copy, or a
# system binary. A unit it replaces is saved first in /var/backups/warden-units.
set -euo pipefail
umask 022

APP_USER="warden"
AGENT_USER="warden-agent"
APP_DIR="/opt/warden"
STAGE_DIR="/home/warden-agent/staging"
WARDEN_CONF="/etc/warden/install.conf"
UNIT_DIR="/etc/systemd/system"
UNIT_BACKUP_DIR="/var/backups/warden-units"

log()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!! \033[0m %s\n' "$*"; }

DEPLOY_HEAD

{
  printf '# embedded_file NAME — print one file copied in by grant-deploy.sh, byte for byte.\n'
  printf 'embedded_file() {\n  case "$1" in\n'
  for f in "${EMBED[@]}"; do
    printf '    %s)\n' "$f"
    printf "      cat <<'%s'\n" "$DELIM"
    cat "$HERE/$f"
    printf '%s\n' "$DELIM"
    printf '      ;;\n'
  done
  printf '%s\n' '    *) echo "warden-deploy: no embedded file $1" >&2; return 1 ;;'
  printf '  esac\n}\n\n'
} >"$WORK/embedded.sh"

cat >"$WORK/main.sh" <<'DEPLOY_MAIN'
[[ $# -eq 0 ]] || { echo "warden-deploy takes no arguments" >&2; exit 2; }
# Root never opens anything under the staging directory. It is in the agent's home and the agent
# recreates it on every deploy, so between any check and any read it can be swapped for a symlink to
# /etc, /root or /etc/ssl — and `tar -C` follows one, as root, into /opt/warden where the agent reads it
# as warden. The agent's own account checks it and archives it: a link then leads only where the agent
# could already read.
sudo -u "$AGENT_USER" test -f "$STAGE_DIR/package.json" || { echo "nothing staged in $STAGE_DIR"; exit 1; }

EMBED_DIR="$(mktemp -d)"
trap 'rm -rf "$EMBED_DIR"' EXIT

log "syncing staged tree into ${APP_DIR}"
install -d -o "$APP_USER" -g "$APP_USER" -m 0755 "$APP_DIR"
# Archived BY THE AGENT and unpacked BY THE WARDEN USER, and no recursive chown by root: the staged
# tree is the agent's, and root reading, writing or chowning it would do so with root's rights
# wherever a name in it led. Every file in /opt/warden is already the warden user's (install.sh and
# every deploy leave it so); one that is not stops the deploy here, loudly, before anything is built.
# .env (the installer's bootstraps) is never taken from the staged tree, in any directory.
sudo -u "$AGENT_USER" tar -C "$STAGE_DIR" --exclude node_modules --exclude .next --exclude .git --exclude .env -cf - . \
  | sudo -u "$APP_USER" tar -C "$APP_DIR" --no-same-owner -xf -
sudo -u "$APP_USER" chmod 0600 "$APP_DIR/.env" 2>/dev/null || true

# Dev deps are build-time inputs (tailwindcss, @tailwindcss/postcss, postcss).
# Install everything, build, then prune.
log "installing dependencies"
if [[ -f "$APP_DIR/package-lock.json" ]]; then
  sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npm ci --no-audit --no-fund"
else
  sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npm install --no-audit --no-fund"
fi

log "prisma generate"
sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npx prisma generate"

log "applying schema"
if compgen -G "$APP_DIR/prisma/migrations/*/migration.sql" >/dev/null; then
  sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npx prisma migrate deploy"
else
  # Prisma 7 removed --skip-generate (db push no longer generates; the client was generated above).
  sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npx prisma db push"
fi

log "building"
sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npm run build"

log "pruning dev dependencies"
sudo -u "$APP_USER" -H bash -lc "cd '$APP_DIR' && npm prune --omit=dev --no-audit --no-fund" || true

# The unit files are this script's own copies, approved by root when grant-deploy.sh ran — never
# the ones in the staged tree. A changed or missing unit is (re)installed; the one it replaces is
# saved first, root-only, in $UNIT_BACKUP_DIR; drop-ins (<unit>.d/*.conf, where the host gates live)
# are never touched.
log "systemd units"
UNITS_CHANGED=0
for unit in warden-web.service warden-loginscan.service warden-loginscan.timer; do
  embedded_file "$unit" >"$EMBED_DIR/$unit"
  if [[ -f "$UNIT_DIR/$unit" ]] && cmp -s "$EMBED_DIR/$unit" "$UNIT_DIR/$unit"; then continue; fi
  WAS_THERE=0; [[ -e "$UNIT_DIR/$unit" ]] && WAS_THERE=1
  if [[ $WAS_THERE == 1 ]]; then
    install -d -o root -g root -m 0700 "$UNIT_BACKUP_DIR"
    BACKUP="$UNIT_BACKUP_DIR/${unit}.$(date -u +%Y%m%dT%H%M%SZ)"
    cp -a "$UNIT_DIR/$unit" "$BACKUP"
    log "  saved the installed ${unit} as ${BACKUP}"
  fi
  install -o root -g root -m 0644 "$EMBED_DIR/$unit" "$UNIT_DIR/$unit"
  log "  installed ${unit}$([[ $WAS_THERE == 1 ]] && echo ' (changed)' || echo ' (new)')"
  UNITS_CHANGED=1
  systemctl daemon-reload
  case "$unit" in
    warden-web.service)     [[ $WAS_THERE == 1 ]] || systemctl enable warden-web >/dev/null 2>&1 || warn "could not enable warden-web" ;;
    warden-loginscan.timer) if [[ $WAS_THERE == 1 ]]; then systemctl restart warden-loginscan.timer 2>/dev/null || warn "could not restart warden-loginscan.timer"
                            else systemctl enable --now warden-loginscan.timer >/dev/null 2>&1 || warn "could not enable warden-loginscan.timer"; fi ;;
  esac
done
[[ $UNITS_CHANGED == 1 ]] || log "  unchanged"

log "syncing nginx site"
# Rendered from the installer's answers in /etc/warden/install.conf by THIS script's copies of
# deploy/render-nginx.sh, conf.sh and the template, written to a root-only temporary directory —
# never by the copies in the app tree. Hosts installed before install.conf existed keep their
# hand-made config untouched.
if [[ -f "$WARDEN_CONF" ]]; then
  for f in render-nginx.sh conf.sh nginx-warden.conf.template; do embedded_file "$f" >"$EMBED_DIR/$f"; done
  bash "$EMBED_DIR/render-nginx.sh" || log "  nginx render failed — previous config kept"
else
  log "  no $WARDEN_CONF — nginx left as it is"
fi

log "restarting service"
systemctl restart warden-web 2>/dev/null || log "warden-web not installed yet"
systemctl is-active warden-web 2>/dev/null || true

log "deploy complete"
DEPLOY_MAIN

# Every embedded file must come back out byte for byte, or nothing is installed.
for f in "${EMBED[@]}"; do
  bash -c '. "$1"; embedded_file "$2"' _ "$WORK/embedded.sh" "$f" | cmp -s - "$HERE/$f" \
    || die "embedding $f did not round-trip — nothing installed"
done
cat "$WORK/head.sh" "$WORK/embedded.sh" "$WORK/main.sh" >"$WORK/warden-deploy"
bash -n "$WORK/warden-deploy" || die "the generated deploy script does not parse — nothing installed"

# ── sudoers ─────────────────────────────────────────────────────────────────
# ONE command. Until 0.1.31 this also allowed installing staged unit files into
# /etc/systemd/system and running a staged setup-tls.sh as root — each of which was root for
# whoever held the key — plus daemon-reload, the scheduler timer and nginx reload, which the deploy
# script now does itself when its own copies change.
cat >"$WORK/sudoers" <<EOF
# Deploy rights for the Warden agent: the root-owned deploy script, nothing else.
# See deploy/grant-deploy.sh for the honest description of what this grants (code
# execution as ${APP_USER}, not root).
${AGENT_USER} ALL=(root) NOPASSWD: ${DEPLOY_SCRIPT}
EOF
visudo -cf "$WORK/sudoers" >/dev/null || die "sudoers validation failed — nothing installed, the old entry is unchanged"

# Both validated: install them together. The script first, so the sudoers line never points at an
# older script than the one it was written for.
install -o root -g root -m 0755 "$WORK/warden-deploy" "$DEPLOY_SCRIPT"
log "granting ${AGENT_USER} -> warden-deploy (only)"
install -o root -g root -m 0440 "$WORK/sudoers" /etc/sudoers.d/warden-agent-deploy

# ── the destructive gate, moved somewhere the agent cannot write ───────────
# WARDEN_ALLOW_DESTRUCTIVE previously lived in /opt/warden/.env, which is owned by
# the warden user — and the agent can execute code as warden. That made the gate
# decorative. It now lives in a root-owned drop-in. NOTE: systemd lets EnvironmentFile=
# (/opt/warden/.env) OVERRIDE the drop-in's Environment=, so the drop-in alone does not
# win — Warden itself refuses sweeps whenever a gate variable appears in the app's env
# files, or is in its environment without this drop-in setting it to that value
# (src/lib/host-gate.ts). Set gates here only, never in .env.
log "installing root-owned destructive-ops gate"
GATE_DIR=/etc/systemd/system/warden-web.service.d
GATE_FILE="$GATE_DIR/10-destructive.conf"
install -d -m 0755 "$GATE_DIR"
if [[ ! -f "$GATE_FILE" ]]; then
  {
    printf '%s
' '# Sweeps are REFUSED unless this is exactly "1".'
    printf '%s
' '# Root-owned on purpose: the deploy agent can write /opt/warden/.env,'
    printf '%s
' '# so the gate cannot live there. After editing, run:'
    printf '%s
' '#   systemctl daemon-reload && systemctl restart warden-web'
    printf '%s
' '[Service]'
    printf '%s
' 'Environment=WARDEN_ALLOW_DESTRUCTIVE=0'
  } > "$GATE_FILE"
  chmod 0644 "$GATE_FILE"
  systemctl daemon-reload
  log "  gate at $GATE_FILE (currently 0 — sweeps refused)"
else
  log "  gate already present — left unchanged"
fi

# Firewall: the installer's deploy/ufw-warden.sh owns it, using /etc/warden/install.conf.

cat <<EOF

$(log "deploy rights granted")

  The agent can now:  copy a tree to ${STAGE_DIR}
                      sudo ${DEPLOY_SCRIPT}
  The deploy script:  $(sha256sum "$DEPLOY_SCRIPT" | awk '{print $1}')  ${DEPLOY_SCRIPT}

  It cannot:          become root — no unit files, no setup-tls.sh, nothing from the
                      staged tree run (or read) as root; no shell, no users, no sudoers, no host gates
  Check:              sudo -l -U ${AGENT_USER}
                      (no line naming /etc/systemd/system, setup-tls.sh or daemon-reload)
  Units it replaces:  the installed copy is saved in /var/backups/warden-units first
  Unit files or the nginx template changed in a release?  Run this script again, as root,
  from a copy you obtained independently — --check first.

  Revoke:
    sudo rm /etc/sudoers.d/warden-agent-deploy ${DEPLOY_SCRIPT}

EOF
