/**
 * Where this console is running: a host installed by deploy/install.sh, or the Docker
 * image (which sets WARDEN_RUNTIME=docker in the image itself, not in any operator file).
 *
 * The console tells people which command to run for host-side steps. Showing a systemd
 * command to someone running containers, or the reverse, is a dead end at exactly the moment
 * they need the step to work — so every such instruction comes from here.
 */
export const IN_DOCKER = process.env.WARDEN_RUNTIME === 'docker';

// Docker helpers go through `docker compose run`, never `exec`: `exec` bypasses the image's
// entrypoint (docker/entrypoint.sh), so `exec warden setup-token` finds no such program, and
// `exec warden claude` runs the CLI as root and leaves its login files unreadable by warden.
export const HOST_CMD = IN_DOCKER
  ? {
      gamSetup: 'docker compose run --rm warden gam-setup',
      setupToken: 'docker compose run --rm warden setup-token',
      claudeLogin: 'docker compose run --rm warden claude\n# then type /login and follow the link',
      enableSweeps:
        '# In the .env file next to docker-compose.yml, set:\nWARDEN_ALLOW_DESTRUCTIVE=1\n# then recreate the containers:\ndocker compose up -d',
      gateWhere:
        'the WARDEN_ALLOW_DESTRUCTIVE variable in the .env file next to docker-compose.yml on the Docker host, which the container cannot write',
      enableAutocontain:
        '# In the .env file next to docker-compose.yml, set:\nWARDEN_ALLOW_AUTOCONTAIN=1\n# optional ceilings (defaults 2 and 5):\n#WARDEN_AUTOCONTAIN_MAX_PER_HOUR=2\n#WARDEN_AUTOCONTAIN_MAX_PER_DAY=5\n# then recreate the containers:\ndocker compose up -d',
      autocontainWhere:
        'the WARDEN_ALLOW_AUTOCONTAIN variable in the .env file next to docker-compose.yml on the Docker host, which the container cannot write',
      gamPath: '/opt/gam7/gam',
      // The scheduler (scripts/tick.ts in a loop) — for the watchdog's emails (src/lib/health.ts).
      schedulerStatus: 'docker compose ps scheduler',
      schedulerLogs: 'docker compose logs --tail 100 scheduler',
      schedulerStart: 'docker compose up -d scheduler',
      schedulerStopPass: 'docker compose restart scheduler',
      // ── Host posture fixes (src/lib/posture.ts, the /posture page) ──
      tlsSetup:
        '# On the Docker host, in the .env next to docker-compose.yml: WARDEN_SITES with https:// addresses\n' +
        '# and WARDEN_TLS ("internal", or your certificate files), then:\ndocker compose up -d\n' +
        '# then set Settings → General → Console URL to the https:// address',
      allowListShow: 'grep WARDEN_ALLOW_CIDRS .env   # on the Docker host, next to docker-compose.yml',
      allowListFix:
        '# On the Docker host, in the .env next to docker-compose.yml, set WARDEN_ALLOW_CIDRS to your\n' +
        '# private networks only, then:\ndocker compose up -d',
      credentialModes:
        'docker compose run --rm warden shell -c "chmod 0700 /var/lib/warden/.gam; chmod 0600 /var/lib/warden/.gam/*.json /var/lib/warden/.gam/oauth2.txt"',
      forwardedProtoFix:
        '# Caddy (from the compose file) sets X-Forwarded-Proto itself. If another proxy sits in front of it,\n' +
        '# make that proxy set X-Forwarded-Proto to the scheme the browser used.',
      auditLockdown:
        "# The app connects as the database image's POSTGRES_USER, a superuser: no GRANT or REVOKE limits it.\n" +
        '# Limiting it means a separate, non-superuser role for the app — see the runbook, Host posture.',
      dbNoSuperuser:
        "# The app connects as the database image's POSTGRES_USER, a superuser; see the runbook, Host posture.",
      hostGateFix:
        '# Host gates go in the .env next to docker-compose.yml on the Docker host — never in a file the\n' +
        '# container can write. Remove them from the app directory, then:\ndocker compose up -d',
      deployGrant: '# Docker installs have no deploy agent: images are pulled on the Docker host.',
      // ── Warden's own GAM key (0.1.36, the posture check 'gamkey' and the runbook's key watch section) ──
      // GAM's key commands are named, never given with options: their flags differ between GAM versions.
      gamKeyRotate:
        "# List the keys of Warden's service account (read-only); the one Warden uses says usedToAuthenticateThisRequest: True:\n" +
        'docker compose run --rm warden shell -c "/opt/gam7/gam show sakeys"\n' +
        '# Rotating or deleting a key is GAM\'s "rotate sakey" and "delete sakeys" commands, run the same way. See GAM\'s\n' +
        '# documentation for your version for their options, and try them on a non-production project first.\n' +
        '# After a rotation: the setup wizard\'s Google Workspace step → Save & test GAM; the key watch then records a "rotated" notice.\n' +
        '# Delete every key Warden is not using. Then Admin console → Security → Access and data control → API controls →\n' +
        '# Domain-wide delegation: only the clients you expect, each with only the scopes you expect.'
    }
  : {
      gamSetup: 'sudo /opt/warden/deploy/gam-setup.sh',
      setupToken: 'sudo -u warden -H bash -c "cd /opt/warden && npx tsx scripts/setup-token.ts"',
      claudeLogin: 'sudo -u warden -H claude\n# then type /login and follow the link',
      enableSweeps:
        'sudo sed -i "s/WARDEN_ALLOW_DESTRUCTIVE=0/WARDEN_ALLOW_DESTRUCTIVE=1/" \\\n  /etc/systemd/system/warden-web.service.d/10-destructive.conf\nsudo systemctl daemon-reload && sudo systemctl restart warden-web',
      gateWhere:
        'the root-owned systemd drop-in /etc/systemd/system/warden-web.service.d/10-destructive.conf',
      // The SCHEDULER unit, not warden-web: the data-export watch runs in the tick.
      enableAutocontain:
        "sudo install -d -m 0755 /etc/systemd/system/warden-loginscan.service.d\n" +
        "printf '[Service]\\nEnvironment=WARDEN_ALLOW_AUTOCONTAIN=1\\n' | \\\n" +
        '  sudo tee /etc/systemd/system/warden-loginscan.service.d/20-autocontain.conf\n' +
        'sudo systemctl daemon-reload',
      autocontainWhere:
        'the root-owned systemd drop-in /etc/systemd/system/warden-loginscan.service.d/20-autocontain.conf (the scheduler unit, not warden-web)',
      gamPath: '/opt/gam7/gam',
      // The scheduler (warden-loginscan.timer → scripts/tick.ts) — for the watchdog's emails (src/lib/health.ts).
      schedulerStatus: 'systemctl status warden-loginscan.timer warden-loginscan.service',
      schedulerLogs: 'journalctl -u warden-loginscan -n 100',
      schedulerStart: 'sudo systemctl enable --now warden-loginscan.timer',
      // Ends a hung pass; the timer starts a fresh one within two minutes.
      schedulerStopPass: 'sudo systemctl stop warden-loginscan.service',
      // ── Host posture fixes (src/lib/posture.ts, the /posture page) ──
      // Root steps run from a tree root owns: /opt/warden belongs to the warden user, so anything
      // that can run code as warden (the deploy agent included) could have changed a script there.
      tlsSetup:
        '# First check the installer set up this host\'s nginx:\n' +
        'test -f /etc/warden/install.conf && echo installer || echo hand-made\n' +
        '# hand-made: setup-tls.sh refuses (it would replace your site with the installer defaults —\n' +
        '# port 8443, every private network). Re-run ./deploy/install.sh from your checkout instead (it asks\n' +
        '# for the port and networks, then sets up TLS), or add TLS to your own nginx site by hand.\n' +
        '# installer: as root, from your Warden checkout (not /opt/warden, which the warden user can write):\n' +
        'cd /path/to/warden\nsudo ./deploy/setup-tls.sh selfsigned\n' +
        '# or your own certificate:  sudo ./deploy/setup-tls.sh custom fullchain.pem privkey.pem\n' +
        '# then set Settings → General → Console URL to the https:// address',
      forwardedProtoFix:
        '# The proxy must say how each request arrived. In the nginx site that proxies to the app\n' +
        '# (the installer writes /etc/nginx/sites-available/warden), inside "location / { … }":\n' +
        '#     proxy_set_header X-Forwarded-Proto $scheme;\n' +
        'sudo nginx -t && sudo systemctl reload nginx',
      allowListShow: 'grep -nE "^[[:space:]]*(allow|deny)" /etc/nginx/sites-available/warden',
      allowListFix:
        '# As root, from your Warden checkout — the installer offers your current answers:\n' +
        'cd /path/to/warden\nsudo ./deploy/install.sh\n' +
        '# and answer "Networks allowed to reach the console" with your private networks only',
      // No shell glob: the operator's own shell would expand it, and it cannot list a 0700 folder it does
      // not own — chmod would get the literal "*.json" and leave the domain-wide key as it was. find runs as root.
      credentialModes:
        'sudo chown warden:warden /opt/warden/.env && sudo chmod 0600 /opt/warden/.env\n' +
        'sudo chmod 0700 /var/lib/warden/.gam\n' +
        "sudo find /var/lib/warden/.gam -maxdepth 1 -type f \\( -name '*.json' -o -name oauth2.txt \\) -exec chmod 0600 {} +",
      auditLockdown:
        '# Give the audit table to postgres; the app keeps only SELECT and INSERT on it:\n' +
        'sudo -u postgres psql warden -c \'ALTER TABLE "WardenAudit" OWNER TO postgres; GRANT SELECT, INSERT ON "WardenAudit" TO warden;\'\n' +
        '# Undo (needed before an upgrade whose notes say a migration changes WardenAudit):\n' +
        'sudo -u postgres psql warden -c \'ALTER TABLE "WardenAudit" OWNER TO warden;\'',
      dbNoSuperuser: "sudo -u postgres psql -c 'ALTER ROLE warden NOSUPERUSER;'",
      hostGateFix:
        "sudo grep -nE '^[[:space:]]*(export[[:space:]]+)?WARDEN_(ALLOW_DESTRUCTIVE|SWEEP_|ALLOW_AUTOCONTAIN|AUTOCONTAIN_)' /opt/warden/.env* /opt/warden/prisma/.env\n" +
        '# move each line it prints to the root-owned drop-in (Environment=NAME=value), delete it there, then:\n' +
        'sudo systemctl daemon-reload && sudo systemctl restart warden-web',
      // Never from /opt/warden: the deploy key writes it, and root copying it does not change who wrote
      // the unit files and renderer grant-deploy.sh then embeds into a root-owned script (review).
      deployGrant:
        '# As root, with deploy/ from a copy of this release root got INDEPENDENTLY of the deploy agent:\n' +
        '# your own checkout, or copied from the workstation you build releases on with your own account.\n' +
        '# Never /opt/warden or a copy of it: whoever holds the deploy key wrote those files.\n' +
        'sudo install -d -m 0700 /root/warden-deploy-src   # put that deploy/ folder in here\n' +
        'sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh --check\n' +
        '# installs nothing: compare its seven sha256 lines with `sha256sum deploy/<file>` on your trusted\n' +
        '# copy, and read every unit difference it prints. Only then:\n' +
        'sudo bash /root/warden-deploy-src/deploy/grant-deploy.sh\n' +
        "sudo -l -U warden-agent | grep -E 'systemd/system|setup-tls|daemon-reload'   # must print nothing",
      // ── Warden's own GAM key (0.1.36, the posture check 'gamkey' and the runbook's key watch section) ──
      // GAM's key commands are named, never given with options: their flags differ between GAM versions.
      gamKeyRotate:
        "# List the keys of Warden's service account (read-only); the one Warden uses says usedToAuthenticateThisRequest: True:\n" +
        'sudo -u warden -H /opt/gam7/gam show sakeys\n' +
        '# Rotating or deleting a key is GAM\'s "rotate sakey" and "delete sakeys" commands, run the same way (as the warden\n' +
        '# user). See GAM\'s documentation for your version for their options, and try them on a non-production project first.\n' +
        '# After a rotation: the setup wizard\'s Google Workspace step → Save & test GAM; the key watch then records a "rotated" notice.\n' +
        '# Delete every key Warden is not using. Then Admin console → Security → Access and data control → API controls →\n' +
        '# Domain-wide delegation: only the clients you expect, each with only the scopes you expect.'
    };

/**
 * The command that prints a TLS certificate's subject and expiry, for the Host posture page.
 * `certPath` is the file nginx's own site config names (root-owned, not secret); null when it names
 * none. On Docker, Caddy holds the certificate outside this container.
 */
export function certShowCommand(certPath: string | null): string {
  if (IN_DOCKER) return '# Caddy holds the certificate: check it in a browser, or on the Docker host: docker compose logs caddy';
  return `sudo openssl x509 -noout -subject -enddate -in ${shellPath(certPath ?? '/etc/ssl/warden/warden.crt')}`;
}

/**
 * A file path for a command an admin pastes into a shell as root: bare when it is plain, otherwise in
 * single quotes (an embedded quote as '\''), inside which sh expands nothing — no `$(…)`, no backticks.
 * Double quotes (JSON.stringify) still expand both.
 */
export function shellPath(p: string): string {
  return /^[A-Za-z0-9_./-]+$/.test(p) ? p : `'${p.replace(/'/g, `'\\''`)}'`;
}

/**
 * The command that prints the certificate's SHA-256 fingerprint on the host, for the "Trust this
 * console's certificate" page (0.1.33): what an admin compares with the page and the downloaded file.
 */
export function certFingerprintCommand(certPath: string | null): string {
  if (IN_DOCKER) return '# Caddy holds the certificate: see the runbook, "Trust the console\'s certificate"';
  return `sudo openssl x509 -noout -fingerprint -sha256 -in ${shellPath(certPath ?? '/etc/ssl/warden/warden.crt')}`;
}

/**
 * Where the host's own files are, for the read-only Host posture checks (src/lib/posture.ts). The VM
 * paths are the installer's (deploy/install.sh, deploy/conf.sh, deploy/grant-deploy.sh). On Docker the
 * proxy and its certificate are outside this container, so those are null and the checks say they
 * could not look. Deliberately not settings: they say where the installer PUT things, and a value an
 * ADMIN could change would let the check look at the wrong file and report it clean.
 *
 * deployScript is looked for on Docker too (where it never exists): IN_DOCKER comes from an
 * environment variable, and the deploy-key check must not be able to read "not applicable" on a VM
 * because someone set WARDEN_RUNTIME in a file the warden user can write.
 */
export const HOST_PATHS: {
  nginxSite: string | null;
  installConf: string | null;
  deployScript: string;
  /** Where both installers put GAM's credentials (deploy/gam-setup.sh, docker/gam-setup.sh). */
  gamConfigDir: string;
} = IN_DOCKER
  ? { nginxSite: null, installConf: null, deployScript: '/usr/local/sbin/warden-deploy', gamConfigDir: '/var/lib/warden/.gam' }
  : {
      nginxSite: '/etc/nginx/sites-available/warden',
      installConf: '/etc/warden/install.conf',
      deployScript: '/usr/local/sbin/warden-deploy',
      gamConfigDir: '/var/lib/warden/.gam'
    };

/**
 * One of Warden's own scripts, run as the warden user from the app directory, for a command the
 * console shows (e.g. the admin activity watch's dry-run). `scriptAndArgs` is a fixed script path
 * and numeric arguments the caller builds — never text from a form or the database.
 */
export function hostScript(scriptAndArgs: string): string {
  return IN_DOCKER
    ? `docker compose run --rm warden shell -c "npx tsx ${scriptAndArgs}"`
    : `sudo -u warden -H bash -c "cd /opt/warden && npx tsx ${scriptAndArgs}"`;
}
