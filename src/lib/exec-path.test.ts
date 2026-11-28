import { describe, it, expect } from 'vitest';
import { executableReason, assertSafeExecutable, GAM_EXECUTABLE, type ExecutablePolicy } from './exec-path';
import { AI_EXECUTABLE } from './ai';
import { assertGamPath } from './gam';

// Every case runs as the Linux host unless it says otherwise, so the suite means the same
// thing on a Windows dev box as in CI.
const gam: ExecutablePolicy = { ...GAM_EXECUTABLE, platform: 'linux' };
const ai: ExecutablePolicy = { ...AI_EXECUTABLE, platform: 'linux' };

describe('executableReason — GAM', () => {
  it('accepts the installed GAM (VM and Docker both use /opt/gam7/gam) and packaged installs', () => {
    expect(executableReason('/opt/gam7/gam', gam)).toBeNull();
    expect(executableReason('/usr/local/bin/gam', gam)).toBeNull();
    expect(executableReason('/usr/bin/gam', gam)).toBeNull();
  });

  it('rejects a shell or any other program in a system directory — the denylist let /bin/bash through', () => {
    expect(executableReason('/bin/bash', gam)).toMatch(/must name the gam/);
    expect(executableReason('/usr/bin/bash', gam)).toMatch(/must name the gam/);
    expect(executableReason('/usr/bin/python3', gam)).toMatch(/must name the gam/);
    expect(executableReason('/opt/gam7/gam.sh', gam)).toMatch(/must name the gam/);
  });

  it('rejects traversal and double-slash forms instead of resolving them', () => {
    // Each of these passed the old "does not start with /tmp/" test.
    expect(executableReason('/opt/../tmp/gam', gam)).toMatch(/plain absolute path/);
    expect(executableReason('/opt/gam7/../../tmp/gam', gam)).toMatch(/plain absolute path/);
    expect(executableReason('//tmp/gam', gam)).toMatch(/plain absolute path/);
    expect(executableReason('/opt//gam7/gam', gam)).toMatch(/plain absolute path/);
    expect(executableReason('/opt/./gam7/gam', gam)).toMatch(/plain absolute path/);
    expect(executableReason('/opt/gam7/gam/', gam)).toMatch(/plain absolute path/);
  });

  it('rejects a gam outside the install directories', () => {
    expect(executableReason('/tmp/gam', gam)).toMatch(/install directory/);
    expect(executableReason('/var/tmp/gam', gam)).toMatch(/install directory/);
    expect(executableReason('/dev/shm/gam', gam)).toMatch(/install directory/);
    expect(executableReason('/home/admin/bin/gam7/gam', gam)).toMatch(/install directory/);
    // The service's own writable home: anything there could have been written by the service.
    expect(executableReason('/var/lib/warden/bin/gam7/gam', gam)).toMatch(/install directory/);
    expect(executableReason('/var/lib/warden/.local/bin/gam', gam)).toMatch(/install directory/);
    // A directory that merely starts with an allowed name is not inside it.
    expect(executableReason('/optional/gam', gam)).toMatch(/install directory/);
  });

  it('never accepts a bare name for GAM — PATH is not where GAM lives', () => {
    expect(executableReason('gam', gam)).toMatch(/absolute/);
    expect(executableReason('relative/gam', gam)).toMatch(/absolute/);
  });

  it('rejects empty, whitespace and control characters', () => {
    expect(executableReason('', gam)).toMatch(/not set/);
    expect(executableReason('   ', gam)).toMatch(/not set/);
    expect(executableReason(undefined as unknown as string, gam)).toMatch(/not set/);
    expect(executableReason('/opt/gam7/gam x', gam)).toMatch(/whitespace/);
    expect(executableReason(' /opt/gam7/gam', gam)).toMatch(/whitespace/);
    expect(executableReason('/opt/gam7/gam\n', gam)).toMatch(/whitespace/);
    expect(executableReason('/opt/gam7/gam\u0000', gam)).toMatch(/control/);
  });

  it('does not accept a Windows path on the Linux host', () => {
    expect(executableReason('C:\\GAM7\\gam.exe', gam)).toMatch(/absolute/);
  });
});

describe('executableReason — Windows dev box', () => {
  const win: ExecutablePolicy = { ...GAM_EXECUTABLE, platform: 'win32' };
  it('accepts an absolute, canonical Windows path to gam.exe', () => {
    expect(executableReason('C:\\GAM7\\gam.exe', win)).toBeNull();
    expect(executableReason('C:/GAM7/gam.exe', win)).toBeNull();
    expect(executableReason('c:\\gam7\\GAM.EXE', win)).toBeNull();
  });
  it('still refuses traversal, other programs, drive-relative and UNC paths', () => {
    expect(executableReason('C:\\GAM7\\..\\Windows\\System32\\gam.exe', win)).toMatch(/plain absolute path/);
    expect(executableReason('C:\\Windows\\System32\\cmd.exe', win)).toMatch(/must name the gam/);
    expect(executableReason('C:gam.exe', win)).toMatch(/absolute/);
    expect(executableReason('\\\\server\\share\\gam.exe', win)).toMatch(/absolute/);
  });
});

describe('executableReason — AI CLI', () => {
  it('accepts the bare default, resolved through the service PATH', () => {
    expect(executableReason('claude', ai)).toBeNull();
    expect(executableReason('codex', ai)).toBeNull();
  });
  it('accepts where the installers put the CLI', () => {
    expect(executableReason('/usr/bin/claude', ai)).toBeNull(); // VM: npm -g, NodeSource prefix /usr
    expect(executableReason('/usr/local/bin/claude', ai)).toBeNull(); // Docker: npm -g, prefix /usr/local
    expect(executableReason('/app/node_modules/.bin/claude', ai)).toBeNull();
    expect(executableReason('/var/lib/warden/.local/bin/claude', ai)).toBeNull(); // native installer
    expect(executableReason('/usr/local/bin/codex', ai)).toBeNull();
  });
  it('rejects /tmp/claude — the basename-only check accepted it', () => {
    expect(executableReason('/tmp/claude', ai)).toMatch(/install directory/);
    expect(executableReason('/var/lib/warden/claude', ai)).toMatch(/install directory/);
    expect(executableReason('/var/lib/warden/ai-cwd/claude', ai)).toMatch(/install directory/);
    expect(executableReason('/usr/local/bin/../../../tmp/claude', ai)).toMatch(/plain absolute path/);
  });
  it('allows a bare name only from the allowed set', () => {
    expect(executableReason('bash', ai)).toMatch(/absolute/);
    expect(executableReason('sh', ai)).toMatch(/absolute/);
  });
});

describe('assertSafeExecutable / assertGamPath', () => {
  it('throws with the reason, and passes the installed path', () => {
    expect(() => assertSafeExecutable('/bin/bash', gam)).toThrow(/Refusing to run GAM: .*must name the gam/);
    expect(() => assertSafeExecutable('/opt/gam7/gam', gam)).not.toThrow();
  });
  it('assertGamPath delegates to the allow-list', () => {
    expect(() => assertGamPath('/opt/gam7/gam')).not.toThrow();
    expect(() => assertGamPath('/bin/bash')).toThrow(/Refusing to run GAM/);
    expect(() => assertGamPath('/opt/../tmp/x')).toThrow(/Refusing to run GAM/);
    expect(() => assertGamPath('//tmp/gam')).toThrow(/Refusing to run GAM/);
    expect(() => assertGamPath('/tmp/gam')).toThrow(/Refusing to run GAM/);
  });
});
