import { describe, it, expect } from 'vitest';
import { FIELDS, DEFAULTS } from './settings';
import { SECTIONS, dig, patchFromForm, applyImageFields, missingRequired, fieldsIn, programSettingsProblem, domainSettingsProblem } from './settings-form';

const form = (o: Record<string, string>) => {
  const f = new FormData();
  for (const [k, v] of Object.entries(o)) f.append(k, v);
  return f;
};

// A 1x1 transparent PNG.
const PNG_BYTES = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64'
);

describe('every setting is reachable', () => {
  it('every field belongs to a section the Settings page and the wizard show', () => {
    for (const f of FIELDS) expect(SECTIONS).toContain(f.section);
  });

  it('every field has a default, so a fresh install renders every input', () => {
    for (const f of FIELDS) expect(dig(DEFAULTS as never, f.key), f.key).not.toBeUndefined();
  });

  it('list fields default to arrays', () => {
    for (const f of FIELDS.filter((x) => x.type === 'list')) {
      expect(Array.isArray(dig(DEFAULTS as never, f.key)), f.key).toBe(true);
    }
  });

  it('ships with no district in it', () => {
    // A public build must not carry anyone's domain, address or console URL.
    expect(DEFAULTS.domains.staff).toBe('');
    expect(DEFAULTS.domains.students).toBe('');
    expect(DEFAULTS.districtIpPrefix).toBe('');
    expect(DEFAULTS.consoleUrl).toBe('');
    expect(DEFAULTS.reports.addresses).toBe('');
  });
});

describe('patchFromForm', () => {
  it('splits list fields one entry per line and drops blanks', () => {
    const p = patchFromForm('Google Workspace', form({ protectedSubjects: '[Phish Alert]\r\n\nDO NOT OPEN \n' }));
    expect(p.protectedSubjects).toEqual(['[Phish Alert]', 'DO NOT OPEN']);
  });

  it('never blanks a required field', () => {
    const p = patchFromForm('Google Workspace', form({ 'domains.staff': '   ', 'domains.students': '' }));
    expect(p.domains).toEqual({ students: '' });
  });

  it('keeps a masked secret unchanged', () => {
    const p = patchFromForm('CrowdStrike', form({ 'crowdstrike.clientSecret': '••••••••abcd', 'crowdstrike.clientId': 'id1' }));
    expect(p.crowdstrike).toEqual({ clientId: 'id1', enabled: false, notify: false });
  });

  it('ignores a select value that is not one of its options', () => {
    expect(patchFromForm('General', form({ theme: 'nope' })).theme).toBeUndefined();
    expect(patchFromForm('General', form({ theme: 'campuslink' })).theme).toBe('campuslink');
  });

  it('skips a blank or non-numeric number instead of writing NaN or 0', () => {
    const p = patchFromForm('Hunt', form({ 'hunt.senderWindowDays': '' }));
    expect(p.hunt).toBeUndefined();
    expect(patchFromForm('Hunt', form({ 'hunt.senderWindowDays': 'x' })).hunt).toBeUndefined();
  });

  it('only touches the posted section', () => {
    const p = patchFromForm('General', form({ consoleUrl: 'https://w.example.org:8443', 'domains.staff': 'evil.example' }));
    expect(p).toEqual({ consoleUrl: 'https://w.example.org:8443' });
  });

  it('skips image fields — they are read asynchronously, not as a string', () => {
    const fd = new FormData();
    fd.append('branding.logo', new File([PNG_BYTES], 'logo.png', { type: 'image/png' }));
    // The text mapper must not write "[object File]" or a filename into branding.logo.
    expect(patchFromForm('Branding', fd).branding).toBeUndefined();
  });
});

describe('applyImageFields', () => {
  const upload = (file?: File, remove?: boolean) => {
    const fd = new FormData();
    if (file) fd.append('branding.logo', file);
    if (remove) fd.append('branding.logo__remove', 'on');
    return fd;
  };

  it('stores an uploaded image as a data: URI', async () => {
    const patch: Record<string, unknown> = {};
    await applyImageFields('Branding', upload(new File([PNG_BYTES], 'logo.png', { type: 'image/png' })), patch);
    const logo = (patch.branding as { logo: string }).logo;
    expect(logo.startsWith('data:image/png;base64,')).toBe(true);
    expect(Buffer.from(logo.split(',')[1], 'base64')).toEqual(PNG_BYTES);
  });

  it('clears the image when the remove box is ticked', async () => {
    const patch: Record<string, unknown> = {};
    await applyImageFields('Branding', upload(undefined, true), patch);
    expect((patch.branding as { logo: string }).logo).toBe('');
  });

  it('leaves the stored image untouched when no file is chosen', async () => {
    const patch: Record<string, unknown> = {};
    await applyImageFields('Branding', upload(new File([], 'empty', { type: 'image/png' })), patch);
    expect(patch.branding).toBeUndefined();
  });

  it('rejects an oversized or unsupported upload', async () => {
    await expect(
      applyImageFields('Branding', upload(new File([new Uint8Array(300 * 1024)], 'big.png', { type: 'image/png' })), {})
    ).rejects.toThrow(/limit/i);
    await expect(
      applyImageFields('Branding', upload(new File([PNG_BYTES], 'x.svg', { type: 'image/svg+xml' })), {})
    ).rejects.toThrow(/Unsupported/i);
  });
});

describe('missingRequired', () => {
  it('names the blank required fields of a section', () => {
    expect(missingRequired('Google Workspace', DEFAULTS as never).map((f) => f.key)).toEqual(['domains.staff']);
    expect(missingRequired('Google Workspace', { ...DEFAULTS, domains: { staff: 'example.org', students: '' } } as never)).toEqual([]);
  });

  it('sections without required fields never block', () => {
    expect(fieldsIn('Schedule').length).toBeGreaterThan(0);
    expect(missingRequired('Schedule', DEFAULTS as never)).toEqual([]);
  });
});

describe('programSettingsProblem — a path the spawn guard would refuse is not saved', () => {
  it('passes a patch that names no program, or allowed ones', () => {
    expect(programSettingsProblem({ domains: { staff: 'example.org' } })).toBeNull();
    expect(programSettingsProblem({ gamPath: '/opt/gam7/gam' })).toBeNull();
    expect(programSettingsProblem({ ai: { command: ['claude'] } })).toBeNull();
    expect(programSettingsProblem({ ai: { command: ['/usr/local/bin/codex'] } })).toBeNull();
    // An emptied program list means "the engine default".
    expect(programSettingsProblem({ ai: { command: [] } })).toBeNull();
  });
  it('refuses a GAM path outside the allow-list, or a blank one', () => {
    expect(programSettingsProblem({ gamPath: '/bin/bash' })).toMatch(/must name the gam/);
    expect(programSettingsProblem({ gamPath: '/tmp/gam' })).toMatch(/install directory/);
    expect(programSettingsProblem({ gamPath: '/opt/../tmp/gam' })).toMatch(/plain absolute path/);
    expect(programSettingsProblem({ gamPath: '' })).toMatch(/not set/);
  });
  it('refuses an AI program that is not claude/codex in an allowed place', () => {
    expect(programSettingsProblem({ ai: { command: ['/bin/sh'] } })).toMatch(/supported agent CLI/);
    expect(programSettingsProblem({ ai: { command: ['/tmp/claude'] } })).toMatch(/install directory/);
  });
});

describe('domainSettingsProblem — the staff domain goes unquoted into every sweep suffix', () => {
  it('passes plain domain names and a blank student domain', () => {
    expect(domainSettingsProblem({ domains: { staff: 'example.org', students: 'students.example.org' } })).toBeNull();
    expect(domainSettingsProblem({ domains: { staff: 'Example.ORG', students: '' } })).toBeNull();
    expect(domainSettingsProblem({ gamPath: '/opt/gam7/gam' })).toBeNull();
  });
  it('refuses anything that is not a host name', () => {
    for (const bad of ['example.org OR', 'example.org -subject:x', 'example', '@example.org', 'exa mple.org', '-example.org', 'example.org.']) {
      expect(domainSettingsProblem({ domains: { staff: bad } })).toMatch(/plain domain name/);
    }
    expect(domainSettingsProblem({ domains: { staff: 'example.org', students: 'students.example.org OR' } })).toMatch(/student domain/);
  });
  it('does not judge a value re-posted unchanged, so a malformed stored domain cannot make the tab unsaveable', () => {
    const stored = { staff: '@example.org', students: 'students.example.org.' };
    expect(domainSettingsProblem({ domains: { staff: '@example.org', students: 'students.example.org.' } }, stored)).toBeNull();
    expect(domainSettingsProblem({ domains: { staff: ' @Example.org ' } }, stored)).toBeNull();
    // A NEW value is still held to a plain host name.
    expect(domainSettingsProblem({ domains: { staff: '@other.org' } }, stored)).toMatch(/plain domain name/);
    expect(domainSettingsProblem({ domains: { staff: 'example.org OR' } }, { staff: 'example.org' })).toMatch(/plain domain name/);
    expect(domainSettingsProblem({ domains: { staff: 'example.org OR' } }, { staff: '' })).toMatch(/plain domain name/);
  });
});
