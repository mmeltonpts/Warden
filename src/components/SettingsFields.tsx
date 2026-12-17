import { dig, fieldsIn, isRequired } from '@/lib/settings-form';
import { settingHelpId } from '@/lib/help';
import { HelpTip } from '@/components/HelpTip';

/**
 * The input for every field in one section. Values come from masked display settings.
 *
 * Each field's `help:` text (src/lib/settings.ts) is shown twice on purpose: in full under the
 * input, where it is read while configuring, and behind the "?" beside the label, which links to the
 * same entry in the help guide (/help#setting.<key>). The guide builds its Settings section from the
 * same field definitions, so the three cannot drift. The "?" sits outside the <label>: a button
 * inside a label would become the label's control.
 */
export function SettingsFields({ section, values }: { section: string; values: Record<string, unknown> }) {
  return (
    <>
      {fieldsIn(section).map((f) => {
        const val = dig(values, f.key);
        const input = 'mono w-full rounded border bg-bg-elevated px-3 py-1.5 text-sm';
        const id = `setting-${f.key}`;
        const help = 'help' in f && typeof f.help === 'string' ? f.help : '';
        return (
          <div key={f.key} className="card">
            <div className="mb-1 flex flex-wrap items-center gap-1 text-sm">
              <label htmlFor={id} className="font-medium">
                {f.label}
              </label>
              {isRequired(f) && <span className="text-xs text-text-muted">(required)</span>}
              {help && <HelpTip id={settingHelpId(f.key)} title={f.label} body={help} />}
            </div>
            {f.type === 'image' ? (
              <div className="space-y-2 text-sm">
                {typeof val === 'string' && val.startsWith('data:') ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img src={val} alt="Current logo" className="max-h-12 rounded border bg-white p-1" />
                ) : (
                  <span className="block text-xs text-text-muted">No logo set — the product name is shown as text.</span>
                )}
                <input
                  id={id}
                  name={f.key}
                  type="file"
                  accept="image/png,image/jpeg,image/gif,image/webp"
                  className="block w-full text-sm file:mr-3 file:rounded file:border file:bg-bg-elevated file:px-3 file:py-1 file:text-sm"
                />
                {typeof val === 'string' && val.startsWith('data:') && (
                  <label className="flex items-center gap-2 text-xs text-text-muted">
                    <input name={`${f.key}__remove`} type="checkbox" className="h-4 w-4" /> remove the current logo
                  </label>
                )}
              </div>
            ) : f.type === 'boolean' ? (
              <label className="flex items-center gap-2 text-sm">
                <input id={id} name={f.key} type="checkbox" defaultChecked={Boolean(val)} className="h-4 w-4" />
                <span className="text-xs text-text-muted">enabled</span>
              </label>
            ) : f.type === 'textarea' ? (
              <textarea
                id={id}
                name={f.key}
                rows={Math.min(16, Math.max(3, String(val ?? '').split('\n').length + 1))}
                defaultValue={val === undefined || val === null ? '' : String(val)}
                className={input}
              />
            ) : f.type === 'list' ? (
              <textarea
                id={id}
                name={f.key}
                rows={Math.min(10, Math.max(3, Array.isArray(val) ? val.length + 1 : 3))}
                defaultValue={Array.isArray(val) ? val.join('\n') : ''}
                className={input}
              />
            ) : f.type === 'select' && 'options' in f ? (
              <select id={id} name={f.key} defaultValue={String(val ?? '')} className={input}>
                {(f.options as readonly string[]).map((o) => (
                  <option key={o} value={o}>{o}</option>
                ))}
              </select>
            ) : (
              <input
                id={id}
                name={f.key}
                type={f.type === 'number' ? 'number' : 'text'}
                required={isRequired(f)}
                defaultValue={val === undefined || val === null ? '' : String(val)}
                className={input}
              />
            )}
            {help && <p className="mt-1.5 text-xs text-text-muted">{help}</p>}
          </div>
        );
      })}
    </>
  );
}
