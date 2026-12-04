import React, { useEffect, useState } from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';
import { applyPref, getPref, setPref, watchSystem } from '@/dashboard/theme.js';

const OPTIONS = [
  { value: 'system', label: 'System', Icon: Monitor },
  { value: 'light', label: 'Light', Icon: Sun },
  { value: 'dark', label: 'Dark', Icon: Moon },
];

/** Three-way theme control: follow the system, or force light or dark. */
export default function ThemeSwitch({ className = '' }) {
  const [pref, setPrefState] = useState(getPref);

  useEffect(() => {
    applyPref(pref);
    return watchSystem();
  }, [pref]);

  return (
    <div role="radiogroup" aria-label="Colour theme" className={`inline-flex rounded border border-deck-500 bg-deck-800 p-0.5 ${className}`}>
      {OPTIONS.map(({ value, label, Icon }) => {
        const active = pref === value;
        return (
          <button
            key={value}
            type="button"
            role="radio"
            aria-checked={active}
            title={label}
            onClick={() => {
              setPref(value);
              setPrefState(value);
            }}
            className={`inline-flex min-h-[1.75rem] items-center gap-1.5 rounded-sm px-2.5 py-1 text-sm transition-colors ${
              active ? 'bg-fill-amber font-bold text-strip-ink' : 'text-cloud-2 hover:bg-deck-700 hover:text-hi'
            }`}
          >
            <Icon size={15} aria-hidden="true" />
            <span className="sr-only sm:not-sr-only">{label}</span>
          </button>
        );
      })}
    </div>
  );
}
