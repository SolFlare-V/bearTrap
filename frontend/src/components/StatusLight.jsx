import React from 'react';

/** A status dot with a label and a value. The value is always text, so colour is never the only signal. */
export default function StatusLight({ ok, warn, label, value }) {
  return (
    <span className="inline-flex items-center gap-2 text-[15px]">
      <span className={`h-2.5 w-2.5 rounded-full ${ok ? 'bg-fill-ok' : warn ? 'bg-fill-amber' : 'bg-fill-bot'}`} aria-hidden="true" />
      <span className="text-cloud-3">{label}</span>
      <span className={`font-medium ${ok ? 'text-cloud' : warn ? 'text-sig-amber' : 'text-sig-bot'}`}>{value}</span>
    </span>
  );
}
