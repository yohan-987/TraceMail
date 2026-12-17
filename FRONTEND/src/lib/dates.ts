// Email dates arrive as ISO strings. Show them in a fixed, readable UTC form
// and sort them as instants, not as text. Anything unparseable is shown as
// received rather than guessed at; an empty value is shown as unavailable.
export function formatEmailDate(value: string | null | undefined): string {
  if (!value || value.trim() === '') return '—';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return `${parsed.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** Epoch millis for sorting; unparseable or missing dates sort as oldest. */
export function emailDateValue(value: string | null | undefined): number {
  const t = value ? new Date(value).getTime() : NaN;
  return Number.isNaN(t) ? Number.NEGATIVE_INFINITY : t;
}
