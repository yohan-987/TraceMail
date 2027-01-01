import type { AuthResultValue, EmailStatus } from '@/types/email';

// Single source of truth for how an email's verdict and authentication
// results are shown. Pages used to re-derive these with `score >= 60`
// and `status === 'pass'` checks, which collapsed four verdicts into
// two and made softfail / neutral / missing results look like a pass.

export type VerdictBadge = 'neutral' | 'danger' | 'warning' | 'success' | 'active' | 'critical';

export interface VerdictView {
  /** Short upper-case label, e.g. "MALICIOUS". */
  label: string;
  badge: VerdictBadge;
  /** Tailwind text colour for scores/values tied to this verdict. */
  textClass: string;
  /** True only when the verdict should be drawn in the alert (red) palette. */
  isAlert: boolean;
}

const VERDICTS: Record<EmailStatus, VerdictView> = {
  malicious: { label: 'MALICIOUS', badge: 'critical', textClass: 'text-accent-400', isAlert: true },
  suspicious: { label: 'SUSPICIOUS', badge: 'warning', textClass: 'text-amber-400', isAlert: true },
  safe: { label: 'SAFE', badge: 'success', textClass: 'text-emerald-400', isAlert: false },
  inconclusive: { label: 'INCONCLUSIVE', badge: 'neutral', textClass: 'text-ink-400', isAlert: false },
};

export function verdictView(status: EmailStatus): VerdictView {
  return VERDICTS[status] ?? VERDICTS.inconclusive;
}

/** Badge variant for the classification text, following the verdict. */
export function classificationBadge(status: EmailStatus): VerdictBadge {
  return status === 'malicious' ? 'danger' : verdictView(status).badge;
}

/** Score text; an email with no score is "—", never a fake 0. */
export function scoreText(status: EmailStatus, score: number): string {
  return status === 'inconclusive' ? '—' : String(Math.round(score));
}

export type AuthDisplayTone = 'good' | 'bad' | 'warn' | 'unknown';

/**
 * Only an explicit pass is good. fail/permerror are bad; softfail is a
 * warning (the domain owner says "probably not authorised"); neutral,
 * temperror, none and anything unrecognised are unknown. A missing result
 * must never look like success.
 */
export function authDisplayTone(result: string | null | undefined): AuthDisplayTone {
  switch ((result ?? '').toLowerCase()) {
    case 'pass':
      return 'good';
    case 'fail':
    case 'permerror':
      return 'bad';
    case 'softfail':
      return 'warn';
    default:
      return 'unknown';
  }
}

export const AUTH_TONE_TEXT: Record<AuthDisplayTone, string> = {
  good: 'text-emerald-400',
  bad: 'text-accent-400',
  warn: 'text-amber-400',
  unknown: 'text-ink-400',
};

export const AUTH_TONE_DOT: Record<AuthDisplayTone, string> = {
  good: 'bg-emerald-500',
  bad: 'bg-accent-600 accent-glow-sm',
  warn: 'bg-amber-500',
  unknown: 'bg-ink-600',
};

export const AUTH_TONE_BOX: Record<AuthDisplayTone, string> = {
  good: 'border-emerald-700/20 bg-emerald-700/5',
  bad: 'border-accent-700/25 bg-accent-700/5',
  warn: 'border-amber-700/25 bg-amber-700/5',
  unknown: 'border-base-500/30 bg-base-700/30',
};

const KNOWN_AUTH: ReadonlySet<string> = new Set([
  'pass',
  'fail',
  'softfail',
  'neutral',
  'temperror',
  'permerror',
  'none',
  'unknown',
]);

/** Keeps the backend's real result; absent or unrecognised becomes 'none'. */
export function normalizeAuthResult(result: string | null | undefined): AuthResultValue {
  const r = (result ?? '').toLowerCase();
  return KNOWN_AUTH.has(r) ? (r as AuthResultValue) : 'none';
}

/** Display label; the grey tone (not the wording) marks it as unverified. */
export function authLabel(result: string | null | undefined): string {
  const r = (result ?? '').trim();
  return r === '' ? 'NONE' : r.toUpperCase();
}
