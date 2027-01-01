import type { ApiEmailSummary, ApiEmailDetail } from './api';
import type { ScannedEmail, EmailStatus } from '@/types/email';
import { normalizeAuthResult } from '@/lib/verdict';

// Accepts EITHER shape GET /api/v1/emails can return:
//  - ApiEmailSummary: the flat lightweight list-row projection from
//    GET /api/v1/emails (sender/subject/threatScore/riskLevel at the
//    top level).
//  - ApiEmailDetail: the full per-email record from
//    GET /api/v1/emails/:emailId (nested under risk/mlAssessment/
//    aiAssessment/email, plus Batch 5C's `recommendations`).
// Root cause of the historical "Cannot read properties of undefined
// (reading 'split')" crash: this mapper used to assume every caller
// passed the flat summary shape and called `apiEmail.sender.split('@')`
// unguarded. ScannerPage.tsx (and anywhere else that calls getEmail())
// passes the full detail shape, which has no top-level `sender` at
// all — so `.sender` was `undefined` and `.split()` threw. Every field
// below is now derived through a safe fallback chain across both
// shapes instead of assuming one.
// getEmail()'s return type is intentionally left as the implicit `any`
// from response.json() (unchanged from before this fix) so this type
// change stays scoped to the mapper and doesn't ripple into unrelated
// callers (e.g. ForensicsPage.tsx has its own local BackendEmailDetail
// shape). Both ApiEmailSummary and ApiEmailDetail fields are optional
// here — a real caller only ever has ONE of the two shapes, never both.
type ApiEmailAny = Partial<ApiEmailSummary> & Partial<ApiEmailDetail> & { emailId: string };

// Extracted IOCs from the detail record, listed without a reputation
// verdict: the extraction step knows the values exist, not that they are
// bad, so they are 'unknown' rather than guessed clean or malicious.
function mapIocs(iocs: ApiEmailDetail['iocs']): ScannedEmail['indicators'] {
  if (!iocs) return [];
  const groups: Array<[ScannedEmail['indicators'][number]['type'], string[] | undefined]> = [
    ['IP', iocs.ips],
    ['Domain', iocs.domains],
    ['URL', iocs.urls],
    ['Hash', iocs.hashes],
    ['Email', iocs.emails],
  ];
  return groups.flatMap(([type, values]) =>
    (values ?? []).map((value) => ({
      id: `${type}:${value}`,
      type,
      value,
      reputation: 'unknown' as const,
      source: 'extraction',
      firstSeen: '',
      lastSeen: '',
      tags: [],
    }))
  );
}

// Derives the 4-value UI status from the canonical classification; the
// risk level is only a fallback for an unrecognised classification, and
// a missing score or classification is 'inconclusive', never 'safe'.
export function deriveEmailStatus(
  rawScore: number | null,
  classification: string,
  riskLevel: string
): EmailStatus {
  const normalizedClassification = classification.toLowerCase();
  const normalizedLevel = String(riskLevel).toLowerCase();

  let uiStatus: EmailStatus;
  if (rawScore === null || classification === 'Unknown') {
    uiStatus = 'inconclusive';
  } else if (normalizedClassification === 'legitimate') {
    uiStatus = 'safe';
  } else if (normalizedClassification === 'suspicious') {
    uiStatus = 'suspicious';
  } else if (
    normalizedClassification === 'phishing' ||
    normalizedClassification === 'impersonation' ||
    normalizedClassification === 'financial_fraud' ||
    normalizedClassification === 'suspicious_authentication'
  ) {
    uiStatus = 'malicious';
  } else if (normalizedLevel === 'critical' || normalizedLevel === 'high' || normalizedLevel === 'moderate') {
    // Unrecognized classification string (e.g. a future backend value
    // this mapping hasn't been updated for yet) — fall back to the
    // level band rather than silently defaulting to 'safe'.
    uiStatus = 'suspicious';
  } else if (normalizedLevel === 'low') {
    uiStatus = 'safe';
  } else {
    uiStatus = 'inconclusive';
  }
  return uiStatus;
}

export function mapApiEmailToUiEmail(apiEmail: ApiEmailAny): ScannedEmail {
  const detailFrom = apiEmail.email?.from?.[0];
  const detailTo = apiEmail.email?.to?.[0];

  const sender = apiEmail.sender ?? detailFrom?.email ?? '';
  const subject = apiEmail.subject ?? apiEmail.email?.subject ?? '';
  const recipient = apiEmail.recipient ?? detailTo?.email ?? '';
  const date = apiEmail.date ?? apiEmail.email?.date ?? '';

  const rawScore = apiEmail.threatScore ?? apiEmail.risk?.score ?? null;
  const threatScore = rawScore ?? 0;
  const classification = apiEmail.classification ?? apiEmail.risk?.classification ?? 'Unknown';
  const riskLevel = apiEmail.riskLevel ?? apiEmail.risk?.level ?? 'UNKNOWN';

  // Derive the UI's 4-value status from the backend's CANONICAL
  // `classification` field — the fused verdict that Findings 1-4
  // (docs/audit/PHASE1-AUDIT.md) fixed to correctly distinguish, e.g.,
  // a "moderate"-scoring email made of only weak evidence (classifies
  // "legitimate") from one with a real signal (classifies "suspicious")
  // at the exact same score/level. Mapping off `riskLevel` bands alone
  // — the previous approach — loses that distinction entirely and, in
  // the reported regression, didn't even cover the "moderate" band: any
  // level value other than "critical"/"high" silently fell through to
  // the default of 'safe', turning a MODERATE/SUSPICIOUS email into a
  // false "Safe" badge. `riskLevel` is now consulted only as a fallback
  // for a classification value this mapping doesn't recognize, never as
  // the primary signal — and a genuinely missing score/classification
  // (every risk category UNAVAILABLE) is 'inconclusive', not defaulted
  // to 'safe'.
  const uiStatus = deriveEmailStatus(rawScore, classification, riskLevel);

  return {
    id: apiEmail.emailId,
    caseId: apiEmail.caseId || '', // Prevents the null crash
    subject,
    sender,
    senderName: sender ? sender.split('@')[0] : '',
    senderDomain: apiEmail.senderDomain || (sender ? sender.split('@')[1] || '' : ''),
    recipient,
    date,
    size: 'N/A', // Placeholder for list view
    threatScore,
    status: uiStatus,
    classification,
    riskLevel,

    // Only present when the full per-email detail was fetched — the
    // list summary doesn't carry authentication/explanations at all.
    threatSummary: apiEmail.aiAssessment?.summary || 'Data loaded from summary API.',
    spf: normalizeAuthResult(apiEmail.authentication?.spf?.result),
    dkim: normalizeAuthResult(apiEmail.authentication?.dkim?.result),
    dmarc: normalizeAuthResult(apiEmail.authentication?.dmarc?.result),
    authenticationSummary: '',
    whyFlagged: (apiEmail.explanations ?? []).map((e) => e.message),
    senderAnomalies: [],
    headers: {},
    receivedChain: [],
    indicators: mapIocs(apiEmail.iocs),
    infraNodes: [],
    infraEdges: [],
    geoData: [],
    reportSections: [],

    // Batch 4/5C fields — only ever populated from the full detail
    // shape; left undefined (not defaulted) when unavailable, so the UI
    // can distinguish "not fetched" from "fetched, genuinely unavailable".
    confidence: apiEmail.risk?.confidence,
    evidenceCoverage: apiEmail.risk?.evidenceCoverage,
    mlProbability: apiEmail.mlAssessment?.probability,
    mlStatus: apiEmail.mlAssessment?.status,
    aiSummary: apiEmail.aiAssessment?.summary,
    aiStatus: apiEmail.aiAssessment?.status,
    attackType: apiEmail.aiAssessment?.attackType,
    recommendedActions: apiEmail.recommendations,
  };
}