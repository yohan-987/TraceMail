export interface ApiEmailSummary {
  emailId: string;
  caseId: string | null;
  sender: string;
  senderDomain?: string;
  recipient: string;
  subject: string;
  threatScore: number;
  classification: string;
  status: string;
  riskLevel?: string;
  date: string;
  analysisStatus?: string;
}

// The shape returned by GET /api/v1/emails/:emailId — the full stored
// EmailRecord (Batch 1-4) plus `email`/`headers`/`urlDomainAnalysis`
// aliases and Batch 5C's `recommendations` (see backend
// toPublicEmailRecord + the GET /:emailId route handler). This is
// deliberately NOT the same flat shape as ApiEmailSummary (the list
// endpoint) — nested under `risk`/`mlAssessment`/`aiAssessment` instead
// of flattened to top-level fields. emailMapper.ts reads from whichever
// of the two shapes it's actually given.
export interface ApiRecommendation {
  action: string;
  priority: string;
  reason: string;
  supportingEvidence: string[];
}

export interface ApiEmailDetail {
  emailId: string;
  caseId: string | null;
  email?: {
    subject?: string | null;
    from?: Array<{ email?: string | null; displayName?: string | null }>;
    to?: Array<{ email?: string | null }>;
    date?: string | null;
  } | null;
  authentication?: {
    spf?: { result?: string } | null;
    dkim?: { result?: string } | null;
    dmarc?: { result?: string } | null;
  } | null;
  risk?: {
    score?: number | null;
    level?: string | null;
    classification?: string | null;
    /** Fraction 0-1 — corroboration across independent categories, not a calibrated probability. */
    confidence?: number | null;
    /** Fraction 0-1 — how many of the five risk categories were AVAILABLE. */
    evidenceCoverage?: number | null;
    categoryScores?: Record<
      string,
      { score: number | null; status: string; evidence?: Array<{ message: string }> }
    > | null;
    status?: string;
  } | null;
  mlAssessment?: {
    model?: string | null;
    modelVersion?: string | null;
    classification?: string | null;
    probability?: number | null;
    status?: string;
  } | null;
  aiAssessment?: {
    summary?: string | null;
    attackType?: string | null;
    phishingIntent?: number | null;
    credentialHarvesting?: number | null;
    financialFraud?: number | null;
    impersonation?: number | null;
    socialEngineering?: number | null;
    aiContentScore?: number | null;
    recommendedActions?: Array<string | { action?: string; reason?: string }>;
    status?: string;
  } | null;
  iocs?: { ips?: string[]; domains?: string[]; urls?: string[]; hashes?: string[]; emails?: string[] } | null;
  explanations?: Array<{ message: string }>;
  recommendations?: ApiRecommendation[];
}

// A 401 on any data call means the session is gone (for example the backend
// restarted; sessions are held in memory). Listeners such as AuthContext react
// by signing the user out, instead of every page showing its own failure.
// Login, logout and /auth/me are deliberately not routed through here.
const unauthorizedListeners = new Set<() => void>();

export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(input, init);
  if (response.status === 401) {
    unauthorizedListeners.forEach((listener) => listener());
  }
  return response;
}

export interface ApiEmailListResponse {
  items: ApiEmailSummary[];
  pagination: {
    total: number;
    limit: number;
    offset: number;
  };
}

export async function getEmails(
  params: {
    search?: string;
    status?: string;
    classification?: string;
    caseId?: string;
    limit?: number;
    offset?: number;
    sort?: "date" | "threatScore";
  } = {}
): Promise<ApiEmailListResponse> {
  const query = new URLSearchParams();

  if (params.search) query.set("search", params.search);
  if (params.status) query.set("status", params.status);
  if (params.classification) {
    query.set("classification", params.classification);
  }
  if (params.caseId) query.set("caseId", params.caseId);
  if (params.limit !== undefined) {
    query.set("limit", String(params.limit));
  }
  if (params.offset !== undefined) {
    query.set("offset", String(params.offset));
  }
  if (params.sort) query.set("sort", params.sort);

  const queryString = query.toString();
  const url = `/api/v1/emails${queryString ? `?${queryString}` : ""}`;

  const response = await apiFetch(url, { credentials: "include" });

  if (!response.ok) {
    throw new Error(`Failed to load emails: ${response.status}`);
  }

  return response.json();
}

export async function getEmail(emailId: string) {
  // Defensive shared-layer guard: never let a malformed caller (undefined,
  // null, empty string, or an accidentally-stringified object) reach the
  // network as `/api/v1/emails/undefined` or similar. Fail fast and
  // explicitly instead, so callers' existing .catch() handlers surface a
  // clear error rather than a confusing 404.
  if (typeof emailId !== "string" || emailId.trim() === "") {
    throw new Error(
      `getEmail requires a non-empty emailId string, received: ${JSON.stringify(emailId)}`
    );
  }

  const response = await apiFetch(
    `/api/v1/emails/${encodeURIComponent(emailId)}`,
    { credentials: "include" }
  );

  if (!response.ok) {
    throw new Error(`Failed to load email: ${response.status}`);
  }

  return response.json();
}

// The shape returned by GET /api/v1/emails/:emailId/report (Batch 6).
// Mirrors backend src/analyzers/reportBuilder.ts's ForensicReportContent
// exactly — kept as its own type (not reused from ApiEmailDetail) since
// the report is a distinct, purpose-built projection, not the raw
// stored record.
export interface ApiForensicReport {
  emailId: string;
  generatedAt: string;
  caseInformation: { emailId: string; caseId: string | null; filename: string; generatedAt: string };
  evidenceIntegrity: {
    sha256: string;
    fileSizeBytes: number;
    collectedAt: string;
    storagePath: string;
    note: string;
  };
  emailMetadata: {
    subject: string | null;
    from: Array<{ displayName: string | null; email: string; localPart: string; domain: string }>;
    to: Array<{ displayName: string | null; email: string; localPart: string; domain: string }>;
    date: string | null;
    messageId: string | null;
    attachmentCount: number;
    status: "AVAILABLE" | "UNAVAILABLE";
  };
  authentication: {
    spf: { result: string; raw: string | null } | null;
    dkim: { result: string; raw: string | null } | null;
    dmarc: { result: string; policy: string | null; raw: string | null } | null;
    status: "AVAILABLE" | "UNAVAILABLE";
  };
  headerForensics: {
    status: string;
    anomalyCount: number;
    anomalies: { type: string; severity: string; message: string; provenance: string }[];
    receivedHopCount: number;
    receivedChain: {
      hop: number;
      fromHostname: string | null;
      fromIp: string | null;
      byHostname: string | null;
      timestampIso: string | null;
    }[];
  };
  threatAssessment: {
    score: number | null;
    level: string | null;
    classification: string | null;
    confidence: number | null;
    evidenceCoverage: number | null;
    categoryScores: Record<string, { score: number | null; status: string }> | null;
    status: "AVAILABLE" | "INSUFFICIENT_EVIDENCE";
  };
  iocs: {
    ips: string[];
    domains: string[];
    urls: string[];
    hashes: string[];
    emails: string[];
    status: "AVAILABLE" | "UNAVAILABLE";
  };
  urlDomainAnalysis: {
    urls: { url: string; hostname: string; riskNotes: string[] }[];
    domains: { domain: string; lookalikeOf: string | null; similarityScore: number | null }[];
    status: "AVAILABLE" | "NOT_APPLICABLE" | "UNAVAILABLE";
  };
  infrastructure: {
    candidateIp: string | null;
    country: string | null;
    region: string | null;
    city: string | null;
    isp: string | null;
    asn: string | null;
    confidence: number | null;
    status: string;
    interpretation: string | null;
  } | null;
  mlAiAssessment: {
    ml: {
      model: string | null;
      modelVersion: string | null;
      classification: string | null;
      probability: number | null;
      status: string;
    } | null;
    ai: {
      status: string;
      attackType: string | null;
      summary: string | null;
      phishingIntent: number | null;
      credentialHarvesting: number | null;
      financialFraud: number | null;
      impersonation: number | null;
      socialEngineering: number | null;
      malwareDelivery: number | null;
      aiContentScore: number | null;
      provenance: string;
    } | null;
  };
  whyFlagged: { type: string; severity: string; category: string; message: string; provenance: string; weight: number }[];
  recommendedActions: ApiRecommendation[];
  relatedCampaign: {
    campaignId: string | null;
    confidence: number;
    relatedEmailIds: string[];
    sharedIndicators: string[];
    sharedInfrastructure: string[];
    reasons: string[];
    available: boolean;
  };
  limitations: string[];
}

// The shape returned by GET /api/v1/emails/:emailId/related (Batch 5B).
export interface ApiRelatedEmails {
  emailId: string;
  campaignId: string | null;
  confidence: number;
  relatedEmailIds: string[];
  sharedIndicators: string[];
  sharedInfrastructure: string[];
  reasons: string[];
}

export async function getRelatedEmails(emailId: string): Promise<ApiRelatedEmails> {
  if (typeof emailId !== "string" || emailId.trim() === "") {
    throw new Error(
      `getRelatedEmails requires a non-empty emailId string, received: ${JSON.stringify(emailId)}`
    );
  }

  const response = await apiFetch(`/api/v1/emails/${encodeURIComponent(emailId)}/related`, {
    credentials: "include",
  });

  if (!response.ok) {
    throw new Error(`Failed to load related emails: ${response.status}`);
  }

  return response.json();
}

export async function getEmailReport(emailId: string): Promise<ApiForensicReport> {
  if (typeof emailId !== "string" || emailId.trim() === "") {
    throw new Error(
      `getEmailReport requires a non-empty emailId string, received: ${JSON.stringify(emailId)}`
    );
  }

  const response = await apiFetch(`/api/v1/emails/${encodeURIComponent(emailId)}/report`, {
    credentials: "include",
  });

  if (!response.ok) {
    throw new Error(`Failed to load report: ${response.status}`);
  }

  return response.json();
}

export async function scanEmail(file: File) {
  const formData = new FormData();
  formData.append("file", file);

  const response = await apiFetch("/api/v1/emails/scan", {
    method: "POST",
    body: formData,
    credentials: "include",
  });

  if (!response.ok) {
    throw new Error(`Scan failed: ${response.status}`);
  }

  return response.json();
}
// The shape returned by GET /api/v1/gmail/status (Batch 1 Gmail polling).
// `configured` is false whenever the backend's GMAIL_CLIENT_ID /
// GMAIL_CLIENT_SECRET / GMAIL_REFRESH_TOKEN env vars aren't all set — in
// that case lastPollAt/lastPollMessageCount are always null, since polling
// never started. `lastPollMessageCount` can itself be null even when
// configured, if the most recent poll cycle failed outright (see
// gmailClient.ts's pollInbox catch path) — that's a distinct state from
// "polled successfully, found 0 new messages" (which is 0, not null).
// Unauthenticated liveness probe (GET /api/v1/health). Deliberately plain
// fetch, not apiFetch: a failure here means "backend unreachable", and it
// must never be mistaken for an expired session.
export async function getBackendHealth(): Promise<boolean> {
  try {
    const response = await fetch("/api/v1/health", {
      signal: AbortSignal.timeout(5000),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export interface ApiGmailStatus {
  configured: boolean;
  lastPollAt: string | null;
  lastPollMessageCount: number | null;
}

export async function getGmailStatus(): Promise<ApiGmailStatus> {
  const response = await apiFetch("/api/v1/gmail/status", { credentials: "include" });

  if (!response.ok) {
    throw new Error(`Failed to load Gmail status: ${response.status}`);
  }

  return response.json();
}

// Matches the backend's InfrastructureGraphNode/Edge/InfrastructureGraph
// types exactly (schemas/types.ts) — a Cytoscape-ready derived graph for
// one stored email, built from analyzers/infrastructureGraph.ts.
export type ApiInfrastructureGraphNodeType =
  | "EMAIL"
  | "EMAIL_ADDRESS"
  | "DOMAIN"
  | "URL"
  | "IP"
  | "ASN"
  | "ORGANIZATION"
  | "GEOLOCATION";

export type ApiGraphProvenance =
  | "OBSERVED"
  | "DETERMINISTIC_ANALYSIS"
  | "EXTERNAL_INTELLIGENCE"
  | "INFERRED";

export interface ApiInfrastructureGraphNode {
  id: string;
  type: ApiInfrastructureGraphNodeType;
  label: string;
  status?: string;
  /** Prompt 10 — derived display flag for the graph's suspicious-only
   *  filter. Not a risk score; see backend infrastructureGraph.ts. */
  suspicious?: boolean;
  metadata?: Record<string, unknown>;
}

export interface ApiInfrastructureGraphEdge {
  source: string;
  target: string;
  relationship: string;
  provenance: ApiGraphProvenance;
  evidence?: string[];
}

export interface ApiInfrastructureGraph {
  nodes: ApiInfrastructureGraphNode[];
  edges: ApiInfrastructureGraphEdge[];
}

export async function getEmailGraph(emailId: string): Promise<ApiInfrastructureGraph> {
  if (typeof emailId !== "string" || emailId.trim() === "") {
    throw new Error(
      `getEmailGraph requires a non-empty emailId string, received: ${JSON.stringify(emailId)}`
    );
  }

  const response = await apiFetch(`/api/v1/emails/${encodeURIComponent(emailId)}/graph`, {
    credentials: "include",
  });

  if (!response.ok) {
    throw new Error(`Failed to load infrastructure graph: ${response.status}`);
  }

  // The backend wraps this as { emailId, graph: { nodes, edges } } — see
  // routes/emails.ts's GET /emails/:emailId/graph handler. Unwrapped here
  // so callers get exactly the InfrastructureGraph shape, matching every
  // other getX function in this file returning its resource directly
  // rather than its envelope.
  const data = await response.json();
  return data.graph;
}

// Frontend F5 — Backend Batch 5's session-cookie auth is now live and
// already enforced: emailsRouter and gmailRouter both call
// requireAuth(), so every fetch above needed credentials: "include"
// added (done above) or those calls would 401 with no cookie ever
// sent/received. Real contract, confirmed directly from
// routes/auth.ts and middleware/requireAuth.ts — not a guess:
//   POST /api/v1/auth/login  { username, password } -> 200
//     { authenticated: true, username } on success, or a thrown
//     ApiError (non-2xx) on bad credentials — the exact status code
//     isn't hardcoded here; login() below treats any non-ok response
//     as failure, which is correct regardless of whether that's 401
//     or something else.
//   POST /api/v1/auth/logout -> always 200
//     { authenticated: false, username: null }
//   GET  /api/v1/auth/me -> always 200 (never 401), body reflects the
//     actual session state: { authenticated, username }
export interface ApiAuthStatus {
  authenticated: boolean;
  username: string | null;
}

export async function getAuthStatus(): Promise<ApiAuthStatus> {
  const response = await fetch("/api/v1/auth/me", { credentials: "include" });

  if (!response.ok) {
    // /auth/me is documented to always return 200 — a non-ok response
    // here means something is actually broken (network, wrong base
    // URL, etc.), not "not logged in". Treat it as unauthenticated
    // rather than throwing, since a transient failure here must never
    // crash app boot — AuthProvider's mount effect just falls back to
    // the logged-out state and the login page handles it from there.
    return { authenticated: false, username: null };
  }

  return response.json();
}

export async function login(username: string, password: string): Promise<ApiAuthStatus> {
  const response = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ username, password }),
  });

  if (!response.ok) {
    throw new Error("Invalid username or password.");
  }

  return response.json();
}

export async function logout(): Promise<void> {
  const response = await fetch("/api/v1/auth/logout", {
    method: "POST",
    credentials: "include",
  });

  if (!response.ok) {
    throw new Error(`Logout failed: ${response.status}`);
  }
}
