import { useState, useEffect, useMemo } from 'react';
import { useLocation } from 'react-router-dom';
import { isSameOrSubdomain } from '@/lib/domainMatch';
import { Flag, Search, Filter, Globe, Link2, Hash, Mail, Server, X, ShieldQuestion, AlertTriangle } from 'lucide-react';
import { Card, SectionLabel, Badge, Divider } from '@/components/ui/Primitives';
import { useActiveCase } from '@/context/ActiveCaseContext';
import { InvestigationShell } from '@/components/InvestigationShell';
import {
  InvestigationWorkspace,
  PreviewField,
  PreviewInvestigateButton,
} from '@/components/InvestigationWorkspace';
import { cn } from '@/lib/utils';
import { getEmail as fetchEmailDetails } from '@/api/api';
import { DetailLoadError } from '@/components/DetailLoadError';
import { useRouteEmailId } from '@/lib/useRouteEmailId';

const IOC_TYPES = ['IP', 'Domain', 'URL', 'Hash', 'Email'] as const;
type IocType = (typeof IOC_TYPES)[number];

const typeFilters = ['ALL', ...IOC_TYPES] as const;
const typeIcons: Record<string, typeof Globe> = {
  IP: Server,
  Domain: Globe,
  URL: Link2,
  Hash: Hash,
  Email: Mail,
};
const typeSectionLabel: Record<IocType, string> = {
  IP: 'IP Addresses',
  Domain: 'Domains',
  URL: 'URLs',
  Hash: 'Hashes',
  Email: 'Email Addresses',
};

export interface ThreatIndicator {
  id: string;
  type: IocType;
  value: string;
  reputation: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  source: string;
  firstSeen: string;
  tags: string[];
}

function statusLabel(rep: ThreatIndicator['reputation']): string {
  switch (rep) {
    case 'malicious': return 'Malicious';
    case 'suspicious': return 'Suspicious';
    case 'clean': return 'Verified';
    case 'unknown': return 'Not assessed';
  }
}

function statusColor(rep: ThreatIndicator['reputation']): string {
  switch (rep) {
    case 'malicious': return 'text-accent-400';
    case 'suspicious': return 'text-amber-400';
    case 'clean': return 'text-emerald-400';
    case 'unknown': return 'text-ink-500';
  }
}

function statusDot(rep: ThreatIndicator['reputation']): string {
  switch (rep) {
    case 'malicious': return 'bg-accent-600';
    case 'suspicious': return 'bg-amber-500';
    case 'clean': return 'bg-emerald-500';
    case 'unknown': return 'bg-ink-600';
  }
}

const severityRank: Record<ThreatIndicator['reputation'], number> = {
  malicious: 0, suspicious: 1, clean: 2, unknown: 3,
};

interface DetailField {
  label: string;
  value: string | null;
  /** Frontend F3 (Batch 2) — flags a present, risk-elevating value (e.g. a
   *  domain registered under 60 days ago) with the same amber warning
   *  treatment this page already uses for 'suspicious' reputation. Only
   *  applies when value is non-null — an UNAVAILABLE value is neutral,
   *  never a warning, since absence of data isn't itself a risk signal. */
  variant?: 'warning';
}

// Reputation here only reflects what the backend actually found. Nothing in
// the pipeline vouches for an indicator, so no indicator is ever "clean":
// a successful GeoIP/WHOIS lookup says where or how old something is, not
// that it is safe. Unflagged indicators stay 'unknown' (not assessed), and
// there is no source for a confirmed 'malicious' verdict at this level.
function reputationForIoc(type: IocType, value: string, apiData: any): ThreatIndicator['reputation'] {
  if (type === 'Domain') {
    const intel = apiData?.infrastructure?.domainIntelligence?.find((d: any) => d.domain === value);
    const analysis = apiData?.domainAnalysis?.domains?.find((d: any) => d.domain === value);
    const newlyRegistered =
      intel?.status === 'AVAILABLE' && intel.domainAgeDays !== null && intel.domainAgeDays < 60;
    if (newlyRegistered || analysis?.lookalikeOf || analysis?.isPunycode) return 'suspicious';
    return 'unknown';
  }

  if (type === 'URL') {
    const urlEntry = apiData?.urlAnalysis?.urls?.find((u: any) => u.url === value);
    return urlEntry?.riskNotes && urlEntry.riskNotes.length > 0 ? 'suspicious' : 'unknown';
  }

  return 'unknown';
}

function mapDetailedApiToIndicators(apiData: any): ThreatIndicator[] {
  const indicators: ThreatIndicator[] = [];
  const iocs = apiData.iocs || {};

  const mapGroup = (items: string[], type: IocType, source: string) => {
    (items || []).forEach((value, index) => {
      indicators.push({
        id: `${type}-${index}-${value}`,
        type,
        value,
                reputation: reputationForIoc(type, value, apiData),
        source,
        // Only this email's scan is known; there is no cross-email history here.
        firstSeen: apiData.createdAt || 'Unknown',
        tags: []
      });
    });
  };

  mapGroup(iocs.ips, 'IP', 'Header Analysis');
  mapGroup(iocs.domains, 'Domain', 'Domain Extraction');
  mapGroup(iocs.urls, 'URL', 'Body Parsing');
  mapGroup(iocs.hashes, 'Hash', 'Attachment Scanner');
  mapGroup(iocs.emails, 'Email', 'Header Analysis');

  return indicators;
}

/**
 * Frontend F3 (Batch 2) — domainAgeDays is null whenever WHOIS returned
 * nothing (including a privacy/proxy-redacted registration, which hides
 * the creation date on exactly the newly-registered domains this signal
 * exists to catch). Per the platform's own evidence-availability rule,
 * null must render as a distinct UNAVAILABLE state — never as "0 days"
 * or silently omitted, since either would misrepresent a domain that
 * was never actually checked as one that's provably not new.
 */
function domainAgeField(domainAgeDays: number | null): DetailField {
  if (domainAgeDays === null) {
    return { label: 'Domain Age', value: null };
  }
  const friendly =
    domainAgeDays >= 365
      ? `~${Math.floor(domainAgeDays / 365)} year${Math.floor(domainAgeDays / 365) === 1 ? '' : 's'} ago`
      : `~${domainAgeDays} day${domainAgeDays === 1 ? '' : 's'} ago`;
  return {
    label: 'Domain Age',
    value: `Registered ${friendly}`,
    // Under 60 days matches this same signal's own risk threshold
    // (see riskEngine.ts / the platform doc's WHOIS section) — flagged
    // with the same amber warning treatment as other risk-elevating
    // fields on this page, not a bespoke color introduced just for this.
    variant: domainAgeDays < 60 ? 'warning' : undefined,
  };
}

function getIocDetailFields(ioc: ThreatIndicator, emailData: any): DetailField[] {
  if (ioc.type === 'IP') {
    const ipIntel = emailData?.infrastructure?.ipIntelligence?.find((g: any) => g.ip === ioc.value) || {};
    return [
      { label: 'Address', value: ioc.value },
      { label: 'Classification', value: statusLabel(ioc.reputation) },
      { label: 'Country', value: ipIntel.country ?? null },
      { label: 'Region', value: ipIntel.region ?? null },
      { label: 'City', value: ipIntel.city ?? null },
      { label: 'ISP', value: ipIntel.isp ?? null },
      { label: 'ASN', value: ipIntel.asn ?? null },
      { label: 'Hosting / Organization', value: ipIntel.organization || ipIntel.hosting || null },
      { label: 'Confidence', value: null },
      { label: 'Evidence Source', value: ioc.source },
    ];
  }
  if (ioc.type === 'Domain') {
    const domainIntel = emailData?.infrastructure?.domainIntelligence?.find((d: any) => d.domain === ioc.value) || {};
    const analysis = emailData?.domainAnalysis?.domains?.find((d: any) => d.domain === ioc.value);
    // No analysis entry means it was never evaluated (unavailable), which is
    // different from evaluated and not a look-alike.
    const lookalikeResult = !analysis
      ? null
      : analysis.lookalikeOf
      ? `Resembles ${analysis.lookalikeOf}`
      : 'No look-alike detected';
    const parts = ioc.value.split('.');
    const tld = parts.length > 1 ? `.${parts[parts.length - 1]}` : null;
    return [
      { label: 'Domain', value: ioc.value },
      { label: 'TLD', value: tld },
      { label: 'Look-alike / Similarity Result', value: lookalikeResult },
      { label: 'DNS Information', value: domainIntel.resolvedIps?.join(', ') || null },
      { label: 'MX Information', value: domainIntel.mxHosts?.join(', ') || null },
      { label: 'Domain Intelligence', value: domainIntel.registrar || null },
      domainAgeField(domainIntel.domainAgeDays ?? null),
      { label: 'Evidence Source', value: ioc.source },
    ];
  }
  if (ioc.type === 'URL') {
    let hostname: string | null = null;
    let https: string | null = null;
    const structure: string[] = [];
    try {
      const u = new URL(ioc.value);
      hostname = u.hostname;
      https = u.protocol === 'https:' ? 'Yes' : 'No';
      if (u.search) structure.push('Contains query parameters');
      const depth = u.pathname.split('/').filter(Boolean).length;
      if (depth > 0) structure.push(`Path depth: ${depth}`);
      if (/^\d+\.\d+\.\d+\.\d+$/.test(u.hostname)) structure.push('Hostname is a raw IP literal');
    } catch {
      // Unparseable URL
    }
    
    const senderDomain = emailData?.parsedEmail?.from?.[0]?.domain || '';
    const domainRelationship = hostname && senderDomain
      ? isSameOrSubdomain(hostname, senderDomain)
        ? 'Matches sender domain'
        : 'External to sender domain'
      : null;
      
    return [
      { label: 'Full URL', value: ioc.value },
      { label: 'Hostname', value: hostname },
      { label: 'HTTPS', value: https },
      { label: 'URL Structure Indicators', value: structure.length > 0 ? structure.join(' · ') : null },
      { label: 'Domain Relationship', value: domainRelationship },
      { label: 'Evidence Source', value: ioc.source },
    ];
  }
  
  return [
    { label: 'Value', value: ioc.value },
    { label: 'Classification', value: statusLabel(ioc.reputation) },
    { label: 'Evidence Source', value: ioc.source },
    { label: 'Extracted At', value: ioc.firstSeen },
  ];
}

export function IndicatorsPage() {
  const location = useLocation();
  const { setLastViewed, availableEmails, getEmail } = useActiveCase();
  
  const [indicatorsSelectedEmailId, setIndicatorsSelectedEmailId] = useState<string | null>(
    (location.state as { emailId?: string } | null)?.emailId ?? null
  );
  useRouteEmailId(setIndicatorsSelectedEmailId);
  const [filter, setFilter] = useState<string>('ALL');
  const [query, setQuery] = useState('');
  const [drawerIoc, setDrawerIoc] = useState<ThreatIndicator | null>(null);

  const [activeEmailData, setActiveEmailData] = useState<any | null>(null);
  const [liveIndicators, setLiveIndicators] = useState<ThreatIndicator[]>([]);
  const [isLoadingDetails, setIsLoadingDetails] = useState(false);
  const [detailsError, setDetailsError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    if (!indicatorsSelectedEmailId) {
      setIsLoadingDetails(false);
      setDetailsError(null);
      setActiveEmailData(null);
      setLiveIndicators([]);
      return;
    }

    let cancelled = false;
    setIsLoadingDetails(true);
    setDetailsError(null);

    fetchEmailDetails(indicatorsSelectedEmailId)
      .then((data) => {
        if (!cancelled) {
          setActiveEmailData(data);
          setLiveIndicators(mapDetailedApiToIndicators(data));
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setDetailsError(err instanceof Error ? err.message : 'Failed to load indicators');
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsLoadingDetails(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [indicatorsSelectedEmailId, reloadKey]);

  const handleInvestigate = (emailId: string) => {
    setIndicatorsSelectedEmailId(emailId);
    setLastViewed(emailId);
    setDrawerIoc(null);
  };

  const filtered = useMemo(() => {
    return liveIndicators.filter((ioc) => {
      const matchesType = filter === 'ALL' || ioc.type === filter;
      const matchesQuery =
        query === '' ||
        ioc.value.toLowerCase().includes(query.toLowerCase()) ||
        ioc.tags?.some((t) => t.toLowerCase().includes(query.toLowerCase()));
      return matchesType && matchesQuery;
    });
  }, [liveIndicators, filter, query]);

  const grouped = useMemo(() => {
    const map = new Map<IocType, ThreatIndicator[]>();
    for (const type of IOC_TYPES) {
      const items = filtered
        .filter((i) => i.type === type)
        .sort((a, b) => severityRank[a.reputation] - severityRank[b.reputation]);
      if (items.length > 0) map.set(type, items);
    }
    return map;
  }, [filtered]);

  const stats = useMemo(() => ({
    total: liveIndicators.length,
    suspicious: liveIndicators.filter((i) => i.reputation === 'suspicious').length,
    unavailable: liveIndicators.filter((i) => i.reputation === 'unknown').length,
  }), [liveIndicators]);

  const uniqueTypes = new Set(liveIndicators.map((i) => i.type)).size;
  
  // Use the real, already-fetched lightweight record from availableEmails —
  // never a fabricated stub — so InvestigationShell/CaseSelector always
  // receive a complete ScannedEmail (or null, which they render safely).
  const headerEmailContext = activeEmailData ? getEmail(activeEmailData.emailId) : null;

  return (
    <InvestigationShell
      breadcrumb="Indicators"
      title="Indicators of Compromise"
      subtitle={activeEmailData ? `${stats.total} indicators across ${uniqueTypes} types · ${activeEmailData.emailId}` : undefined}
      hideCaseSelector={!activeEmailData}
      selectedEmail={headerEmailContext}
      availableEmails={availableEmails}
      onSelectEmail={(id) => { setIndicatorsSelectedEmailId(id); setLastViewed(id); setDrawerIoc(null); }}
      onClearEmail={() => { setIndicatorsSelectedEmailId(null); setDrawerIoc(null); }}
      investigationNav={activeEmailData ? { emailId: activeEmailData.emailId, activeSection: 'indicators' } : undefined}
    >
      {isLoadingDetails ? (
        <div className="flex items-center justify-center h-[500px] w-full text-ink-400 font-mono text-sm animate-pulse">
          Extracting indicators...
        </div>
      ) : detailsError ? (
        <DetailLoadError
          message={detailsError}
          onRetry={() => setReloadKey((k) => k + 1)}
          onBack={() => setIndicatorsSelectedEmailId(null)}
        />
      ) : !activeEmailData ? (
        <InvestigationWorkspace onInvestigate={(e: any) => handleInvestigate(e.id)} renderPreview={renderIndicatorsPreview} />
      ) : (
        <div key={activeEmailData.emailId} className="animate-fade-in">
          <div className="grid grid-cols-3 gap-4 mb-6">
            <StatCard label="Total IOCs" value={stats.total} />
            <StatCard label="Flagged suspicious" value={stats.suspicious} variant="warning" />
            <StatCard label="Not assessed" value={stats.unavailable} />
          </div>

          <div className="flex items-center gap-3 mb-4">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-ink-600" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search indicators..."
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-base-800/60 border border-base-500/25 text-[12px] text-ink-200 placeholder:text-ink-700 focus:outline-none focus:border-accent-700/30 transition-colors"
              />
            </div>
            <div className="flex items-center gap-1.5">
              <Filter className="w-3 h-3 text-ink-600" />
              {typeFilters.map((t) => (
                <button
                  key={t}
                  onClick={() => setFilter(t)}
                  className={cn(
                    'px-2.5 py-1.5 rounded-md text-[10px] font-semibold uppercase tracking-wider transition-all',
                    filter === t
                      ? 'bg-accent-700/15 text-accent-400 border border-accent-700/25'
                      : 'text-ink-500 hover:text-ink-300 border border-transparent'
                  )}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          {grouped.size > 0 ? (
            <div className="space-y-5">
              {IOC_TYPES.filter((t) => grouped.has(t)).map((type) => (
                <IocSection key={type} type={type} items={grouped.get(type)!} onOpen={setDrawerIoc} />
              ))}
            </div>
          ) : (
            <Card className="py-16 text-center">
              <Flag className="w-6 h-6 text-ink-700 mx-auto mb-3" />
              <p className="text-sm text-ink-600">No indicators match your search</p>
            </Card>
          )}

          {drawerIoc && (
            <IocDetailDrawer ioc={drawerIoc} emailData={activeEmailData} onClose={() => setDrawerIoc(null)} />
          )}
        </div>
      )}
    </InvestigationShell>
  );
}

function IocSection({ type, items, onOpen }: { type: IocType; items: ThreatIndicator[]; onOpen: (ioc: ThreatIndicator) => void }) {
  const Icon = typeIcons[type];
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between px-5 py-3 border-b border-base-500/20">
        <div className="flex items-center gap-2">
          <Icon className="w-3.5 h-3.5 text-accent-500" />
          <SectionLabel>{typeSectionLabel[type]}</SectionLabel>
        </div>
        <Badge variant="neutral">{items.length}</Badge>
      </div>
      <div className="divide-y divide-base-500/10">
        {items.map((ioc) => (
          <button
            key={ioc.id}
            onClick={() => onOpen(ioc)}
            className="w-full flex items-center gap-4 px-5 py-3 text-left hover:bg-base-700/30 transition-colors group"
          >
            <span className={cn('w-1.5 h-1.5 rounded-full shrink-0', statusDot(ioc.reputation))} />
            <span className="mono text-[12px] text-ink-200 flex-1 min-w-0 truncate">{ioc.value}</span>
            <span className={cn('text-[10px] font-semibold uppercase tracking-wider shrink-0', statusColor(ioc.reputation))}>
              {statusLabel(ioc.reputation)}
            </span>
            <span className="text-[10px] text-ink-600 shrink-0 hidden md:inline">{ioc.source}</span>
            <div className="flex flex-wrap gap-1 shrink-0 max-w-[180px] justify-end">
              {ioc.tags?.slice(0, 2).map((tag) => (
                <span key={tag} className="px-1.5 py-0.5 rounded text-[9px] font-medium bg-base-600/40 text-ink-500 border border-base-500/20 uppercase tracking-wider">
                  {tag}
                </span>
              ))}
            </div>
          </button>
        ))}
      </div>
    </Card>
  );
}

function IocDetailDrawer({ ioc, emailData, onClose }: { ioc: ThreatIndicator; emailData: any; onClose: () => void }) {
  const Icon = typeIcons[ioc.type] || Flag;
  const fields = getIocDetailFields(ioc, emailData);

  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm animate-fade-in" onClick={onClose} />
      <div className="relative w-full max-w-md h-full bg-base-900 border-l border-base-500/30 shadow-2xl shadow-black/50 overflow-y-auto scrollbar-thin animate-slide-in-right">
        <div className="sticky top-0 flex items-center justify-between px-5 py-4 border-b border-base-500/20 bg-base-900/95 backdrop-blur-sm">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-accent-700/10 border border-accent-700/25 shrink-0">
              <Icon className="w-4 h-4 text-accent-400" />
            </div>
            <div className="min-w-0">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-500">{ioc.type} Detail</div>
              <div className="mono text-[12px] text-ink-100 truncate">{ioc.value}</div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="flex items-center justify-center w-8 h-8 rounded-lg text-ink-500 hover:text-ink-200 hover:bg-base-700/60 transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5">
          <div className="flex items-center gap-2 mb-5">
            <span className={cn('w-2 h-2 rounded-full', statusDot(ioc.reputation))} />
            <span className={cn('text-[12px] font-bold uppercase tracking-wider', statusColor(ioc.reputation))}>
              {statusLabel(ioc.reputation)}
            </span>
          </div>

          <div className="space-y-3">
            {fields.map((f) => (
              <DetailFieldRow key={f.label} field={f} />
            ))}
          </div>

          <Divider className="my-5" />

          <SectionLabel className="block mb-2.5">Timeline</SectionLabel>
          <div className="grid grid-cols-2 gap-3 mb-5">
            <PreviewField label="Extracted At" value={ioc.firstSeen} mono />
          </div>

          {ioc.tags?.length > 0 && (
            <>
              <SectionLabel className="block mb-2.5">Tags</SectionLabel>
              <div className="flex flex-wrap gap-1.5">
                {ioc.tags.map((tag) => (
                  <Badge key={tag} variant="warning">{tag}</Badge>
                ))}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function DetailFieldRow({ field }: { field: DetailField }) {
  const isUnavailable = field.value === null || field.value === '';
  const isWarning = !isUnavailable && field.variant === 'warning';
  return (
    <div className="panel-2 p-3">
      <div className="text-[9px] font-semibold uppercase tracking-wider text-ink-500 mb-1">{field.label}</div>
      {isUnavailable ? (
        <div className="flex items-center gap-1.5 text-[11px] text-ink-600 italic">
          <ShieldQuestion className="w-3 h-3 shrink-0" /> UNAVAILABLE
        </div>
      ) : isWarning ? (
        <div className="mono text-[12px] text-amber-400 break-all flex items-center gap-1.5">
          <AlertTriangle className="w-3 h-3 shrink-0" /> {field.value}
        </div>
      ) : (
        <div className="mono text-[12px] text-ink-200 break-all">{field.value}</div>
      )}
    </div>
  );
}

function StatCard({ label, value, variant }: { label: string; value: number; variant?: 'danger' | 'warning' | 'success' }) {
  const colorClass = variant === 'danger' ? 'text-accent-500' : variant === 'warning' ? 'text-amber-400' : variant === 'success' ? 'text-emerald-400' : 'text-ink-100';
  return (
    <Card className="p-4">
      <div className={cn('text-3xl font-bold tabular-nums', colorClass)}>{value}</div>
      <div className="section-label mt-1">{label}</div>
    </Card>
  );
}

function renderIndicatorsPreview(email: any, onInvestigate: () => void) {
  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between mb-4">
        <SectionLabel>Indicators Preview</SectionLabel>
        <Badge variant="neutral">Extraction Pending</Badge>
      </div>

      <div className="min-w-0 mb-4">
        <div className="text-[13px] font-semibold text-ink-100 leading-snug truncate">
          {email.subject || 'No Subject'}
        </div>
        <div className="mono text-[10px] text-ink-500 mt-1">
          {email.caseId || email.id}
        </div>
      </div>

      <Card className="flex flex-col items-center justify-center py-12 border-dashed border-base-500/30 bg-base-900/30 mb-5">
        <Search className="w-8 h-8 text-ink-600 mb-3" />
        <div className="text-[12px] font-semibold text-ink-300 mb-1">
          Indicators Not Extracted
        </div>
        <div className="text-[11px] text-ink-500 text-center max-w-[200px] leading-relaxed">
          Open the full investigation to parse IPs, domains, URLs, and hashes from this email.
        </div>
      </Card>

      <PreviewInvestigateButton label="Extract & View Indicators" onClick={onInvestigate} />
    </div>
  );
}