import { useEffect, useState } from 'react';
import { StatusDot } from '@/components/ui/Primitives';
import { getGmailStatus, type ApiGmailStatus } from '@/api/api';

const POLL_INTERVAL_MS = 60_000;

// Header-level "is the Gmail live-ingestion source up" indicator.
// Deliberately separate from the .eml upload path — this only reflects
// whether the Gmail polling source (Batch 1) is configured and healthy,
// never whether the app can accept emails at all (upload always works).
export function GmailStatusIndicator() {
  const [status, setStatus] = useState<ApiGmailStatus | null>(null);
  // Consecutive failed status requests. One miss is a transient blip and
  // keeps the last known state; two in a row means the state is stale.
  const [failures, setFailures] = useState(0);

  useEffect(() => {
    let cancelled = false;

    async function check() {
      try {
        const result = await getGmailStatus();
        if (!cancelled) {
          setStatus(result);
          setFailures(0);
        }
      } catch {
        // A single failed check is not evidence Gmail stopped working, so
        // the last known state stays for one miss; repeated misses are
        // shown as "status unavailable" below.
        if (!cancelled) setFailures((n) => n + 1);
      }
    }

    check();
    const interval = setInterval(check, POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  if (failures >= 2) {
    return (
      <span className="flex items-center gap-1.5" title="Could not reach the backend to check Gmail status">
        <StatusDot status="warning" />
        <span className="text-[10px] font-semibold uppercase tracking-[0.18em] text-ink-400">
          Live Gmail: status unavailable
        </span>
      </span>
    );
  }

  if (!status || !status.configured) {
    return (
      <span
        className="flex items-center gap-1.5"
        title="Set GMAIL_CLIENT_ID / GMAIL_CLIENT_SECRET / GMAIL_REFRESH_TOKEN on the backend to enable live Gmail ingestion"
      >
        <StatusDot status="idle" />
        <span className="text-[10px] font-semibold uppercase tracking-[0.18em] text-ink-600">
          Live Gmail: not configured
        </span>
      </span>
    );
  }

  // Configured but hasn't completed a poll cycle yet — a distinct state
  // from "connected," not the same visual, since nothing has actually
  // been confirmed working yet.
  const isConnected = status.lastPollAt !== null;
  // The backend records lastPollAt on failed cycles too, with no message
  // count. That is a failing poll, not a healthy connection.
  const lastPollFailed = isConnected && status.lastPollMessageCount === null;

  const tooltip = isConnected
    ? `Last checked ${new Date(status.lastPollAt as string).toLocaleTimeString()}` +
      (status.lastPollMessageCount !== null
        ? ` · ${status.lastPollMessageCount} new message${status.lastPollMessageCount === 1 ? '' : 's'} last cycle`
        : ' · last poll cycle failed, retrying')
    : 'Waiting for first poll cycle';

  return (
    <span className="flex items-center gap-1.5" title={tooltip}>
      <StatusDot status={isConnected && !lastPollFailed ? 'online' : 'warning'} />
      <span className="text-[10px] font-semibold uppercase tracking-[0.18em] text-ink-400">
        {lastPollFailed
          ? 'Live Gmail: poll failing'
          : isConnected
          ? 'Live Gmail: connected'
          : 'Live Gmail: connecting'}
      </span>
    </span>
  );
}
