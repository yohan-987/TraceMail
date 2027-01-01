interface DetailLoadErrorProps {
  message: string;
  onRetry: () => void;
  onBack: () => void;
}

// Shown when an email's detail record fails to load. Offers a way out so the
// page is never a dead end: retry the same email, or go back to the list.
export function DetailLoadError({ message, onRetry, onBack }: DetailLoadErrorProps) {
  return (
    <div
      role="alert"
      className="flex flex-col items-center justify-center gap-4 h-[500px] w-full text-center"
    >
      <p className="text-accent-500 font-mono text-sm">Error: {message}</p>
      <div className="flex gap-2">
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1.5 rounded-lg border border-base-500/40 text-[12px] text-ink-200 hover:bg-base-700/40"
        >
          Retry
        </button>
        <button
          type="button"
          onClick={onBack}
          className="px-3 py-1.5 rounded-lg border border-base-500/40 text-[12px] text-ink-200 hover:bg-base-700/40"
        >
          Back to list
        </button>
      </div>
    </div>
  );
}
