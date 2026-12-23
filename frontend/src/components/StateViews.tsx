import { AlertTriangle, Loader2, Lock } from 'lucide-react';

export function LoadingState({ message = 'Loading...' }: { message?: string }) {
  return (
    <div className="flex items-center justify-center gap-3 rounded-xl border border-slate-800 bg-surface p-10 text-slate-300">
      <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
      <span>{message}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-xl border border-rose-900/60 bg-rose-950/30 p-6 text-rose-200">
      <div className="flex items-center gap-2 font-medium">
        <AlertTriangle className="h-5 w-5 text-rose-400" />
        <span>Unable to load data</span>
      </div>
      <p className="text-sm text-rose-200/90">{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-rose-700/70 bg-rose-900/40 px-3 py-1.5 text-sm font-medium text-rose-100 hover:bg-rose-900/70"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function PermissionDeniedState({ message }: { message?: string }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-amber-900/60 bg-amber-950/20 p-10 text-center">
      <Lock className="h-8 w-8 text-amber-400" />
      <h2 className="text-lg font-semibold text-amber-100">Permission Denied</h2>
      <p className="max-w-md text-sm text-amber-200/80">
        {message ?? 'Your current role does not grant access to this resource.'}
      </p>
    </div>
  );
}
