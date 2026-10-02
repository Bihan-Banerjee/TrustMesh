import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";

// A small, accessible toast/notification system. Notifications are announced to
// assistive tech through an aria-live region; errors use "assertive", everything
// else "polite". Toasts auto-dismiss unless they carry an action.

export type ToastKind = "info" | "success" | "warning" | "error";

export interface ToastOptions {
  kind?: ToastKind;
  title: string;
  message?: string;
  actionLabel?: string;
  onAction?: () => void;
  /** ms before auto-dismiss; 0 keeps it until dismissed. Defaults by kind. */
  duration?: number;
}

interface Toast extends Omit<ToastOptions, "kind"> {
  id: number;
  kind: ToastKind;
}

interface ToastApi {
  notify: (opts: ToastOptions) => number;
  dismiss: (id: number) => void;
}

const ToastContext = createContext<ToastApi | null>(null);

const ICONS: Record<ToastKind, IconName> = {
  info: "info",
  success: "check",
  warning: "warn",
  error: "warn",
};

// Everything auto-dismisses; errors just linger a little longer. A caller can
// still pass duration: 0 for a toast that must stay until dismissed.
const DEFAULT_DURATION: Record<ToastKind, number> = {
  info: 3500,
  success: 3000,
  warning: 5000,
  error: 7000,
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const idRef = useRef(0);
  const timers = useRef(new Map<number, number>());

  const dismiss = useCallback((id: number) => {
    setToasts((list) => list.filter((t) => t.id !== id));
    const handle = timers.current.get(id);
    if (handle) {
      window.clearTimeout(handle);
      timers.current.delete(id);
    }
  }, []);

  const notify = useCallback(
    (opts: ToastOptions) => {
      const id = ++idRef.current;
      const kind = opts.kind ?? "info";
      const toast: Toast = { ...opts, kind, id };
      setToasts((list) => [...list.slice(-3), toast]);
      const duration = opts.duration ?? DEFAULT_DURATION[kind];
      if (duration > 0) {
        const handle = window.setTimeout(() => dismiss(id), duration);
        timers.current.set(id, handle);
      }
      return id;
    },
    [dismiss],
  );

  const api = useMemo<ToastApi>(() => ({ notify, dismiss }), [notify, dismiss]);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div className="toast-viewport" role="region" aria-label="Notifications">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`toast ${t.kind}`}
            role={t.kind === "error" ? "alert" : "status"}
            aria-live={t.kind === "error" ? "assertive" : "polite"}
          >
            <span className="toast-ic" aria-hidden="true">
              <Icon name={ICONS[t.kind]} />
            </span>
            <div className="toast-body">
              <div className="toast-title">{t.title}</div>
              {t.message && <div className="toast-msg">{t.message}</div>}
              {t.actionLabel && t.onAction && (
                <button
                  className="toast-action"
                  onClick={() => {
                    t.onAction?.();
                    dismiss(t.id);
                  }}
                >
                  {t.actionLabel}
                </button>
              )}
            </div>
            <button
              className="toast-close"
              aria-label="Dismiss notification"
              onClick={() => dismiss(t.id)}
            >
              <span aria-hidden="true">&times;</span>
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastApi {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    // A no-op fallback keeps components usable outside a provider (e.g. in tests).
    return { notify: () => 0, dismiss: () => undefined };
  }
  return ctx;
}
