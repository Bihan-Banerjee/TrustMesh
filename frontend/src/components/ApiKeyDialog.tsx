import { useEffect, useRef, useState } from "react";
import { AUTH_REQUIRED_EVENT, apiBase, getApiKey, setApiKey } from "../api";
import { Icon } from "../lib/icons";

/**
 * Prompts for the API key when the live API answers 401, or when opened from
 * the command palette. The key is kept in sessionStorage for this tab only and
 * sent as `X-API-Key`; it is never written to localStorage or the URL.
 */
export function ApiKeyDialog({
  open,
  onClose,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [value, setValue] = useState("");
  const [reveal, setReveal] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const hasKey = getApiKey() !== null;

  useEffect(() => {
    if (!open) return undefined;
    setValue("");
    setReveal(false);
    const id = window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => window.clearTimeout(id);
  }, [open]);

  if (!open) return null;

  const save = () => {
    if (!value.trim()) return;
    setApiKey(value);
    onClose();
    onSaved();
  };

  const forget = () => {
    setApiKey(null);
    onClose();
    onSaved();
  };

  return (
    <div
      className="cmdk-overlay"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <form
        className="cmdk apikey"
        role="dialog"
        aria-modal="true"
        aria-labelledby="apikey-title"
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.preventDefault();
            onClose();
          }
        }}
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        <div className="apikey-head">
          <Icon name="lock" />
          <h2 id="apikey-title">API key required</h2>
        </div>
        <p className="apikey-body">
          {hasKey
            ? "The API rejected the stored key. Enter a valid key for "
            : "This TrustMesh API requires an API key. Enter yours for "}
          <span className="mono">{apiBase() ?? "the API"}</span>. It is kept for this
          browser tab only and sent as the <span className="mono">X-API-Key</span> header.
        </p>
        <div className="cmdk-input">
          <Icon name="lock" />
          <input
            ref={inputRef}
            type={reveal ? "text" : "password"}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="tm_..."
            aria-label="API key"
            autoComplete="off"
            spellCheck={false}
          />
          <button
            type="button"
            className="apikey-reveal mono"
            onClick={() => setReveal((r) => !r)}
            aria-pressed={reveal}
          >
            {reveal ? "hide" : "show"}
          </button>
        </div>
        <div className="apikey-actions">
          {hasKey && (
            <button type="button" className="btn btn-ghost" onClick={forget}>
              Forget stored key
            </button>
          )}
          <span className="apikey-spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={!value.trim()}>
            Save and retry
          </button>
        </div>
      </form>
    </div>
  );
}

/** Open the dialog whenever any API call reports that authentication is required. */
export function useAuthRequired(onRequired: () => void): void {
  useEffect(() => {
    const handler = () => onRequired();
    window.addEventListener(AUTH_REQUIRED_EVENT, handler);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, handler);
  }, [onRequired]);
}
