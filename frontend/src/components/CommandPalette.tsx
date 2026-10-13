import { useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  icon?: IconName;
  /** Extra text matched by the fuzzy filter but not shown. */
  keywords?: string;
  run: () => void;
}

const MAX_RESULTS = 50;

/**
 * A keyboard-driven command palette (Cmd/Ctrl+K). It is presentational: the
 * caller supplies the actions (navigate, export, jump to a finding, toggle
 * theme) and the palette handles search, keyboard navigation, and selection.
 */
export function CommandPalette({
  open,
  onClose,
  actions,
}: {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const selectedRef = useRef<HTMLLIElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelected(0);
      // Focus after paint so the input is ready to receive typing.
      const id = window.setTimeout(() => inputRef.current?.focus(), 0);
      return () => window.clearTimeout(id);
    }
    return undefined;
  }, [open]);

  const results = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const pool = needle
      ? actions.filter((a) =>
          `${a.label} ${a.group} ${a.keywords ?? ""}`.toLowerCase().includes(needle),
        )
      : actions;
    return pool.slice(0, MAX_RESULTS);
  }, [query, actions]);

  useEffect(() => {
    setSelected(0);
  }, [query]);

  useEffect(() => {
    selectedRef.current?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  if (!open) return null;

  const run = (action: PaletteAction | undefined) => {
    if (!action) return;
    onClose();
    action.run();
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelected((s) => Math.min(s + 1, results.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelected((s) => Math.max(s - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      run(results[selected]);
    }
  };

  return (
    <div
      className="cmdk-overlay"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="cmdk"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={onKeyDown}
      >
        <div className="cmdk-input">
          <Icon name="search" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to a view, export, or search findings..."
            aria-label="Command palette search"
            aria-controls="cmdk-list"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="cmdk-kbd">esc</kbd>
        </div>
        <ul className="cmdk-list" id="cmdk-list" role="listbox" aria-label="Commands">
          {results.length === 0 ? (
            <li className="cmdk-empty">No matching commands.</li>
          ) : (
            results.map((action, i) => (
              <li
                key={action.id}
                ref={i === selected ? selectedRef : undefined}
                role="option"
                aria-selected={i === selected}
                className={`cmdk-item${i === selected ? " sel" : ""}`}
                onMouseEnter={() => setSelected(i)}
                onMouseDown={(e) => {
                  e.preventDefault();
                  run(action);
                }}
              >
                {action.icon && <Icon name={action.icon} className="cmdk-icon" />}
                <span className="cmdk-label">{action.label}</span>
                <span className="cmdk-group mono">{action.group}</span>
              </li>
            ))
          )}
        </ul>
        <div className="cmdk-foot mono faint">
          <span>
            <kbd>&uarr;</kbd>
            <kbd>&darr;</kbd> navigate
          </span>
          <span>
            <kbd>&crarr;</kbd> run
          </span>
          <span>
            <kbd>esc</kbd> close
          </span>
        </div>
      </div>
    </div>
  );
}
