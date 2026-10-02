import { useEffect, useRef, useState } from "react";
import { Icon } from "../lib/icons";

// Named view presets persisted in localStorage: a quick way to jump back to, say,
// "critical findings for alice". Purely a per-browser convenience.

export interface SavedView {
  id: string;
  label: string;
  view: string;
  q: string;
}

const KEY = "trustmesh-saved-views";

function read(): SavedView[] {
  try {
    const raw = localStorage.getItem(KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? (parsed as SavedView[]) : [];
  } catch {
    return [];
  }
}

function write(views: SavedView[]): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(views.slice(0, 20)));
  } catch {
    // ignore storage failures
  }
}

export function SavedViews({
  current,
  onApply,
}: {
  current: { view: string; q: string; label: string };
  onApply: (view: string, q: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [views, setViews] = useState<SavedView[]>(() => read());
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  const saveCurrent = () => {
    const exists = views.some((v) => v.view === current.view && v.q === current.q);
    if (exists) return;
    const next = [
      { id: `${Date.now()}`, label: current.label, view: current.view, q: current.q },
      ...views,
    ];
    setViews(next);
    write(next);
  };

  const remove = (id: string) => {
    const next = views.filter((v) => v.id !== id);
    setViews(next);
    write(next);
  };

  return (
    <div className="saved-views" ref={ref}>
      <button
        className="iconbtn"
        aria-label="Saved views"
        aria-expanded={open}
        title="Saved views"
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="star" />
      </button>
      {open && (
        <div className="saved-pop" role="menu">
          <button className="saved-save" onClick={saveCurrent}>
            <Icon name="starFilled" /> Save current view
          </button>
          {views.length === 0 ? (
            <p className="muted" style={{ fontSize: 12, margin: "8px 10px 4px" }}>
              No saved views yet.
            </p>
          ) : (
            <ul>
              {views.map((v) => (
                <li key={v.id}>
                  <button
                    className="saved-item"
                    onClick={() => {
                      onApply(v.view, v.q);
                      setOpen(false);
                    }}
                  >
                    {v.label}
                  </button>
                  <button
                    className="saved-del"
                    aria-label={`Delete ${v.label}`}
                    onClick={() => remove(v.id)}
                  >
                    &times;
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
