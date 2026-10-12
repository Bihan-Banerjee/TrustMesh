// Light/dark theme. The design is dark-first (a SOC console), so dark is the
// default; the choice is remembered per browser.

export type Theme = "dark" | "light";

const KEY = "trustmesh-theme";

export function getInitialTheme(): Theme {
  try {
    const stored = localStorage.getItem(KEY);
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    // localStorage can throw in private mode; fall through to the default.
  }
  return "dark";
}

const listeners = new Set<(theme: Theme) => void>();

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // ignore storage failures; the theme still applies for this session.
  }
}

/** Current theme, read from the document (the single source of truth). */
export function currentTheme(): Theme {
  return (document.documentElement.dataset.theme as Theme) || "dark";
}

/** Apply a theme and notify every subscriber, so all toggles stay in sync. */
export function setTheme(theme: Theme): void {
  applyTheme(theme);
  listeners.forEach((fn) => fn(theme));
}

/** Subscribe to theme changes; returns an unsubscribe function. */
export function subscribeTheme(fn: (theme: Theme) => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}
