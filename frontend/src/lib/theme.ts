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

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // ignore storage failures; the theme still applies for this session.
  }
}
