import { useEffect, useState } from "react";
import { Icon } from "../lib/icons";
import { currentTheme, setTheme, subscribeTheme } from "../lib/theme";
import type { Theme } from "../lib/theme";

export function ThemeToggle({ className }: { className?: string }) {
  const [theme, setThemeState] = useState<Theme>(() => currentTheme());

  // Stay in sync with every other toggle (topbar, landing nav, command palette).
  useEffect(() => subscribeTheme(setThemeState), []);

  const toggle = () => setTheme(theme === "dark" ? "light" : "dark");

  return (
    <button
      className={className ?? "iconbtn"}
      aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
      title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
      onClick={toggle}
    >
      <Icon name={theme === "dark" ? "sun" : "moon"} />
    </button>
  );
}
