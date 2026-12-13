import React from "react";
import ReactDOM from "react-dom/client";
import { HashRouter, Route, Routes } from "react-router";
import { Landing } from "./pages/Landing";
import { Console } from "./pages/Console";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastProvider } from "./components/Toast";
import { CustomCursor } from "./components/CustomCursor";
import { applyTheme, getInitialTheme } from "./lib/theme";
// Fonts are bundled (no third-party requests), so the console works offline and
// under a strict Content-Security-Policy.
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "./styles.css";

applyTheme(getInitialTheme());

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <ToastProvider>
        <CustomCursor />
        <a href="#main" className="skip-link">
          Skip to main content
        </a>
        <HashRouter>
          <Routes>
            <Route path="/" element={<Landing />} />
            <Route path="/console" element={<Console />} />
            <Route path="*" element={<Landing />} />
          </Routes>
        </HashRouter>
      </ToastProvider>
    </ErrorBoundary>
  </React.StrictMode>,
);
