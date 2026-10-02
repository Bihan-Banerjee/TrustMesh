import React from "react";
import ReactDOM from "react-dom/client";
import { HashRouter, Route, Routes } from "react-router-dom";
import { Landing } from "./pages/Landing";
import { Console } from "./pages/Console";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastProvider } from "./components/Toast";
import { CustomCursor } from "./components/CustomCursor";
import { applyTheme, getInitialTheme } from "./lib/theme";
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
