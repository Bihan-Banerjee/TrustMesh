import React from "react";
import ReactDOM from "react-dom/client";
import { HashRouter, Route, Routes } from "react-router-dom";
import { Landing } from "./pages/Landing";
import { Console } from "./pages/Console";
import "./styles.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <HashRouter>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/console" element={<Console />} />
        <Route path="*" element={<Landing />} />
      </Routes>
    </HashRouter>
  </React.StrictMode>,
);
