import { useRef, useState } from "react";
import { apiBase, loadCloudReport } from "../api";
import type { Report } from "../types";
import { Icon } from "../lib/icons";
import { useToast } from "./Toast";

type Cloud = "azure" | "gcp";

/**
 * Upload an Azure or GCP export and render it through the same console views.
 * The backend's /clouds/{cloud}/report endpoint returns the standard Report shape,
 * so a successful upload simply replaces the current report.
 */
export function CloudUpload({ onReport }: { onReport: (report: Report) => void }) {
  const toast = useToast();
  const [cloud, setCloud] = useState<Cloud>("azure");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const pick = () => {
    if (!apiBase()) {
      toast.notify({
        kind: "warning",
        title: "Live API required",
        message: "Open the console with ?api=http://localhost:8000 to analyze a cloud export.",
      });
      return;
    }
    fileRef.current?.click();
  };

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setBusy(true);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const report = await loadCloudReport(cloud, parsed);
      onReport(report);
      toast.notify({
        kind: report.severity_counts.critical ? "warning" : "success",
        title: `${cloud.toUpperCase()} analyzed`,
        message: `${report.findings.length} escalation findings in ${report.environment_id}.`,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      toast.notify({ kind: "error", title: "Cloud analysis failed", message: msg });
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  return (
    <div className="cloud-upload" title="Analyze an Azure or GCP export">
      <label className="sr-only" htmlFor="cloud-pick">
        Cloud provider
      </label>
      <select
        id="cloud-pick"
        value={cloud}
        onChange={(e) => setCloud(e.target.value as Cloud)}
        aria-label="Cloud provider"
      >
        <option value="azure">Azure</option>
        <option value="gcp">GCP</option>
      </select>
      <button
        type="button"
        className="iconbtn"
        aria-label={`Upload ${cloud} export`}
        onClick={pick}
        disabled={busy}
      >
        <Icon name="cloud" /> {busy ? "..." : "Export"}
      </button>
      <input
        ref={fileRef}
        type="file"
        accept="application/json,.json"
        className="sr-only"
        aria-hidden="true"
        tabIndex={-1}
        onChange={(e) => onFile(e.target.files?.[0])}
      />
    </div>
  );
}
