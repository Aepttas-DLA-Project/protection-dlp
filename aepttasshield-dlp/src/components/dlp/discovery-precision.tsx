import { useEffect, useMemo, useState } from "react";
import { Download, Plus, SlidersHorizontal } from "lucide-react";
import { dlpApi, type PrecisionRow, type PrecisionSettings } from "./mock-api";
import { Button, Pill } from "./shared";

const tone = { High: "success", Medium: "warning", Low: "muted" } as const;

const defaultSettings: PrecisionSettings = {
  engine: "Strict Regex + Context ML Engine",
  threshold: 85,
  exclusions: { test: true, mock: true, samples: true, staging: false },
  validation: { proximity: true, luhn: true },
};

function Toggle({ label, hint, on, onChange }: { label: string; hint?: string; on: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-start justify-between gap-3 border-b border-border py-2 text-xs">
      <span className="min-w-0">
        <span className="font-semibold">{label}</span>
        {hint && <span className="block text-muted-foreground">{hint}</span>}
      </span>
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-label={label}
        onClick={() => onChange(!on)}
        className={`relative h-5 w-9 shrink-0 rounded-full transition-colors ${on ? "bg-primary" : "bg-muted"}`}
      >
        <span className={`absolute top-0.5 size-4 rounded-full bg-foreground transition-all ${on ? "left-4" : "left-0.5"}`} />
      </button>
    </label>
  );
}

export function DiscoveryPrecision({
  initialRows,
  initialSettings,
  activeScanLabel,
  onNotify,
  onCreateScan,
  onChanged,
}: {
  initialRows: PrecisionRow[];
  initialSettings: PrecisionSettings | null;
  activeScanLabel: string;
  onNotify: (t: string) => void;
  onCreateScan: () => void;
  onChanged: () => void;
}) {
  const [rows, setRows] = useState<PrecisionRow[]>(initialRows);
  const [settings, setSettings] = useState<PrecisionSettings>(initialSettings ?? defaultSettings);
  const [quick, setQuick] = useState<"All" | "High" | "Review" | "Flagged">("All");
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    setRows(initialRows);
  }, [initialRows]);

  useEffect(() => {
    if (initialSettings) setSettings(initialSettings);
  }, [initialSettings]);

  const visible = useMemo(
    () =>
      rows.filter((r) =>
        quick === "High"
          ? r.confidence === "High"
          : quick === "Review"
            ? r.review
            : quick === "Flagged"
              ? r.fp
              : true,
      ),
    [rows, quick],
  );
  const flagged = rows.filter((r) => r.fp).length;
  const high = rows.filter((r) => r.score >= settings.threshold && !r.fp).length;
  const fpr = rows.length ? ((flagged / rows.length) * 2.4).toFixed(1) : "0.0";

  async function persistSettings(next: PrecisionSettings, msg?: string) {
    setSettings(next);
    const res = await dlpApi.updatePrecisionSettings(next);
    if (!res.ok) {
      onNotify(res.error ?? "Failed to save precision settings.");
      return;
    }
    if (msg) onNotify(msg);
  }

  async function toggleFalsePositive(row: PrecisionRow) {
    setBusyId(row.id);
    const res = await dlpApi.togglePrecisionFinding(row.id, !row.fp, false);
    setBusyId(null);
    if (!res.ok || !res.data) {
      onNotify(res.error ?? "Failed to update false-positive flag.");
      return;
    }
    setRows((prev) => prev.map((x) => (x.id === row.id ? res.data : x)));
    onNotify(res.data.fp ? `Marked ${row.asset} as false positive.` : `Removed false-positive flag from ${row.asset}.`);
    onChanged();
  }

  async function handleAction(row: PrecisionRow, action: "Confirm sensitive" | "Quarantine" | "Add path to exclusions" | "Re-scan") {
    setBusyId(row.id);
    const res = await dlpApi.runPrecisionAction(row.id, action);
    setBusyId(null);
    if (!res.ok || !res.data) {
      onNotify(res.error ?? `Failed to run ${action}.`);
      return;
    }
    setRows((prev) => prev.map((x) => (x.id === row.id ? res.data : x)));
    onNotify(`${action} persisted for ${row.asset}.`);
    onChanged();
  }

  function exportCsv() {
    const csv = [
      "Asset,Path,Pattern,Confidence,Score,Sample,FalsePositive",
      ...rows.map((r) =>
        [r.asset, r.path, r.pattern, r.confidence, r.score, r.sample, r.fp]
          .map((x) => `"${String(x).replaceAll('"', '""')}"`)
          .join(","),
      ),
    ].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = "discovery-precision-report.csv";
    a.click();
    URL.revokeObjectURL(a.href);
    onNotify("Precision report exported");
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="primary" size="sm" onClick={onCreateScan}>
          <Plus size={15} /> Create Discovery Scan
        </Button>
        <Button
          size="sm"
          onClick={() =>
            persistSettings(
              { ...settings, exclusions: { test: true, mock: true, samples: true, staging: true } },
              "All non-production exclusions enabled and saved to backend.",
            )
          }
        >
          <SlidersHorizontal size={14} /> Bulk Tune Exclusions
        </Button>
        <Button size="sm" onClick={exportCsv}>
          <Download size={14} /> Export Report
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {[
          ["Active scan status", activeScanLabel, "Persisted scan state", ""],
          ["High-confidence sensitive assets", String(high), `≥ ${settings.threshold}% confidence`, ""],
          ["False positive rate", `${fpr}% FPR`, `${flagged} flagged items`, "text-success"],
          ["High-confidence vs unconfirmed", `${high} / ${Math.max(0, rows.length - high)}`, "Confirmed / needs review", ""],
        ].map(([k, v, d, c]) => (
          <div key={k} className="rounded-lg border border-border bg-card p-4 shadow-panel">
            <p className="text-xs text-muted-foreground">{k}</p>
            <p className="mt-2 text-2xl font-bold">{v}</p>
            <p className={`mt-1 text-[11px] ${c || "text-muted-foreground"}`}>{d}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <section className="rounded-lg border border-border bg-card p-4">
          <h2 className="text-sm font-bold">Detection precision</h2>
          <label className="mt-3 block text-xs text-muted-foreground">
            Engine
            <select
              className="mt-1 h-9 w-full rounded-md border border-input bg-field px-3 text-xs text-foreground"
              value={settings.engine}
              onChange={(e) =>
                persistSettings(
                  { ...settings, engine: e.target.value as PrecisionSettings["engine"] },
                  "Detection engine updated.",
                )
              }
            >
              <option>Strict Regex + Context ML Engine</option>
              <option>Regex only</option>
              <option>ML classifier only</option>
            </select>
          </label>
          <div className="mt-4 flex justify-between text-xs">
            <span>Confidence threshold</span>
            <strong className="text-primary">{settings.threshold}%+</strong>
          </div>
          <input
            type="range"
            min={50}
            max={99}
            value={settings.threshold}
            onChange={(e) => setSettings({ ...settings, threshold: Number(e.target.value) })}
            onMouseUp={() => persistSettings(settings, `Threshold saved at ${settings.threshold}%`)}
            onTouchEnd={() => persistSettings(settings, `Threshold saved at ${settings.threshold}%`)}
            aria-label="Confidence threshold"
            className="mt-2 w-full accent-primary"
          />
          <div className="mt-2 h-2 rounded-full bg-muted">
            <div className="h-full rounded-full bg-primary" style={{ width: `${settings.threshold}%` }} />
          </div>
          <p className="mt-2 text-[11px] text-muted-foreground">
            Matches below this score are held as low-grade noise instead of alerting.
          </p>
        </section>

        <section className="rounded-lg border border-border bg-card p-4">
          <h2 className="text-sm font-bold">Exclusions &amp; whitelisting</h2>
          <div className="mt-2">
            <Toggle
              label="Exclude test databases"
              on={settings.exclusions.test}
              onChange={(v) => persistSettings({ ...settings, exclusions: { ...settings.exclusions, test: v } })}
            />
            <Toggle
              label="Exclude mock data"
              on={settings.exclusions.mock}
              onChange={(v) => persistSettings({ ...settings, exclusions: { ...settings.exclusions, mock: v } })}
            />
            <Toggle
              label="Exclude sample files"
              on={settings.exclusions.samples}
              onChange={(v) => persistSettings({ ...settings, exclusions: { ...settings.exclusions, samples: v } })}
            />
            <Toggle
              label="Exclude internal staging"
              on={settings.exclusions.staging}
              onChange={(v) => persistSettings({ ...settings, exclusions: { ...settings.exclusions, staging: v } })}
            />
          </div>
        </section>

        <section className="rounded-lg border border-border bg-card p-4">
          <h2 className="text-sm font-bold">Contextual validation</h2>
          <div className="mt-2">
            <Toggle
              label="Require proximity terms"
              hint="‘SSN’ or ‘CVV’ must appear near 9–16 digit numbers"
              on={settings.validation.proximity}
              onChange={(v) => persistSettings({ ...settings, validation: { ...settings.validation, proximity: v } })}
            />
            <Toggle
              label="Check verification algorithms"
              hint="Luhn check for cards, IBAN checksum"
              on={settings.validation.luhn}
              onChange={(v) => persistSettings({ ...settings, validation: { ...settings.validation, luhn: v } })}
            />
          </div>
        </section>
      </div>

      <section className="rounded-lg border border-border bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold">Discovered sensitive data findings</h2>
          <div className="flex flex-wrap gap-2">
            {(
              [
                ["All", "All"],
                ["High", "High Confidence Only"],
                ["Review", "Needs Context Review"],
                ["Flagged", "Flagged False Positives"],
              ] as const
            ).map(([k, l]) => (
              <Button key={k} size="sm" variant={quick === k ? "primary" : "secondary"} onClick={() => setQuick(k)}>
                {l}
              </Button>
            ))}
          </div>
        </div>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full min-w-[900px] text-left text-xs">
            <thead className="text-muted-foreground">
              <tr>
                {["Asset / Source", "Location / Path", "Detected pattern", "Confidence", "Match sample", "False positive", "Action"].map((h) => (
                  <th key={h} className="border-b border-border p-2 font-semibold">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible.map((r) => (
                <tr key={r.id} className={`border-b border-border ${r.fp ? "opacity-60" : ""}`}>
                  <td className="p-2 font-semibold">{r.asset}</td>
                  <td className="max-w-[200px] truncate p-2 font-mono text-[11px] text-muted-foreground">{r.path}</td>
                  <td className="p-2">{r.pattern}</td>
                  <td className="p-2">
                    <Pill label={`${r.confidence} · ${r.score}%`} tone={tone[r.confidence]} />
                  </td>
                  <td className="p-2 font-mono">{r.sample}</td>
                  <td className="p-2">
                    <div className="flex gap-1">
                      <Button
                        size="sm"
                        disabled={busyId === r.id}
                        variant={r.fp ? "secondary" : "danger"}
                        onClick={() => toggleFalsePositive(r)}
                      >
                        {r.fp ? "Unflag" : "Mark as False Positive"}
                      </Button>
                    </div>
                  </td>
                  <td className="p-2">
                    <select
                      aria-label={`Action for ${r.asset}`}
                      disabled={busyId === r.id}
                      defaultValue=""
                      className="h-8 rounded-md border border-input bg-field px-2 text-xs"
                      onChange={(e) => {
                        const val = e.target.value as "Confirm sensitive" | "Quarantine" | "Add path to exclusions" | "Re-scan" | "";
                        if (val) void handleAction(r, val);
                        e.target.value = "";
                      }}
                    >
                      <option value="" disabled>
                        {r.lastAction ? `Last: ${r.lastAction}` : "Actions"}
                      </option>
                      <option>Confirm sensitive</option>
                      <option>Quarantine</option>
                      <option>Add path to exclusions</option>
                      <option>Re-scan</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!visible.length && <p className="py-6 text-center text-xs text-muted-foreground">No findings for this filter.</p>}
        </div>
      </section>
    </div>
  );
}
