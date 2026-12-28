import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  Check,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Cloud,
  Database,
  Download,
  FileKey,
  FileSearch,
  Filter,
  Fingerprint,
  GitBranch,
  HardDrive,
  LayoutDashboard,
  Loader2,
  LockKeyhole,
  Network,
  Play,
  Plus,
  RefreshCw,
  ScanSearch,
  Search,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  TriangleAlert,
  Users,
  X,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { dlpApi, type Classification, type Sensitivity } from "./dlp/mock-api";
import { ApiBadge, TableSkeleton } from "./dlp/shared";
import { useApi } from "./dlp/use-api";

export const navGroups: { label: string; items: { name: string; icon: LucideIcon }[] }[] = [
  { label: "Overview", items: [{ name: "Security Overview", icon: LayoutDashboard }] },
  { label: "Data Security", items: [{ name: "Data Discovery", icon: Database }, { name: "Data Classification", icon: ScanSearch }, { name: "Data Lineage", icon: GitBranch }] },
  { label: "Policy", items: [{ name: "Policies", icon: ShieldCheck }, { name: "Compliance", icon: LockKeyhole }] },
  { label: "Operations", items: [{ name: "Incidents", icon: AlertTriangle }, { name: "Endpoints", icon: HardDrive }, { name: "Real-Time Monitoring", icon: Zap }] },
  { label: "Intelligence", items: [{ name: "Reporting & Analytics", icon: Activity }, { name: "UEBA", icon: Users }, { name: "Risk Analytics", icon: Fingerprint }] },
  { label: "Administration", items: [{ name: "Integrations", icon: Network }, { name: "Settings", icon: Settings }] },
];

function Button({ children, variant = "secondary", size = "md", className = "", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "ghost" | "danger"; size?: "sm" | "md" | "icon" }) {
  const variants = { primary: "bg-primary text-primary-foreground hover:bg-primary-hover", secondary: "border border-border bg-secondary text-secondary-foreground hover:bg-accent", ghost: "text-muted-foreground hover:bg-accent hover:text-foreground", danger: "bg-destructive/15 text-destructive border border-destructive/25 hover:bg-destructive/25" };
  const sizes = { sm: "h-8 px-3 text-xs", md: "h-10 px-4 text-sm", icon: "size-10" };
  return <button className={`inline-flex shrink-0 items-center justify-center gap-2 rounded-md font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 ${variants[variant]} ${sizes[size]} ${className}`} {...props}>{children}</button>;
}

function StatusBadge({ level }: { level: Sensitivity }) {
  const style = { Restricted: "bg-danger-soft text-danger", Confidential: "bg-warning-soft text-warning", Internal: "bg-info-soft text-info", Public: "bg-success-soft text-success" }[level];
  return <span className={`inline-flex items-center rounded-full px-2.5 py-1 text-[11px] font-bold ${style}`}>{level}</span>;
}

function MetricCard({ icon: Icon, label, value, detail, tone }: { icon: LucideIcon; label: string; value: string; detail: string; tone: string }) {
  return (
    <article className="rounded-lg border border-border bg-card p-4 shadow-panel">
      <div className="flex items-start justify-between">
        <div className={`flex size-9 items-center justify-center rounded-md ${tone}`}><Icon size={18} /></div>
        <span className="text-[11px] font-medium text-success">Live</span>
      </div>
      <p className="mt-4 text-xs font-medium text-muted-foreground">{label}</p>
      <p className="mt-1 text-2xl font-bold text-foreground">{value}</p>
      <p className="mt-1 text-[11px] text-muted-foreground">{detail}</p>
    </article>
  );
}

function DonutChart({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  const circumference = 302;
  const dash = Math.round((clamped / 100) * circumference);
  return (
    <div className="relative size-36 shrink-0">
      <svg viewBox="0 0 120 120" className="size-full -rotate-90" role="img" aria-label={`Classified data coverage ${clamped} percent`}>
        <circle cx="60" cy="60" r="48" fill="none" className="stroke-muted" strokeWidth="12" />
        <circle cx="60" cy="60" r="48" fill="none" className="stroke-primary" strokeWidth="12" strokeLinecap="round" strokeDasharray={`${dash} ${circumference}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center"><span className="text-2xl font-bold">{clamped}%</span><span className="text-[10px] text-muted-foreground">covered</span></div>
    </div>
  );
}

function NewClassificationModal({ onClose, onCreated }: { onClose: () => void; onCreated: (created: Classification) => void }) {
  const [step, setStep] = useState(1);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [source, setSource] = useState("Finance Data Lake");
  const [owner, setOwner] = useState("SecOps");
  const [method, setMethod] = useState<"AI-assisted" | "Pattern rules">("AI-assisted");
  const [scope, setScope] = useState("All connected sources");
  const [patterns, setPatterns] = useState("");
  const [sensitivity, setSensitivity] = useState<Sensitivity>("Confidential");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const canContinue = step !== 1 || name.trim().length > 2;

  async function submitCreate() {
    setError("");
    if (name.trim().length < 3) {
      setError("Classification name must be at least 3 characters.");
      return;
    }
    setBusy(true);
    const res = await dlpApi.createClassification({
      name: name.trim(),
      description: description.trim() || "Custom sensitive data classifier",
      source: source.trim() || scope,
      owner: owner.trim() || "SecOps",
      sensitivity,
      method,
      scope,
      patterns: patterns.trim(),
      active: true,
    });
    setBusy(false);
    if (!res.ok || !res.data) {
      setError(res.error ?? "Failed to create classification.");
      return;
    }
    onCreated(res.data);
    setDone(true);
  }

  if (done) return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-overlay p-4" role="dialog" aria-modal="true" aria-label="Classification created">
      <div className="w-full max-w-md rounded-lg border border-border bg-popover p-8 text-center shadow-modal">
        <div className="mx-auto flex size-12 items-center justify-center rounded-full bg-success-soft text-success"><Check size={24} /></div>
        <h2 className="mt-5 text-xl font-bold">Classification created</h2>
        <p className="mt-2 text-sm text-muted-foreground">{name} has been saved to the DLP backend and queued for scanning.</p>
        <Button variant="primary" className="mt-6 w-full" onClick={onClose}>Return to classifications</Button>
      </div>
    </div>
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-overlay p-3 sm:p-6" role="dialog" aria-modal="true" aria-labelledby="modal-title">
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-border bg-popover shadow-modal">
        <div className="flex items-center justify-between border-b border-border px-5 py-4">
          <div><p className="text-[10px] font-bold uppercase tracking-[0.2em] text-primary">Step {step} of 3</p><h2 id="modal-title" className="mt-1 text-lg font-bold">New data classification</h2></div>
          <Button size="icon" variant="ghost" aria-label="Close dialog" onClick={onClose}><X size={18} /></Button>
        </div>
        <div className="grid grid-cols-3 border-b border-border bg-secondary/40">
          {["Details", "Detection", "Review"].map((item, index) => <div key={item} className={`border-b-2 px-3 py-3 text-center text-xs font-semibold ${step === index + 1 ? "border-primary text-primary" : "border-transparent text-muted-foreground"}`}>{index + 1}. {item}</div>)}
        </div>
        <div className="overflow-y-auto p-5 sm:p-6">
          {step === 1 && <div className="space-y-4">
            <div><label className="mb-2 block text-sm font-semibold" htmlFor="classification-name">Classification name</label><input id="classification-name" value={name} onChange={(event) => setName(event.target.value)} placeholder="e.g. Customer Financial Records" className="h-11 w-full rounded-md border border-input bg-field px-3 text-sm outline-none placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-primary/20" />{name.length > 0 && name.trim().length < 3 && <p className="mt-2 text-xs text-danger">Enter at least 3 characters.</p>}</div>
            <div><label className="mb-2 block text-sm font-semibold" htmlFor="description">Description</label><textarea id="description" rows={2} value={description} onChange={(event) => setDescription(event.target.value)} placeholder="Describe the information this classification should identify." className="w-full resize-none rounded-md border border-input bg-field p-3 text-sm outline-none placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-primary/20" /></div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div><label className="mb-2 block text-sm font-semibold" htmlFor="classification-source">Data source</label><input id="classification-source" value={source} onChange={(event) => setSource(event.target.value)} placeholder="Finance Data Lake" className="h-10 w-full rounded-md border border-input bg-field px-3 text-sm outline-none focus:border-primary" /></div>
              <div><label className="mb-2 block text-sm font-semibold" htmlFor="classification-owner">Owner</label><input id="classification-owner" value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="Finance" className="h-10 w-full rounded-md border border-input bg-field px-3 text-sm outline-none focus:border-primary" /></div>
            </div>
            <div><p className="mb-2 text-sm font-semibold">Sensitivity</p><div className="grid grid-cols-2 gap-2 sm:grid-cols-4">{(["Restricted", "Confidential", "Internal", "Public"] as const).map((item) => <Button type="button" key={item} variant={sensitivity === item ? "primary" : "secondary"} size="sm" onClick={() => setSensitivity(item)}>{item}</Button>)}</div></div>
          </div>}
          {step === 2 && <div className="space-y-5">
            <div><p className="mb-2 text-sm font-semibold">Detection method</p><div className="grid gap-3 sm:grid-cols-2">{([{ name: "AI-assisted", icon: Sparkles, copy: "Context-aware discovery with confidence scoring." }, { name: "Pattern rules", icon: Fingerprint, copy: "Keywords, regular expressions and dictionaries." }] as const).map((item) => <button type="button" key={item.name} onClick={() => setMethod(item.name)} className={`rounded-lg border p-4 text-left transition-colors ${method === item.name ? "border-primary bg-primary/10" : "border-border bg-secondary/40 hover:bg-accent"}`}><item.icon size={20} className={method === item.name ? "text-primary" : "text-muted-foreground"} /><span className="mt-3 block text-sm font-bold">{item.name}</span><span className="mt-1 block text-xs leading-5 text-muted-foreground">{item.copy}</span></button>)}</div></div>
            <div><label className="mb-2 block text-sm font-semibold" htmlFor="scope">Scan scope</label><select id="scope" value={scope} onChange={(event) => setScope(event.target.value)} className="h-11 w-full rounded-md border border-input bg-field px-3 text-sm outline-none focus:border-primary"><option>All connected sources</option><option>Cloud repositories</option><option>Endpoints only</option><option>Email and collaboration</option></select></div>
            <div><label className="mb-2 block text-sm font-semibold" htmlFor="patterns">Keywords or patterns</label><input id="patterns" value={patterns} onChange={(event) => setPatterns(event.target.value)} placeholder="account number, tax ID, confidential" className="h-11 w-full rounded-md border border-input bg-field px-3 text-sm outline-none placeholder:text-muted-foreground focus:border-primary" /></div>
          </div>}
          {step === 3 && <div className="space-y-3">
            <h3 className="text-sm font-bold">Review configuration</h3>
            {[["Name", name], ["Source / Owner", `${source} · ${owner}`], ["Sensitivity", sensitivity], ["Detection", method], ["Scope", scope]].map(([label, value]) => <div key={label} className="flex items-center justify-between gap-4 rounded-md border border-border bg-secondary/40 px-4 py-3"><span className="text-xs text-muted-foreground">{label}</span><span className="text-right text-sm font-semibold">{value}</span></div>)}
            <div className="flex gap-3 rounded-md border border-info/25 bg-info-soft p-3 text-info"><CircleHelp size={18} className="shrink-0" /><p className="text-xs leading-5">Creating this classification persists it to the backend database and starts an initial scan.</p></div>
          </div>}
          {error && <p className="mt-4 flex items-center gap-2 rounded-md border border-destructive/25 bg-danger-soft px-3 py-2 text-xs font-semibold text-danger"><TriangleAlert size={14} /> {error}</p>}
        </div>
        <div className="flex items-center justify-between border-t border-border px-5 py-4"><Button variant="ghost" disabled={step === 1 || busy} onClick={() => setStep((current) => current - 1)}><ChevronLeft size={16} /> Back</Button>{step < 3 ? <Button variant="primary" disabled={!canContinue} onClick={() => setStep((current) => current + 1)}>Continue <ChevronRight size={16} /></Button> : <Button variant="primary" disabled={busy} onClick={submitCreate}>{busy ? <><Loader2 size={16} className="animate-spin" /> Creating</> : <><Check size={16} /> Create classification</>}</Button>}</div>
      </div>
    </div>
  );
}

export function ClassificationModule({ notify }: { notify: (message: string) => void }) {
  const { data: rowsData, loading, error, latency, reload } = useApi(dlpApi.getClassifications);
  const { data: summaryData, reload: reloadSummary } = useApi(dlpApi.getClassificationSummary);

  const [query, setQuery] = useState("");
  const [sensitivity, setSensitivity] = useState("All sensitivities");
  const [live, setLive] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [selected, setSelected] = useState<number[]>([]);
  const [busyId, setBusyId] = useState<number | null>(null);

  const items = useMemo(() => rowsData ?? [], [rowsData]);
  const filtered = useMemo(
    () =>
      items.filter(
        (item) =>
          (sensitivity === "All sensitivities" || item.sensitivity === sensitivity) &&
          `${item.name} ${item.description} ${item.source} ${item.owner}`.toLowerCase().includes(query.toLowerCase()),
      ),
    [items, query, sensitivity],
  );

  function refreshAll() {
    reload();
    reloadSummary();
    notify("Latest classification inventory loaded from backend");
  }

  async function toggleActive(item: Classification) {
    setBusyId(item.id);
    const res = await dlpApi.updateClassification(item.id, { active: !item.active });
    setBusyId(null);
    if (!res.ok) {
      notify(res.error ?? "Unable to update classification status");
      return;
    }
    reload();
    reloadSummary();
    notify(`${item.name} ${!item.active ? "activated" : "paused"}`);
  }

  async function triggerScan(item: Classification) {
    setBusyId(item.id);
    const res = await dlpApi.scanClassification(item.id);
    setBusyId(null);
    if (!res.ok) {
      notify(res.error ?? "Unable to run classification scan");
      return;
    }
    reload();
    reloadSummary();
    notify(`Scan completed for ${item.name}`);
  }

  async function removeClassification(item: Classification) {
    setBusyId(item.id);
    const res = await dlpApi.deleteClassification(item.id);
    setBusyId(null);
    if (!res.ok) {
      notify(res.error ?? "Unable to delete classification");
      return;
    }
    setSelected((prev) => prev.filter((id) => id !== item.id));
    reload();
    reloadSummary();
    notify(`Deleted classification "${item.name}"`);
  }

  function exportCsv() {
    const rows = [["Classification", "Source", "Owner", "Sensitivity", "Records", "Confidence", "Status"], ...filtered.map((item) => [item.name, item.source, item.owner, item.sensitivity, item.records, `${item.confidence}%`, item.active ? "Active" : "Paused"])];
    const blob = new Blob([rows.map((row) => row.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(",")).join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = url; link.download = "aepttasshield-classifications.csv"; link.click(); URL.revokeObjectURL(url); notify("Classification inventory exported");
  }

  const summary = summaryData ?? {
    metrics: { classifiedRecords: "—", sensitiveRecords: "—", dataSources: "—", activePolicies: items.filter((i) => i.active).length, autoClassifiedPct: "—", avgConfidence: 0 },
    coverage: { coveredPct: 82, classified: "—", pendingReview: "—", unclassified: "—" },
    byType: [
      { label: "Restricted PII / PCI", pct: "42%" },
      { label: "Confidential / HR & Code", pct: "31%" },
      { label: "Internal business", pct: "17%" },
      { label: "Public assets", pct: "10%" },
    ],
    recentScans: [],
  };

  return (
    <>
      <div>
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <p className="text-[10px] font-bold uppercase tracking-[0.22em] text-primary">Security Operations</p>
            <h1 className="mt-1 text-2xl font-bold sm:text-3xl">Data Classification</h1>
            <p className="mt-1 text-xs text-muted-foreground sm:text-sm">Discover, label and control sensitive information across your enterprise.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <ApiBadge endpoint="/api/v1/classifications" latency={latency} />
            <Button variant="secondary" onClick={refreshAll}><RefreshCw size={15} /> Refresh</Button>
            <Button variant={live ? "primary" : "secondary"} onClick={() => setLive(!live)}><Zap size={16} /> {live ? "Live monitor on" : "Live monitor off"}</Button>
          </div>
        </div>

        {error && (
          <div className="mt-4 flex items-center justify-between gap-3 rounded-lg border border-destructive/30 bg-danger-soft px-4 py-3 text-xs text-danger" role="alert">
            <span className="flex items-center gap-2 font-semibold"><TriangleAlert size={16} /> {error}</span>
            <Button size="sm" variant="secondary" onClick={refreshAll}>Retry</Button>
          </div>
        )}

        <section className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <MetricCard icon={FileSearch} label="Classified records" value={summary.metrics.classifiedRecords} detail={`Across ${summary.metrics.dataSources} connected sources`} tone="bg-primary/15 text-primary" />
          <MetricCard icon={FileKey} label="Sensitive records" value={summary.metrics.sensitiveRecords} detail="Restricted or confidential" tone="bg-danger-soft text-danger" />
          <MetricCard icon={Cloud} label="Active policies" value={String(summary.metrics.activePolicies)} detail={`${items.length} total classifiers`} tone="bg-info-soft text-info" />
          <MetricCard icon={Bot} label="Auto-classified" value={summary.metrics.autoClassifiedPct} detail={`Average confidence ${summary.metrics.avgConfidence}%`} tone="bg-success-soft text-success" />
        </section>

        <section className="mt-4 grid min-w-0 gap-4 xl:grid-cols-[1.15fr_1fr_.9fr]">
          <article className="min-w-0 rounded-lg border border-border bg-card p-5 shadow-panel">
            <div className="flex items-start justify-between"><div className="min-w-0"><h2 className="text-sm font-bold">Classification coverage</h2><p className="mt-1 text-xs text-muted-foreground">Enterprise data visibility</p></div><SlidersHorizontal size={17} className="shrink-0 text-muted-foreground" /></div>
            <div className="mt-5 flex flex-col items-center gap-6 sm:flex-row sm:items-center">
              <DonutChart percent={summary.coverage.coveredPct} />
              <div className="min-w-0 w-full flex-1 space-y-3">
                {[["Classified", summary.coverage.classified, "bg-primary"], ["Pending review", summary.coverage.pendingReview, "bg-warning"], ["Unclassified", summary.coverage.unclassified, "bg-muted-foreground"]].map(([label, value, color]) => (
                  <div key={label} className="flex min-w-0 items-center justify-between gap-3"><span className="flex min-w-0 flex-1 items-center gap-2 text-xs text-muted-foreground"><span className={`size-2 shrink-0 rounded-full ${color}`} /><span className="min-w-0 break-words">{label}</span></span><span className="shrink-0 text-xs font-bold">{value}</span></div>
                ))}
              </div>
            </div>
          </article>
          <article className="min-w-0 rounded-lg border border-border bg-card p-5 shadow-panel">
            <div><h2 className="text-sm font-bold">Sensitive data by type</h2><p className="mt-1 text-xs text-muted-foreground">Distribution across classified records</p></div>
            <div className="mt-6 space-y-4">
              {summary.byType.map((entry) => (
                <div key={entry.label}>
                  <div className="mb-1.5 flex justify-between text-xs"><span className="text-muted-foreground">{entry.label}</span><span className="font-bold">{entry.pct}</span></div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full rounded-full bg-primary" style={{ width: entry.pct }} /></div>
                </div>
              ))}
            </div>
          </article>
          <article className="min-w-0 rounded-lg border border-border bg-card p-5 shadow-panel">
            <div className="flex items-start justify-between"><div className="min-w-0"><h2 className="text-sm font-bold">Recent scan activity</h2><p className="mt-1 text-xs text-muted-foreground">Live discovery pipeline</p></div><span className="flex shrink-0 items-center gap-1.5 text-[10px] font-bold text-success"><span className="size-1.5 rounded-full bg-success" />{live ? "LIVE" : "PAUSED"}</span></div>
            <div className="mt-5 space-y-4">
              {summary.recentScans.slice(0, 3).map((scan, idx) => (
                <div key={`${scan.source}-${idx}`} className="flex gap-3"><div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary"><HardDrive size={14} /></div><div className="min-w-0 flex-1"><div className="flex min-w-0 justify-between gap-3"><p className="truncate text-xs font-semibold">{scan.source}</p><span className="shrink-0 text-[10px] text-muted-foreground">{scan.time}</span></div><p className="mt-1 text-[10px] text-muted-foreground">{scan.records} analyzed</p></div></div>
              ))}
            </div>
          </article>
        </section>

        <section className="mt-4 overflow-hidden rounded-lg border border-border bg-card shadow-panel">
          <div className="flex flex-col gap-4 border-b border-border p-4 sm:flex-row sm:items-center sm:justify-between">
            <div><h2 className="text-sm font-bold">Classification inventory</h2><p className="mt-1 text-xs text-muted-foreground">Manage labels, detection logic and scan coverage.</p></div>
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" onClick={exportCsv}><Download size={15} /> Export</Button>
              <Button variant="primary" onClick={() => setShowModal(true)}><Plus size={16} /> New classification</Button>
            </div>
          </div>
          <div className="flex flex-col gap-3 border-b border-border bg-secondary/25 p-4 sm:flex-row">
            <div className="relative flex-1"><Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter inventory..." className="h-9 w-full rounded-md border border-input bg-field pl-9 pr-3 text-xs outline-none focus:border-primary" /></div>
            <div className="relative"><Filter size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" /><select value={sensitivity} onChange={(event) => setSensitivity(event.target.value)} className="h-9 min-w-44 appearance-none rounded-md border border-input bg-field pl-9 pr-8 text-xs outline-none focus:border-primary"><option>All sensitivities</option><option>Restricted</option><option>Confidential</option><option>Internal</option><option>Public</option></select></div>
          </div>
          {loading ? (
            <TableSkeleton rows={5} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[1020px] text-left">
                <thead>
                  <tr className="border-b border-border bg-secondary/30 text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="w-12 px-4 py-3"><input type="checkbox" aria-label="Select all classifications" checked={selected.length === filtered.length && filtered.length > 0} onChange={(event) => setSelected(event.target.checked ? filtered.map((item) => item.id) : [])} className="accent-primary" /></th>
                    <th className="px-3 py-3">Classification</th>
                    <th className="px-3 py-3">Source</th>
                    <th className="px-3 py-3">Owner</th>
                    <th className="px-3 py-3">Sensitivity</th>
                    <th className="px-3 py-3">Records</th>
                    <th className="px-3 py-3">Confidence</th>
                    <th className="px-3 py-3">Last scan</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-3 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((item) => (
                    <tr key={item.id} className="border-b border-border/70 text-xs transition-colors last:border-0 hover:bg-accent/50">
                      <td className="px-4 py-3.5"><input type="checkbox" aria-label={`Select ${item.name}`} checked={selected.includes(item.id)} onChange={() => setSelected((current) => current.includes(item.id) ? current.filter((id) => id !== item.id) : [...current, item.id])} className="accent-primary" /></td>
                      <td className="px-3 py-3.5"><p className="font-semibold">{item.name}</p><p className="mt-1 max-w-[250px] truncate text-[10px] text-muted-foreground">{item.description}</p></td>
                      <td className="px-3 py-3.5 text-muted-foreground">{item.source}</td>
                      <td className="px-3 py-3.5 text-muted-foreground">{item.owner}</td>
                      <td className="px-3 py-3.5"><StatusBadge level={item.sensitivity} /></td>
                      <td className="px-3 py-3.5 font-semibold">{item.records}</td>
                      <td className="px-3 py-3.5"><span className={item.confidence >= 95 ? "text-success" : item.confidence >= 90 ? "text-info" : "text-warning"}>{item.confidence}%</span></td>
                      <td className="px-3 py-3.5 text-muted-foreground">{item.scanned}</td>
                      <td className="px-3 py-3.5">
                        <button
                          type="button"
                          disabled={busyId === item.id}
                          onClick={() => toggleActive(item)}
                          className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-semibold transition-colors hover:bg-accent ${item.active ? "text-success" : "text-muted-foreground"}`}
                          title="Toggle active status"
                        >
                          <span className={`size-1.5 rounded-full ${item.active ? "bg-success" : "bg-muted-foreground"}`} />
                          {item.active ? "Active" : "Paused"}
                        </button>
                      </td>
                      <td className="px-3 py-3.5">
                        <div className="flex items-center gap-1">
                          <Button size="sm" variant="ghost" disabled={busyId === item.id} onClick={() => triggerScan(item)} title="Run scan"><Play size={13} /> Scan</Button>
                          <Button size="sm" variant="ghost" disabled={busyId === item.id} onClick={() => removeClassification(item)} aria-label={`Delete ${item.name}`} title="Delete classification"><Trash2 size={13} className="text-danger" /></Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filtered.length === 0 && <div className="flex flex-col items-center px-5 py-14 text-center"><Search size={28} className="text-muted-foreground" /><p className="mt-3 text-sm font-bold">No classifications found</p><p className="mt-1 text-xs text-muted-foreground">Try changing your search or sensitivity filter.</p></div>}
            </div>
          )}
          <div className="flex items-center justify-between border-t border-border px-4 py-3"><p className="text-[11px] text-muted-foreground">Showing {filtered.length} of {items.length} classifications{selected.length > 0 ? ` · ${selected.length} selected` : ""}</p><div className="flex gap-1"><Button size="icon" variant="ghost" className="size-8" aria-label="Previous page" disabled><ChevronLeft size={15} /></Button><Button size="sm" variant="primary" className="size-8 px-0">1</Button><Button size="icon" variant="ghost" className="size-8" aria-label="Next page" disabled><ChevronRight size={15} /></Button></div></div>
        </section>
      </div>
      {showModal && <NewClassificationModal onClose={() => setShowModal(false)} onCreated={() => { reload(); reloadSummary(); notify("New classification persisted to backend"); }} />}
    </>
  );
}
