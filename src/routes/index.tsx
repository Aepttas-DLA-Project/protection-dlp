import { createFileRoute } from "@tanstack/react-router";
import {useEffect, useMemo, useState } from "react";
import { Activity, Bell, BrainCircuit, ChevronDown, ChevronLeft, ChevronRight, CircleHelp, Cloud, Download, FileBarChart2, FileLock2, FilterX, LayoutDashboard, Mail, Menu, Monitor, Plus, Search, Settings, Shield, ShieldAlert, ShieldCheck, Smartphone, Usb, UserRound, X } from "lucide-react";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/")({
  head: () => ({ meta: [
    { title: "Incident Management | AepttasShield Enterprise DLP" },
    { name: "description", content: "Review, filter and triage data protection incidents in the AepttasShield security console." },
    { property: "og:title", content: "Incident Management | AepttasShield" },
    { property: "og:description", content: "A security operations workspace for reviewing and managing DLP incidents." },
    { property: "og:type", content: "website" },
    { name: "twitter:card", content: "summary_large_image" },
  ] }),
  component: IncidentPage,
});

type Severity = "Critical" | "High" | "Medium" | "Low";
type Status = "Open" | "Investigating" | "Contained" | "Resolved";
type Incident = { id: string; title: string; description: string; severity: Severity; status: Status; channel: string; user: string; device: string; policy: string; time: string; assignee: string; action: string };

const initialIncidents: Incident[] = [
  { id: "INC-2048", title: "Sensitive files copied to unauthorized USB device", description: "A removable drive was used to copy files classified as Confidential from the Finance shared directory. The transfer was blocked by endpoint policy.", severity: "Critical", status: "Open", channel: "USB / Removable", user: "Sarah Mitchell", device: "FIN-LT-042", policy: "Confidential data · USB block", time: "2 min ago", assignee: "Unassigned", action: "Transfer blocked" },
  { id: "INC-2047", title: "Customer records shared with external email", description: "An outgoing message contained customer records addressed to a domain outside the organization. The message was held for review.", severity: "High", status: "Investigating", channel: "Email DLP", user: "Daniel Park", device: "MKT-WS-018", policy: "PII · External email", time: "18 min ago", assignee: "A. Morgan", action: "Email quarantined" },
  { id: "INC-2046", title: "Source code pasted into an AI assistant", description: "Source code matching protected repository content was entered into an external AI assistant. The request was intercepted.", severity: "High", status: "Open", channel: "GenAI / LLM", user: "Alex Rivera", device: "ENG-MB-127", policy: "Source code · AI protection", time: "43 min ago", assignee: "Unassigned", action: "Prompt blocked" },
  { id: "INC-2045", title: "Unusual upload to personal cloud storage", description: "An upload of restricted documents to a personal cloud account exceeded the configured data movement threshold.", severity: "Medium", status: "Contained", channel: "Cloud / CASB", user: "Priya Nair", device: "OPS-LT-091", policy: "Restricted data · Cloud upload", time: "1 hr ago", assignee: "J. Chen", action: "Upload blocked" },
  { id: "INC-2044", title: "Financial report downloaded to unmanaged device", description: "A protected financial report was accessed from an unmanaged device. Access was denied by the endpoint control policy.", severity: "Medium", status: "Investigating", channel: "Endpoint", user: "Michael Reed", device: "UNKNOWN-DEV", policy: "Financial data · Device trust", time: "2 hrs ago", assignee: "A. Morgan", action: "Access denied" },
  { id: "INC-2043", title: "Bulk export of employee contact information", description: "A bulk export of employee contact data triggered a policy alert. Analyst review confirmed an authorized HR process.", severity: "Low", status: "Resolved", channel: "Web", user: "Emma Wilson", device: "HR-LT-064", policy: "Employee PII · Bulk export", time: "Yesterday", assignee: "J. Chen", action: "Reviewed" },
  { id: "INC-2042", title: "Confidential attachment sent to unapproved domain", description: "A confidential attachment was addressed to an external recipient not on the approved domain list.", severity: "Critical", status: "Investigating", channel: "Email DLP", user: "Oliver James", device: "LEG-WS-031", policy: "Confidential data · External email", time: "Yesterday", assignee: "A. Morgan", action: "Email quarantined" },
  { id: "INC-2041", title: "Restricted document printed outside policy", description: "A restricted document print attempt was detected on an endpoint outside the approved printing group.", severity: "Low", status: "Resolved", channel: "Endpoint", user: "Nina Shah", device: "OPS-WS-014", policy: "Restricted data · Print control", time: "2 days ago", assignee: "J. Chen", action: "Print blocked" },
];

const navigation = [
  { section: "SECURITY", items: [{ label: "Dashboard", icon: LayoutDashboard }] },
  { section: "PROTECTION", items: [{ label: "Endpoints", icon: Monitor }, { label: "GenAI / LLM Guard", icon: BrainCircuit }, { label: "Email DLP", icon: Mail }, { label: "USB & Removable Media", icon: Usb }, { label: "Cloud / CASB", icon: Cloud }, { label: "Mobile / Android", icon: Smartphone }] },
  { section: "OPERATIONS", items: [{ label: "Incidents", icon: ShieldAlert }, { label: "Reports & Analytics", icon: FileBarChart2 }, { label: "Policies", icon: FileLock2 }] },
];

const severityClass: Record<Severity, string> = { Critical: "text-critical bg-critical/10 border-critical/25", High: "text-high bg-high/10 border-high/25", Medium: "text-medium bg-medium/10 border-medium/25", Low: "text-low bg-low/10 border-low/25" };
const statusClass: Record<Status, string> = { Open: "text-critical", Investigating: "text-high", Contained: "text-low", Resolved: "text-success" };

function IncidentPage() {
  const [incidents, setIncidents] = useState(initialIncidents);
  const [showAddForm, setShowAddForm] = useState(false);
  const [newIncident, setNewIncident] = useState({
  title: "",
  description: "",
  severity: "Medium",
});
 
useEffect(() => {
  fetch("http://localhost:5000/api/incidents")
    .then((res) => res.json())
    .then((data) => {
      const result = data.map((item: any) => ({
        id: `INC-${String(item.id).padStart(4, "0")}`,
        title: item.title,
        description: item.description,
        severity: item.severity,
        status: item.status === "In Progress" ? "Investigating" : item.status,
        channel: item.title.toLowerCase().includes("usb") ? "USB / Removable" : "Endpoint",
        user: "Unknown User",
        device: "Unknown Device",
        policy: "Default Policy",
        time: "Recently",
        assignee: item.assignee || "Unassigned",
        action: "Pending Review",
      }));

      setIncidents(result);
    })
    .catch((err) => console.error("API Error:", err));
}, []);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("All severities");
  const [status, setStatus] = useState("All statuses");
  const [channel, setChannel] = useState("All channels");
  const [page, setPage] = useState(1);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [noticeOpen, setNoticeOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [toast, setToast] = useState("");
  const selected = incidents.find((item) => item.id === selectedId);
  const counts = { total: incidents.length, critical: incidents.filter((i) => i.severity === "Critical" && i.status !== "Resolved").length, investigating: incidents.filter((i) => i.status === "Investigating").length, resolved: incidents.filter((i) => i.status === "Resolved").length };
  const severityChart = [
  { label: "Critical", count: incidents.filter((i) => i.severity === "Critical").length, color: "bg-red-500" },
  { label: "High", count: incidents.filter((i) => i.severity === "High").length, color: "bg-orange-500" },
  { label: "Medium", count: incidents.filter((i) => i.severity === "Medium").length, color: "bg-yellow-500" },
  { label: "Low", count: incidents.filter((i) => i.severity === "Low").length, color: "bg-green-500" },
];

const maxSeverityCount = Math.max(...severityChart.map((item) => item.count), 1);
  const filtered = useMemo(() => incidents.filter((item) => {
    const term = search.toLowerCase().trim();
    return (!term || [item.title, item.id, item.user, item.device, item.policy, item.channel].some((value) => value.toLowerCase().includes(term))) && (severity === "All severities" || item.severity === severity) && (status === "All statuses" || item.status === status) && (channel === "All channels" || item.channel === channel);
  }), [incidents, search, severity, status, channel]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / 5));
  const visible = filtered.slice((Math.min(page, pageCount) - 1) * 5, Math.min(page, pageCount) * 5);
  const updateIncident = async (id: string, values: Partial<Incident>) => {
  try {
    const incidentId = Number(id.replace("INC-", ""));

    const response = await fetch(
      `http://localhost:5000/api/incidents/${incidentId}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(values),
      }
    );

    if (!response.ok) {
      throw new Error("Failed to update incident");
    }

    setIncidents((previous) =>
      previous.map((item) =>
        item.id === id ? { ...item, ...values } : item
      )
    );

    setToast(`${id} updated and saved`);
    window.setTimeout(() => setToast(""), 3000);
  } catch (error) {
    console.error("Update API Error:", error);
    setToast("Failed to save changes");
    window.setTimeout(() => setToast(""), 3000);
  }
};
  const exportCsv = () => {
    const rows = [["ID", "Incident", "Severity", "Status", "Channel", "User", "Device", "Assignee", "Time"], ...filtered.map((i) => [i.id, i.title, i.severity, i.status, i.channel, i.user, i.device, i.assignee, i.time])];
    const csv = rows.map((row) => row.map((value) => `"${value.replaceAll('"', '""')}"`).join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a"); link.href = url; link.download = "aepttasshield-incidents.csv"; link.click(); URL.revokeObjectURL(url);
  };
  const resetFilters = () => { setSearch(""); setSeverity("All severities"); setStatus("All statuses"); setChannel("All channels"); setPage(1); };
return <div className="min-h-screen overflow-x-clip bg-background text-foreground lg:flex">
    {sidebarOpen && <div className="fixed inset-0 z-30 bg-background/80 lg:hidden" onClick={() => setSidebarOpen(false)} aria-hidden="true" />}
   <aside className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col border-r border-border bg-sidebar transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${sidebarOpen ? "translate-x-0" : "-translate-x-full"}`}>
      <div className="flex h-17 items-center gap-3 border-b border-border px-5">
        <div className="brand-gradient flex size-9 shrink-0 items-center justify-center rounded-lg shadow-lg shadow-primary/20"><Shield className="size-5 text-primary-foreground" strokeWidth={2.3} /></div>
        <div className="min-w-0"><div className="text-sm font-extrabold text-foreground">AepttasShield</div><div className="text-[10px] text-muted-foreground">Enterprise DLP</div></div>
        <Button size="icon" variant="ghost" className="ml-auto lg:hidden" aria-label="Close navigation" onClick={() => setSidebarOpen(false)}><X /></Button>
      </div>
      <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5" aria-label="Main navigation">
  {navigation.map((group) => (
    <div key={group.section}>
      <div className="px-3 pb-2 text-[10px] font-bold tracking-[0.17em] text-muted-foreground">
        {group.section}
      </div>
      <div className="space-y-1">
        {group.items.map(({ label, icon: Icon }) => (
          <button
            key={label}
            type="button"
            onClick={() => {
              if (label === "Incidents") {
                window.location.href = "/";
              } else if (label === "Reports & Analytics") {
                window.location.href = "/reports";
              } else if (label === "Policies") {
                window.location.href = "/policies";
              }
            }}
            className={`flex h-9 w-full items-center gap-3 rounded-md px-3 text-left text-xs ${
              label === "Incidents"
                ? "border-l-2 border-primary bg-white-accent font-bold text-sidebar-accent-foreground"
                : "text-sidebar-foreground hover:bg-sidebar-accent"
            }`}
          >
            <Icon className="size-4 shrink-0" />
            {label}
            {label === "Incidents" && (
              <span className="ml-auto rounded bg-primary/20 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                {counts.total}
              </span>
            )}
          </button>
        ))}
      </div>
    </div>
  ))}
</nav>
      
<div className="border-t border-border p-4"><div className="flex items-center gap-3 rounded-md bg-secondary p-2.5"><div className="brand-gradient grid size-8 place-items-center rounded-full text-[10px] font-bold text-primary-foreground">AD</div><div><div className="text-xs font-bold">Administrator</div><div className="text-[10px] text-muted-foreground">Security Admin</div></div><Settings className="ml-auto size-4 text-muted-foreground" /></div></div>
    </aside>

    <div className="min-w-0 flex-1">
      <header className="flex h-17 items-center gap-3 border-b border-border bg-sidebar/70 px-4 sm:px-7">
        <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open navigation" onClick={() => setSidebarOpen(true)}><Menu /></Button>
        <div className="relative hidden w-75 sm:block"><Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" /><input aria-label="Search incidents" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} placeholder="Search incidents, users, devices..." className="h-9 w-full rounded-md border border-border bg-secondary pl-10 pr-3 text-xs outline-none placeholder:text-muted-foreground focus:border-ring" /></div>
        <div className="ml-auto flex items-center gap-2"><span className="hidden items-center gap-2 text-[11px] text-muted-foreground md:flex"><span className="size-1.5 rounded-full bg-success" /> System operational</span><div className="relative"><Button variant="subtle" size="icon" aria-label="Help" title="Help" onClick={() => { setHelpOpen(!helpOpen); setNoticeOpen(false); }}><CircleHelp /></Button>{helpOpen && <div className="absolute right-0 top-11 z-20 w-64 rounded-md border border-border bg-popover p-4 text-xs shadow-xl"><strong className="block pb-2">Incident management</strong><p className="leading-relaxed text-muted-foreground">Search or filter the incident queue. Select a row to review details and update its status or assignee.</p></div>}</div><div className="relative"><Button variant="subtle" size="icon" aria-label="Notifications" title="Notifications" onClick={() => { setNoticeOpen(!noticeOpen); setHelpOpen(false); }}><Bell /></Button>{counts.critical > 0 && <span className="pointer-events-none absolute right-1.5 top-1.5 size-1.5 rounded-full bg-critical" />}{noticeOpen && <div className="absolute right-0 top-11 z-20 w-64 rounded-md border border-border bg-popover p-4 text-xs shadow-xl"><strong className="block pb-2">Notifications</strong><p className="text-muted-foreground">{counts.critical} critical incident{counts.critical === 1 ? "" : "s"} need attention.</p></div>}</div><div className="ml-1 flex size-8 items-center justify-center rounded-full brand-gradient text-[10px] font-bold text-primary-foreground">AD</div><div className="hidden text-[11px] leading-tight sm:block"><strong className="block">Administrator</strong><span className="text-muted-foreground">Security Admin</span></div></div>
      </header>

      <main className="mx-auto max-w-400 px-4 pb-14 pt-7 sm:px-7">
        <div className="flex flex-wrap items-end justify-between gap-4"><div><div className="mb-2 text-[10px] font-bold tracking-[0.2em] text-muted-foreground">SECURITY OPERATIONS <span className="mx-2 text-primary">/</span> INCIDENTS</div><h1 className="text-2xl font-extrabold sm:text-[28px]">Incident Management</h1><p className="mt-1 text-xs text-muted-foreground sm:text-sm">Monitor, investigate, and resolve data protection events.</p></div>
        <div className="flex gap-2">
          <Button variant="console" onClick={() => setShowAddForm(true)}>
            <Plus /> Add Incident
          </Button>
          <Button variant="subtle" onClick={exportCsv}><Download /> Export CSV</Button>
          <Button variant="console" onClick={() => document.getElementById("incident-list")?.scrollIntoView({ behavior: "smooth" })}><Activity /> View incidents</Button>
        </div>
        </div>

        <div className="mt-7 grid grid-cols-2 gap-3 xl:grid-cols-4">
         {[
  { label: "Total incidents", value: counts.total, icon: ShieldAlert, tone: "text-primary", note: "Recorded events" },
  { label: "Critical alerts", value: counts.critical, icon: Activity, tone: "text-critical", note: "Require attention" },
  { label: "Investigating", value: counts.investigating, icon: Search, tone: "text-high", note: "Under review" },
  { label: "Resolved", value: counts.resolved, icon: ShieldCheck, tone: "text-success", note: "Completed reviews" }
].map(({ label, value, icon: Icon, tone, note }) => (
 <div key={label} className="rounded-lg border border-border bg-card p-4 sm:p-5">
    <div className="flex items-start justify-between gap-2">
      <span className="text-xs text-muted-foreground">{label}</span>
      <Icon className={`size-4 shrink-0 ${tone}`} />
    </div>
    <div className="mt-4 text-3xl font-extrabold leading-none">
      {value.toString().padStart(2, "0")}
    </div>
    <div className="mt-2 text-[11px] text-muted-foreground">{note}</div>
  </div>
))}
        </div>
        <section className="mt-7 rounded-lg border border-border bg-card p-5">
  <h2 className="mb-4 text-sm font-bold">Incident Severity Analysis</h2>

  <div className="space-y-4">
    {severityChart.map((item) => (
      <div key={item.label}>
        <div className="mb-1 flex justify-between text-xs">
          <span>{item.label}</span>
          <span>{item.count}</span>
        </div>

        <div className="h-3 w-full rounded-full bg-slate-100">
          <div
            className={`h-3 rounded-full ${item.color}`}
            style={{
              width: `${(item.count / Math.max(incidents.length, 1)) * 100}%`,
            }}
          />
        </div>
      </div>
    ))}
  </div>
</section>

<section id="incident-list" className="mt-7 overflow-hidden rounded-lg border border-border bg-card">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-4 sm:px-5"><div><h2 className="text-sm font-bold">Incident queue</h2><p className="mt-1 text-[11px] text-muted-foreground">{filtered.length} incident{filtered.length === 1 ? "" : "s"} found </p></div><span className="flex items-center gap-2 text-[11px] text-muted-foreground"><span className="size-1.5 rounded-full bg-success" /> Queue ready for review</span></div>
          <div className="flex flex-wrap gap-2 border-b border-border px-4 py-3 sm:px-5"><div className="relative w-full sm:hidden"><Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" /><input aria-label="Search incidents" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} placeholder="Search incidents..." className="h-9 w-full rounded-md border border-input bg-secondary pl-9 pr-3 text-xs outline-none focus:border-ring" /></div><FilterSelect label="Severity" value={severity} options={["All severities", "Critical", "High", "Medium", "Low"]} onChange={(value) => { setSeverity(value); setPage(1); }} /><FilterSelect label="Status" value={status} options={["All statuses", "Open", "Investigating", "Contained", "Resolved"]} onChange={(value) => { setStatus(value); setPage(1); }} /><FilterSelect label="Channel" value={channel} options={["All channels", "USB / Removable", "Email DLP", "GenAI / LLM", "Cloud / CASB", "Endpoint", "Web"]} onChange={(value) => { setChannel(value); setPage(1); }} />{(search || severity !== "All severities" || status !== "All statuses" || channel !== "All channels") && <Button size="sm" variant="ghost" onClick={resetFilters}><FilterX /> Clear</Button>}</div>
          <div className="divide-y divide-border md:hidden">{visible.map((incident) => <div key={incident.id} className="p-4"><div className="flex items-start justify-between gap-3"><span className="font-mono text-[10px] text-muted-foreground">{incident.id} · {incident.time}</span><span className={`shrink-0 rounded border px-2 py-0.5 text-[10px] font-bold ${severityClass[incident.severity]}`}>{incident.severity}</span></div><h3 className="mt-2 text-xs font-semibold leading-5">{incident.title}</h3><div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground"><span>{incident.channel}</span><span>·</span><span>{incident.user}</span><span>·</span><span className={statusClass[incident.status]}>{incident.status}</span></div><Button variant="ghost" size="sm" className="mt-2 px-0 text-primary" onClick={() => setSelectedId(incident.id)}>View details <ChevronRight /></Button></div>)}{filtered.length === 0 && <div className="p-8 text-center text-xs text-muted-foreground">No incidents found. Try another search or filter.</div>}</div><div className="hidden overflow-x-auto md:block"><table className="w-full min-w-195 text-left"><thead className="bg-secondary/65 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted-foreground"><tr><th className="px-5 py-3 font-semibold">Incident</th><th className="px-4 py-3 font-semibold">Severity</th><th className="px-4 py-3 font-semibold">Channel</th><th className="px-4 py-3 font-semibold">Status</th><th className="px-4 py-3 font-semibold">Assignee</th><th className="px-4 py-3 font-semibold">Detected</th><th className="px-4 py-3 font-semibold"><span className="sr-only">Open</span></th></tr></thead><tbody className="divide-y divide-border">{visible.map((incident) => <tr key={incident.id} className="cursor-pointer transition-colors hover:bg-secondary/55 focus-within:bg-secondary/55" onClick={() => setSelectedId(incident.id)}><td className="max-w-80 px-5 py-4"><div className="truncate text-xs font-semibold text-foreground">{incident.title}</div><div className="mt-1 font-mono text-[10px] text-muted-foreground">{incident.id} <span className="px-1">·</span> {incident.user}</div></td><td className="px-4 py-4"><span className={`inline-flex rounded border px-2 py-1 text-[10px] font-bold ${severityClass[incident.severity]}`}>{incident.severity}</span></td><td className="px-4 py-4 text-[11px] text-muted-foreground">{incident.channel}</td><td className="px-4 py-4"><span className="flex items-center gap-1.5 text-[11px] text-foreground"><span className={`size-1.5 shrink-0 rounded-full bg-current ${statusClass[incident.status]}`} />{incident.status}</span></td><td className="px-4 py-4 text-[11px] text-muted-foreground">{incident.assignee}</td><td className="whitespace-nowrap px-4 py-4 text-[11px] text-muted-foreground">{incident.time}</td><td className="px-4 py-4"><Button variant="ghost" size="icon" aria-label={`View ${incident.id}`} title="View incident" onClick={(e) => { e.stopPropagation(); setSelectedId(incident.id); }}><ChevronRight /></Button></td></tr>)}</tbody></table>{filtered.length === 0 && <div className="py-16 text-center"><Search className="mx-auto size-6 text-muted-foreground" /><p className="mt-3 text-sm font-semibold">No incidents found</p><p className="mt-1 text-xs text-muted-foreground">Try another search or filter.</p><Button variant="ghost" size="sm" className="mt-3" onClick={resetFilters}>Clear filters</Button></div>}</div>
          <div className="flex items-center justify-between gap-3 border-t border-border px-4 py-3 text-[11px] text-muted-foreground sm:px-5"><span>{filtered.length ? `Showing ${(Math.min(page, pageCount) - 1) * 5 + 1}–${Math.min(Math.min(page, pageCount) * 5, filtered.length)} of ${filtered.length}` : "Showing 0 of 0"}</span><div className="flex items-center gap-2"><span>Page {Math.min(page, pageCount)} of {pageCount}</span><Button variant="subtle" size="icon" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage(page - 1)}><ChevronLeft /></Button><Button variant="subtle" size="icon" aria-label="Next page" disabled={page >= pageCount} onClick={() => setPage(page + 1)}><ChevronRight /></Button></div></div>
        </section>
       
      </main>
    </div>
    {showAddForm && (
  <div className="fixed inset-0 z-50 flex items-center justify-center bg-background/75 p-4">
    <section className="w-full max-w-lg rounded-xl border border-slate-200 bg-white p-6 shadow-xl">
      <div className="mb-5 flex items-center justify-between">
        <h2 className="text-lg font-bold">Add New Incident</h2>
        <Button variant="ghost" size="icon" onClick={() => setShowAddForm(false)}>
          <X />
        </Button>
      </div>

      <div className="space-y-4">
        <div>
          <label className="mb-2 block text-xs font-bold">Incident Title</label>
          <input
            className="h-10 w-full rounded-md border border-input bg-secondary px-3 text-sm"
            placeholder="Enter incident title"
            value={newIncident.title}
            onChange={(e) => setNewIncident({ ...newIncident, title: e.target.value })}
          />
        </div>

        <div>
          <label className="mb-2 block text-xs font-bold">Description</label>
          <textarea
            className="w-full rounded-md border border-input bg-secondary p-3 text-sm"
            placeholder="Describe the incident"
            value={newIncident.description}
            onChange={(e) => setNewIncident({ ...newIncident, description: e.target.value })}
          />
        </div>

        <div>
          <label className="mb-2 block text-xs font-bold">Severity</label>
          <select
            className="h-10 w-full rounded-md border border-input bg-secondary px-3 text-sm"
            value={newIncident.severity}
            onChange={(e) => setNewIncident({ ...newIncident, severity: e.target.value })}
          >
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
            <option>Low</option>
          </select>
        </div>
      </div>

      <div className="mt-6 flex justify-end gap-2">
        <Button variant="subtle" onClick={() => setShowAddForm(false)}>
          Cancel
        </Button>
        <Button
  variant="console"
  onClick={async () => {
    if (!newIncident.title.trim()) {
      setToast("Please enter an incident title");
      return;
    }

    try {
      console.log("Saving incident...");
      const response = await fetch("http://localhost:5000/api/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: newIncident.title,
          description: newIncident.description,
          severity: newIncident.severity,
          status: "Open",
        }),
      });

      if (!response.ok) throw new Error("Save failed");

      const result = await fetch("http://localhost:5000/api/incidents");
      const data = await result.json();

      setIncidents(data.map((item: any) => ({
        id: `INC-${String(item.id).padStart(4, "0")}`,
        title: item.title,
        description: item.description,
        severity: item.severity,
        status: item.status === "In Progress" ? "Investigating" : item.status,
        channel: item.title.toLowerCase().includes("usb") ? "USB / Removable" : "Endpoint",
        user: "Unknown User",
        device: "Unknown Device",
        policy: "Default Policy",
        time: "Recently",
        assignee: item.assignee ||"Unassigned",
        action: "Pending Review",
      })));

      setShowAddForm(false);
      setNewIncident({ title: "", description: "", severity: "Medium" });
      setToast("Incident saved successfully!");
    } catch {
      setToast("Unable to save incident. Check backend.");
    }
  }}
>
  Save Incident
</Button>
      </div>
    </section>
  </div>
)}

    {selected && <div className="fixed inset-0 z-50 flex justify-end bg-background/75" onMouseDown={() => setSelectedId(null)}><section role="dialog" aria-modal="true" aria-label={`Incident ${selected.id}`} onMouseDown={(e) => e.stopPropagation()} className="flex h-full w-full max-w-125 flex-col border-l border-border bg-card shadow-2xl"><div className="flex items-start justify-between border-b border-border p-5 sm:p-6"><div><div className="font-mono text-xs text-primary">{selected.id}</div><h2 className="mt-2 text-lg font-bold leading-snug">{selected.title}</h2></div><Button variant="ghost" size="icon" aria-label="Close incident details" onClick={() => setSelectedId(null)}><X /></Button></div><div className="flex-1 space-y-7 overflow-y-auto p-5 sm:p-6"><div className="flex flex-wrap gap-2"><span className={`rounded border px-2 py-1 text-[11px] font-bold ${severityClass[selected.severity]}`}>{selected.severity}</span><span className="rounded border border-border bg-secondary px-2 py-1 text-[11px]">{selected.status}</span><span className="rounded border border-border bg-secondary px-2 py-1 text-[11px]">{selected.channel}</span></div><div><h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-muted-foreground">Overview</h3><p className="text-sm leading-7 text-foreground/85">{selected.description}</p></div><div className="grid grid-cols-2 gap-x-5 gap-y-5 border-y border-border py-5">{[["Detected", selected.time], ["User", selected.user], ["Device", selected.device], ["Policy", selected.policy], ["Action taken", selected.action], ["Assignee", selected.assignee]].map(([label, value]) => <div key={label}><div className="text-[11px] text-muted-foreground">{label}</div><div className="mt-1 break-words text-xs font-semibold">{value}</div></div>)}</div><div><label htmlFor="incident-status" className="mb-2 block text-xs font-bold">Status</label><div className="relative"><select id="incident-status" value={selected.status} onChange={(e) => updateIncident(selected.id, { status: e.target.value as Status })} className="h-10 w-full appearance-none rounded-md border border-input bg-secondary px-3 pr-9 text-xs outline-none focus:border-ring">{["Open", "Investigating", "Contained", "Resolved"].map((value) => <option key={value}>{value}</option>)}</select><ChevronDown className="pointer-events-none absolute right-3 top-3 size-4 text-muted-foreground" /></div></div><div><label htmlFor="incident-assignee" className="mb-2 block text-xs font-bold">Assigned analyst</label><div className="relative"><select id="incident-assignee" value={selected.assignee} onChange={(e) => updateIncident(selected.id, { assignee: e.target.value })} className="h-10 w-full appearance-none rounded-md border border-input bg-secondary px-3 pr-9 text-xs outline-none focus:border-ring">{["Unassigned", "A. Morgan", "J. Chen", "Administrator"].map((value) => <option key={value}>{value}</option>)}</select><ChevronDown className="pointer-events-none absolute right-3 top-3 size-4 text-muted-foreground" /></div></div></div><div className="flex items-center justify-between gap-3 border-t border-border p-5 sm:p-6"><span className="text-[11px] text-muted-foreground">Changes are saved to the database.</span><Button variant="console" onClick={() => setSelectedId(null)}>Done</Button></div></section></div>}
    {toast && <div role="status" className="fixed bottom-5 right-5 z-60 flex items-center gap-2 rounded-md border border-border bg-popover px-4 py-3 text-xs shadow-xl"><ShieldCheck className="size-4 text-success" />{toast}</div>}
  </div>;
}

function FilterSelect({ label, value, options, onChange }: { label: string; value: string; options: string[]; onChange: (value: string) => void }) {
  return <div className="relative"><select aria-label={label} value={value} onChange={(event) => onChange(event.target.value)} className="h-9 appearance-none rounded-md border border-input bg-secondary pl-3 pr-8 text-[11px] text-foreground outline-none focus:border-ring">{options.map((option) => <option key={option} value={option}>{option}</option>)}</select><ChevronDown className="pointer-events-none absolute right-2.5 top-2.5 size-3.5 text-muted-foreground" /></div>;
}
