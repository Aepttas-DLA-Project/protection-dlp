
import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  Monitor,
  BrainCircuit,
  Mail,
  Usb,
  Cloud,
  Smartphone,
  ShieldAlert,
  FileBarChart2,
  FileLock2,
  Search,
  Bell,
  CircleHelp,
  Settings,
  Activity,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";

export const Route = createFileRoute("/reports")({
  component: ReportsPage,
});

type Incident = {
  id: number;
  title: string;
  severity: string;
  status: string;
  description: string;
  assignee: string;
};

function ReportsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    fetch("http://localhost:5000/api/incidents")
      .then((response) => {
        if (!response.ok) {
          throw new Error("Failed to fetch incidents");
        }
        return response.json();
      })
      .then((data) => {
        setIncidents(data);
      })
      .catch((err) => {
        console.error("Error fetching incidents:", err);
        setError("Unable to load reports. Please check the backend.");
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  const totalIncidents = incidents.length;

  const openIncidents = incidents.filter(
    (incident) => incident.status === "Open"
  ).length;

  const investigatingIncidents = incidents.filter(
    (incident) =>
      incident.status === "Investigating" ||
      incident.status === "In Progress"
  ).length;

  const resolvedIncidents = incidents.filter(
    (incident) => incident.status === "Resolved"
  ).length;

  const severityCounts = {
    Critical: incidents.filter((i) => i.severity === "Critical").length,
    High: incidents.filter((i) => i.severity === "High").length,
    Medium: incidents.filter((i) => i.severity === "Medium").length,
    Low: incidents.filter((i) => i.severity === "Low").length,
  };

  const maxSeverity = Math.max(1, ...Object.values(severityCounts));
  const statusCounts = {
  Open: openIncidents,
  Investigating: investigatingIncidents,
  Resolved: resolvedIncidents,
};

const statusTotal = Object.values(statusCounts).reduce(
  (total, count) => total + count,
  0
);

const statusColors: Record<string, string> = {
  Open: "#ef4444",
  Investigating: "#f59e0b",
  Resolved: "#10b981",
};

let currentPercentage = 0;

const pieSegments = Object.entries(statusCounts).map(
  ([status, count]) => {
    const percentage =
      statusTotal > 0 ? (count / statusTotal) * 100 : 0;

    const start = currentPercentage;
    currentPercentage += percentage;

    return `${statusColors[status]} ${start}% ${currentPercentage}%`;
  }
);

const statusPieGradient =
  statusTotal > 0
    ? `conic-gradient(${pieSegments.join(", ")})`
    : "conic-gradient(#334155 0% 100%)";

  const severityColors: Record<string, string> = {
    Critical: "bg-red-500",
    High: "bg-orange-500",
    Medium: "bg-yellow-500",
    Low: "bg-emerald-500",
  };

  const cards = [
    {
      label: "Total incidents",
      value: totalIncidents,
      note: "Recorded events",
      icon: ShieldAlert,
      color: "text-primary",
    },
    {
      label: "Open incidents",
      value: openIncidents,
      note: "Require attention",
      icon: Activity,
      color: "text-red-400",
    },
    {
      label: "Investigating",
      value: investigatingIncidents,
      note: "Under review",
      icon: Search,
      color: "text-orange-400",
    },
    {
      label: "Resolved",
      value: resolvedIncidents,
      note: "Completed reviews",
      icon: ShieldCheck,
      color: "text-emerald-400",
    },
  ];

  const navigation = [
    {
      section: "SECURITY",
      items: [{ label: "Dashboard", icon: LayoutDashboard, path: "/" }],
    },
    {
      section: "PROTECTION",
      items: [
        { label: "Endpoints", icon: Monitor, path: "/" },
        { label: "GenAI / LLM Guard", icon: BrainCircuit, path: "/" },
        { label: "Email DLP", icon: Mail, path: "/" },
        { label: "USB & Removable Media", icon: Usb, path: "/" },
        { label: "Cloud / CASB", icon: Cloud, path: "/" },
        { label: "Mobile / Android", icon: Smartphone, path: "/" },
      ],
    },
    {
      section: "OPERATIONS",
      items: [
        { label: "Incidents", icon: ShieldAlert, path: "/" },
        {
          label: "Reports & Analytics",
          icon: FileBarChart2,
          path: "/reports",
        },
        { label: "Policies", icon: FileLock2, path: "/policies" },
      ],
    },
  ];

  return (
    <div className="min-h-screen overflow-x-clip bg-background text-foreground lg:flex">
      {/* Sidebar */}
      <aside className="flex w-full flex-col border-r border-border bg-sidebar lg:sticky lg:top-0 lg:h-screen lg:w-60 lg:shrink-0">
        <div className="flex h-17 items-center gap-3 border-b border-border px-5">
          <div className="brand-gradient flex size-9 items-center justify-center rounded-lg shadow-lg">
            <Shield className="size-5 text-primary-foreground" />
          </div>

          <div>
            <div className="text-sm font-extrabold">AepttasShield</div>
            <div className="text-[10px] text-muted-foreground">
              Enterprise DLP
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
          {navigation.map((group) => (
            <div key={group.section}>
              <div className="px-3 pb-2 text-[10px] font-bold tracking-[0.17em] text-muted-foreground">
                {group.section}
              </div>

              <div className="space-y-1">
                {group.items.map(({ label, icon: Icon, path }) => (
                  <button
                    key={label}
                    type="button"
                    onClick={() => {
                      window.location.href = path;
                    }}
                    className={`flex h-9 w-full items-center gap-3 rounded-md px-3 text-left text-xs ${
                      label === "Reports & Analytics"
                        ? "border-l-2 border-primary bg-sidebar-accent font-bold text-sidebar-accent-foreground"
                        : "text-sidebar-foreground hover:bg-sidebar-accent"
                    }`}
                  >
                    <Icon className="size-4 shrink-0" />
                    {label}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-border p-4">
          <div className="flex items-center gap-3 rounded-md bg-secondary p-2.5">
            <div className="brand-gradient grid size-8 place-items-center rounded-full text-[10px] font-bold text-primary-foreground">
              AD
            </div>
            <div>
              <div className="text-xs font-bold">Administrator</div>
              <div className="text-[10px] text-muted-foreground">
                Security Admin
              </div>
            </div>
            <Settings className="ml-auto size-4 text-muted-foreground" />
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="min-w-0 flex-1">
        {/* Header */}
        <header className="flex h-17 items-center gap-3 border-b border-border bg-sidebar/70 px-4 sm:px-7">
          <div className="relative hidden w-75 sm:block">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <input
              placeholder="Search reports, incidents..."
              className="h-9 w-full rounded-md border border-border bg-secondary pl-10 pr-3 text-xs outline-none"
            />
          </div>

          <div className="ml-auto flex items-center gap-3">
            <span className="hidden items-center gap-2 text-[11px] text-muted-foreground md:flex">
              <span className="size-1.5 rounded-full bg-emerald-500" />
              System operational
            </span>

            <button
              type="button"
              title="Help"
              className="rounded-md border border-border bg-secondary p-2"
            >
              <CircleHelp className="size-4" />
            </button>

            <button
              type="button"
              title="Notifications"
              className="rounded-md border border-border bg-secondary p-2"
            >
              <Bell className="size-4" />
            </button>

            <div className="brand-gradient flex size-8 items-center justify-center rounded-full text-[10px] font-bold text-primary-foreground">
              AD
            </div>

            <div className="hidden text-[11px] leading-tight sm:block">
              <strong className="block">Administrator</strong>
              <span className="text-muted-foreground">Security Admin</span>
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-400 px-4 pb-14 pt-7 sm:px-7">
          {/* Page Heading */}
          <div>
            <div className="mb-2 text-[10px] font-bold tracking-[0.2em] text-muted-foreground">
              SECURITY OPERATIONS
              <span className="mx-2 text-primary">/</span>
              REPORTS & ANALYTICS
            </div>

            <h1 className="text-2xl font-extrabold sm:text-[28px]">
              Reports & Analytics
            </h1>

            <p className="mt-1 text-xs text-muted-foreground sm:text-sm">
              Monitor, analyze, and track data protection incidents.
            </p>
          </div>

          {/* Summary Cards */}
          <div className="mt-7 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {cards.map(({ label, value, note, icon: Icon, color }) => (
              <div
                key={label}
                className="rounded-lg border border-border bg-card p-4 sm:p-5"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs text-muted-foreground">
                    {label}
                  </span>
                  <Icon className={`size-4 shrink-0 ${color}`} />
                </div>

                <div className="mt-4 text-3xl font-extrabold leading-none">
                  {loading ? "..." : value.toString().padStart(2, "0")}
                </div>

                <div className="mt-2 text-[11px] text-muted-foreground">
                  {note}
                </div>
              </div>
            ))}
          </div>

{/* Analytics Section */}
<div className="mt-7 grid grid-cols-1 gap-5 xl:grid-cols-2">

  {/* Bar Chart */}
  <section className="overflow-hidden rounded-lg border border-border bg-card">
    <div className="border-b border-border px-5 py-4">
      <h2 className="text-sm font-bold">
        Severity-wise Incident Bar Chart
      </h2>
      <p className="mt-1 text-[11px] text-muted-foreground">
        Number of incidents for each severity level.
      </p>
    </div>

    <div className="p-5">
      {loading ? (
        <p className="py-8 text-center text-sm text-muted-foreground">
          Loading chart...
        </p>
      ) : error ? (
        <p className="py-8 text-center text-sm text-red-400">
          {error}
        </p>
      ) : (
        <div className="flex h-64 items-end justify-around gap-4 border-b border-border pb-2">
          {Object.entries(severityCounts).map(([severity, count]) => (
            <div
              key={severity}
              className="flex h-full flex-1 flex-col items-center justify-end gap-2"
            >
              <span className="text-sm font-bold">
                {count}
              </span>

              <div className="flex h-48 w-full items-end justify-center">
                <div
                  className={`w-full max-w-14 rounded-t-md transition-all duration-500 ${severityColors[severity]}`}
                  style={{
                    height: `${Math.max(
                      (count / maxSeverity) * 100,
                      2
                    )}%`,
                  }}
                />
              </div>

              <span className="text-xs text-muted-foreground">
                {severity}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  </section>

  {/* Pie Chart */}
  <section className="overflow-hidden rounded-lg border border-border bg-card">
    <div className="border-b border-border px-5 py-4">
      <h2 className="text-sm font-bold">
        Incident Status Pie Chart
      </h2>
      <p className="mt-1 text-[11px] text-muted-foreground">
        Distribution of incidents by status.
      </p>
    </div>

    <div className="flex flex-col items-center justify-center gap-7 p-6 sm:flex-row">
      {loading ? (
        <p className="py-8 text-center text-sm text-muted-foreground">
          Loading chart...
        </p>
      ) : error ? (
        <p className="py-8 text-center text-sm text-red-400">
          {error}
        </p>
      ) : (
        <>
          <div
            className="relative flex size-48 shrink-0 items-center justify-center rounded-full"
            style={{
              background: statusPieGradient,
            }}
          >
            <div className="flex size-28 flex-col items-center justify-center rounded-full bg-card">
              <span className="text-3xl font-extrabold">
                {statusTotal}
              </span>
              <span className="text-xs text-muted-foreground">
                Incidents
              </span>
            </div>
          </div>

          <div className="w-full space-y-4">
            {Object.entries(statusCounts).map(([status, count]) => (
              <div
                key={status}
                className="flex items-center justify-between gap-3"
              >
                <div className="flex items-center gap-2">
                  <span
                    className="size-3 rounded-full"
                    style={{
                      backgroundColor: statusColors[status],
                    }}
                  />
                  <span className="text-sm text-muted-foreground">
                    {status}
                  </span>
                </div>

                <span className="text-sm font-bold">
                  {count}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  </section>
</div>


          {/* Report Information */}
          <section className="mt-7 rounded-lg border border-border bg-card p-5">
            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-primary/10 p-3">
                <FileBarChart2 className="size-5 text-primary" />
              </div>

              <div>
                <h2 className="text-sm font-bold">
                  Incident Report Overview
                </h2>
                <p className="mt-1 text-xs text-muted-foreground">
                  Analytics are calculated from the incidents stored in the
                  database.
                </p>
              </div>
            </div>

            <div className="mt-5 border-t border-border pt-4 text-xs text-muted-foreground">
              AepttasShield Enterprise DLP · Reports & Analytics
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}
