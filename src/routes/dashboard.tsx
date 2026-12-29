
import { createFileRoute } from "@tanstack/react-router";
import {
  Shield, LayoutDashboard, Database, FileLock2,
  Activity, BrainCircuit, Settings, Search,
  Bell, ChevronDown, Smartphone, Cloud, Mail,
  Usb, FileBarChart2, Scale, Cpu, AlertCircle,
  Tags, Menu
} from "lucide-react";
import { useState } from "react";

export const Route = createFileRoute("/dashboard")({
  component: DashboardPage,
});

function DashboardPage() {
  const [theme, setTheme] = useState("Purple");

  const stats = [
    { label: "Active Policies", value: "1,452", note: "1,500+ Templates Ready", icon: FileLock2, color: "text-purple-600" },
    { label: "Org Risk Posture", value: "58/100", note: "-6.4% vs Last Week", icon: Activity, color: "text-indigo-600" },
    { label: "Classified Assets", value: "825.7K", note: "412.7K Confidential+", icon: Tags, color: "text-purple-600" },
    { label: "Alerts (24h)", value: "5", note: "99.4% EDM Precision", icon: AlertCircle, color: "text-rose-500" },
    { label: "Governance Score", value: "91.7%", note: "DPDP · GDPR · HIPAA", icon: Scale, color: "text-purple-600" },
    { label: "Rust Fleet RAM", value: "61 MB", note: "100% Offline Enforced", icon: Cpu, color: "text-emerald-600" },
  ];

  const departments = [
    { name: "Engineering", score: 78, alerts: 19, color: "bg-purple-600" },
    { name: "Sales", score: 64, alerts: 14, color: "bg-indigo-600" },
    { name: "Marketing", score: 52, alerts: 8, color: "bg-teal-600" },
    { name: "Finance & HR", score: 42, alerts: 5, color: "bg-slate-600" },
  ];

  return (
    <div className={`min-h-screen ${theme === "Neutral" ? "bg-slate-100" : theme === "Fluent" ? "bg-indigo-50" : "bg-gray-50"} text-slate-800 lg:flex`}>
      <aside className="w-64 shrink-0 border-r border-slate-200 bg-white lg:min-h-screen">
        <div className="flex items-center gap-3 border-b p-5">
          <div className="rounded-xl bg-purple-700 p-2 text-white">
            <Shield size={24} />
          </div>
          <div>
            <h2 className="font-extrabold">AepttasShield</h2>
            <p className="text-xs text-slate-500">Enterprise DLP Platform</p>
          </div>
        </div>

        <nav className="space-y-2 p-4 text-sm">
          <a href="/dashboard" className="flex items-center gap-3 rounded-xl border-l-4 border-purple-600 bg-purple-50 p-3 font-bold text-purple-700">
            <LayoutDashboard size={18} /> Dashboard
          </a>

          <p className="px-3 pt-5 text-xs font-bold text-slate-400">PLATFORM MODULES</p>
          <div className="flex items-center gap-3 p-3"><Database size={18}/> Data Security</div>
          <div className="flex items-center gap-3 p-3"><FileLock2 size={18}/> Policy Management</div>
          <div className="flex items-center gap-3 p-3"><Activity size={18}/> Operations</div>
          <div className="flex items-center gap-3 p-3"><BrainCircuit size={18}/> Intelligence</div>
          <div className="flex items-center gap-3 p-3"><Scale size={18}/> Governance</div>
          <div className="flex items-center gap-3 p-3"><Settings size={18}/> Administration</div>

          <p className="px-3 pt-5 text-xs font-bold text-slate-400">OPERATIONS</p>
          <a href="/" className="flex items-center gap-3 rounded-lg p-3 hover:bg-purple-50"><Shield size={18}/> Incident Management</a>
          <a href="/reports" className="flex items-center gap-3 rounded-lg p-3 hover:bg-purple-50"><FileBarChart2 size={18}/> Reports & Analytics</a>
          <a href="/policies" className="flex items-center gap-3 rounded-lg p-3 hover:bg-purple-50"><FileLock2 size={18}/> Policies</a>
        </nav>

        <div className="mt-8 border-t p-4 text-xs">
          <div className="font-bold text-purple-700">Edge ONNX Engine</div>
          <div className="mt-2 text-emerald-600">● Online</div>
          <div className="mt-1 text-slate-500">Offline SQLite Policy Sync</div>
        </div>
      </aside>

      <div className="min-w-0 flex-1">
        <header className="flex flex-wrap items-center gap-3 border-b bg-white p-4">
          <Menu size={20} className="text-purple-700"/>
          <span className="rounded-full bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-700">● System Optimal</span>
          <span className="rounded-full bg-purple-50 px-3 py-2 text-xs font-semibold text-purple-700">1,452 Policies</span>

          <div className="flex min-w-48 flex-1 items-center gap-2 rounded-xl border bg-slate-50 px-3 py-2 text-xs text-slate-400">
            <Search size={16}/> Search policies, incidents, business units...
          </div>

          <div className="flex rounded-xl bg-slate-100 p-1">
            {["Purple", "Fluent", "Neutral"].map((item) => (
              <button key={item} onClick={() => setTheme(item)} className={`rounded-lg px-3 py-2 text-xs font-bold ${theme === item ? "bg-purple-700 text-white" : "text-slate-600"}`}>
                {item}
              </button>
            ))}
          </div>

          <button className="rounded-xl bg-purple-700 px-4 py-2 text-xs font-bold text-white">Prompt Guard</button>
          <div className="flex items-center gap-2 rounded-xl border p-2 text-xs">
            <div className="rounded-lg bg-purple-700 p-2 text-white">AD</div>
            <div><b>Administrator</b><p className="text-slate-400">Security Admin</p></div>
            <ChevronDown size={14}/>
          </div>
          <Bell size={18} className="text-purple-700"/>
        </header>

        <main className="space-y-6 p-4 sm:p-6">
          <section className="rounded-2xl border bg-white p-6 shadow-sm">
            <p className="text-xs font-extrabold tracking-widest text-purple-700">SINGLE SOURCE OF OVERVIEW</p>
            <h1 className="mt-3 text-2xl font-extrabold">AepttasShield Enterprise DLP v2.0 Command Dashboard</h1>
            <p className="mt-3 max-w-3xl text-sm leading-6 text-slate-500">
              Unified cross-channel visibility across Data Security, Policies, Operations,
              Intelligence, Governance, and Administration — protecting enterprise data
              across all channels.
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              <span className="rounded-full bg-purple-100 px-3 py-2 text-xs font-bold text-purple-700">Refined Purple</span>
              <span className="rounded-full bg-indigo-100 px-3 py-2 text-xs font-bold text-indigo-700">Enterprise Fluent</span>
              <span className="rounded-full bg-slate-100 px-3 py-2 text-xs font-bold text-slate-700">Neutral Enterprise</span>
            </div>
          </section>

          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
            {stats.map((item) => (
              <div key={item.label} className="rounded-2xl border bg-white p-5 shadow-sm">
                <div className="flex items-center justify-between text-xs text-slate-500">
                  {item.label}
                  <item.icon size={18} className={item.color}/>
                </div>
                <div className="mt-4 text-3xl font-extrabold">{item.value}</div>
                <p className="mt-2 text-xs font-semibold text-emerald-600">{item.note}</p>
              </div>
            ))}
          </section>

          <section className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            <div className="rounded-2xl border bg-white p-5 shadow-sm">
              <h2 className="text-lg font-extrabold">Risk by Business Unit</h2>
              <p className="mb-6 text-xs text-slate-500">Departmental risk scores and active incidents</p>

              <div className="space-y-5">
                {departments.map((dept) => (
                  <div key={dept.name}>
                    <div className="mb-2 flex justify-between text-sm">
                      <span className="font-semibold">{dept.name}</span>
                      <span className="text-slate-500">{dept.score}/100 · {dept.alerts} alerts</span>
                    </div>
                    <div className="h-3 rounded-full bg-slate-100">
                      <div className={`h-3 rounded-full ${dept.color}`} style={{width: `${dept.score}%`}}/>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border bg-white p-5 shadow-sm">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-extrabold"><BrainCircuit className="mr-2 inline text-purple-700"/> Intelligence: GenAI & LLM Guard</h2>
                <span className="text-xs font-bold text-purple-700">Full Feed ›</span>
              </div>
              <p className="text-xs text-slate-500">Real-time browser & local LLM prompt inspection</p>

              <svg viewBox="0 0 500 220" className="mt-5 w-full">
                {[40, 80, 120, 160].map((y) => (
                  <line key={y} x1="35" y1={y} x2="475" y2={y} stroke="#e2e8f0" strokeDasharray="4 4"/>
                ))}
                <path d="M35 170 C80 145,110 130,160 120 S230 40,280 65 S360 120,400 145 S450 165,475 170 L475 190 L35 190 Z" fill="#7c3aed" opacity="0.18"/>
                <path d="M35 170 C80 145,110 130,160 120 S230 40,280 65 S360 120,400 145 S450 165,475 170" fill="none" stroke="#7c3aed" strokeWidth="3"/>
                <text x="35" y="210" fontSize="11" fill="#64748b">08:00</text>
                <text x="135" y="210" fontSize="11" fill="#64748b">10:00</text>
                <text x="235" y="210" fontSize="11" fill="#64748b">14:00</text>
                <text x="335" y="210" fontSize="11" fill="#64748b">16:00</text>
                <text x="435" y="210" fontSize="11" fill="#64748b">20:00</text>
              </svg>

              <div className="mt-4 rounded-xl bg-slate-50 p-4">
                <p className="text-sm font-bold">Blocked Code Exfiltration via ChatGPT</p>
                <p className="mt-1 text-xs text-slate-500">Engineering · GenAI security alert</p>
              </div>
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}
