import { useEffect, useRef, useState } from "react";
import {
  Activity,
  Archive,
  Bell,
  Bot,
  BrainCircuit,
  Check,
  ClipboardCheck,
  Cloud,
  Database,
  FileClock,
  Fingerprint,
  GitBranch,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  LogOut,
  Mail,
  Menu,
  Moon,
  Network,
  Palette,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
  Sun,
  Usb,
  UserCheck,
  Users,
  User,
  Zap,
  X,
  type LucideIcon,
} from "lucide-react";

import { ClassificationModule } from "../data-classification-app";
import { AuthScreen } from "./auth-screen";
import { dlpApi, getStoredToken, getStoredUser, isBackendConfigured, setUnauthorizedHandler, type SessionUser } from "./mock-api";

const defaultUser: SessionUser = { name: "Alex Drake", email: "alex.drake@aepttas-shield.sec", role: "Principal SecOps", initials: "AD", permissions: [] };

import {
  ComplianceModule,
  EndpointsModule,
  IncidentsModule,
  MonitoringModule,
  ModulePlaceholder,
  OverviewModule,
  ReportingModule,
} from "./modules";
import { Button } from "./shared";
import { DiscoveryWorkspace } from "./discovery-workspace";
import { LineageWorkspace } from "./lineage-workspace";

type NavChild = { label: string; view: string; icon: LucideIcon };
type NavSection = { label: string; icon: LucideIcon; view?: string; children?: NavChild[] };

const navSections: NavSection[] = [
  { label: "Dashboard", icon: LayoutDashboard, view: "Dashboard" },
  { label: "Data Security", icon: Database, children: [
    { label: "Data Discovery", view: "Data Discovery", icon: Search },
    { label: "Data Classification", view: "Data Classification", icon: ShieldCheck },
    { label: "Data Lineage", view: "Data Lineage", icon: GitBranch },
  ] },
  { label: "Policies", icon: ShieldAlert, children: [
    { label: "Policy Management", view: "Policies", icon: ShieldAlert },
    { label: "Violations Ledger", view: "Violations Ledger", icon: ClipboardCheck },
    { label: "Exception Requests", view: "Exception Requests", icon: Siren },
  ] },
  { label: "Operations", icon: Activity, children: [
    { label: "Incidents", view: "Incidents", icon: Siren },
    { label: "Protected Endpoints", view: "Endpoints", icon: HardDrive },
    { label: "Email Gateway", view: "Email Gateway", icon: Mail },
    { label: "Cloud & CASB", view: "Cloud & CASB", icon: Cloud },
    { label: "USB Storage Guard", view: "USB Storage Guard", icon: Usb },
    { label: "Real-Time Monitoring", view: "Real-Time Monitoring", icon: Activity },
  ] },
  { label: "Intelligence", icon: BrainCircuit, children: [
    { label: "GenAI / LLM Guard", view: "GenAI / LLM Guard", icon: Bot },
    { label: "Threat Intel", view: "Threat Intel", icon: Zap },
    { label: "UEBA Analytics", view: "UEBA", icon: Users },
    { label: "Reporting & Analytics", view: "Reporting & Analytics", icon: Activity },
    { label: "Risk Analytics", view: "Risk Analytics", icon: Fingerprint },
  ] },
  { label: "Governance", icon: LockKeyhole, children: [
    { label: "Compliance Posture", view: "Compliance", icon: Check },
    { label: "Audit Trail", view: "Audit Trail", icon: ScrollText },
    { label: "Data Retention", view: "Data Retention", icon: Archive },
  ] },
  { label: "Administration", icon: Settings, children: [
    { label: "User Roles & RBAC", view: "User Roles & RBAC", icon: UserCheck },
    { label: "Settings & Themes", view: "Settings", icon: Settings },
    { label: "Integrations", view: "Integrations", icon: Network },
    { label: "Agent Policies", view: "Agent Policies", icon: SlidersHorizontal },
  ] },
];

const designStyles: { id: string; label: string }[] = [
  { id: "refined-purple", label: "Refined Purple" },
  { id: "enterprise-ms", label: "Enterprise Slate" },
  { id: "subtle-glass", label: "Subtle Glassmorphism" },
];

const THEME_KEY = "aepttasshield-theme-mode";
const STYLE_KEY = "aepttasshield-design-style";

export function DlpApp() {
  const [session, setSession] = useState<SessionUser>(defaultUser);
  const [signedOut, setSignedOut] = useState(false);
  const [view, setView] = useState("Dashboard");
  const [lineageFinding, setLineageFinding] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({ "Data Security": true });
  const [profileOpen, setProfileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);
  const notificationRef = useRef<HTMLDivElement>(null);
  const [notice, setNotice] = useState("");
  const [themeMode, setThemeMode] = useState<"light" | "dark">("light");
  const [designStyle, setDesignStyle] = useState("refined-purple");

  useEffect(() => {
    if (!isBackendConfigured) return;
    setUnauthorizedHandler(() => {
      setSignedOut(true);
      setNotice("Session expired. Please sign in or resume console session.");
    });

    const cachedUser = getStoredUser();
    const token = getStoredToken();
    if (cachedUser && token) {
      setSession(cachedUser);
    }

    let cancelled = false;
    (async () => {
      const res = await dlpApi.getSession();
      if (cancelled) return;
      if (res.ok && res.data?.authenticated) {
        setSession(res.data.user);
        return;
      }
      const initRes = await dlpApi.initConsoleSession();
      if (cancelled) return;
      if (initRes.ok && initRes.data?.authenticated) {
        setSession(initRes.data.user);
      }
    })();

    return () => {
      cancelled = true;
      setUnauthorizedHandler(null);
    };
  }, []);

  useEffect(() => {
    const savedMode = window.localStorage.getItem(THEME_KEY);
    const savedStyle = window.localStorage.getItem(STYLE_KEY);
    if (savedMode === "dark" || savedMode === "light") setThemeMode(savedMode);
    if (savedStyle && designStyles.some((style) => style.id === savedStyle)) setDesignStyle(savedStyle);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", themeMode === "dark");
    document.documentElement.setAttribute("data-style", designStyle);
    window.localStorage.setItem(THEME_KEY, themeMode);
    window.localStorage.setItem(STYLE_KEY, designStyle);
  }, [themeMode, designStyle]);

  useEffect(() => {
    if (!profileOpen && !notifOpen) return;
    const closeOnOutsideClick = (event: PointerEvent) => {
      const target = event.target;
      if (!(target instanceof Node)) return;
      if (profileOpen && !profileRef.current?.contains(target)) setProfileOpen(false);
      if (notifOpen && !notificationRef.current?.contains(target)) setNotifOpen(false);
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setProfileOpen(false);
        setNotifOpen(false);
        setSidebarOpen(false);
      }
    };
    document.addEventListener("pointerdown", closeOnOutsideClick);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOnOutsideClick);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [profileOpen, notifOpen]);

  function notify(message: string) {
    setNotice(message);
    window.setTimeout(() => setNotice(""), 2400);
  }

  function go(next: string) {
    setView(next);
    setSidebarOpen(false);
    setProfileOpen(false);
    setNotifOpen(false);
    const containingSection = navSections.find((section) => section.children?.some((child) => child.view === next));
    if (containingSection) setOpenGroups((state) => ({ ...state, [containingSection.label]: true }));
    if (typeof window !== "undefined") window.scrollTo({ top: 0 });
  }

  async function signOut() {
    await dlpApi.logout();
    setProfileOpen(false);
    setSignedOut(true);
    setView("Dashboard");
  }

  function isChildActive(child: NavChild) {
    return view === child.view;
  }

  if (signedOut) {
    return (
      <AuthScreen
        onAuthenticated={(user) => {
          setSession(user);
          setSignedOut(false);
          notify(`Signed in as ${user.name}`);
        }}
        onCancel={async () => {
          const res = await dlpApi.initConsoleSession();
          if (res.ok && res.data?.user) {
            setSession(res.data.user);
          }
          setSignedOut(false);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      {notice && (
        <div className="fixed right-4 top-4 z-[70] flex items-center gap-2 rounded-lg border border-success/30 bg-popover px-4 py-3 text-sm font-semibold shadow-float" role="status">
          <Check size={16} className="text-success" />
          {notice}
        </div>
      )}
      {sidebarOpen && <button aria-label="Close overlay" className="fixed inset-0 z-30 bg-overlay lg:hidden" onClick={() => { setSidebarOpen(false); setProfileOpen(false); setNotifOpen(false); }} />}

      {/* ---------------- Sidebar ---------------- */}
      <aside aria-label="Primary navigation" className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-border bg-sidebar transition-[width,transform] duration-300 lg:translate-x-0 ${collapsed ? "lg:w-[72px]" : "lg:w-[260px]"} w-[min(260px,calc(100vw-2rem))] ${sidebarOpen ? "translate-x-0" : "-translate-x-full"}`}>
        <div className={`flex h-[68px] shrink-0 items-center border-b border-border ${collapsed ? "justify-center px-2 lg:px-2" : "gap-3 px-4"}`}>
          <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-[0_4px_14px_rgba(124,58,237,0.35)]"><ShieldCheck size={20} /></div>
          {!collapsed && (
            <div className="min-w-0">
              <p className="truncate text-[15px] font-extrabold leading-tight tracking-tight">AepttasShield</p>
              <p className="text-[9px] font-bold uppercase tracking-[0.22em] text-primary">Enterprise DLP</p>
            </div>
          )}
          <Button size="icon" variant="ghost" className={`shrink-0 lg:hidden ${collapsed ? "hidden" : "ml-auto"}`} aria-label="Close navigation" onClick={() => setSidebarOpen(false)}><X size={18} /></Button>
        </div>
        <button
          onClick={() => setCollapsed((value) => !value)}
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className="absolute -right-3 top-[76px] z-50 hidden size-6 items-center justify-center rounded-full border border-border bg-popover text-muted-foreground shadow-panel transition-colors hover:text-primary lg:flex"
        >
          <span className={`text-[10px] transition-transform ${collapsed ? "rotate-180" : ""}`}>◀</span>
        </button>

        <nav className="navigation-scroll min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-3 py-4" aria-label="Main sections">
          {navSections.map((section) => {
            const groupActive = section.children?.some((child) => isChildActive(child)) ?? false;
            const singleActive = section.view ? view === section.view : false;
            const expanded = !!openGroups[section.label];
            if (section.children) {
              const sectionId = `nav-group-${section.label.toLowerCase().replaceAll(" ", "-")}`;
              return (
                <div key={section.label} className="mb-1">
                  <button
                    onClick={() => setOpenGroups((state) => ({ ...state, [section.label]: !state[section.label] }))}
                    title={collapsed ? section.label : undefined}
                    aria-label={section.label}
                    aria-expanded={expanded}
                    aria-controls={sectionId}
                    className={`mb-1 flex h-10 w-full items-center gap-3 rounded-lg px-3 text-left text-[13px] font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${groupActive ? "text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground"} ${collapsed ? "justify-center px-0" : ""}`}
                  >
                    <section.icon size={18} className={groupActive ? "text-primary" : ""} />
                    {!collapsed && <span className="truncate">{section.label}</span>}
                    {!collapsed && <svg viewBox="0 0 24 24" className={`ml-auto size-3.5 shrink-0 transition-transform ${expanded ? "rotate-90" : ""}`} fill="none" stroke="currentColor" strokeWidth="2.5"><path d="m9 18 6-6-6-6" strokeLinecap="round" strokeLinejoin="round" /></svg>}
                  </button>
                  {expanded && (
                    <div id={sectionId} className={`mb-1 ${collapsed ? "space-y-0.5" : "ml-[26px] border-l border-border pl-2"}`}>
                      {section.children.map((child) => {
                        const active = isChildActive(child);
                        return (
                          <button
                            key={child.view}
                            onClick={() => go(child.view)}
                            title={collapsed ? child.label : undefined}
                            aria-current={active ? "page" : undefined}
                            aria-label={collapsed ? child.label : undefined}
                            className={`mb-0.5 flex h-9 w-full items-center rounded-md text-left text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${collapsed ? "justify-center px-0" : "px-3"} ${active ? "bg-accent font-bold text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground"}`}
                          >
                            <child.icon size={16} className="shrink-0" />
                            {!collapsed && <span className="ml-2 min-w-0 truncate">{child.label}</span>}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            }
            return (
              <button
                key={section.label}
                onClick={() => go(section.view as string)}
                title={collapsed ? section.label : undefined}
                aria-current={singleActive ? "page" : undefined}
                className={`relative mb-1 flex h-10 w-full items-center gap-3 rounded-lg text-left text-[13px] font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${singleActive ? "bg-accent text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground"} ${collapsed ? "justify-center px-0" : "px-3"}`}
              >
                {singleActive && <span className="absolute inset-y-1.5 left-0 w-[3px] rounded-r-full bg-primary" aria-hidden />}
                <section.icon size={18} className={singleActive ? "text-primary" : ""} />
                {!collapsed && <span className="truncate">{section.label}</span>}
              </button>
            );
          })}
        </nav>

        <div className={`m-3 shrink-0 rounded-lg border border-border bg-secondary/60 ${collapsed ? "flex justify-center p-2.5" : "p-3"}`}>
          {collapsed ? (
            <span className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-60" /><span className="relative inline-flex size-2 rounded-full bg-success" /></span>
          ) : (
            <>
              <div className="flex items-center gap-2">
                <span className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-60" /><span className="relative inline-flex size-2 rounded-full bg-success" /></span>
                <p className="text-xs font-bold">Sentinel Network Active</p>
              </div>
              <p className="mt-1 pl-4 text-[10px] text-muted-foreground">1,420 Enforced Endpoints</p>
            </>
          )}
        </div>
      </aside>

      {/* ---------------- Main viewport ---------------- */}
      <div className={`transition-[padding] duration-300 ${collapsed ? "lg:pl-[72px]" : "lg:pl-[260px]"}`}>
        <header className="sticky top-0 z-20 grid h-[68px] grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-3 border-b border-border bg-header px-4 backdrop-blur-md sm:px-6">
          <Button size="icon" variant="ghost" className="lg:hidden" onClick={() => setSidebarOpen(true)} aria-label="Open navigation"><Menu size={20} /></Button>

          <div className="mx-auto w-full max-w-xl">
            <div className="relative">
              <Search size={16} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <input className="h-10 w-full rounded-lg border border-border bg-field pl-10 pr-14 text-xs outline-none transition-colors placeholder:text-muted-foreground focus:border-primary focus:ring-2 focus:ring-ring/15" placeholder="Search policies, endpoints, PII leaks, users..." aria-label="Global search" />
              <span className="pointer-events-none absolute right-3 top-1/2 hidden -translate-y-1/2 rounded border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground sm:block">⌘K</span>
            </div>
          </div>

          <div className="flex min-w-0 items-center justify-end gap-2">
            <span className="hidden items-center gap-2 rounded-full border border-success/25 bg-success-soft px-3 py-1.5 text-xs font-bold text-success md:inline-flex">
              <span className="size-1.5 rounded-full bg-success" />
              Agents Synced
            </span>
            <Button size="icon" variant="ghost" aria-label={themeMode === "dark" ? "Switch to light theme" : "Switch to dark theme"} onClick={() => setThemeMode((mode) => (mode === "dark" ? "light" : "dark"))}>
              {themeMode === "dark" ? <Sun size={18} /> : <Moon size={18} />}
            </Button>

            {/* Notifications */}
            <div className="relative" ref={notificationRef}>
              <Button size="icon" variant="ghost" aria-label="Notifications" aria-expanded={notifOpen} className="relative" onClick={() => { setNotifOpen((open) => !open); setProfileOpen(false); }}>
                <Bell size={18} />
                <span className="absolute right-2 top-2 size-1.5 rounded-full bg-danger" />
              </Button>
              {notifOpen && (
                <div className="fixed right-4 top-[4.25rem] z-50 max-h-[calc(100dvh-5rem)] w-[calc(100vw-2rem)] max-w-80 overflow-y-auto rounded-lg border border-border bg-popover p-2 shadow-float" role="dialog" aria-label="Notifications">
                  <p className="px-3 py-2 text-xs font-bold uppercase tracking-wider text-muted-foreground">Notifications</p>
                  {[
                    ["Critical incident INC-2481 awaiting triage", "2 min ago"],
                    ["Scan completed on Corp-Finance-Share", "18 min ago"],
                    ["3 new policy violations on Sales endpoints", "1 hr ago"],
                  ].map(([title, time]) => (
                    <button key={title} onClick={() => { setNotifOpen(false); notify(`Opened notification: ${title}`); }} className="flex w-full items-start gap-2.5 rounded-md px-3 py-2.5 text-left text-xs transition-colors hover:bg-accent">
                      <span className="mt-1 size-1.5 shrink-0 rounded-full bg-primary" />
                      <span className="min-w-0"><span className="block font-semibold">{title}</span><span className="text-[10px] text-muted-foreground">{time}</span></span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Profile */}
            <div className="relative" ref={profileRef}>
              <button
                onClick={() => { setProfileOpen((open) => !open); setNotifOpen(false); }}
                aria-expanded={profileOpen}
                aria-haspopup="dialog"
                aria-label="Account menu"
                className="flex shrink-0 items-center gap-2 rounded-lg px-1.5 py-1 transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="flex size-9 items-center justify-center rounded-full bg-primary text-xs font-bold text-primary-foreground">{session.initials}</span>
                <span className="hidden min-w-0 text-left xl:block">
                  <span className="block truncate text-xs font-bold">{session.name}</span>
                  <span className="block truncate text-[10px] text-muted-foreground">{session.role}</span>
                </span>
              </button>
              {profileOpen && (
                <div className="fixed right-4 top-[4.25rem] z-50 max-h-[calc(100dvh-5rem)] w-[calc(100vw-2rem)] max-w-80 overflow-y-auto rounded-lg border border-border bg-popover p-3 shadow-float" role="dialog" aria-label="Account settings and appearance">
                  <div className="rounded-md bg-accent/60 px-3 py-3">
                    <p className="text-sm font-bold">{session.name}</p>
                    <p className="text-[11px] text-muted-foreground">{session.email}</p>
                    <p className="mt-1 text-[10px] text-muted-foreground">{isBackendConfigured ? "Authenticated DLP session" : "Local session"}</p>
                  </div>
                  <div className="mt-2 space-y-0.5">
                    <button onClick={() => go("Settings")} className="flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-xs font-semibold transition-colors hover:bg-accent"><User size={16} className="text-muted-foreground" /> Account settings</button>
                    <button onClick={() => go("User Roles & RBAC")} className="flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-xs font-semibold transition-colors hover:bg-accent"><KeyRound size={16} className="text-muted-foreground" /> Security management</button>
                  </div>

                  <div className="mt-2 rounded-md border border-border p-3">
                    <div className="flex items-center justify-between">
                      <p className="flex items-center gap-2 text-xs font-bold"><Palette size={14} className="text-primary" /> Theme &amp; Appearance</p>
                      <span className="text-[9px] font-bold uppercase tracking-widest text-muted-foreground">Settings</span>
                    </div>
                    <div className="mt-2.5 grid grid-cols-2 gap-1.5" role="group" aria-label="Theme mode">
                      {(["light", "dark"] as const).map((mode) => (
                        <button
                          key={mode}
                          onClick={() => setThemeMode(mode)}
                          aria-pressed={themeMode === mode}
                          className={`flex h-8 items-center justify-center gap-1.5 rounded-md text-xs font-bold capitalize transition-colors ${themeMode === mode ? "bg-primary text-primary-foreground" : "border border-border bg-secondary text-muted-foreground hover:text-foreground"}`}
                        >
                          {mode === "light" ? <Sun size={13} /> : <Moon size={13} />} {mode}
                        </button>
                      ))}
                    </div>
                    <p className="mt-3 text-[9px] font-bold uppercase tracking-widest text-muted-foreground">Design style</p>
                    <div className="mt-1.5 space-y-1.5" role="group" aria-label="Design style">
                      {designStyles.map((style) => (
                        <button
                          key={style.id}
                          onClick={() => setDesignStyle(style.id)}
                          aria-pressed={designStyle === style.id}
                          className={`flex h-9 w-full items-center gap-2 rounded-md border px-3 text-xs font-semibold transition-colors ${designStyle === style.id ? "border-primary bg-accent text-primary" : "border-border text-muted-foreground hover:text-foreground"}`}
                        >
                          <span className={`size-2 rounded-full ${designStyle === style.id ? "bg-primary" : "bg-muted-foreground/40"}`} />
                          {style.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="mt-2 space-y-0.5">
                    <button onClick={() => { setProfileOpen(false); notify("Personal audit log is a local preview."); }} className="flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-xs font-semibold transition-colors hover:bg-accent"><ScrollText size={16} className="text-muted-foreground" /> Personal audit log</button>
                    <button onClick={signOut} className="flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-xs font-semibold text-destructive transition-colors hover:bg-danger-soft"><LogOut size={16} /> Sign out</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto min-w-0 w-full max-w-[1600px] px-4 py-5 sm:px-6 sm:py-7">
          {view === "Dashboard" && <OverviewModule onNavigate={go} notify={notify} />}
          {view === "Data Classification" && <ClassificationModule notify={notify} />}
          {view === "Incidents" && <IncidentsModule notify={notify} />}
          {view === "Endpoints" && <EndpointsModule notify={notify} />}
          {view === "Reporting & Analytics" && <ReportingModule notify={notify} />}
          {view === "Compliance" && <ComplianceModule notify={notify} />}
          {view === "Real-Time Monitoring" && <MonitoringModule />}
          {view === "Data Discovery" && <DiscoveryWorkspace onOpenLineage={(id) => { setLineageFinding(id); go("Data Lineage"); }} />}
          {view === "Data Lineage" && <LineageWorkspace findingId={lineageFinding} onOpenDiscovery={() => go("Data Discovery")} />}
          {view === "Policies" && <ModulePlaceholder name="Policy Rules Engine" icon={ShieldCheck} description="Author and publish DLP enforcement policies across channels." capabilities={["Policy builder", "Channel enforcement rules", "Exception approvals", "Version history"]} />}
          {view === "Violations Ledger" && <ModulePlaceholder name="Policy Violations Ledger" icon={ClipboardCheck} description="Immutable ledger of every policy violation raised across the estate." capabilities={["Violation history", "Evidence links", "Reviewer notes", "Export to SIEM"]} />}
          {view === "Exception Requests" && <ModulePlaceholder name="DLP Exemption & Approvals" icon={Siren} description="Review, approve or reject data-handling exemption requests." capabilities={["Approval workflow", "Justification capture", "Expiry reminders", "Approver audit"]} />}
          {view === "Email Gateway" && <ModulePlaceholder name="Email Gateway DLP" icon={Mail} description="Inspect inbound and outbound mail for policy violations." capabilities={["Attachment scanning", "Encrypted send", "Quarantine queue", "Domain allowlists"]} />}
          {view === "Cloud & CASB" && <ModulePlaceholder name="Cloud & CASB Enforcement" icon={Cloud} description="Govern SaaS and cloud-storage sharing against policy." capabilities={["Sanctioned apps", "Shadow IT discovery", "Sharing controls", "Tenant restrictions"]} />}
          {view === "USB Storage Guard" && <ModulePlaceholder name="Removable USB Storage" icon={Usb} description="Control removable media usage and file transfers." capabilities={["Device pairing", "Read/write rules", "File-type blocks", "Transfer logging"]} />}
          {view === "GenAI / LLM Guard" && <ModulePlaceholder name="GenAI / LLM Guard & Inspector" icon={Bot} description="Inspect and block sensitive prompts sent to AI services." capabilities={["Prompt inspection", "LLM allowlists", "Sensitive data redaction", "Usage analytics"]} />}
          {view === "Threat Intel" && <ModulePlaceholder name="Threat Intel Feed" icon={Zap} description="Correlate DLP events with live threat intelligence." capabilities={["IOC feeds", "Reputation lookup", "Campaign tracking", "Auto-blocking"]} />}
          {view === "UEBA" && <ModulePlaceholder name="UEBA & Anomaly Detection" icon={Users} description="Behavioural analytics for insider risk and anomalous data access." capabilities={["User risk scoring", "Peer group baselines", "Anomaly timeline", "Watchlists"]} />}
          {view === "Risk Analytics" && <ModulePlaceholder name="Risk Analytics" icon={Fingerprint} description="Quantify data risk exposure across business units." capabilities={["Risk heatmaps", "Exposure forecasting", "Control effectiveness", "Board-level summaries"]} />}
          {view === "Audit Trail" && <ModulePlaceholder name="Internal Audit Logs" icon={FileClock} description="Immutable audit trail of administrator and analyst actions." capabilities={["Action history", "Chain of custody", "Retention search", "Evidence export"]} />}
          {view === "Data Retention" && <ModulePlaceholder name="Data Retention Rules" icon={Archive} description="Automate retention, archival and deletion of classified data." capabilities={["Retention schedules", "Legal holds", "Auto-deletion", "Disposal certificates"]} />}
          {view === "User Roles & RBAC" && <ModulePlaceholder name="Role-Based Access Control" icon={UserCheck} description="Manage administrator roles and least-privilege access." capabilities={["Role catalogue", "Permission matrix", "Delegation", "Access reviews"]} />}
          {view === "Settings" && <ModulePlaceholder name="Account settings" icon={Settings} description="Review account details and appearance preferences for your DLP profile." capabilities={["Profile details", "Theme preferences", "Notification preferences", "Account security"]} />}
          {view === "Integrations" && <ModulePlaceholder name="SIEM / SOAR Integrations" icon={Network} description="Connect cloud platforms, SIEM, identity and collaboration tools." capabilities={["Connector catalogue", "API credentials", "Sync health", "Webhook events"]} />}
          {view === "Agent Policies" && <ModulePlaceholder name="Agent Fleet Deployment" icon={SlidersHorizontal} description="Configure and deploy endpoint agent policies at scale." capabilities={["Deployment rings", "Configuration profiles", "Rollout tracking", "Rollback"]} />}
        </main>
      </div>
    </div>
  );
}
