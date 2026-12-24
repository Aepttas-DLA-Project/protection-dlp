import type { JourneyEvent } from "./lineage-canvas";

export const API_BASE_URL = "/api/v1";

const RAW_API_URL: string | undefined = import.meta.env["VITE_API_URL"];
const REAL_API_URL = RAW_API_URL ? RAW_API_URL.replace(/\/+$/, "") : undefined;
export const MOCK_MODE = !REAL_API_URL;
export const isBackendConfigured = Boolean(REAL_API_URL);

const TOKEN_STORAGE_KEY = "aepttasshield_access_token";
const USER_STORAGE_KEY = "aepttasshield_session_user";

export type ApiResponse<T> = {
  ok: boolean;
  status: number;
  endpoint: string;
  latencyMs: number;
  receivedAt: string;
  data: T;
  error?: string;
};

export type Sensitivity = "Restricted" | "Confidential" | "Internal" | "Public";

export type Classification = {
  id: number;
  name: string;
  description: string;
  source: string;
  owner: string;
  sensitivity: Sensitivity;
  records: string;
  confidence: number;
  scanned: string;
  active: boolean;
};

export type ClassificationSummary = {
  metrics: {
    classifiedRecords: string;
    sensitiveRecords: string;
    dataSources: string;
    activePolicies: number;
    autoClassifiedPct: string;
    avgConfidence: number;
  };
  coverage: {
    coveredPct: number;
    classified: string;
    pendingReview: string;
    unclassified: string;
  };
  byType: { label: string; pct: string }[];
  recentScans: { source: string; records: string; time: string }[];
};

export type CreateClassificationInput = {
  name: string;
  description?: string;
  source?: string;
  owner?: string;
  sensitivity: Sensitivity;
  method?: "AI-assisted" | "Pattern rules";
  scope?: string;
  patterns?: string;
  active?: boolean;
};

export type Incident = {
  id: string;
  title: string;
  policy: string;
  user: string;
  channel: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  status: "Open" | "Investigating" | "Contained" | "Resolved";
  raised: string;
  assignee: string;
  dataType: string;
};

export type Endpoint = {
  id: string;
  host: string;
  user: string;
  os: string;
  agent: string;
  status: "Protected" | "At risk" | "Offline";
  compliance: number;
  lastSeen: string;
  location: string;
};

export type ComplianceControl = {
  framework: string;
  control: string;
  requirement: string;
  status: "Compliant" | "Partial" | "Gap";
  score: number;
  evidence: string;
  reviewed: string;
};

export type MonitorEvent = {
  id: string;
  time: string;
  actor: string;
  action: string;
  destination: string;
  classification: string;
  verdict: "Blocked" | "Allowed" | "Quarantined" | "Alerted";
  risk: number;
};

export type SessionUser = {
  name: string;
  email: string;
  role: "Security Admin" | "Compliance Officer" | "SOC Analyst" | "Principal SecOps";
  initials: string;
  permissions: string[];
};

export type ReportsData = {
  trend: number[];
  channels: [string, number][];
  departments: [string, number][];
};

/* ------------------------------ Discovery Types ------------------------------ */

export type DiscoveryRepository = {
  id: string;
  name: string;
  type: string;
  owner: string;
  health: "Healthy" | "Attention" | "Testing";
  assets: number;
  coverage: number;
  credentialConfigured?: boolean;
};

export type DiscoveryFinding = {
  id: string;
  path: string;
  owner: string;
  repository: string;
  label: Sensitivity;
  regulation: string;
  rule: string;
  density: number;
  confidence: number;
  risk: string;
  exposure: string;
  snippet: string;
  status: string;
};

export type PrecisionSettings = {
  engine: "Strict Regex + Context ML Engine" | "Regex only" | "ML classifier only";
  threshold: number;
  exclusions: { test: boolean; mock: boolean; samples: boolean; staging: boolean };
  validation: { proximity: boolean; luhn: boolean };
};

export type PrecisionConfidence = "High" | "Medium" | "Low";

export type PrecisionRow = {
  id: string;
  asset: string;
  path: string;
  pattern: string;
  confidence: PrecisionConfidence;
  score: number;
  sample: string;
  fp: boolean;
  review: boolean;
  lastAction?: string;
};

export type ScanProfile = {
  id?: number;
  name: string;
  target: string;
  ruleSet?: string;
  depth: string;
  schedule: string;
  size: string;
  types: string;
  exclude: string;
  throttle: string;
  blackout: string;
};

export type DiscoveryRule = {
  id: number;
  label: string;
  name: string;
  method: string;
  expression: string;
  sensitivity: string;
  regulation: string;
};

export type DiscoveryFingerprint = {
  id: number;
  label: string;
  kind: string;
};

export type DiscoveryScan = {
  id: number;
  profileName: string;
  target: string;
  state: "Idle" | "Running" | "Paused" | "Completed" | "Cancelled";
  progress: number;
  errors: number;
  itemsPerMin: number;
};

export type SavedView = {
  id: number;
  name: string;
  query: string;
  risk: string;
  regulation: string;
};

export type DiscoveryWorkspacePayload = {
  repositories: DiscoveryRepository[];
  findings: DiscoveryFinding[];
  precisionSettings: PrecisionSettings | null;
  precisionRows: PrecisionRow[];
  profile: ScanProfile | null;
  rules: DiscoveryRule[];
  fingerprints: DiscoveryFingerprint[];
  scan: DiscoveryScan;
  savedViews: SavedView[];
};

/* ------------------------------ Lineage Types ------------------------------ */

export type LineageFlow = {
  id: string;
  name: string;
  sensitivity: string;
  owner: string;
  events: JourneyEvent[];
};

export type ProvenanceRisk = "Low" | "Med" | "High";

export type ProvenanceFlow = {
  id: string;
  time: string;
  source: string;
  system: string;
  process: string;
  target: string;
  transform: string;
  risk: ProvenanceRisk;
  trust: number;
  sensitivity: string;
  verified: boolean;
  knownEtl: boolean;
  resolution: string;
};

export type LineageWorkspacePayload = {
  flows: LineageFlow[];
  provenance: ProvenanceFlow[];
};

/* ------------------------------ Sample fallback data ------------------------------ */

export const classifications: Classification[] = [
  { id: 1, name: "Payment Card Information", description: "PCI account and cardholder patterns", source: "Finance Data Lake", owner: "Finance", sensitivity: "Restricted", records: "18,492", confidence: 98, scanned: "2 min ago", active: true },
  { id: 2, name: "Personal Identifiable Information", description: "Names, government IDs and addresses", source: "Customer CRM", owner: "Customer Ops", sensitivity: "Restricted", records: "42,817", confidence: 96, scanned: "8 min ago", active: true },
  { id: 3, name: "Employee Records", description: "HR, payroll and benefits information", source: "HR Workspace", owner: "People", sensitivity: "Confidential", records: "7,204", confidence: 94, scanned: "22 min ago", active: true },
  { id: 4, name: "Source Code & Secrets", description: "Credentials, tokens and proprietary code", source: "Engineering Cloud", owner: "Engineering", sensitivity: "Confidential", records: "3,116", confidence: 91, scanned: "1 hr ago", active: true },
  { id: 5, name: "Internal Communications", description: "Business email and collaboration content", source: "Microsoft 365", owner: "IT", sensitivity: "Internal", records: "25,680", confidence: 87, scanned: "3 hrs ago", active: false },
  { id: 6, name: "Public Marketing Assets", description: "Approved public-facing collateral", source: "Brand Portal", owner: "Marketing", sensitivity: "Public", records: "1,924", confidence: 99, scanned: "Yesterday", active: true },
];

export const incidents: Incident[] = [
  { id: "INC-4821", title: "Cardholder data uploaded to personal cloud", policy: "PCI Exfiltration Block", user: "r.mehta@corp.io", channel: "Web upload", severity: "Critical", status: "Open", raised: "4 min ago", assignee: "Unassigned", dataType: "Payment Card Information" },
  { id: "INC-4818", title: "Customer database exported to USB drive", policy: "Removable Media Control", user: "j.alvarez@corp.io", channel: "USB", severity: "High", status: "Investigating", raised: "37 min ago", assignee: "S. Dutta", dataType: "Personal Identifiable Information" },
  { id: "INC-4809", title: "Payroll file emailed to external domain", policy: "Outbound Email DLP", user: "p.nair@corp.io", channel: "Email", severity: "High", status: "Contained", raised: "2 hrs ago", assignee: "A. Rahman", dataType: "Employee Records" },
  { id: "INC-4794", title: "API key committed to public repository", policy: "Secret Detection", user: "svc-build", channel: "SaaS", severity: "Critical", status: "Investigating", raised: "5 hrs ago", assignee: "K. Iyer", dataType: "Source Code & Secrets" },
  { id: "INC-4772", title: "Bulk print of confidential contracts", policy: "Print Monitoring", user: "l.gomez@corp.io", channel: "Printer", severity: "Medium", status: "Resolved", raised: "Yesterday", assignee: "S. Dutta", dataType: "Internal Communications" },
  { id: "INC-4765", title: "Screenshot of restricted dashboard", policy: "Screen Capture Guard", user: "t.wong@corp.io", channel: "Endpoint", severity: "Low", status: "Resolved", raised: "Yesterday", assignee: "A. Rahman", dataType: "Personal Identifiable Information" },
];

export const endpoints: Endpoint[] = [
  { id: "EP-1042", host: "FIN-LT-0142", user: "r.mehta", os: "Windows 11", agent: "4.8.2", status: "At risk", compliance: 64, lastSeen: "1 min ago", location: "Mumbai HQ" },
  { id: "EP-1038", host: "ENG-MB-0311", user: "k.iyer", os: "macOS 15", agent: "4.8.2", status: "Protected", compliance: 98, lastSeen: "2 min ago", location: "Bengaluru" },
  { id: "EP-1027", host: "HR-LT-0088", user: "p.nair", os: "Windows 11", agent: "4.7.9", status: "Protected", compliance: 92, lastSeen: "6 min ago", location: "Remote" },
  { id: "EP-1019", host: "OPS-SRV-004", user: "svc-ops", os: "Ubuntu 24.04", agent: "4.8.0", status: "Protected", compliance: 95, lastSeen: "9 min ago", location: "Data Centre" },
  { id: "EP-0994", host: "SAL-LT-0217", user: "l.gomez", os: "Windows 10", agent: "4.6.1", status: "Offline", compliance: 41, lastSeen: "3 days ago", location: "Dubai" },
  { id: "EP-0981", host: "MKT-MB-0125", user: "t.wong", os: "macOS 14", agent: "4.8.2", status: "Protected", compliance: 89, lastSeen: "14 min ago", location: "Singapore" },
];

export const complianceControls: ComplianceControl[] = [
  { framework: "GDPR", control: "Art. 32", requirement: "Security of processing for personal data", status: "Compliant", score: 96, evidence: "42 classification policies mapped", reviewed: "2 days ago" },
  { framework: "PCI DSS 4.0", control: "Req. 3", requirement: "Protect stored account data", status: "Partial", score: 78, evidence: "1 data store pending tokenisation", reviewed: "Today" },
  { framework: "HIPAA", control: "164.312", requirement: "Technical safeguards for ePHI", status: "Compliant", score: 93, evidence: "Health data classifier active", reviewed: "1 week ago" },
  { framework: "ISO 27001", control: "A.8.12", requirement: "Data leakage prevention", status: "Compliant", score: 91, evidence: "Endpoint + network DLP enforced", reviewed: "4 days ago" },
  { framework: "DPDP Act", control: "Sec. 8", requirement: "Reasonable security safeguards", status: "Gap", score: 58, evidence: "Consent register not yet integrated", reviewed: "Today" },
];

export const monitorFeed: MonitorEvent[] = [
  { id: "EVT-90211", time: "10:42:18", actor: "r.mehta", action: "Upload 12 MB archive", destination: "personal-drive.com", classification: "Payment Card Information", verdict: "Blocked", risk: 94 },
  { id: "EVT-90210", time: "10:41:55", actor: "k.iyer", action: "Git push to remote", destination: "github.com/internal", classification: "Source Code & Secrets", verdict: "Allowed", risk: 22 },
  { id: "EVT-90208", time: "10:41:02", actor: "p.nair", action: "Email with attachment", destination: "partner-hr.example", classification: "Employee Records", verdict: "Quarantined", risk: 71 },
  { id: "EVT-90205", time: "10:40:31", actor: "j.alvarez", action: "Copy to removable media", destination: "USB SanDisk 64GB", classification: "Personal Identifiable Information", verdict: "Blocked", risk: 88 },
  { id: "EVT-90201", time: "10:39:47", actor: "t.wong", action: "Share link created", destination: "SharePoint external", classification: "Internal Communications", verdict: "Alerted", risk: 45 },
];

const defaultConsoleUser: SessionUser = {
  name: "Alex Drake",
  email: "alex.drake@aepttas-shield.sec",
  role: "Principal SecOps",
  initials: "AD",
  permissions: ["classification:write", "incident:manage", "endpoint:manage", "report:export", "compliance:review", "discovery:write", "lineage:write"],
};

/* ------------------------------ Session & Token helpers ------------------------------ */

let unauthorizedHandler: (() => void) | null = null;
let consoleInitPromise: Promise<ApiResponse<{ authenticated: boolean; token?: string; user: SessionUser }>> | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function getStoredUser(): SessionUser | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as SessionUser) : null;
  } catch {
    return null;
  }
}

export function persistSession(token: string, user: SessionUser) {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    window.sessionStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
  } catch {
    // Ignore storage quota errors
  }
}

export function clearStoredSession() {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    window.sessionStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

function delay(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

type RequestOptions = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  skipUnauthorizedRedirect?: boolean;
  skipConsoleInit?: boolean;
};

async function ensureConsoleSession(): Promise<ApiResponse<{ authenticated: boolean; token?: string; user: SessionUser }>> {
  if (!REAL_API_URL) {
    return {
      ok: true,
      status: 200,
      endpoint: `${API_BASE_URL}/auth/session/init`,
      latencyMs: 0,
      receivedAt: new Date().toISOString(),
      data: { authenticated: true, user: defaultConsoleUser },
    };
  }
  if (!consoleInitPromise) {
    consoleInitPromise = request<{ authenticated: boolean; token?: string; user: SessionUser }>(
      "/auth/session/init",
      { authenticated: true, user: defaultConsoleUser },
      { method: "POST", body: {}, skipUnauthorizedRedirect: true, skipConsoleInit: true },
    ).then((res) => {
      if (res.ok && res.data?.token) {
        persistSession(res.data.token, res.data.user);
      }
      consoleInitPromise = null;
      return res;
    });
  }
  return consoleInitPromise;
}

async function request<T>(
  endpoint: string,
  fallbackData: T,
  options: RequestOptions = {},
  latency = 220,
): Promise<ApiResponse<T>> {
  const method = options.method ?? "GET";
  if (REAL_API_URL) {
    if (!options.skipConsoleInit && !getStoredToken()) {
      await ensureConsoleSession();
    }
    const started = performance.now();
    const token = getStoredToken();
    const headers: Record<string, string> = {};
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    try {
      const response = await fetch(`${REAL_API_URL}${API_BASE_URL}${endpoint}`, {
        method,
        headers,
        credentials: "include",
        ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
      });

      const latencyMs = Math.round(performance.now() - started);
      let parsedBody: unknown = null;
      const contentType = response.headers.get("content-type") ?? "";
      if (contentType.includes("application/json")) {
        parsedBody = await response.json();
      }

      if (!response.ok) {
        if (response.status === 401 && !options.skipUnauthorizedRedirect) {
          clearStoredSession();
          unauthorizedHandler?.();
        }
        const errorMessage =
          parsedBody &&
          typeof parsedBody === "object" &&
          "error" in parsedBody &&
          parsedBody.error &&
          typeof parsedBody.error === "object" &&
          "message" in parsedBody.error &&
          typeof parsedBody.error.message === "string"
            ? parsedBody.error.message
            : `Request failed (${response.status})`;

        return {
          ok: false,
          status: response.status,
          endpoint: `${API_BASE_URL}${endpoint}`,
          latencyMs,
          receivedAt: new Date().toISOString(),
          data: null as unknown as T,
          error: errorMessage,
        };
      }

      return {
        ok: true,
        status: response.status,
        endpoint: `${API_BASE_URL}${endpoint}`,
        latencyMs,
        receivedAt: new Date().toISOString(),
        data: parsedBody as T,
      };
    } catch (err: unknown) {
      const latencyMs = Math.round(performance.now() - started);
      const message = err instanceof Error ? err.message : "Unable to reach DLP backend server.";
      return {
        ok: false,
        status: 0,
        endpoint: `${API_BASE_URL}${endpoint}`,
        latencyMs,
        receivedAt: new Date().toISOString(),
        data: null as unknown as T,
        error: message,
      };
    }
  }

  await delay(latency);
  return {
    ok: true,
    status: 200,
    endpoint: `${API_BASE_URL}${endpoint}`,
    latencyMs: latency,
    receivedAt: new Date().toISOString(),
    data: fallbackData,
  };
}

export const dlpApi = {
  /* ------------------------------ Auth ------------------------------ */
  initConsoleSession: () => ensureConsoleSession(),

  register: async (
    name: string,
    email: string,
    password: string,
  ): Promise<ApiResponse<{ user: SessionUser; totpSecret: string; otpauthUri: string } | null>> => {
    if (!REAL_API_URL) {
      return {
        ok: false,
        status: 503,
        endpoint: `${API_BASE_URL}/auth/register`,
        latencyMs: 0,
        receivedAt: new Date().toISOString(),
        data: null,
        error: "Backend API is not configured (VITE_API_URL).",
      };
    }
    return request("/auth/register", null, {
      method: "POST",
      body: { name, email, password },
      skipUnauthorizedRedirect: true,
      skipConsoleInit: true,
    });
  },

  login: async (
    email: string,
    password: string,
  ): Promise<ApiResponse<{ mfaRequired?: boolean; mfaToken?: string; token?: string; user: SessionUser } | null>> => {
    if (!REAL_API_URL) {
      return {
        ok: false,
        status: 503,
        endpoint: `${API_BASE_URL}/auth/login`,
        latencyMs: 0,
        receivedAt: new Date().toISOString(),
        data: null,
        error: "Backend API is not configured (VITE_API_URL).",
      };
    }
    return request("/auth/login", null, {
      method: "POST",
      body: { email, password },
      skipUnauthorizedRedirect: true,
      skipConsoleInit: true,
    });
  },

  verifyMfa: async (
    mfaToken: string,
    code: string,
  ): Promise<ApiResponse<{ token: string; user: SessionUser } | null>> => {
    if (!REAL_API_URL) {
      return {
        ok: false,
        status: 503,
        endpoint: `${API_BASE_URL}/auth/mfa`,
        latencyMs: 0,
        receivedAt: new Date().toISOString(),
        data: null,
        error: "Backend API is not configured (VITE_API_URL).",
      };
    }
    const res = await request<{ token: string; user: SessionUser } | null>(
      "/auth/mfa",
      null,
      {
        method: "POST",
        body: { mfaToken, code },
        skipUnauthorizedRedirect: true,
        skipConsoleInit: true,
      },
    );
    if (res.ok && res.data) {
      persistSession(res.data.token, res.data.user);
    }
    return res;
  },

  getSession: () =>
    request<{ authenticated: boolean; user: SessionUser }>(
      "/auth/session",
      { authenticated: true, user: defaultConsoleUser },
      { method: "GET", skipUnauthorizedRedirect: true, skipConsoleInit: true },
      100,
    ),

  logout: async () => {
    const res = await request<{ revoked: boolean }>(
      "/auth/logout",
      { revoked: true },
      { method: "POST", skipUnauthorizedRedirect: true, skipConsoleInit: true },
      150,
    );
    clearStoredSession();
    return res;
  },

  /* ------------------------------ Module 1: Data Classification ------------------------------ */
  getClassifications: () => request("/classifications", classifications),
  getClassificationSummary: () =>
    request<ClassificationSummary>("/classifications/summary", {
      metrics: {
        classifiedRecords: "99.2K",
        sensitiveRecords: "28.4K",
        dataSources: "12",
        activePolicies: 5,
        autoClassifiedPct: "87.6%",
        avgConfidence: 94,
      },
      coverage: {
        coveredPct: 82,
        classified: "99.2K",
        pendingReview: "15.6K",
        unclassified: "6.1K",
      },
      byType: [
        { label: "Restricted PII / PCI", pct: "42%" },
        { label: "Confidential / HR & Code", pct: "31%" },
        { label: "Internal business", pct: "17%" },
        { label: "Public assets", pct: "10%" },
      ],
      recentScans: [
        { source: "Finance Data Lake", records: "12.4K records", time: "2m" },
        { source: "Customer CRM", records: "8.2K records", time: "8m" },
        { source: "Engineering Cloud", records: "1.1K records", time: "1h" },
      ],
    }),
  createClassification: (input: CreateClassificationInput) =>
    request<Classification>("/classifications", classifications[0]!, {
      method: "POST",
      body: input,
    }),
  updateClassification: (id: number, patch: Partial<Pick<Classification, "name" | "description" | "source" | "owner" | "sensitivity" | "active">>) =>
    request<Classification>(`/classifications/${id}`, classifications[0]!, {
      method: "PATCH",
      body: patch,
    }),
  scanClassification: (id: number) =>
    request<Classification>(`/classifications/${id}/scan`, classifications[0]!, {
      method: "POST",
      body: {},
    }),
  deleteClassification: (id: number) =>
    request<{ deleted: boolean; id: number }>(`/classifications/${id}`, { deleted: true, id }, {
      method: "DELETE",
    }),

  /* ------------------------------ Module 2: Data Discovery ------------------------------ */
  getDiscoveryWorkspace: () =>
    request<DiscoveryWorkspacePayload>("/discovery/workspace", {
      repositories: [],
      findings: [],
      precisionSettings: null,
      precisionRows: [],
      profile: null,
      rules: [],
      fingerprints: [],
      scan: { id: 1, profileName: "Enterprise sensitive data", target: "All sources", state: "Idle", progress: 0, errors: 0, itemsPerMin: 0 },
      savedViews: [],
    }),
  updatePrecisionSettings: (settings: PrecisionSettings) =>
    request<PrecisionSettings>("/discovery/precision/settings", settings, {
      method: "PUT",
      body: settings,
    }),
  togglePrecisionFinding: (id: string, fp: boolean, review = false) =>
    request<PrecisionRow>(`/discovery/precision/findings/${id}`, {
      id,
      asset: "",
      path: "",
      pattern: "",
      confidence: "Low",
      score: 0,
      sample: "",
      fp,
      review,
    }, {
      method: "PATCH",
      body: { fp, review },
    }),
  runPrecisionAction: (id: string, action: "Confirm sensitive" | "Quarantine" | "Add path to exclusions" | "Re-scan") =>
    request<PrecisionRow>(`/discovery/precision/findings/${id}/action`, {
      id,
      asset: "",
      path: "",
      pattern: "",
      confidence: "High",
      score: 90,
      sample: "",
      fp: false,
      review: false,
      lastAction: action,
    }, {
      method: "POST",
      body: { action },
    }),
  testDiscoveryRepositoryPreview: (input: { type: string; name: string; owner: string }) =>
    request<{ reachable: boolean; latencyMs: number; message: string }>("/discovery/repositories/test", {
      reachable: true,
      latencyMs: 25,
      message: "Connection verified.",
    }, {
      method: "POST",
      body: input,
    }),
  createDiscoveryRepository: (input: { type: string; name: string; owner: string; credential: string }) =>
    request<DiscoveryRepository>("/discovery/repositories", {
      id: "SRC-NEW",
      name: input.name,
      type: input.type,
      owner: input.owner,
      health: "Healthy",
      assets: 240,
      coverage: 82,
      credentialConfigured: Boolean(input.credential),
    }, {
      method: "POST",
      body: input,
    }),
  testDiscoveryRepository: (id: string) =>
    request<DiscoveryRepository>(`/discovery/repositories/${id}/test`, {
      id,
      name: "",
      type: "",
      owner: "",
      health: "Healthy",
      assets: 0,
      coverage: 0,
    }, {
      method: "POST",
      body: {},
    }),
  saveScanProfile: (profile: ScanProfile) =>
    request<ScanProfile>("/discovery/profiles", profile, {
      method: "PUT",
      body: profile,
    }),
  startDiscoveryScan: (input: { profileName: string; target: string }) =>
    request<DiscoveryScan>("/discovery/scans", {
      id: 1,
      profileName: input.profileName,
      target: input.target,
      state: "Running",
      progress: 15,
      errors: 0,
      itemsPerMin: 210,
    }, {
      method: "POST",
      body: input,
    }),
  controlDiscoveryScan: (id: number, command: "advance" | "pause" | "resume" | "cancel" | "retry") =>
    request<DiscoveryScan>(`/discovery/scans/${id}`, {
      id,
      profileName: "",
      target: "",
      state: "Running",
      progress: 50,
      errors: 0,
      itemsPerMin: 200,
    }, {
      method: "PATCH",
      body: { command },
    }),
  createDiscoveryRule: (input: { name: string; method: string; expression: string; sensitivity: string; regulation: string }) =>
    request<DiscoveryRule>("/discovery/rules", {
      id: 1,
      label: `${input.name} · ${input.method}`,
      ...input,
    }, {
      method: "POST",
      body: input,
    }),
  testDiscoveryRule: (input: { method: string; expression: string; sample: string }) =>
    request<{ matched: boolean; message: string }>("/discovery/rules/test", {
      matched: false,
      message: "Enter text to test",
    }, {
      method: "POST",
      body: input,
    }),
  createDiscoveryFingerprint: (input: { name?: string; kind?: "EDM" | "IDM" }) =>
    request<DiscoveryFingerprint>("/discovery/fingerprints", {
      id: 1,
      label: `${input.name ?? "Fingerprint"} · ${input.kind ?? "EDM"}`,
      kind: input.kind ?? "EDM",
    }, {
      method: "POST",
      body: input,
    }),
  saveDiscoveryView: (input: { name: string; query: string; risk: string; regulation: string }) =>
    request<SavedView>("/discovery/saved-views", { id: 1, ...input }, {
      method: "POST",
      body: input,
    }),
  applyDiscoveryFindingActions: (input: { ids: string[]; action: string; reason: string }) =>
    request<{ updatedCount: number; action: string; findings: DiscoveryFinding[] }>("/discovery/findings/actions", {
      updatedCount: input.ids.length,
      action: input.action,
      findings: [],
    }, {
      method: "POST",
      body: input,
    }),

  /* ------------------------------ Module 3: Data Lineage ------------------------------ */
  getLineageWorkspace: () =>
    request<LineageWorkspacePayload>("/lineage/workspace", {
      flows: [],
      provenance: [],
    }),
  resolveProvenanceFlow: (id: string, action: "whitelist" | "suppress" | "authorize" | "raise_incident", reason = "Analyst triage") =>
    request<{ item: ProvenanceFlow; incidentId?: string }>(`/lineage/provenance/${id}`, {
      item: {
        id,
        time: "",
        source: "",
        system: "",
        process: "",
        target: "",
        transform: "",
        risk: "Low",
        trust: 90,
        sensitivity: "Confidential",
        verified: true,
        knownEtl: true,
        resolution: action,
      },
    }, {
      method: "PATCH",
      body: { action, reason },
    }),
  triggerLineageFlowAction: (flowId: string, action: string, reason: string) =>
    request<{ ok: boolean; flowId: string; action: string; reason: string; incidentId?: string; message: string }>(
      `/lineage/flows/${flowId}/actions`,
      {
        ok: true,
        flowId,
        action,
        reason,
        message: `${action} recorded.`,
      },
      {
        method: "POST",
        body: { action, reason },
      },
    ),

  /* ------------------------------ Wider DLP Platform ------------------------------ */
  getIncidents: () => request("/incidents", incidents),
  updateIncidentStatus: (id: string, status: Incident["status"]) =>
    request<Incident>(`/incidents/${id}`, incidents[0]!, {
      method: "PATCH",
      body: { status },
    }),
  getEndpoints: () => request("/endpoints", endpoints),
  runEndpointAction: (id: string, action: "Policy push" | "Isolate" | "Restore") =>
    request<Endpoint>(`/endpoints/${id}/actions`, endpoints[0]!, {
      method: "POST",
      body: { action },
    }),
  getCompliance: () => request("/compliance/controls", complianceControls),
  generateComplianceEvidence: () =>
    request<{ packId: string; generatedAt: string; controlCount: number }>("/compliance/evidence", {
      packId: `EVD-${Date.now()}`,
      generatedAt: new Date().toISOString(),
      controlCount: 5,
    }, { method: "POST", body: {} }),
  getMonitorFeed: () => request("/monitoring/events", monitorFeed, {}, 180),
  getReports: () =>
    request<ReportsData>("/analytics/reports", {
      trend: [38, 52, 44, 61, 73, 58, 82, 69, 91, 77, 88, 96],
      channels: [["Email", 38], ["Cloud upload", 27], ["Removable media", 18], ["Printing", 9], ["Messaging", 8]],
      departments: [["Finance", 92], ["Engineering", 74], ["People", 55], ["Sales", 48], ["Marketing", 31]],
    }),
  exportAnalyticsReport: (format: "CSV" | "PDF" | "JSON", range: string) =>
    request<{ exportId: string; format: string; range: string; generatedAt: string }>("/analytics/exports", {
      exportId: `EXP-${Date.now()}`,
      format,
      range,
      generatedAt: new Date().toISOString(),
    }, { method: "POST", body: { format, range } }),
  triggerQuickScan: () =>
    request<{ queued: boolean; startedAt: string }>("/scans", {
      queued: true,
      startedAt: new Date().toISOString(),
    }, { method: "POST", body: {} }),
};
