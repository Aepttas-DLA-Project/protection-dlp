# Frontend API contract for Antigravity

This document records what the current website API adapter expects. It describes the frontend only; it does not claim that a backend service exists or that these routes are live.

## Base URL and response format

Set `VITE_API_URL` to the backend origin, without a trailing slash, in the website's local `.env` file. The frontend appends `/api/v1` and sends requests from the browser. The service must allow cross-origin requests from the website's local and deployed origins.

For data reads, return the raw JSON value described below (an array or object), not an additional `{ "data": ... }` wrapper. The frontend wraps successful HTTP response bodies in its own response metadata. These current GET requests do not attach an authentication token.

## Current routes

| Method | Path | JSON response |
| --- | --- | --- |
| GET | `/api/v1/classifications` | `Classification[]` |
| GET | `/api/v1/incidents` | `Incident[]` |
| GET | `/api/v1/endpoints` | `Endpoint[]` |
| GET | `/api/v1/compliance/controls` | `ComplianceControl[]` |
| GET | `/api/v1/monitoring/events` | `MonitorEvent[]` |
| GET | `/api/v1/analytics/reports` | `Reports` object |
| POST | `/api/v1/auth/login` | `{ "token": string, "user": SessionUser }` |

The login request body is `{ "email": string, "password": string }`. The sign-in screen is not part of the current default experience, and the dashboard does not currently store or attach the returned token.

The demo sign-out currently calls `GET /api/v1/auth/logout`; it is not live authentication. Confirm the backend's logout method and token/session contract before enabling real sign-out.

## Data shapes

```ts
type Sensitivity = "Restricted" | "Confidential" | "Internal" | "Public";

type Classification = {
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

type Incident = {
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

type Endpoint = {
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

type ComplianceControl = {
  framework: string;
  control: string;
  requirement: string;
  status: "Compliant" | "Partial" | "Gap";
  score: number;
  evidence: string;
  reviewed: string;
};

type MonitorEvent = {
  id: string;
  time: string;
  actor: string;
  action: string;
  destination: string;
  classification: string;
  verdict: "Blocked" | "Allowed" | "Quarantined" | "Alerted";
  risk: number;
};

type SessionUser = {
  name: string;
  email: string;
  role: "Security Admin" | "Compliance Officer" | "SOC Analyst" | "Principal SecOps";
  initials: string;
  permissions: string[];
};

type Reports = {
  trend: number[];
  channels: [string, number][];
  departments: [string, number][];
};
```

## Not included in this contract

Data Discovery and Data Lineage remain local sample previews. This website currently has no live repository scanning, persisted findings, remediation enforcement, SIEM connection, or persistent backend storage. Their service contracts need to be supplied before they can be connected safely.

Never put private keys, passwords, or other server secrets in `VITE_*` variables; values with that prefix are included in browser code.