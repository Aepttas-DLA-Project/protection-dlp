import { z } from "zod";

const sensitivitySchema = z.enum(["Restricted", "Confidential", "Internal", "Public"]);
const riskSchema = z.enum(["Critical", "High", "Medium", "Low"]);
const regulationSchema = z.enum(["GDPR", "HIPAA", "PCI-DSS", "DPDP Act", "PCI DSS 4.0", "ISO 27001"]);

export function safeRegexCheck(pattern) {
  if (typeof pattern !== "string" || pattern.length === 0 || pattern.length > 256) {
    return { ok: false, error: "Expression must be between 1 and 256 characters." };
  }
  // Guard against common catastrophic backtracking constructs like nested quantifiers
  if (/(\+|\*|\{[^}]+\})\s*(\+|\*|\{[^}]+\})|\([^)]*(\+|\*)[^)]*\)\s*(\+|\*|\{)/.test(pattern)) {
    return { ok: false, error: "Expression contains nested quantifiers that could cause ReDoS." };
  }
  try {
    new RegExp(pattern);
    return { ok: true };
  } catch {
    return { ok: false, error: "Invalid regular expression syntax." };
  }
}

/* ------------------------------ Auth ------------------------------ */

export const registerSchema = z.object({
  name: z.string().trim().min(2, "Full name must be at least 2 characters.").max(80),
  email: z.string().trim().email("Enter a valid work email address.").max(120),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters.")
    .max(128),
});

export const loginSchema = z.object({
  email: z.string().trim().email("Enter a valid work email address.").max(120),
  password: z.string().min(6, "Password must be at least 6 characters.").max(128),
});

export const mfaVerifySchema = z.object({
  mfaToken: z.string().min(10, "Missing MFA challenge token.").max(2048),
  code: z.string().trim().regex(/^\d{6}$/, "Verification code must be exactly 6 digits."),
});

/* ------------------------------ Module 1: Data Classification ------------------------------ */

export const createClassificationSchema = z.object({
  name: z.string().trim().min(3, "Classification name must be at least 3 characters.").max(120),
  description: z.string().trim().max(500).optional().default("Automated sensitive data classifier"),
  source: z.string().trim().min(2).max(120).optional().default("All connected sources"),
  owner: z.string().trim().min(2).max(80).optional().default("SecOps"),
  sensitivity: sensitivitySchema,
  method: z.enum(["AI-assisted", "Pattern rules"]).optional().default("AI-assisted"),
  scope: z.string().trim().min(2).max(120).optional().default("All connected sources"),
  patterns: z.string().trim().max(400).optional().default(""),
  active: z.boolean().optional().default(true),
});

export const updateClassificationSchema = z
  .object({
    name: z.string().trim().min(3).max(120).optional(),
    description: z.string().trim().max(500).optional(),
    source: z.string().trim().min(2).max(120).optional(),
    owner: z.string().trim().min(2).max(80).optional(),
    sensitivity: sensitivitySchema.optional(),
    active: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "At least one field must be provided for update.",
  });

/* ------------------------------ Module 2: Data Discovery ------------------------------ */

export const precisionSettingsSchema = z.object({
  engine: z.enum(["Strict Regex + Context ML Engine", "Regex only", "ML classifier only"]),
  threshold: z.number().int().min(50).max(99),
  exclusions: z.object({
    test: z.boolean(),
    mock: z.boolean(),
    samples: z.boolean(),
    staging: z.boolean(),
  }),
  validation: z.object({
    proximity: z.boolean(),
    luhn: z.boolean(),
  }),
});

export const precisionFindingToggleSchema = z.object({
  fp: z.boolean(),
  review: z.boolean().optional(),
});

export const precisionFindingActionSchema = z.object({
  action: z.enum(["Confirm sensitive", "Quarantine", "Add path to exclusions", "Re-scan"]),
});

export const createRepositorySchema = z.object({
  type: z.enum(["Endpoint", "Cloud storage", "Network share", "Database", "Mailbox"]),
  name: z.string().trim().min(2, "Display name must be at least 2 characters.").max(100),
  owner: z.string().trim().min(2, "Owner must be at least 2 characters.").max(80),
  credential: z.string().max(256).optional().default(""),
});

export const testRepositoryPreviewSchema = z.object({
  type: z.enum(["Endpoint", "Cloud storage", "Network share", "Database", "Mailbox"]),
  name: z.string().trim().min(2).max(100),
  owner: z.string().trim().min(2).max(80),
});

export const scanProfileSchema = z.object({
  name: z.string().trim().min(2).max(120),
  target: z.string().trim().min(2).max(120),
  ruleSet: z.string().trim().min(2).max(80).optional().default("Enterprise default"),
  depth: z.enum(["Metadata only", "Full content", "Content + OCR"]),
  schedule: z.enum(["On demand", "Daily", "Weekly", "Incremental", "Event-triggered"]),
  size: z.string().trim().regex(/^\d{1,5}$/, "Maximum file size must be a positive integer."),
  types: z.string().trim().min(1).max(200),
  exclude: z.string().trim().max(250),
  throttle: z.string().trim().regex(/^(100|[1-9]?\d)$/, "Throttle must be between 1 and 100."),
  blackout: z.string().trim().max(40),
});

export const createDiscoveryRuleSchema = z.object({
  name: z.string().trim().min(2, "Rule name must be at least 2 characters.").max(100),
  method: z.enum(["Regex", "Dictionary", "Proximity"]),
  expression: z.string().trim().min(1, "Expression or keywords are required.").max(256),
  sensitivity: sensitivitySchema,
  regulation: z.enum(["GDPR", "HIPAA", "PCI-DSS", "DPDP Act"]),
});

export const testDiscoveryRuleSchema = z.object({
  method: z.enum(["Regex", "Dictionary", "Proximity"]),
  expression: z.string().trim().min(1).max(256),
  sample: z.string().max(1000),
});

export const createFingerprintSchema = z.object({
  name: z.string().trim().min(2).max(120).optional(),
  kind: z.enum(["EDM", "IDM"]).optional().default("EDM"),
});

export const startDiscoveryScanSchema = z.object({
  profileName: z.string().trim().min(2).max(120).optional().default("Enterprise sensitive data"),
  target: z.string().trim().min(2).max(120).optional().default("All sources"),
});

export const updateDiscoveryScanSchema = z.object({
  command: z.enum(["advance", "pause", "resume", "cancel", "retry"]),
});

export const createSavedViewSchema = z.object({
  name: z.string().trim().min(1, "View name is required.").max(60),
  query: z.string().max(120).optional().default(""),
  risk: z.string().max(40).optional().default("All risks"),
  regulation: z.string().max(40).optional().default("All regulations"),
});

export const discoveryFindingActionSchema = z.object({
  ids: z.array(z.string().trim().min(1).max(32)).min(1, "Select at least one finding.").max(50),
  action: z.enum([
    "Bulk dry-run",
    "False positive",
    "Accepted risk",
    "Quarantined",
    "Encrypted / DRM",
    "Sharing restricted",
    "Re-classify",
    "Delete",
  ]),
  reason: z.string().trim().min(3, "Reason / justification must be at least 3 characters.").max(400),
});

/* ------------------------------ Module 3: Data Lineage ------------------------------ */

export const provenanceResolutionSchema = z.object({
  action: z.enum(["whitelist", "suppress", "authorize", "raise_incident"]),
  reason: z.string().trim().max(400).optional().default("Analyst triage"),
});

export const lineageFlowActionSchema = z.object({
  action: z.enum([
    "Open incident",
    "Block destination",
    "Quarantine copy",
    "Trigger re-scan",
    "Send to SIEM/SOAR",
  ]),
  reason: z.string().trim().min(3, "Reason must be at least 3 characters.").max(400),
});

/* ------------------------------ Core DLP Modules ------------------------------ */

export const updateIncidentSchema = z.object({
  status: z.enum(["Open", "Investigating", "Contained", "Resolved"]),
  assignee: z.string().trim().min(2).max(80).optional(),
});

export const endpointActionSchema = z.object({
  action: z.enum(["Policy push", "Isolate", "Restore"]),
});

export const analyticsExportSchema = z.object({
  format: z.enum(["CSV", "PDF", "JSON"]).optional().default("CSV"),
  range: z.string().trim().max(60).optional().default("Last 30 days"),
});

export function parseWithSchema(schema, input) {
  const result = schema.safeParse(input);
  if (!result.success) {
    const firstIssue = result.error.issues[0];
    return {
      ok: false,
      error: {
        code: "VALIDATION_ERROR",
        message: firstIssue ? firstIssue.message : "Invalid request payload.",
        details: result.error.issues.map((issue) => ({
          path: issue.path.join("."),
          message: issue.message,
        })),
      },
    };
  }
  return { ok: true, data: result.data };
}

export { riskSchema, regulationSchema, sensitivitySchema };
