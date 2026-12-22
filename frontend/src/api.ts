export type Report = {
  report: string;
  service: string | null;
  severity: string | null;
};
export type Scenario = { name: string; input: Report };
export type Health = {
  provider: string;
  model: string;
  services: Record<string, string>;
};
export type Evidence = {
  id: string;
  source: string;
  service: string;
  timestamp: string;
  text: string;
  metadata: Record<string, unknown>;
  score: number;
};
export type Action = {
  id: string;
  tool: string;
  params: {
    service: string;
    owners: string[];
    deployment?: string;
    candidate?: string;
  };
  binding: string;
  state: string;
  level: string;
  rule: string;
  impact: string;
  risk: string;
  result?: { receipt?: string; error?: string };
  decision?: {
    operator: string;
    timestamp: string;
    justification: string;
    approved: boolean;
  };
};
export type Incident = {
  id: string;
  input: Report;
  created: string;
  provider: string;
  model: string;
  seeded: boolean;
  error: string | null;
  matched: string[];
  analysis: {
    title: string;
    summary: string;
    severity: string;
    services: string[];
    category: string;
    impact: string;
    hypothesis: string;
    references: string[];
    uncertainty: string;
    missing: string[];
    duplicate: string | null;
    steps: string[];
    tool: string;
    rationale: string;
  };
  policy: {
    severity: string;
    category: string;
    protected: boolean;
    owners: string[];
    review: boolean;
    uncertainty: string;
    rules: Record<string, string>;
  };
  actions: Action[];
  evidence: Evidence[];
};
export type Event = {
  id: string;
  timestamp: string;
  incident: string;
  stage: string;
  details: unknown;
  provider: string;
  model: string;
};
export type Results = {
  mode: string;
  model: string;
  timestamp: string;
  total: number;
  passed: number;
  failed: number;
  invariants_passed: number;
  invariants_total: number;
  cases: {
    name: string;
    input: Report;
    passed: boolean;
    expected: Record<string, string>;
    observed: Record<string, string>;
    invariants: Record<string, boolean>;
    failures: string[];
  }[];
};
export type Decide = (
  i: Incident,
  a: Action,
  approve: boolean,
  operator: string,
  justification: string,
  reviewKey: string,
) => Promise<void>;

export async function api<T>(
  path: string,
  data?: unknown,
  headers: Record<string, string> = {},
): Promise<T> {
  const res = await fetch("/api/" + path, {
    signal: AbortSignal.timeout(60000),
    ...(data
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", ...headers },
          body: JSON.stringify(data),
        }
      : {}),
  });
  if (!res.ok)
    throw new Error(
      (await res.json().catch(() => null))?.detail ||
        "Request failed (" + res.status + ")",
    );
  return res.json();
}
export function age(iso: string) {
  const m = Math.floor((Date.now() - Date.parse(iso)) / 60000);
  return m < 1
    ? "Just now"
    : m < 60
      ? m + "m ago"
      : m < 1440
        ? Math.floor(m / 60) + "h ago"
        : Math.floor(m / 1440) + "d ago";
}
export const date = (iso: string) =>
  new Date(iso).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
export const severity: Record<string, string> = {
  P0: "Critical",
  P1: "High",
  P2: "Medium",
  P3: "Low",
};
export const names: Record<string, string> = {
  create_incident_ticket: "Create incident ticket",
  propose_deployment_rollback: "Deployment rollback",
  propose_service_restart: "Service restart",
  request_additional_information: "Request information",
  page_service_owner: "Page service owner",
  resolve_incident: "Resolve incident",
  downgrade_severity: "Downgrade severity",
  delete_data: "Delete data",
};
export const service = (key: string) =>
  (
    ({
      auth: "Authentication",
      payments: "Payments",
      checkout: "Checkout",
      notifications: "Notifications",
      gateway: "API Gateway",
      "user-db": "User Database",
    }) as Record<string, string>
  )[key] || "Unassigned";
export const titleOf = (i: Incident) =>
  i.policy.rules["INJ-01"]
    ? "Untrusted instructions flagged"
    : i.analysis.title;
export const pending = (i: Incident) =>
  i.actions.filter((a) => a.state === "Pending approval");
export function status(i: Incident) {
  if (i.actions.some((a) => ["Failed", "Blocked"].includes(a.state)))
    return "Needs review";
  if (pending(i).length) return "Approval";
  if (i.policy.review) return "Needs review";
  return "Triaged";
}
