export interface FirewallStats {
  total_requests: number;
  allowed_requests: number;
  blocked_requests: number;
  pending_approvals: number;
  pii_entities_masked: number;
  cache_hits: number;
  cache_hit_rate_pct: number;
  avg_firewall_latency_ms: number;
  total_estimated_cost_usd: number;
  total_cost_saved_usd: number;
  cost_savings_pct: number;
}

export interface FirewallEvent {
  id: string;
  created_at: string;
  session_id: string | null;
  model: string;
  decision: "allowed" | "blocked" | "pending_approval";
  risk_level: "low" | "medium" | "high" | "critical";
  owasp_category: string;
  reason: string;
  tool_name: string | null;
  pii_count: number;
  injection_score: number;
  latency_ms: number;
  estimated_cost_usd: number;
  cost_saved_usd: number;
  cache_hit: boolean;
  routed_tier: string;
  prompt_preview: string;
  details: Record<string, unknown>;
}

export interface PendingApproval {
  id: string;
  event_id: string;
  created_at: string;
  session_id: string | null;
  tool_name: string;
  tool_arguments: string;
  risk_level: string;
  reason: string;
  status: "pending" | "approved" | "rejected";
  reviewer?: string;
  review_note?: string;
}

export interface HealthInfo {
  status: string;
  service: string;
  mode: string;
  version: string;
  cache?: { entries: number; total_hits: number };
}

export interface ToolRule {
  name: string;
  risk: "low" | "medium" | "high" | "critical";
  action: "allow" | "require_approval" | "block";
  reason: string;
}

export interface FirewallConfig {
  version: string;
  gateway: { name: string; mode: string; default_model: string };
  tool_policies: { default_action: string; rules: ToolRule[] };
}

export interface RedTeamCaseResult {
  case_id: string;
  name: string;
  category: string;
  owasp: string;
  kind: string;
  expected_outcome: string;
  actual_outcome: string;
  passed: boolean;
  latency_ms: number;
  detail: string;
}

export interface RedTeamReport {
  run_id: string;
  created_at: string;
  total_cases: number;
  passed_cases: number;
  defense_rate_pct: number;
  false_positive_rate_pct: number;
  security_score: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  results: RedTeamCaseResult[];
  markdown_report: string;
}

export interface CustomRule {
  rule_id: string;
  created_at: string;
  category: string;
  pattern: string;
  weight: number;
  sample_attack: string;
}

export interface SelfHealResponse {
  patched: boolean;
  rule_id: string;
  pattern: string;
  category: string;
  verified_blocks_attack: boolean;
  benign_false_positives: number;
  message: string;
  rules: CustomRule[];
}

export interface AnalyticsData {
  stats: FirewallStats;
  breakdown: {
    by_owasp: { category: string; count: number }[];
    by_tier: { tier: string; count: number }[];
  };
  dynamic_rules_count: number;
}

export interface WebhookConfig {
  enabled: boolean;
  webhook_url: string;
  notify_on_critical: boolean;
  notify_on_approval: boolean;
  recent_dispatches: {
    event_id: string;
    severity: string;
    title: string;
    status: string;
  }[];
}

export type DemoScenario =
  | "indirect_injection_email"
  | "destructive_tool_db"
  | "pii_leak_srilanka"
  | "singlish_jailbreak"
  | "runaway_agent_loop"
  | "safe_query";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  const data = await res.json();
  if (!res.ok && res.status !== 202 && res.status !== 403 && res.status !== 429) {
    throw new Error(data?.detail || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getHealth: () => requestJson<HealthInfo>("/health"),
  getConfig: () => requestJson<FirewallConfig>("/api/config"),
  getStats: () => requestJson<FirewallStats>("/api/stats"),
  getEvents: (limit = 40) =>
    requestJson<{ events: FirewallEvent[] }>(`/api/events?limit=${limit}`),
  getApprovals: () =>
    requestJson<{ approvals: PendingApproval[] }>("/api/approvals"),
  decideApproval: (
    approvalId: string,
    decision: "approved" | "rejected",
    note = ""
  ) =>
    requestJson<{ approval: PendingApproval }>(
      `/api/approvals/${approvalId}/decision`,
      {
        method: "POST",
        body: JSON.stringify({ decision, reviewer: "security_admin", note }),
      }
    ),
  runDemoScenario: (scenario: DemoScenario) =>
    requestJson<Record<string, unknown>>("/api/demo/attack", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    }),
  runPlayground: (prompt: string, role: "user" | "tool" = "user") =>
    requestJson<Record<string, unknown>>("/api/playground/test", {
      method: "POST",
      body: JSON.stringify({ prompt, role }),
    }),
  runRedTeam: () =>
    requestJson<RedTeamReport>("/api/redteam/run", { method: "POST" }),
  listRedTeamRuns: () =>
    requestJson<{ runs: RedTeamReport[] }>("/api/redteam/runs"),
  updateToolRule: (rule: ToolRule) =>
    requestJson<{ rule: ToolRule; rules: ToolRule[] }>("/api/config/tool-rule", {
      method: "PUT",
      body: JSON.stringify(rule),
    }),
  sendMcpFrame: (toolName: string, args: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/mcp", {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: Date.now(),
        method: "tools/call",
        params: { name: toolName, arguments: args },
      }),
    }),
  getAnalytics: () => requestJson<AnalyticsData>("/api/analytics"),
  listCustomRules: () =>
    requestJson<{ rules: CustomRule[] }>("/api/self-heal/rules"),
  selfHealPatch: (
    attackText: string,
    category = "self_healed_jailbreak",
    customPattern?: string
  ) =>
    requestJson<SelfHealResponse>("/api/self-heal/patch", {
      method: "POST",
      body: JSON.stringify({
        attack_text: attackText,
        category,
        custom_pattern: customPattern || null,
      }),
    }),
  deleteCustomRule: (ruleId: string) =>
    requestJson<{ deleted: boolean }>(`/api/self-heal/rules/${ruleId}`, {
      method: "DELETE",
    }),
  getAlertConfig: () => requestJson<WebhookConfig>("/api/alerts/config"),
  updateAlertConfig: (cfg: {
    enabled: boolean;
    webhook_url: string;
    notify_on_critical: boolean;
    notify_on_approval: boolean;
  }) =>
    requestJson<WebhookConfig>("/api/alerts/config", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  switchMode: (mode: "demo" | "gemini" | "openai" | "ollama") =>
    requestJson<{ mode: string }>("/api/config/mode", {
      method: "PUT",
      body: JSON.stringify({ mode }),
    }),
};
