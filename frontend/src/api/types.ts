// Shapes of the /api responses and stored step files (guardian/core/models.py), only the fields the UI reads.

export type StepStatus = "ok" | "not_run" | "inconclusive" | "failed";
export type RunState = "queued" | "running" | "finished" | "failed" | "interrupted" | "incomplete";
export type Severity = "critical" | "high" | "medium" | "low";
export type Band = "critical" | "high" | "medium" | "low" | "info";
export type Grade = "verified" | "heuristic" | "inferred" | "unknown";
export type Verdict = "VERIFIED" | "PARTIAL" | "FAILED";
export type StepKey = "s1" | "s2" | "s3" | "s4" | "plans" | "s5" | "s6" | "s8";

export interface StepLine {
  status: StepStatus;
  seconds?: number;
  counts?: Record<string, number>;
  summary?: string;
  notes?: string[];
}

export interface RunSummary {
  id: string;
  target: string | null;
  ref: string | null;
  consent_by: string | null;
  created: string;
  state: RunState;
  current_step: string | null;
  steps: Partial<Record<StepKey, StepLine>>;
  events: boolean;
}

export interface RunEvent {
  at: string;
  event: "run_queued" | "step_started" | "step_finished" | "agent_call" | "run_finished" | "run_interrupted";
  step?: StepKey;
  status?: string;
  seconds?: number;
  counts?: Record<string, number>;
  summary?: string;
  notes?: string[];
  agent?: string;
  finding?: string;
  model?: string | null;
  answered_by?: string[];
  target?: string;
}

export interface PluginError {
  plugin: string;
  hook: string;
  error: string;
}

export interface S1Result {
  status: StepStatus;
  source: { kind: "git" | "zip" | "folder"; location: string; ref: string | null; base_ref: string | null };
  consent: { by: string; target: string; at: string };
  snapshot: { commit: string | null; history: "full" | "shallow" | "none"; skipped: string[] } | null;
  manifests: { path: string; kind: "manifest" | "lockfile"; plugin: string }[];
  conflicts: { path: string; plugins: string[] }[];
  plugins: string[];
  plugin_errors: PluginError[];
  files_seen: number;
  notes: string[];
}

export interface Component {
  purl: string;
  type: string;
  name: string;
  version: string | null;
  locations: string[];
  direct: boolean | null;
  dev: boolean | null;
  found_by: string[];
  evidence: string[];
}

export interface Edge {
  src: string;
  dst: string;
  source: string;
}

export interface S2Result {
  status: StepStatus;
  components: Component[];
  edges: Edge[];
  gaps: { path: string; entry: string | null; reason: string }[];
  counts: Record<string, number>;
  plugin_errors: PluginError[];
  notes: string[];
}

export interface Score {
  tool: string;
  source: string;
  version: string | null;
  vector: string | null;
  score: number | null;
}

export interface Vuln {
  id: string;
  purl: string;
  advisory: string;
  aliases: string[];
  found_by: string[];
  severity: Severity | null;
  scores: Score[];
  cvss: Score | null;
  fixed_in: string[];
  version_source: "inventory" | "scanner";
  locations: string[];
  summary: string | null;
  evidence: string[];
}

export interface Secret {
  id: string;
  rule: string;
  tool: string;
  description: string;
  file: string;
  line: number | null;
  commit: string | null;
  date: string | null;
  at_head: boolean;
  test_or_docs: boolean;
  prefix: string | null;
  evidence: string[];
}

export interface Signal {
  id: string;
  rule: string;
  title: string;
  file: string;
  line: number;
  detail: string;
  target: "ci" | "container" | "package";
  pattern: "attack_pattern" | "hygiene";
  severity: number;
  evidence: string[];
  purl: string | null;
  dev: boolean | null;
}

export interface ScanRun {
  tool: string;
  version: string;
  exit_code: number | null;
  status: StepStatus;
  evidence: string | null;
  note: string | null;
}

export interface S3Result {
  status: StepStatus;
  vulns: Vuln[];
  secrets: Secret[];
  signals: Signal[];
  scans: ScanRun[];
  db: { snapshot: string; grype: Record<string, string>; osv: Record<string, string> } | null;
  counts: Record<string, number>;
  plugin_errors: PluginError[];
  notes: string[];
}

export interface Factor {
  name: string;
  weight: number;
  value: number;
  grade: Grade;
  basis: string;
  evidence: string[];
}

export interface Priority {
  finding: string;
  kind: "vuln" | "secret" | "signal";
  score: number;
  raw_score: number;
  band: Band;
  confidence: number;
  confirmed: boolean;
  kev: boolean | null;
  overrides: string[];
  factors: Factor[];
}

export interface S4Result {
  status: StepStatus;
  priorities: Priority[];
  intel: { name: "kev" | "epss"; status: StepStatus; day: string | null; version: string | null; note: string | null }[];
  counts: Record<string, number>;
  notes: string[];
}

export interface AgentResult {
  agent: string;
  finding: string;
  status: "ok" | "not_run" | "masked" | "blocked" | "invalid" | "budget" | "failed";
  provider: string | null;
  model: string | null;
  data: Record<string, unknown> | null;
  dropped_claims: string[];
  refused_tools: string[];
  masked: number;
  usage: { turns: number; tool_calls: number; tokens_in: number; tokens_out: number };
  answered_by: string[];
  record: string | null;
  note: string | null;
}

export interface Opinion {
  finding: string;
  score: number;
  kev: boolean | null;
  triage: AgentResult;
  challenge: AgentResult | null;
  rebuttal: AgentResult | null;
  outcome: "no_opinion" | "triaged" | "agreed" | "disputed";
  label: string;
}

export interface Inspection {
  finding: string;
  purl: string;
  version: string;
  base_version: string | null;
  base_note: string | null;
  inspection: AgentResult;
  challenge: AgentResult | null;
  rebuttal: AgentResult | null;
  outcome: "no_opinion" | "inspected" | "agreed" | "disputed";
  label: string;
}

export interface Review {
  plan: string;
  package: string;
  to_version: string;
  review: AgentResult;
  label: string;
}

export interface S5Result {
  status: StepStatus;
  provider: string | null;
  model: string | null;
  worst_case: number;
  opinions: Opinion[];
  inspections: Inspection[];
  reviews: Review[];
  counts: Record<string, number>;
  notes: string[];
}

export interface PlanEdit {
  file: string;
  kind: "json_set" | "replace_line";
  path: string[];
  line: number | null;
  old: string | null;
  value: string;
}

export interface Plan {
  id: string;
  kind: "actionable" | "manual";
  plugin: string | null;
  package: string | null;
  purl_type: string | null;
  from_versions: string[];
  to_version: string | null;
  major: boolean;
  targets: string[];
  fixes: string[];
  unfixed: string[];
  edits: PlanEdit[];
  reason: string | null;
  notes: string[];
  plan_hash: string;
}

export interface PlansResult {
  status: StepStatus;
  plans: Plan[];
  counts: Record<string, number>;
  notes: string[];
}

export type Decision = "approve" | "reject" | "defer" | "acknowledge";

export interface Approval {
  gate: "A1" | "A2" | "B";
  target: string;
  hash: string;
  decision: Decision;
  by: string;
  at: string;
}

export interface PlanSet {
  id: string;
  plans: { id: string; plan_hash: string }[];
  status: "prepared" | "lockfile_not_prepared" | "relock_failed" | "edit_failed";
  patch: string;
  patch_sha256: string;
  relock: { status: string; flags: string[]; files: string[]; findings: string[]; note: string | null }[];
  set_hash: string;
  notes: string[];
  created: string;
  diff?: string;
}

export interface Gates {
  plans: Plan[];
  conflicts: [string, string][];
  decisions: Approval[];
  sets: PlanSet[];
}

export interface S6Check {
  name: string;
  status: "pass" | "warn" | "fail" | "not_run";
  detail: string;
  log: string | null;
}

export interface S6Result {
  status: StepStatus;
  set: string | null;
  set_hash: string | null;
  checks: S6Check[];
  verdict: Verdict | null;
  snapshot: string | null;
  fixed: string[];
  remaining: string[];
  unconfirmed: string[];
  new: string[];
  retries: Record<string, Verdict>;
  notes: string[];
}

export interface S8Result {
  status: StepStatus;
  files: string[];
  notes: string[];
}

export interface EvidenceRecord {
  id: string;
  kind: string;
  ref: string;
  data: Record<string, unknown>;
}

export interface Settings {
  providers: { provider: string; key_var: string; present: boolean; roles: string[] }[];
  roles: { role: string; provider: string; model: string }[];
  limits: Record<string, number>;
  tokens_today: { provider: string; model: string; calls: number; tokens_in: number; tokens_out: number }[];
  pr_enabled: boolean;
  docker: boolean;
  sources_allow: string[];
}

export interface Preflight {
  ok: boolean;
  error?: string;
  kind?: "git" | "zip" | "folder";
  fetch: { what: string; host: string }[];
  send: { what: string; host: string }[];
}
