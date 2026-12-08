// The run line: stations s1..s8 and gates A1, A2, B; live event folding; the one next action for a run.

import type { Gates, RunEvent, RunState, RunSummary, S6Result, StepKey, StepLine } from "../api/types";

export type StationKey = StepKey | "A1" | "A2" | "B" | "s7";
export type StationState = "pending" | "running" | "ok" | "warn" | "failed" | "skipped" | "open" | "cleared" | "blocked" | "off";

export interface Station {
  key: StationKey;
  label: string;
  path: string;
  gate: boolean;
}

export const STATIONS: Station[] = [
  { key: "s1", label: "Intake", path: "intake", gate: false },
  { key: "s2", label: "Inventory", path: "inventory", gate: false },
  { key: "s3", label: "Risks", path: "risks", gate: false },
  { key: "s4", label: "Prioritise", path: "prioritise", gate: false },
  { key: "plans", label: "Plans", path: "plans", gate: false },
  { key: "s5", label: "Investigate", path: "investigate", gate: false },
  { key: "A1", label: "Gate A1", path: "plans", gate: true },
  { key: "A2", label: "Gate A2", path: "change-set", gate: true },
  { key: "s6", label: "Sandbox", path: "sandbox", gate: false },
  { key: "B", label: "Gate B", path: "sandbox", gate: true },
  { key: "s7", label: "Pull request", path: "sandbox", gate: false },
  { key: "s8", label: "Report", path: "report", gate: false },
];

export const STEP_TITLES: Record<StepKey, string> = {
  s1: "s1 Intake",
  s2: "s2 Inventory",
  s3: "s3 Risks",
  s4: "s4 Prioritise",
  plans: "Fix plans",
  s5: "s5 Investigate",
  s6: "s6 Sandbox",
  s8: "s8 Report",
};

export interface Live {
  state: RunState;
  current: StepKey | null;
  steps: Partial<Record<StepKey, StepLine>>;
  agentCalls: RunEvent[];
  log: RunEvent[];
}

export function emptyLive(state: RunState = "queued"): Live {
  return { state, current: null, steps: {}, agentCalls: [], log: [] };
}

/** Fold one server-sent event into the live view of a run. */
export function applyEvent(live: Live, e: RunEvent): Live {
  const log = [...live.log, e];
  switch (e.event) {
    case "run_queued":
      return { ...live, log, state: "queued" };
    case "step_started":
      return { ...live, log, state: "running", current: e.step ?? null };
    case "step_finished": {
      if (!e.step) return { ...live, log };
      const line: StepLine = {
        status: (e.status ?? "failed") as StepLine["status"],
        seconds: e.seconds,
        counts: e.counts,
        summary: e.summary,
        notes: e.notes,
      };
      const current = live.current === e.step ? null : live.current;
      return { ...live, log, current, steps: { ...live.steps, [e.step]: line } };
    }
    case "agent_call":
      return { ...live, log, agentCalls: [...live.agentCalls, e] };
    case "run_finished":
      return { ...live, log, current: null, state: e.status === "failed" ? "failed" : "finished" };
    case "run_interrupted":
      return { ...live, log, current: null, state: "interrupted" };
    default:
      return { ...live, log };
  }
}

export interface GateView {
  actionable: number;
  manual: number;
  a1Approved: number;
  a1Decided: number;
  setId: string | null;
  setStatus: string | null;
  a2Approved: boolean;
}

/** Summarise what Gates A1 and A2 stand at, from GET /runs/{id}/gates. */
export function gateView(g: Gates | undefined): GateView {
  const v: GateView = { actionable: 0, manual: 0, a1Approved: 0, a1Decided: 0, setId: null, setStatus: null, a2Approved: false };
  if (!g) return v;
  v.actionable = g.plans.filter((p) => p.kind === "actionable").length;
  v.manual = g.plans.length - v.actionable;
  const a1 = g.decisions.filter((d) => d.gate === "A1");
  v.a1Decided = a1.length;
  v.a1Approved = a1.filter((d) => d.decision === "approve").length;
  const last = g.sets.at(-1);
  if (last) {
    v.setId = last.id;
    v.setStatus = last.status;
    v.a2Approved = g.decisions.some((d) => d.gate === "A2" && d.target === last.id && d.decision === "approve");
  }
  return v;
}

function stepState(line: StepLine | undefined, running: boolean): StationState {
  if (running) return "running";
  if (!line) return "pending";
  if (line.status === "ok") return "ok";
  if (line.status === "failed") return "failed";
  if (line.status === "not_run") return "skipped";
  return "warn";
}

/** The state of every station for the line diagram. */
export function stationStates(
  live: Live,
  gates: GateView,
  s6: S6Result | undefined,
  prEnabled: boolean,
): Record<StationKey, StationState> {
  const st = (k: StepKey) => stepState(live.steps[k], live.current === k && live.state === "running");
  const analysed = live.state === "finished" && live.steps.plans?.status === "ok";
  const a1: StationState = !analysed ? "pending" : gates.a1Approved > 0 ? "cleared" : gates.actionable > 0 ? "open" : "blocked";
  const a2: StationState = gates.a2Approved ? "cleared" : gates.a1Approved > 0 ? "open" : "pending";
  const verdict = s6?.verdict ?? null;
  const s6State: StationState =
    verdict === "VERIFIED" ? "ok" : verdict === "FAILED" ? "failed" : verdict === "PARTIAL" ? "warn" : st("s6");
  const b: StationState = verdict === "VERIFIED" ? "open" : "blocked";
  return {
    s1: st("s1"),
    s2: st("s2"),
    s3: st("s3"),
    s4: st("s4"),
    plans: st("plans"),
    s5: st("s5"),
    A1: a1,
    A2: a2,
    s6: s6State,
    B: b,
    s7: prEnabled ? "pending" : "off",
    s8: st("s8"),
  };
}

export interface NextAction {
  title: string;
  detail: string;
  to: string;
  label: string;
}

/** The one thing to do next on this run, as a route under /runs/{id}/. */
export function nextAction(live: Live, gates: GateView, s6: S6Result | undefined): NextAction {
  if (live.state === "queued") {
    return { title: "Waiting for the worker", detail: "The run starts when the run before it finishes.", to: "", label: "Stay on this run" };
  }
  if (live.state === "running") {
    const cur = live.current ? STEP_TITLES[live.current] : "the next step";
    const done = Object.keys(live.steps).length;
    return {
      title: `Running ${cur}`,
      detail: `${done} of 8 steps finished. Results of each finished step can be read now.`,
      to: STATIONS.find((s) => s.key === live.current)?.path ?? "",
      label: "Watch this step",
    };
  }
  if (live.state === "interrupted") {
    return {
      title: "The run stopped without finishing",
      detail: "The server stopped while this run was in progress. Start a new run on the same target.",
      to: "/new",
      label: "Start a new run",
    };
  }
  const failed = (Object.entries(live.steps) as [StepKey, StepLine][]).find(([, l]) => l.status === "failed");
  if (failed) {
    const [key, line] = failed;
    return {
      title: `${STEP_TITLES[key]} failed`,
      detail: line.summary ?? "The step recorded a failure.",
      to: STATIONS.find((s) => s.key === key)?.path ?? "",
      label: "See what failed",
    };
  }
  if (gates.actionable === 0) {
    return { title: "No fix plans to approve", detail: "Nothing in this run can be changed automatically. Read the report.", to: "report", label: "Open the report" };
  }
  if (gates.a1Approved === 0) {
    return {
      title: "Review fix plans at Gate A1",
      detail: `${gates.actionable} plans can be applied. Approve the ones you want; each approval records your name and the plan hash.`,
      to: "plans",
      label: "Review plans",
    };
  }
  if (!gates.setId) {
    return {
      title: "Build the change set",
      detail: `${gates.a1Approved} plans approved. Combine them into one change set with its diff and lockfile.`,
      to: "change-set",
      label: "Build the change set",
    };
  }
  if (!gates.a2Approved) {
    return {
      title: `Approve change set ${gates.setId} at Gate A2`,
      detail:
        gates.setStatus === "prepared"
          ? "Read the combined diff and approve it by its set hash."
          : `The set cannot be approved yet: ${(gates.setStatus ?? "").replaceAll("_", " ")}.`,
      to: "change-set",
      label: "Open the change set",
    };
  }
  if (!s6?.verdict) {
    return {
      title: "Validate the change set in the sandbox",
      detail: "s6 installs, builds, tests and rescans the approved set in Docker.",
      to: "sandbox",
      label: "Open the sandbox",
    };
  }
  if (s6.verdict === "VERIFIED") {
    return { title: "Verified: decide at Gate B", detail: "Every sandbox check passed.", to: "sandbox", label: "Open Gate B" };
  }
  return {
    title: `Sandbox verdict ${s6.verdict}`,
    detail: "See which check did not pass, then return to the change set.",
    to: "sandbox",
    label: "Open the sandbox",
  };
}

/** Build the live view from a stored summary (runs started before events.jsonl, or the first paint). */
export function liveFromSummary(r: RunSummary): Live {
  return {
    state: r.state,
    current: (r.current_step as StepKey | null) ?? null,
    steps: r.steps,
    agentCalls: [],
    log: [],
  };
}
