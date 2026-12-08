// Tests for event folding, station states and the next action of a run.

import { describe, expect, it } from "vitest";
import type { Gates, RunEvent, S6Result } from "../api/types";
import { applyEvent, emptyLive, gateView, nextAction, stationStates, type Live } from "./flow";

const at = "2026-12-08T10:00:00+00:00";
const ev = (e: Partial<RunEvent>): RunEvent => ({ at, event: "step_started", ...e }) as RunEvent;

function finishedLive(): Live {
  let live = emptyLive();
  for (const step of ["s1", "s2", "s3", "s4", "plans", "s5", "s6", "s8"] as const) {
    live = applyEvent(live, ev({ event: "step_started", step }));
    live = applyEvent(live, ev({ event: "step_finished", step, status: step === "s6" ? "not_run" : "ok", counts: {} }));
  }
  return applyEvent(live, ev({ event: "run_finished", status: "finished" }));
}

const plan = (id: string, kind: "actionable" | "manual") =>
  ({ id, kind, plan_hash: `h${id}`, targets: [], edits: [], fixes: [], unfixed: [], notes: [], from_versions: [] }) as unknown as Gates["plans"][number];

describe("applyEvent", () => {
  it("tracks the running step, then records its finish with counts", () => {
    let live = applyEvent(emptyLive(), ev({ event: "step_started", step: "s2" }));
    expect(live.state).toBe("running");
    expect(live.current).toBe("s2");
    live = applyEvent(live, ev({ event: "step_finished", step: "s2", status: "ok", counts: { components: 3 } }));
    expect(live.current).toBeNull();
    expect(live.steps.s2?.counts).toEqual({ components: 3 });
  });

  it("keeps agent calls apart and ends failed or interrupted as the event says", () => {
    let live = applyEvent(emptyLive(), ev({ event: "agent_call", agent: "triage_analyst", finding: "V0001" }));
    expect(live.agentCalls).toHaveLength(1);
    expect(applyEvent(live, ev({ event: "run_finished", status: "failed" })).state).toBe("failed");
    live = applyEvent(live, ev({ event: "run_interrupted" }));
    expect(live.state).toBe("interrupted");
    expect(live.log).toHaveLength(2);
  });
});

describe("gateView and stationStates", () => {
  const gates: Gates = { plans: [plan("P0001", "actionable"), plan("P0002", "manual")], conflicts: [], decisions: [], sets: [] };

  it("opens A1 only once the run finished with plans", () => {
    const g = gateView(gates);
    expect(g.actionable).toBe(1);
    expect(g.manual).toBe(1);
    const running = applyEvent(emptyLive(), ev({ event: "step_started", step: "s3" }));
    expect(stationStates(running, g, undefined, false).A1).toBe("pending");
    expect(stationStates(running, g, undefined, false).s3).toBe("running");
    expect(stationStates(finishedLive(), g, undefined, false).A1).toBe("open");
    // s6 recorded not_run (waiting for A2) reads as not run, not as something to look at.
    expect(stationStates(finishedLive(), g, undefined, false).s6).toBe("skipped");
  });

  it("clears A1 on an approval, opens A2, and shows Gate B only for VERIFIED", () => {
    const approved: Gates = {
      ...gates,
      decisions: [{ gate: "A1", target: "P0001", hash: "hP0001", decision: "approve", by: "R", at }],
    };
    const g = gateView(approved);
    const s = stationStates(finishedLive(), g, undefined, false);
    expect(s.A1).toBe("cleared");
    expect(s.A2).toBe("open");
    expect(s.B).toBe("blocked");
    expect(s.s7).toBe("off");
    const verified = { verdict: "VERIFIED" } as S6Result;
    expect(stationStates(finishedLive(), g, verified, true).B).toBe("open");
    expect(stationStates(finishedLive(), g, { verdict: "PARTIAL" } as S6Result, true).B).toBe("blocked");
  });
});

describe("nextAction", () => {
  const g0 = gateView({ plans: [plan("P0001", "actionable")], conflicts: [], decisions: [], sets: [] });

  it("points a running run at its current step", () => {
    const live = applyEvent(emptyLive(), ev({ event: "step_started", step: "s3" }));
    expect(nextAction(live, g0, undefined)).toMatchObject({ to: "risks", title: "Running s3 Risks" });
  });

  it("names the failed step before anything else", () => {
    let live = applyEvent(emptyLive(), ev({ event: "step_finished", step: "s2", status: "failed", summary: "boom" }));
    live = applyEvent(live, ev({ event: "run_finished", status: "failed" }));
    expect(nextAction(live, g0, undefined)).toMatchObject({ to: "inventory", detail: "boom" });
  });

  it("walks A1, then the set, then A2, then the sandbox", () => {
    const live = finishedLive();
    expect(nextAction(live, g0, undefined).to).toBe("plans");
    const a1 = { ...g0, a1Approved: 1 };
    expect(nextAction(live, a1, undefined).label).toBe("Build the change set");
    const set = { ...a1, setId: "A0001", setStatus: "lockfile_not_prepared" };
    expect(nextAction(live, set, undefined).detail).toContain("lockfile not prepared");
    expect(nextAction(live, { ...set, a2Approved: true }, undefined).to).toBe("sandbox");
  });

  it("sends a run with no actionable plan to the report", () => {
    const none = gateView({ plans: [plan("P0001", "manual")], conflicts: [], decisions: [], sets: [] });
    expect(nextAction(finishedLive(), none, undefined).to).toBe("report");
  });
});
