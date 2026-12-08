// Run frame: header with target, commit and state, the run line, and the step pages below it.

import { useEffect } from "react";
import { Link, Outlet, useMatch, useParams } from "react-router";
import { useApi } from "../api/client";
import { useGates, useLive, useSettings, type RunCtx } from "../api/run";
import type { RunSummary, S1Result, S6Result } from "../api/types";
import { LineDiagram } from "../components/LineDiagram";
import { ErrorState, Hash, Loading, StatusMark } from "../components/ui";
import { gateView, stationStates, type StationKey } from "../lib/flow";
import { when } from "../lib/format";
import p from "./pages.module.css";

export function RunLayout() {
  const { runId = "" } = useParams();
  const summary = useApi<RunSummary>(`/runs/${runId}`);
  const live = useLive(summary.data);
  const plansDone = live?.steps.plans?.status === "ok" && live.state !== "running";
  const gates = useGates(runId, plansDone);
  const s6 = useApi<S6Result>(live?.steps.s6 ? `/runs/${runId}/steps/s6` : null);
  const s1 = useApi<S1Result>(live?.steps.s1 ? `/runs/${runId}/steps/s1` : null);
  const settings = useSettings();
  const onOverview = useMatch("/runs/:runId") !== null;

  // Refresh the summary once the stream says the run ended (state, steps from run.json).
  const ended = live && live.state !== "running" && live.state !== "queued";
  const reloadSummary = summary.reload;
  useEffect(() => {
    if (ended && summary.data?.state === "running") reloadSummary();
  }, [ended, summary.data?.state, reloadSummary]);

  if (summary.error) {
    return (
      <div className={p.page}>
        <ErrorState error={summary.error} retry={summary.reload} />
        <Link to="/">All runs</Link>
      </div>
    );
  }
  if (!summary.data || !live) return <Loading lines={6} label="Loading the run" />;

  const info = gateView(gates.data);
  const states = stationStates(live, info, s6.data, settings?.pr_enabled ?? false);
  const gateNotes: Partial<Record<StationKey, string>> = {
    A1: info.actionable ? `${info.a1Approved} of ${info.actionable} approved` : "",
    A2: info.setId ? `${info.setId} ${info.a2Approved ? "approved" : info.setStatus?.replaceAll("_", " ") ?? ""}` : "",
    B: s6.data?.verdict ? `verdict ${s6.data.verdict}` : "after VERIFIED",
    s7: settings?.pr_enabled ? "" : "off by default",
  };
  const ctx: RunCtx = {
    id: runId,
    summary: summary.data,
    live,
    gates: gates.data,
    gateInfo: info,
    reloadGates: gates.reload,
    s6: s6.data,
    settings,
  };
  const commit = s1.data?.snapshot?.commit;

  return (
    <div className={p.page}>
      <header className={`${p.runHead} ${onOverview ? "" : p.runHeadCompact}`}>
        <div className={p.runTitle}>
          <div>
            <div className={p.crumbs}>
              <Link to="/">Runs</Link>
              <span aria-hidden>/</span>
              <Link to={`/runs/${runId}`}>
                <span className="data">{runId}</span>
              </Link>
            </div>
            <h1>{summary.data.target ?? "Unknown target"}</h1>
            {onOverview ? (
              <div className={p.meta}>
                <span>
                  Started <b>{when(summary.data.created)}</b>
                </span>
                {summary.data.ref ? (
                  <span>
                    Ref <b className="data">{summary.data.ref.slice(0, 12)}</b>
                  </span>
                ) : null}
                {commit ? (
                  <span>
                    Commit <Hash value={commit} n={10} />
                  </span>
                ) : null}
                {summary.data.consent_by ? (
                  <span>
                    Consent <b>{summary.data.consent_by}</b>
                  </span>
                ) : null}
              </div>
            ) : null}
          </div>
          <StatusMark status={live.state} />
        </div>
        <LineDiagram states={states} steps={live.steps} gateNotes={gateNotes} compact={!onOverview} />
      </header>
      <Outlet context={ctx} />
    </div>
  );
}
