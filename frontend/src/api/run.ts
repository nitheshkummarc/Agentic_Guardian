// Run context for the run pages: summary, live events over SSE, gates, sandbox result; step files refetched as steps land.

import { useEffect, useMemo, useRef, useState } from "react";
import { useOutletContext } from "react-router";
import { applyEvent, emptyLive, liveFromSummary, type GateView, type Live } from "../lib/flow";
import { ApiError, useApi, type Loaded } from "./client";
import type { Gates, RunEvent, RunSummary, S6Result, Settings, StepKey } from "./types";

export interface RunCtx {
  id: string;
  summary: RunSummary;
  live: Live;
  gates: Gates | undefined;
  gateInfo: GateView;
  reloadGates: () => void;
  s6: S6Result | undefined;
  settings: Settings | undefined;
}

const EVENT_NAMES: RunEvent["event"][] = [
  "run_queued",
  "step_started",
  "step_finished",
  "agent_call",
  "run_finished",
  "run_interrupted",
];

/** Follow /api/runs/{id}/events while the run has an events file; replayed from the first event each time. */
export function useLive(summary: RunSummary | undefined): Live | undefined {
  const [live, setLive] = useState<Live>();
  const id = summary?.id;
  const hasEvents = summary?.events ?? false;
  const fallback = useRef(summary);
  fallback.current = summary;

  useEffect(() => {
    if (!id) return;
    if (!hasEvents) {
      if (fallback.current) setLive(liveFromSummary(fallback.current));
      return;
    }
    let acc = emptyLive();
    setLive(acc);
    const src = new EventSource(`/api/runs/${id}/events`);
    const on = (msg: MessageEvent<string>) => {
      acc = applyEvent(acc, JSON.parse(msg.data) as RunEvent);
      setLive(acc);
      if (acc.state !== "running" && acc.state !== "queued") src.close();
    };
    for (const name of EVENT_NAMES) src.addEventListener(name, on as EventListener);
    // The server closes the stream after run_finished; stop the browser from reconnecting and replaying.
    src.onerror = () => {
      if (src.readyState !== EventSource.CLOSED && acc.state !== "running" && acc.state !== "queued") src.close();
    };
    return () => src.close();
  }, [id, hasEvents]);

  return live;
}

/** Gates are 409 until the plans step has written plans.json: that is "no plans yet", not an error. */
export function useGates(id: string, plansDone: boolean): Loaded<Gates> {
  const got = useApi<Gates>(plansDone ? `/runs/${id}/gates` : null);
  if (got.error instanceof ApiError && got.error.status === 409) return { ...got, error: undefined };
  return got;
}

export function useRunCtx(): RunCtx {
  return useOutletContext<RunCtx>();
}

/** Load steps/<step>.json, again whenever that step finishes; undefined data with no error means not written yet. */
export function useStep<T>(ctx: RunCtx, step: StepKey): Loaded<T> & { pending: boolean } {
  const line = ctx.live.steps[step];
  const version = line ? `${line.status}-${line.seconds ?? ""}` : "none";
  const running = ctx.live.state === "running" || ctx.live.state === "queued";
  const path = useMemo(() => `/runs/${ctx.id}/steps/${step}?v=${encodeURIComponent(version)}`, [ctx.id, step, version]);
  const got = useApi<T>(line || !running ? path : null);
  const notYet = got.error instanceof ApiError && got.error.status === 404;
  return { ...got, error: notYet ? undefined : got.error, pending: (!line && running) || notYet };
}

export function useSettings(): Settings | undefined {
  return useApi<Settings>("/settings").data;
}
