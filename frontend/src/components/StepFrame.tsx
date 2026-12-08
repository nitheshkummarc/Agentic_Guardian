// Step page frame: title, status, timing and notes from the live line; pending, loading and error states for its file.

import type { ReactNode } from "react";
import type { Loaded } from "../api/client";
import type { RunCtx } from "../api/run";
import type { StepKey } from "../api/types";
import { STEP_TITLES } from "../lib/flow";
import { seconds } from "../lib/format";
import p from "../pages/pages.module.css";
import { Empty, ErrorState, Loading, Notes, Sheet, StatusMark } from "./ui";

export function StepFrame<T>({
  ctx,
  step,
  intro,
  file,
  children,
  title,
}: {
  ctx: RunCtx;
  step: StepKey;
  intro: string;
  file: Loaded<T> & { pending: boolean };
  children: (data: T) => ReactNode;
  title?: string;
}) {
  const line = ctx.live.steps[step];
  const running = ctx.live.current === step && ctx.live.state === "running";
  return (
    <div className={p.stack}>
      <div className={p.head}>
        <div>
          <h2>{title ?? STEP_TITLES[step]}</h2>
          <p>{intro}</p>
        </div>
        <div style={{ display: "grid", justifyItems: "end", gap: 2 }}>
          <StatusMark status={running ? "running" : line?.status ?? "pending"} />
          {line?.seconds !== undefined ? <span className="muted num" style={{ fontSize: "var(--text-xs)" }}>{seconds(line.seconds)}</span> : null}
        </div>
      </div>
      {line?.notes?.length ? (
        <Sheet title="Notes" level={3} id={`${step}-notes`}>
          <Notes notes={line.notes} />
        </Sheet>
      ) : null}
      {file.error ? (
        <Sheet>
          <ErrorState error={file.error} retry={file.reload} />
        </Sheet>
      ) : file.data !== undefined ? (
        children(file.data)
      ) : file.pending ? (
        <Sheet>
          <Empty title={running ? "This step is running" : "This step has not run yet"}>
            <p>{running ? "Its results appear here as soon as it finishes." : line?.summary ?? "Earlier steps finish first."}</p>
          </Empty>
          {running ? <Loading lines={3} label="Waiting for results" /> : null}
        </Sheet>
      ) : (
        <Sheet>
          <Loading lines={5} />
        </Sheet>
      )}
    </div>
  );
}
