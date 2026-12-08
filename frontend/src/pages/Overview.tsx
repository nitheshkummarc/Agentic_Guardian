// Run overview: the one next action, each finished step's results as they land, and the live activity log.

import { Link } from "react-router";
import { useRunCtx } from "../api/run";
import type { RunEvent, StepKey } from "../api/types";
import { Icon } from "../components/Icon";
import { ButtonLink, Empty, Notes, Sheet, StatusMark } from "../components/ui";
import { nextAction, STATIONS, STEP_TITLES } from "../lib/flow";
import { seconds } from "../lib/format";
import p from "./pages.module.css";

const ORDER: StepKey[] = ["s1", "s2", "s3", "s4", "plans", "s5", "s6", "s8"];

function logLine(e: RunEvent): string {
  switch (e.event) {
    case "run_queued":
      return `Run queued for ${e.target ?? "the target"}`;
    case "step_started":
      return `${e.step ? STEP_TITLES[e.step] : "Step"} started`;
    case "step_finished":
      return `${e.step ? STEP_TITLES[e.step] : "Step"}: ${e.summary ?? e.status ?? ""}`;
    case "agent_call":
      return `AI call ${e.agent?.replaceAll("_", " ")} on ${e.finding}: ${e.status}${e.answered_by?.length ? ` (answered by ${e.answered_by.join(", ")})` : ""}`;
    case "run_finished":
      return `Run ${e.status === "failed" ? "ended with a failed step" : "finished"}${e.seconds ? ` in ${seconds(e.seconds)}` : ""}`;
    case "run_interrupted":
      return "The server stopped before the run finished";
    default:
      return e.event;
  }
}

export function Overview() {
  const ctx = useRunCtx();
  const { live } = ctx;
  const next = nextAction(live, ctx.gateInfo, ctx.s6);
  const finished = ORDER.filter((k) => live.steps[k]);
  const pathOf = (k: StepKey) => STATIONS.find((s) => s.key === k)?.path ?? "";

  return (
    <div className={p.split}>
      <div className={p.stack}>
        <section className={p.next} aria-labelledby="next-title">
          <div>
            <h2 id="next-title">{next.title}</h2>
            <p>{next.detail}</p>
          </div>
          {next.to !== "" ? (
            <ButtonLink variant="primary" to={next.to.startsWith("/") ? next.to : `/runs/${ctx.id}/${next.to}`} icon="arrow">
              {next.label}
            </ButtonLink>
          ) : null}
        </section>

        <Sheet title="Step results" id="results" flush>
          {finished.length === 0 ? (
            <Empty title="No step has finished yet">
              <p>Each step's results appear here the moment it finishes, before the report is written.</p>
            </Empty>
          ) : (
            <ol className={p.ledger}>
              {finished.map((k) => {
                const line = live.steps[k]!;
                return (
                  <li key={k} className={p.ledgerRow}>
                    <span>
                      <Link to={pathOf(k)}>{STEP_TITLES[k]}</Link>
                      <br />
                      <StatusMark status={line.status} />
                    </span>
                    <span className={p.ledgerSummary}>
                      {line.summary ?? "Recorded in run.json"}
                      <Notes notes={line.notes?.filter((n) => n !== line.summary)} />
                    </span>
                    <span className={p.ledgerTime}>{seconds(line.seconds)}</span>
                  </li>
                );
              })}
              {live.current ? (
                <li className={p.ledgerRow}>
                  <span>
                    <Link to={pathOf(live.current)}>{STEP_TITLES[live.current]}</Link>
                    <br />
                    <StatusMark status="running" />
                  </span>
                  <span className={p.ledgerSummary}>In progress</span>
                  <span />
                </li>
              ) : null}
            </ol>
          )}
        </Sheet>
      </div>

      <Sheet title="Activity" id="activity" flush>
        {live.log.length === 0 ? (
          <Empty title="No live activity">
            <p>
              This run was recorded before live progress existed, or has not started. Step results come from{" "}
              <code>run.json</code>.
            </p>
          </Empty>
        ) : (
          <ol className={p.log} aria-live="polite">
            {[...live.log].reverse().map((e, i) => (
              <li key={`${e.at}-${i}`}>
                <time dateTime={e.at}>{new Date(e.at).toLocaleTimeString("en", { hour12: false })}</time>
                <span>
                  {e.event === "agent_call" ? <Icon name="ai" size={14} /> : null} {logLine(e)}
                </span>
              </li>
            ))}
          </ol>
        )}
      </Sheet>
    </div>
  );
}
