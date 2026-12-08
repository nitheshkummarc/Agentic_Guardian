// s5 investigate: AI opinions per finding, disputes with both views, package inspections and upgrade reviews.

import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useApi } from "../api/client";
import { useRunCtx, useStep } from "../api/run";
import type { AgentResult, S3Result, S5Result } from "../api/types";
import { AiOpinion } from "../components/AiOpinion";
import { StepFrame } from "../components/StepFrame";
import { Empty, Sheet, StatusMark, Tag } from "../components/ui";
import { purlLabel } from "../lib/format";
import { findingNames } from "./Prioritise";
import p from "./pages.module.css";

type Tab = "opinions" | "disputed" | "inspections" | "reviews";

/** Agree, dispute and rebuttal side by side, each in its own labelled panel. */
export function Views({ runId, first, challenge, rebuttal }: { runId: string; first: AgentResult; challenge: AgentResult | null; rebuttal: AgentResult | null }) {
  return (
    <div className={p.versus}>
      <AiOpinion runId={runId} r={first} />
      {challenge ? <AiOpinion runId={runId} r={challenge} /> : null}
      {rebuttal ? <AiOpinion runId={runId} r={rebuttal} title="Rebuttal" /> : null}
    </div>
  );
}

function tokens(s5: S5Result): number {
  const all = [
    ...s5.opinions.flatMap((o) => [o.triage, o.challenge, o.rebuttal]),
    ...s5.inspections.flatMap((i) => [i.inspection, i.challenge, i.rebuttal]),
    ...s5.reviews.map((r) => r.review),
  ];
  return all.reduce((n, r) => n + (r ? r.usage.tokens_in + r.usage.tokens_out : 0), 0);
}

export function Investigate() {
  const ctx = useRunCtx();
  const file = useStep<S5Result>(ctx, "s5");
  const s3 = useApi<S3Result>(ctx.live.steps.s3 ? `/runs/${ctx.id}/steps/s3` : null);
  const names = useMemo(() => findingNames(s3.data), [s3.data]);
  const [tab, setTab] = useState<Tab>("opinions");
  const live = ctx.live.agentCalls;

  return (
    <StepFrame
      ctx={ctx}
      step="s5"
      file={file}
      intro="Agents read the evidence for the highest-scored findings and give an opinion. Opinions never change a score or a plan; they sit next to the evidence for you to weigh."
    >
      {(s5) => {
        const disputed = [...s5.opinions.filter((o) => o.outcome === "disputed"), ...s5.inspections.filter((i) => i.outcome === "disputed")];
        const tabs: [Tab, string, number][] = [
          ["opinions", "Finding opinions", s5.opinions.length],
          ["disputed", "Disputed", disputed.length],
          ["inspections", "Package inspections", s5.inspections.length],
          ["reviews", "Upgrade reviews", s5.reviews.length],
        ];
        return (
          <>
            <Sheet>
              <dl className={p.figures}>
                <div>
                  <dt>findings eligible</dt>
                  <dd>{s5.counts.eligible ?? 0}</dd>
                </div>
                <div>
                  <dt>agent calls</dt>
                  <dd>{s5.counts.calls ?? 0}</dd>
                </div>
                <div>
                  <dt>disputed</dt>
                  <dd>{disputed.length}</dd>
                </div>
                <div>
                  <dt>tokens used</dt>
                  <dd>{tokens(s5).toLocaleString("en")}</dd>
                </div>
              </dl>
              <p className="muted" style={{ marginTop: "var(--s-3)", fontSize: "var(--text-sm)" }}>
                Model {s5.model ?? "none"}
                {s5.provider ? ` on ${s5.provider}` : ""}. Worst case for this run: {s5.worst_case} calls.
              </p>
            </Sheet>
            {live.length && ctx.live.state === "running" ? (
              <Sheet title="Calls so far" id="calls" level={3}>
                <ul className={p.tree}>
                  {live.slice(-8).map((c, i) => (
                    <li key={i} className={p.leaf} style={{ paddingLeft: 0 }}>
                      <StatusMark status={c.status === "ok" ? "ok" : "warn"} word={c.agent ?? "agent"} />
                      <span className="data">{c.finding}</span>
                    </li>
                  ))}
                </ul>
              </Sheet>
            ) : null}
            <div className={p.segmented} role="group" aria-label="Which opinions">
              {tabs.map(([k, label, n]) => (
                <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>
                  {label} ({n})
                </button>
              ))}
            </div>
            {tab === "opinions" ? (
              s5.opinions.length === 0 ? (
                <Sheet>
                  <Empty title="No finding opinions">
                    <p>{s5.notes[0] ?? "No agent call was made for this run."}</p>
                  </Empty>
                </Sheet>
              ) : (
                s5.opinions.map((o) => (
                  <Sheet
                    key={o.finding}
                    level={3}
                    id={`op-${o.finding}`}
                    title={
                      <>
                        <Link to={`../findings/${o.finding}`} className="data">
                          {o.finding}
                        </Link>{" "}
                        <span className="data">{names.get(o.finding) ?? ""}</span>
                      </>
                    }
                    actions={<Tag>{o.label}</Tag>}
                  >
                    <Views runId={ctx.id} first={o.triage} challenge={o.challenge} rebuttal={o.rebuttal} />
                  </Sheet>
                ))
              )
            ) : null}
            {tab === "disputed" ? (
              disputed.length === 0 ? (
                <Sheet>
                  <Empty title="No disputes">
                    <p>Where a Challenger ran, it agreed with the first opinion.</p>
                  </Empty>
                </Sheet>
              ) : (
                disputed.map((d) =>
                  "triage" in d ? (
                    <Sheet key={`o-${d.finding}`} level={3} id={`d-${d.finding}`} title={<span className="data">{names.get(d.finding) ?? d.finding}</span>} actions={<Tag>{d.label}</Tag>}>
                      <Views runId={ctx.id} first={d.triage} challenge={d.challenge} rebuttal={d.rebuttal} />
                    </Sheet>
                  ) : (
                    <Sheet key={`i-${d.finding}`} level={3} id={`di-${d.finding}`} title={<span className="data">{purlLabel(d.purl)}</span>} actions={<Tag>{d.label}</Tag>}>
                      <Views runId={ctx.id} first={d.inspection} challenge={d.challenge} rebuttal={d.rebuttal} />
                    </Sheet>
                  ),
                )
              )
            ) : null}
            {tab === "inspections" ? (
              s5.inspections.length === 0 ? (
                <Sheet>
                  <Empty title="No package inspections">
                    <p>Inspections run for packages with an install script or another supply-chain signal.</p>
                  </Empty>
                </Sheet>
              ) : (
                s5.inspections.map((i) => (
                  <Sheet
                    key={`${i.finding}-${i.purl}`}
                    level={3}
                    id={`in-${i.finding}`}
                    title={<span className="data">{purlLabel(i.purl)}</span>}
                    actions={<Tag>{i.label}</Tag>}
                  >
                    <p className="muted" style={{ fontSize: "var(--text-sm)", marginBottom: "var(--s-3)" }}>
                      Compared with {i.base_version ?? i.base_note ?? "no base version"}.
                    </p>
                    <Views runId={ctx.id} first={i.inspection} challenge={i.challenge} rebuttal={i.rebuttal} />
                  </Sheet>
                ))
              )
            ) : null}
            {tab === "reviews" ? (
              s5.reviews.length === 0 ? (
                <Sheet>
                  <Empty title="No upgrade reviews" />
                </Sheet>
              ) : (
                s5.reviews.map((r) => (
                  <Sheet
                    key={r.plan}
                    level={3}
                    id={`rv-${r.plan}`}
                    title={
                      <span className="data">
                        {r.plan} {r.package} to {r.to_version}
                      </span>
                    }
                    actions={<Tag>{r.label}</Tag>}
                  >
                    <AiOpinion runId={ctx.id} r={r.review} />
                  </Sheet>
                ))
              )
            ) : null}
          </>
        );
      }}
    </StepFrame>
  );
}
