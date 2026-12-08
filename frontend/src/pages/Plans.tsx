// Plans and Gate A1: each fix plan with its edits, targets, hash and Upgrade Reviewer opinion; decide one plan at a time.

import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { ApiError, postJSON, useApi } from "../api/client";
import { useRunCtx, useStep } from "../api/run";
import type { Approval, Decision, Plan, PlansResult, S4Result, S5Result } from "../api/types";
import { AiOpinion } from "../components/AiOpinion";
import { StepFrame } from "../components/StepFrame";
import { Button, ButtonLink, Empty, Field, Hash, inputClass, SeverityBadge, Sheet, StatusMark, Tag } from "../components/ui";
import { BAND_ORDER } from "../lib/format";
import { useReviewer } from "../lib/reviewer";
import p from "./pages.module.css";

const DECIDED: Record<Decision, string> = { approve: "cleared", reject: "failed", defer: "pending", acknowledge: "cleared" };
const DECIDED_WORD: Record<Decision, string> = { approve: "Approved", reject: "Rejected", defer: "Deferred", acknowledge: "Acknowledged" };

export function ReviewerField({ name, setName }: { name: string; setName: (v: string) => void }) {
  return (
    <Field id="reviewer" label="Your name" hint="Recorded with every decision you make on this page.">
      <input id="reviewer" className={inputClass} value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" />
    </Field>
  );
}

function PlanItem({
  plan,
  runId,
  decision,
  conflictWith,
  blockedBy,
  top,
  review,
  name,
  locked,
  open,
  onDecided,
}: {
  plan: Plan;
  runId: string;
  decision: Approval | undefined;
  conflictWith: string[];
  blockedBy: string | undefined;
  top: { band: S4Result["priorities"][number]["band"]; score: number } | undefined;
  review: S5Result["reviews"][number] | undefined;
  name: string;
  locked: boolean;
  open: boolean;
  onDecided: () => void;
}) {
  const [busy, setBusy] = useState<Decision | null>(null);
  const [err, setErr] = useState<string>();
  async function decide(d: Decision) {
    setBusy(d);
    setErr(undefined);
    try {
      await postJSON(`/runs/${runId}/plans/${plan.id}/decision`, { name: name.trim(), plan_hash: plan.plan_hash, decision: d });
      onDecided();
    } catch (e) {
      setErr(e instanceof ApiError ? e.detail : String(e));
    } finally {
      setBusy(null);
    }
  }
  const noName = !locked && !name.trim();
  const off = locked || noName || busy !== null;
  const title =
    plan.kind === "actionable" ? (
      <>
        <span className="data">{plan.package}</span>{" "}
        <span className="data muted">
          {plan.from_versions.join(", ")} to {plan.to_version}
        </span>
      </>
    ) : (
      <span className="data">{plan.package ?? plan.id}</span>
    );
  return (
    <li className={p.plan}>
      <details open={open}>
        <summary className={p.planSum}>
          <span className="data muted">{plan.id}</span>
          <span className={p.planTitle}>{title}</span>
          <span className={p.planTags}>
            {top ? <SeverityBadge level={top.band} /> : null}
            {plan.major ? <Tag title="Major version change: may break the app">major</Tag> : null}
            {plan.kind === "manual" ? <Tag>manual</Tag> : null}
            {conflictWith.length ? <Tag title={`Conflicts with ${conflictWith.join(", ")}`}>conflict</Tag> : null}
            {decision ? <StatusMark status={DECIDED[decision.decision]} word={DECIDED_WORD[decision.decision]} /> : <StatusMark status="open" word="Undecided" />}
          </span>
        </summary>
        <div className={p.planBody}>
          <dl className={p.kv}>
            <dt>Fixes</dt>
            <dd>
              {plan.targets.map((t) => (
                <Link key={t} to={`../findings/${t}`} className="data" style={{ marginRight: "var(--s-2)" }}>
                  {t}
                </Link>
              ))}
              {plan.fixes.length ? <span className="muted"> ({plan.fixes.join(", ")})</span> : null}
            </dd>
            {plan.unfixed.length ? (
              <>
                <dt>Not fixed by it</dt>
                <dd className="data">{plan.unfixed.join(", ")}</dd>
              </>
            ) : null}
            {plan.reason ? (
              <>
                <dt>Why manual</dt>
                <dd>{plan.reason}</dd>
              </>
            ) : null}
            {plan.edits.length ? (
              <>
                <dt>Edits</dt>
                <dd>
                  <ul style={{ margin: 0, paddingLeft: "var(--s-4)" }}>
                    {plan.edits.map((e, i) => (
                      <li key={i} className="data">
                        {e.file}: {e.kind === "json_set" ? e.path.join(".") : `line ${e.line ?? "?"}`} {e.old ? `${e.old} to ` : "set to "}
                        {e.value}
                      </li>
                    ))}
                  </ul>
                </dd>
              </>
            ) : null}
            <dt>Plan hash</dt>
            <dd>
              <Hash value={plan.plan_hash} n={16} />
            </dd>
            {decision ? (
              <>
                <dt>Decided</dt>
                <dd>
                  {DECIDED_WORD[decision.decision]} by {decision.by}
                </dd>
              </>
            ) : null}
          </dl>
          {plan.notes.length ? (
            <ul className="muted" style={{ fontSize: "var(--text-sm)", margin: 0, paddingLeft: "var(--s-5)" }}>
              {plan.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          ) : null}
          {review ? <AiOpinion runId={runId} r={review.review} /> : null}
          <div className={p.decide}>
            {plan.kind === "actionable" ? (
              <>
                <Button variant="primary" busy={busy === "approve"} disabled={off || !!blockedBy} onClick={() => void decide("approve")}>
                  Approve
                </Button>
                <Button busy={busy === "defer"} disabled={off} onClick={() => void decide("defer")}>
                  Defer
                </Button>
                <Button variant="danger" busy={busy === "reject"} disabled={off} onClick={() => void decide("reject")}>
                  Reject
                </Button>
              </>
            ) : (
              <Button busy={busy === "acknowledge"} disabled={off} onClick={() => void decide("acknowledge")}>
                Acknowledge
              </Button>
            )}
            {locked ? <span className="muted">Decisions open when the run finishes.</span> : null}
            {noName ? <span className="muted">Enter your name above to decide.</span> : null}
            {blockedBy ? <span className="muted">Conflicts with approved plan {blockedBy}.</span> : null}
            {err ? (
              <span className={`${p.inlineMsg} ${p.msgErr}`} role="alert">
                {err}
              </span>
            ) : null}
          </div>
        </div>
      </details>
    </li>
  );
}

export function Plans() {
  const ctx = useRunCtx();
  const file = useStep<PlansResult>(ctx, "plans");
  const s4 = useApi<S4Result>(ctx.live.steps.s4 ? `/runs/${ctx.id}/steps/s4` : null);
  const s5 = useApi<S5Result>(ctx.live.steps.s5 ? `/runs/${ctx.id}/steps/s5` : null);
  const [name, setName] = useReviewer();
  const [show, setShow] = useState<"undecided" | "approved" | "all" | "manual">("undecided");
  // A decided plan can leave the list; keep keyboard focus at the same place in the list.
  const listRef = useRef<HTMLUListElement>(null);
  const refocus = useRef<number | null>(null);
  useEffect(() => {
    if (refocus.current === null) return;
    const heads = listRef.current?.querySelectorAll("summary");
    const at = refocus.current;
    refocus.current = null;
    heads?.[Math.min(at, heads.length - 1)]?.focus();
  }, [ctx.gates]);

  const analysed = ctx.live.state === "finished";
  const g = ctx.gates;
  const model = useMemo(() => {
    const score = new Map((s4.data?.priorities ?? []).map((x) => [x.finding, x]));
    const top = (pl: Plan) =>
      pl.targets
        .map((t) => score.get(t))
        .filter((x) => x !== undefined)
        .sort((a, b) => BAND_ORDER.indexOf(a.band) - BAND_ORDER.indexOf(b.band) || b.score - a.score)[0];
    const decisions = new Map((g?.decisions ?? []).filter((d) => d.gate === "A1").map((d) => [d.target, d]));
    const reviews = new Map((s5.data?.reviews ?? []).map((r) => [r.plan, r]));
    return { top, decisions, reviews };
  }, [s4.data, s5.data, g]);

  return (
    <StepFrame
      ctx={ctx}
      step="plans"
      file={file}
      title="Plans and Gate A1"
      intro="Each plan upgrades one package to the lowest version that fixes its findings. Approve the plans you want applied; nothing changes until Gate A2."
    >
      {(res) => {
        const plans = g?.plans ?? res.plans;
        const approved = new Set([...model.decisions.values()].filter((d) => d.decision === "approve").map((d) => d.target));
        const rank = (pl: Plan) => {
          const t = model.top(pl);
          return t ? BAND_ORDER.indexOf(t.band) * 1000 - t.score : 99999;
        };
        const visible = [...plans]
          .sort((a, b) => rank(a) - rank(b) || a.id.localeCompare(b.id))
          .filter((pl) =>
            show === "all"
              ? true
              : show === "manual"
                ? pl.kind === "manual"
                : show === "approved"
                  ? approved.has(pl.id)
                  : pl.kind === "actionable" && !model.decisions.has(pl.id),
          );
        const actionable = plans.filter((x) => x.kind === "actionable").length;
        return (
          <>
            <Sheet>
              <div className={p.gateHead}>
                <dl className={p.figures}>
                  <div>
                    <dt>actionable plans</dt>
                    <dd>{actionable}</dd>
                  </div>
                  <div>
                    <dt>approved</dt>
                    <dd>{approved.size}</dd>
                  </div>
                  <div>
                    <dt>major upgrades</dt>
                    <dd>{plans.filter((x) => x.major).length}</dd>
                  </div>
                  <div>
                    <dt>manual</dt>
                    <dd>{plans.length - actionable}</dd>
                  </div>
                  <div>
                    <dt>conflicting pairs</dt>
                    <dd>{g?.conflicts.length ?? 0}</dd>
                  </div>
                </dl>
                {approved.size > 0 ? (
                  <ButtonLink to="../change-set" variant="primary" icon="arrow">
                    Build the change set
                  </ButtonLink>
                ) : null}
              </div>
            </Sheet>
            {!analysed ? (
              <Sheet>
                <Empty title="Gate A1 opens when the run finishes">
                  <p>Plans can be read now. Decisions wait until every step has finished, so the plans you approve are final.</p>
                </Empty>
              </Sheet>
            ) : (
              <Sheet>
                <div style={{ maxWidth: "26rem" }}>
                  <ReviewerField name={name} setName={setName} />
                </div>
              </Sheet>
            )}
            <div className={p.segmented} role="group" aria-label="Which plans">
              {(
                [
                  ["undecided", "Undecided"],
                  ["approved", "Approved"],
                  ["manual", "Manual"],
                  ["all", "All"],
                ] as const
              ).map(([k, label]) => (
                <button key={k} type="button" aria-pressed={show === k} onClick={() => setShow(k)}>
                  {label}
                </button>
              ))}
            </div>
            {visible.length === 0 ? (
              <Sheet>
                <Empty title={show === "undecided" ? "Every actionable plan has a decision" : "No plan here"} />
              </Sheet>
            ) : (
              <ul className={p.plans} ref={listRef}>
                {visible.slice(0, 120).map((pl, i) => {
                  const pairs = (g?.conflicts ?? []).filter((c) => c.includes(pl.id)).map((c) => (c[0] === pl.id ? c[1] : c[0]));
                  const t = model.top(pl);
                  return (
                    <PlanItem
                      key={pl.id}
                      plan={pl}
                      runId={ctx.id}
                      decision={model.decisions.get(pl.id)}
                      conflictWith={pairs}
                      blockedBy={pairs.find((o) => approved.has(o))}
                      top={t ? { band: t.band, score: t.score } : undefined}
                      review={model.reviews.get(pl.id)}
                      name={name}
                      locked={!analysed}
                      open={i === 0}
                      onDecided={() => {
                        refocus.current = i;
                        ctx.reloadGates();
                      }}
                    />
                  );
                })}
              </ul>
            )}
            {visible.length > 120 ? <p className="muted">Showing 120 of {visible.length} plans, highest band first. Decide these to see the rest under Undecided.</p> : null}
          </>
        );
      }}
    </StepFrame>
  );
}
