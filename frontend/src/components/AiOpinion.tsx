// AI opinion panel: labelled, apart from evidence, with model, fallback, dropped-claim and masked counts.

import type { AgentResult } from "../api/types";
import p from "../pages/pages.module.css";
import { EvidenceList } from "./Evidence";
import { Icon } from "./Icon";
import { StatusMark, Tag } from "./ui";

const AGENT_NAMES: Record<string, string> = {
  triage_analyst: "Triage Analyst",
  challenger: "Challenger",
  rebuttal: "Rebuttal",
  package_inspector: "Package Inspector",
  upgrade_reviewer: "Upgrade Reviewer",
};

function cited(data: Record<string, unknown> | null): string[] {
  const claims = (data?.claims as { evidence?: string[] }[] | undefined) ?? [];
  return [...new Set(claims.flatMap((c) => c.evidence ?? []))];
}

const VERDICT_LABEL: Record<string, string> = {
  affected: "Affected",
  verdict: "Verdict",
  breaking_risk: "Breaking risk",
};

const LISTS: [string, string][] = [
  ["conditions", "Conditions"],
  ["usages", "Usages in this app"],
  ["benign", "Benign reasons"],
  ["unknowns", "Unknowns"],
  ["missing_checks", "Checks still missing"],
  ["checks", "Checks to run"],
];

/** One agent call's answer, from the fields its schema allows (agents/schemas.py). */
export function AiOpinion({ runId, r, title }: { runId: string; r: AgentResult; title?: string }) {
  const data = r.data ?? {};
  const vkey = Object.keys(VERDICT_LABEL).find((k) => typeof data[k] === "string");
  const verdict = vkey ? `${VERDICT_LABEL[vkey]}: ${String(data[vkey])}` : undefined;
  const prose = (data.impact ?? data.behaviour) as string | undefined;
  const claims = (data.claims as { text: string; evidence: string[]; quote?: string | null }[] | undefined) ?? [];
  const lists = LISTS.filter(([k]) => Array.isArray(data[k]) && (data[k] as string[]).length);
  const fellBack = r.answered_by.length > 0 && r.answered_by.some((m) => m !== r.model);
  return (
    <section className={p.ai} aria-label={`AI opinion from the ${AGENT_NAMES[r.agent] ?? r.agent}`}>
      <div className={p.aiHead}>
        <Icon name="ai" size={16} />
        <span>AI opinion · {title ?? AGENT_NAMES[r.agent] ?? r.agent}</span>
        {r.status !== "ok" ? <StatusMark status={r.status === "not_run" ? "not_run" : "warn"} word={r.status.replace("_", " ")} /> : null}
        {verdict ? <Tag>{String(verdict)}</Tag> : null}
      </div>
      {r.status === "ok" ? (
        <div className={p.aiBody}>
          {prose ? <p>{prose}</p> : null}
          {claims.length ? (
            <ul style={{ margin: 0, paddingLeft: "var(--s-5)" }}>
              {claims.map((c, i) => (
                <li key={i}>
                  {c.text}
                  {c.quote ? (
                    <>
                      {" "}
                      <q className="data">{c.quote}</q>
                    </>
                  ) : null}{" "}
                  <span className="muted data">{c.evidence.join(", ")}</span>
                </li>
              ))}
            </ul>
          ) : null}
          {lists.map(([k, label]) => (
            <div key={k}>
              <b>{label}:</b> {(data[k] as string[]).join("; ")}
            </div>
          ))}
          {cited(r.data).length ? <EvidenceList runId={runId} ids={cited(r.data)} label="Evidence the AI cited" /> : null}
        </div>
      ) : (
        <p className={p.aiBody}>{r.note ?? "No answer was recorded."}</p>
      )}
      <div className={p.aiFoot}>
        <span>
          {r.provider ?? "no provider"} / {r.model ?? "no model"}
        </span>
        {fellBack ? <span style={{ color: "var(--wait)", fontWeight: 600 }}>answered by fallback {r.answered_by.join(", ")}</span> : null}
        <span>{r.dropped_claims.length} claims dropped</span>
        <span>{r.masked} values masked before AI analysis</span>
        {r.record ? (
          <a href={`/api/runs/${runId}/raw/${r.record}`} target="_blank" rel="noreferrer">
            Call record
          </a>
        ) : null}
      </div>
    </section>
  );
}
