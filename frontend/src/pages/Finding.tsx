// Finding detail: what and where, the dependency path, the score with each factor, evidence, AI opinions and fix plans.

import { Link, useParams } from "react-router";
import { useApi } from "../api/client";
import { useRunCtx } from "../api/run";
import type { PlansResult, S3Result, S4Result, S5Result } from "../api/types";
import { EvidenceList } from "../components/Evidence";
import { Icon } from "../components/Icon";
import { Empty, ErrorState, Hash, Loading, SeverityBadge, Sheet, StatusMark, Tag, table } from "../components/ui";
import { purlLabel } from "../lib/format";
import { Views } from "./Investigate";
import p from "./pages.module.css";

const GRADE_WORD: Record<string, string> = { verified: "Verified", heuristic: "Heuristic", inferred: "Inferred", unknown: "Unknown" };

function DepPath({ runId, purl }: { runId: string; purl: string }) {
  const got = useApi<Record<string, string[]>>(`/runs/${runId}/paths?purl=${encodeURIComponent(purl)}`);
  if (got.error) return <p className="muted">Path unknown: {got.error.message}</p>;
  if (!got.data) return <Loading lines={1} />;
  const path = got.data[purl] ?? [];
  if (!path.length) return <p className="muted">Path unknown: no dependency edge leads to this package.</p>;
  return (
    <>
      <ol className={p.path} aria-label="Dependency path from the top-level package">
        {path.map((x) => (
          <li key={x}>
            <span>{purlLabel(x)}</span>
          </li>
        ))}
      </ol>
      <p className="muted" style={{ fontSize: "var(--text-xs)", marginTop: "var(--s-2)" }}>
        {path.length === 1 ? "A top-level package: nothing in the tree depends on it." : `${path.length - 1} ${path.length === 2 ? "hop" : "hops"} from the top-level package.`}
      </p>
    </>
  );
}

export function Finding() {
  const { findingId = "" } = useParams();
  const ctx = useRunCtx();
  const steps = ctx.live.steps;
  const s3 = useApi<S3Result>(steps.s3 ? `/runs/${ctx.id}/steps/s3` : null);
  const s4 = useApi<S4Result>(steps.s4 ? `/runs/${ctx.id}/steps/s4` : null);
  const s5 = useApi<S5Result>(steps.s5 ? `/runs/${ctx.id}/steps/s5` : null);
  const plans = useApi<PlansResult>(steps.plans ? `/runs/${ctx.id}/steps/plans` : null);

  if (s3.error) return <ErrorState error={s3.error} retry={s3.reload} />;
  if (!steps.s3) return <Empty title="Findings appear after s3" />;
  if (!s3.data) return <Loading lines={8} />;

  const vuln = s3.data.vulns.find((v) => v.id === findingId);
  const secret = s3.data.secrets.find((s) => s.id === findingId);
  const signal = s3.data.signals.find((g) => g.id === findingId);
  if (!vuln && !secret && !signal) {
    return (
      <Empty title={`No finding ${findingId} in this run`}>
        <Link to="../risks">Back to the risks</Link>
      </Empty>
    );
  }
  const prio = s4.data?.priorities.find((x) => x.finding === findingId);
  const opinion = s5.data?.opinions.find((o) => o.finding === findingId);
  const inspections = s5.data?.inspections.filter((i) => i.finding === findingId) ?? [];
  const fixes = plans.data?.plans.filter((pl) => pl.targets.includes(findingId)) ?? [];
  const decisions = new Map((ctx.gates?.decisions ?? []).filter((d) => d.gate === "A1").map((d) => [d.target, d]));
  const purl = vuln?.purl ?? signal?.purl ?? null;
  const evidence = vuln?.evidence ?? secret?.evidence ?? signal?.evidence ?? [];
  const title = vuln ? vuln.summary || vuln.advisory : secret ? secret.description || secret.rule : signal?.title ?? findingId;
  const where = vuln ? null : secret ? `${secret.file}${secret.line ? `:${secret.line}` : ""}` : signal?.detail;

  return (
    <div className={p.stack}>
      <div className={p.findHead}>
        <div className={p.findMain}>
          <div className={p.crumbs}>
            <Link to="../prioritise">
              <Icon name="back" size={14} /> Ranked findings
            </Link>
            <span aria-hidden>/</span>
            <span className="data">{findingId}</span>
          </div>
          <h2 className={p.findTitle}>{title}</h2>
          <div className={p.findMeta}>
            {vuln ? (
              <>
                <span className="data">{purlLabel(vuln.purl)}</span>
                <span className="data">{vuln.advisory}</span>
                <span>
                  Advisory severity <SeverityBadge level={vuln.severity} />
                  {vuln.cvss?.score != null ? <span className="num"> CVSS {vuln.cvss.score}</span> : null}
                </span>
              </>
            ) : (
              <span className="data">{where}</span>
            )}
            {prio?.kev ? <Tag title="Listed in the CISA Known Exploited Vulnerabilities catalogue">Exploited (KEV)</Tag> : null}
          </div>
        </div>
        {prio ? (
          <div className={p.scoreBox} aria-label={`Priority ${prio.band}, score ${prio.score.toFixed(1)} of 100`}>
            <span className={p.scoreLabel}>Priority</span>
            <span className={p.scoreRow}>
              <span className={p.scoreNum}>{prio.score.toFixed(1)}</span>
              <SeverityBadge level={prio.band} />
            </span>
            <span className="muted">{prio.confidence}% of the weight known</span>
          </div>
        ) : null}
      </div>

      <div className={p.split}>
        <div className={p.stack}>
          {purl ? (
            <Sheet title="How it gets into the app" id="path">
              <DepPath runId={ctx.id} purl={purl} />
            </Sheet>
          ) : null}

          {prio ? (
            <Sheet title="Why this score" id="factors" flush>
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th scope="col">Factor</th>
                      <th scope="col">Contribution</th>
                      <th scope="col">Grade</th>
                      <th scope="col">Basis</th>
                    </tr>
                  </thead>
                  <tbody>
                    {prio.factors.map((f) => (
                      <tr key={f.name}>
                        <td>{f.name.replaceAll("_", " ")}</td>
                        <td>
                          <div className={p.factorBar} role="img" aria-label={`${(f.weight * f.value).toFixed(1)} of ${f.weight}`}>
                            <span style={{ width: `${f.value * 100}%` }} />
                          </div>
                          <span className="num muted" style={{ fontSize: "var(--text-xs)" }}>
                            {(f.weight * f.value).toFixed(1)} of {f.weight}
                          </span>
                        </td>
                        <td>
                          <Tag>{GRADE_WORD[f.grade] ?? f.grade}</Tag>
                        </td>
                        <td>
                          {f.basis}
                          {f.evidence.length ? <EvidenceList runId={ctx.id} ids={f.evidence} label="" /> : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {prio.overrides.length ? <p style={{ padding: "var(--s-3) var(--s-5)" }}>Overrides: {prio.overrides.join(", ")}</p> : null}
            </Sheet>
          ) : null}

          <Sheet title="Evidence" id="evidence">
            {evidence.length ? <EvidenceList runId={ctx.id} ids={evidence} /> : <p className="muted">No evidence record.</p>}
          </Sheet>

          {opinion ? (
            <Sheet title="AI opinion" id="ai" actions={<Tag>{opinion.label}</Tag>}>
              <Views runId={ctx.id} first={opinion.triage} challenge={opinion.challenge} rebuttal={opinion.rebuttal} />
            </Sheet>
          ) : steps.s5 ? (
            <Sheet title="AI opinion" id="ai" level={3}>
              <p className="muted">No agent looked at this finding in this run.</p>
            </Sheet>
          ) : null}
          {inspections.map((i) => (
            <Sheet key={i.purl} title={`Package inspection: ${purlLabel(i.purl)}`} id={`insp-${i.purl}`} actions={<Tag>{i.label}</Tag>}>
              <Views runId={ctx.id} first={i.inspection} challenge={i.challenge} rebuttal={i.rebuttal} />
            </Sheet>
          ))}
        </div>

        <div className={p.stack}>
          <Sheet title="Details" id="details" level={3}>
            <dl className={p.kv}>
              {vuln ? (
                <>
                  <dt>Advisory</dt>
                  <dd className="data">{vuln.advisory}</dd>
                  <dt>Aliases</dt>
                  <dd className="data">
                    {vuln.aliases.length ? vuln.aliases.map((a) => <div key={a}>{a}</div>) : "none"}
                  </dd>
                  <dt>Fixed in</dt>
                  <dd className="data">{vuln.fixed_in.join(", ") || "no fix published"}</dd>
                  <dt>Found by</dt>
                  <dd>{vuln.found_by.join(", ")}</dd>
                  <dt>Version from</dt>
                  <dd>{vuln.version_source}</dd>
                  <dt>Locations</dt>
                  <dd className="data">
                    {vuln.locations.length ? vuln.locations.map((l) => <div key={l}>{l}</div>) : "none"}
                  </dd>
                </>
              ) : null}
              {secret ? (
                <>
                  <dt>Rule</dt>
                  <dd className="data">{secret.rule}</dd>
                  <dt>Shown as</dt>
                  <dd className="data">{secret.prefix ? `${secret.prefix}…` : "value never stored"}</dd>
                  <dt>Commit</dt>
                  <dd>
                    <Hash value={secret.commit} />
                  </dd>
                  <dt>In current files</dt>
                  <dd>{secret.at_head ? "yes" : "history only"}</dd>
                </>
              ) : null}
              {signal ? (
                <>
                  <dt>Where</dt>
                  <dd className="data">
                    {signal.file}:{signal.line}
                  </dd>
                  <dt>Kind</dt>
                  <dd>
                    {signal.target}, {signal.pattern === "attack_pattern" ? "attack pattern" : "hygiene"}
                  </dd>
                  <dt>Rule</dt>
                  <dd className="data">{signal.rule}</dd>
                </>
              ) : null}
              {prio?.kev ? (
                <>
                  <dt>Exploited</dt>
                  <dd>Listed in CISA KEV</dd>
                </>
              ) : null}
            </dl>
          </Sheet>

          <Sheet title="Fix" id="fix" level={3}>
            {fixes.length ? (
              <ul className={p.tree}>
                {fixes.map((pl) => {
                  const d = decisions.get(pl.id);
                  return (
                    <li key={pl.id} style={{ display: "grid", gap: 2, padding: "var(--s-2) 0" }}>
                      <span>
                        <Link to="../plans" className="data">
                          {pl.id}
                        </Link>{" "}
                        {pl.kind === "actionable" ? (
                          <span className="data">
                            {pl.package} to {pl.to_version}
                          </span>
                        ) : (
                          <span>manual: {pl.reason}</span>
                        )}
                      </span>
                      <span>
                        {pl.major ? <Tag>major</Tag> : null}
                        <StatusMark status={d ? (d.decision === "approve" || d.decision === "acknowledge" ? "cleared" : d.decision === "reject" ? "failed" : "pending") : "open"} word={d ? `${d.decision} by ${d.by}` : "Undecided at A1"} />
                      </span>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="muted">{steps.plans ? "No plan targets this finding." : "Plans are made after s4."}</p>
            )}
          </Sheet>
        </div>
      </div>
    </div>
  );
}
