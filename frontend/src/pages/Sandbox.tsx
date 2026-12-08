// s6 sandbox and Gate B: the stored verdict with before and after, every check with its log, or why it did not run.

import { Link } from "react-router";
import { useRunCtx, useStep } from "../api/run";
import type { S6Result } from "../api/types";
import { StepFrame } from "../components/StepFrame";
import { Empty, Hash, Sheet, StatusMark, table } from "../components/ui";
import p from "./pages.module.css";

function Ids({ ids, none }: { ids: string[]; none: string }) {
  if (!ids.length) return <span className="muted">{none}</span>;
  return (
    <>
      {ids.map((id) => (
        <Link key={id} to={`../findings/${id}`} className="data" style={{ marginRight: "var(--s-2)" }}>
          {id}
        </Link>
      ))}
    </>
  );
}

function logPath(log: string | null): string | null {
  const m = log ? /^raw\/(.+)$/.exec(log) : null;
  return m?.[1] ?? null;
}

export function Sandbox() {
  const ctx = useRunCtx();
  const file = useStep<S6Result>(ctx, "s6");
  const info = ctx.gateInfo;
  const approvedSet = info.a2Approved ? info.setId : null;

  return (
    <StepFrame
      ctx={ctx}
      step="s6"
      file={file}
      title="s6 Sandbox and Gate B"
      intro="The approved change set is installed, built, tested and rescanned inside a locked-down container. The verdict below is read from the stored result."
    >
      {(s6) => (
        <>
          {s6.verdict ? (
            <Sheet>
              <div className={p.gateHead}>
                <div className={p.verdict}>
                  <StatusMark status={s6.verdict} />
                  <span className="data" style={{ fontSize: "var(--text-md)", fontWeight: 500 }}>
                    set {s6.set}
                  </span>
                </div>
                <Hash value={s6.set_hash} n={16} />
              </div>
              <dl className={p.figures} style={{ marginTop: "var(--s-4)" }}>
                <div>
                  <dt>fixed</dt>
                  <dd>{s6.fixed.length}</dd>
                </div>
                <div>
                  <dt>still present</dt>
                  <dd>{s6.remaining.length}</dd>
                </div>
                <div>
                  <dt>new after the change</dt>
                  <dd>{s6.new.length}</dd>
                </div>
                <div>
                  <dt>unconfirmed</dt>
                  <dd>{s6.unconfirmed.length}</dd>
                </div>
              </dl>
            </Sheet>
          ) : (
            <Sheet>
              <Empty title="No verdict yet">
                <p>{s6.notes[0] ?? "The sandbox has not run for this run."}</p>
                {approvedSet ? (
                  <>
                    <p>Set {approvedSet} is approved at Gate A2. With Docker running, validate it from the workspace with:</p>
                    <pre className="data" style={{ padding: "var(--s-3)", background: "var(--sheet-sunk)", borderRadius: "var(--r-control)", overflowX: "auto" }}>
                      guardian step s6 --run {ctx.id} --set {approvedSet}
                    </pre>
                  </>
                ) : (
                  <p>
                    It runs on a change set approved at <Link to="../change-set">Gate A2</Link>.
                  </p>
                )}
              </Empty>
            </Sheet>
          )}

          {s6.checks.length ? (
            <Sheet title="Checks" id="checks" flush>
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th scope="col">Check</th>
                      <th scope="col">Result</th>
                      <th scope="col">Detail</th>
                      <th scope="col">Log</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s6.checks.map((c) => {
                      const raw = logPath(c.log);
                      return (
                        <tr key={c.name}>
                          <td>{c.name}</td>
                          <td>
                            <StatusMark status={c.status} />
                          </td>
                          <td>{c.detail}</td>
                          <td>
                            {raw ? (
                              <a href={`/api/runs/${ctx.id}/raw/${raw}`} target="_blank" rel="noreferrer">
                                Open log
                              </a>
                            ) : (
                              <span className="muted">none</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Sheet>
          ) : null}

          {s6.verdict ? (
            <Sheet title="Before and after" id="compare">
              <dl className={p.kv}>
                <dt>Fixed</dt>
                <dd>
                  <Ids ids={s6.fixed} none="none" />
                </dd>
                <dt>Still present</dt>
                <dd>
                  <Ids ids={s6.remaining} none="none" />
                </dd>
                <dt>New</dt>
                <dd>
                  <Ids ids={s6.new} none="none" />
                </dd>
                <dt>Unconfirmed</dt>
                <dd>
                  <Ids ids={s6.unconfirmed} none="none" />
                </dd>
                {Object.keys(s6.retries).length ? (
                  <>
                    <dt>Per-plan retries</dt>
                    <dd>
                      {Object.entries(s6.retries)
                        .map(([k, v]) => `${k} ${v}`)
                        .join(", ")}
                    </dd>
                  </>
                ) : null}
              </dl>
            </Sheet>
          ) : null}

          {s6.verdict === "VERIFIED" ? (
            <Sheet title="Gate B" id="gate-b">
              <p>
                Every check passed. Gate B decides whether this verified set may become a draft pull request. Pull requests are off by default
                {ctx.settings?.pr_enabled ? "" : " and are off in this configuration"}.
              </p>
            </Sheet>
          ) : (
            <Sheet title="Gate B" id="gate-b" level={3}>
              <p className="muted">Gate B opens only for a VERIFIED verdict.</p>
            </Sheet>
          )}
        </>
      )}
    </StepFrame>
  );
}
