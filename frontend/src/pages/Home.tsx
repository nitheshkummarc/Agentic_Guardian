// Home: every run, newest first, with its state and headline counts; one action, start a run.

import { Link, useNavigate } from "react-router";
import { useApi } from "../api/client";
import type { RunSummary } from "../api/types";
import { ButtonLink, Empty, ErrorState, Loading, Sheet, StatusMark, table } from "../components/ui";
import { count, when } from "../lib/format";
import p from "./pages.module.css";

function headline(r: RunSummary): string {
  const c3 = r.steps.s3?.counts;
  const c4 = r.steps.s4?.counts;
  const parts = [];
  if (c3?.vulns !== undefined) parts.push(count(c3.vulns, "vulnerability", "vulnerabilities"));
  if (c4?.band_high !== undefined) parts.push(`${c4.band_critical ?? 0} critical, ${c4.band_high} high`);
  if (c3?.secrets) parts.push(count(c3.secrets, "secret"));
  return parts.join(" · ");
}

export function Home() {
  const runs = useApi<RunSummary[]>("/runs");
  const go = useNavigate();
  return (
    <div className={p.page}>
      <div className={p.head}>
        <div>
          <h1>Runs</h1>
          <p>Each run analyses one repository at one commit: inventory, risks, scores, AI opinions and fix plans.</p>
        </div>
        <ButtonLink variant="primary" to="/new" icon="arrow">
          New run
        </ButtonLink>
      </div>
      <Sheet flush>
        {runs.error ? (
          <ErrorState error={runs.error} retry={runs.reload} />
        ) : !runs.data ? (
          <Loading lines={5} label="Loading runs" />
        ) : runs.data.length === 0 ? (
          <Empty title="No runs yet">
            <p>
              Start one with a GitHub URL, a local folder or a .zip. You will see what is fetched and sent before
              anything starts.
            </p>
          </Empty>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <caption className="visually-hidden">All runs, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Target</th>
                  <th scope="col">Started</th>
                  <th scope="col">State</th>
                  <th scope="col">Findings</th>
                </tr>
              </thead>
              <tbody>
                {runs.data.map((r) => (
                  <tr key={r.id} className={`${table.rowLink} ${p.runRow}`} onClick={() => go(`/runs/${r.id}`)}>
                    <td className={p.targetCell}>
                      <Link to={`/runs/${r.id}`} onClick={(e) => e.stopPropagation()}>
                        {r.target ?? "Unknown target"}
                      </Link>
                      <div className="muted data" style={{ fontSize: "var(--text-xs)" }}>
                        {r.id}
                      </div>
                    </td>
                    <td className="num">{when(r.created)}</td>
                    <td>
                      <StatusMark status={r.state} />
                    </td>
                    <td>{headline(r) || <span className="muted">no results yet</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Sheet>
    </div>
  );
}
