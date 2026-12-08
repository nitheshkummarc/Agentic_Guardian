// s2 inventory: components, direct and dev, the dependency tree from direct dependencies, and coverage gaps.

import { useMemo, useState } from "react";
import { useApi } from "../api/client";
import { useRunCtx, useStep } from "../api/run";
import type { Component, S2Result, S3Result, Severity } from "../api/types";
import { StepFrame } from "../components/StepFrame";
import { Empty, inputClass, SeverityBadge, Sheet, Tag, table } from "../components/ui";
import { purlLabel } from "../lib/format";
import p from "./pages.module.css";

const RANK: Severity[] = ["critical", "high", "medium", "low"];

function worst(sevs: (Severity | null)[]): Severity | null {
  for (const r of RANK) if (sevs.includes(r)) return r;
  return null;
}

function Node({
  purl,
  kids,
  byPurl,
  sev,
  seen,
}: {
  purl: string;
  kids: Map<string, string[]>;
  byPurl: Map<string, Component>;
  sev: Map<string, Severity | null>;
  seen: Set<string>;
}) {
  const [open, setOpen] = useState(false);
  const children = kids.get(purl) ?? [];
  const c = byPurl.get(purl);
  const label = (
    <>
      <span className="data">{purlLabel(purl)}</span>
      {c?.dev ? <Tag>dev</Tag> : null}
      {sev.has(purl) ? <SeverityBadge level={sev.get(purl)} /> : null}
    </>
  );
  // A package seen higher up on this branch is shown once, not expanded again (cycles and repeats).
  if (!children.length || seen.has(purl)) {
    return (
      <li>
        <div className={p.leaf}>
          {label}
          {children.length ? <span className="muted">repeat</span> : null}
        </div>
      </li>
    );
  }
  return (
    <li>
      <details onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary>
          {label}
          <span className="muted">{children.length}</span>
        </summary>
        {/* Children render only when opened: shared subtrees would otherwise multiply. */}
        {open ? <Kids purls={children} kids={kids} byPurl={byPurl} sev={sev} seen={new Set([...seen, purl])} /> : null}
      </details>
    </li>
  );
}

function Kids(props: { purls: string[]; kids: Map<string, string[]>; byPurl: Map<string, Component>; sev: Map<string, Severity | null>; seen: Set<string> }) {
  return (
    <ul>
      {props.purls.map((k) => (
        <Node key={k} purl={k} kids={props.kids} byPurl={props.byPurl} sev={props.sev} seen={props.seen} />
      ))}
    </ul>
  );
}

export function Inventory() {
  const ctx = useRunCtx();
  const file = useStep<S2Result>(ctx, "s2");
  const s3 = useApi<S3Result>(ctx.live.steps.s3 ? `/runs/${ctx.id}/steps/s3` : null);
  const [q, setQ] = useState("");

  const model = useMemo(() => {
    const s2 = file.data;
    if (!s2) return null;
    const byPurl = new Map(s2.components.map((c) => [c.purl, c]));
    const kids = new Map<string, string[]>();
    for (const e of s2.edges) kids.set(e.src, [...(kids.get(e.src) ?? []), e.dst]);
    for (const v of kids.values()) v.sort();
    const direct = s2.components.filter((c) => c.direct).map((c) => c.purl).sort();
    const sevs = new Map<string, (Severity | null)[]>();
    for (const v of s3.data?.vulns ?? []) sevs.set(v.purl, [...(sevs.get(v.purl) ?? []), v.severity]);
    const sev = new Map([...sevs].map(([k, v]) => [k, worst(v)]));
    return { byPurl, kids, direct, sev };
  }, [file.data, s3.data]);

  return (
    <StepFrame ctx={ctx} step="s2" file={file} intro="Every component found, how it got there, and what the tools could not read.">
      {(s2) => {
        const direct = s2.components.filter((c) => c.direct).length;
        const dev = s2.components.filter((c) => c.dev).length;
        const vulnerable = model?.sev.size ?? 0;
        const needle = q.trim().toLowerCase();
        const rows = needle ? s2.components.filter((c) => c.purl.toLowerCase().includes(needle)).slice(0, 200) : [];
        return (
          <>
            <Sheet>
              <dl className={p.figures}>
                <div>
                  <dt>components</dt>
                  <dd>{s2.components.length.toLocaleString("en")}</dd>
                </div>
                <div>
                  <dt>direct</dt>
                  <dd>{direct}</dd>
                </div>
                <div>
                  <dt>dev only</dt>
                  <dd>{dev}</dd>
                </div>
                <div>
                  <dt>dependency edges</dt>
                  <dd>{s2.edges.length.toLocaleString("en")}</dd>
                </div>
                <div>
                  <dt>with vulnerabilities</dt>
                  <dd>{s3.data ? vulnerable : "…"}</dd>
                </div>
                <div>
                  <dt>coverage gaps</dt>
                  <dd>{s2.gaps.length}</dd>
                </div>
              </dl>
            </Sheet>
            <div className={p.split}>
              <Sheet title="Dependency tree" id="tree">
                {model && model.direct.length ? (
                  <>
                    <p className="muted" style={{ marginBottom: "var(--s-3)", fontSize: "var(--text-sm)" }}>
                      From each direct dependency down. Severity marks the worst vulnerability on that package.
                    </p>
                    <ul className={p.tree}>
                      {model.direct.map((d) => (
                        <Node key={d} purl={d} kids={model.kids} byPurl={model.byPurl} sev={model.sev} seen={new Set()} />
                      ))}
                    </ul>
                  </>
                ) : (
                  <Empty title="No direct dependencies known">
                    <p>No plugin marked direct dependencies for this repository, so there is no tree to draw.</p>
                  </Empty>
                )}
              </Sheet>
              <Sheet title="Find a component" id="find">
                <label className="visually-hidden" htmlFor="comp-q">
                  Package name or purl
                </label>
                <input id="comp-q" className={inputClass} value={q} onChange={(e) => setQ(e.target.value)} placeholder="lodash, pkg:npm/…" />
                <ul className={p.tree} style={{ marginTop: "var(--s-3)" }}>
                  {rows.map((c) => (
                    <li key={c.purl} className={p.leaf}>
                      <span className="data">{purlLabel(c.purl)}</span>
                      {c.direct ? <Tag>direct</Tag> : null}
                      {c.dev ? <Tag>dev</Tag> : null}
                      {model?.sev.has(c.purl) ? <SeverityBadge level={model.sev.get(c.purl)} /> : null}
                    </li>
                  ))}
                </ul>
                {needle && rows.length === 0 ? <p className="muted">No component matches.</p> : null}
              </Sheet>
            </div>
            <Sheet title="Coverage gaps" id="gaps" flush>
              {s2.gaps.length === 0 ? (
                <Empty title="No gaps recorded">
                  <p>Every manifest entry has a component.</p>
                </Empty>
              ) : (
                <div className={table.wrap}>
                  <table className={table.table}>
                    <thead>
                      <tr>
                        <th scope="col">File</th>
                        <th scope="col">Entry</th>
                        <th scope="col">Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {s2.gaps.map((g, i) => (
                        <tr key={i}>
                          <td className="data">{g.path}</td>
                          <td className="data">{g.entry ?? ""}</td>
                          <td>{g.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Sheet>
          </>
        );
      }}
    </StepFrame>
  );
}
