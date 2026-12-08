// s4 prioritise: findings by band and score, the factors behind each score, and the KEV and EPSS data used.

import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useApi } from "../api/client";
import { useRunCtx, useStep } from "../api/run";
import type { Band, Priority, S3Result, S4Result } from "../api/types";
import { StepFrame } from "../components/StepFrame";
import { Empty, inputClass, SeverityBadge, Sheet, StatusMark, Tag, table } from "../components/ui";
import { BAND_ORDER, byRisk, purlLabel, severityWord } from "../lib/format";
import p from "./pages.module.css";

/** A short name for a finding from s3: the package for a vulnerability, the rule or title otherwise. */
export function findingNames(s3: S3Result | undefined): Map<string, string> {
  const m = new Map<string, string>();
  for (const v of s3?.vulns ?? []) m.set(v.id, `${purlLabel(v.purl)} · ${v.advisory}`);
  for (const s of s3?.secrets ?? []) m.set(s.id, `${s.description || s.rule} · ${s.file}`);
  for (const g of s3?.signals ?? []) m.set(g.id, `${g.title} · ${g.file}`);
  return m;
}

/** Stacked bar with a badge and count per level; null is drawn as unknown. */
export function BandBar({ parts, total }: { parts: [Band | null, number][]; total: number }) {
  return (
    <>
      <div className={p.bandBar} role="img" aria-label={parts.map(([b, n]) => `${severityWord(b)} ${n}`).join(", ")}>
        {parts.map(([b, n]) => (n ? <span key={b ?? "unknown"} style={{ flexGrow: n, background: `var(--sev-${b ?? "info"})` }} /> : null))}
      </div>
      <div className={p.legend}>
        {parts.map(([b, n]) => (
          <span key={b ?? "unknown"}>
            <SeverityBadge level={b} /> <span className="num">{n}</span>
          </span>
        ))}
        <span className="muted">of {total}</span>
      </div>
    </>
  );
}

function topFactors(x: Priority): string {
  return [...x.factors]
    .sort((a, b) => b.weight * b.value - a.weight * a.value)
    .slice(0, 2)
    .map((f) => f.name.replaceAll("_", " "))
    .join(", ");
}

export function Prioritise() {
  const ctx = useRunCtx();
  const file = useStep<S4Result>(ctx, "s4");
  const s3 = useApi<S3Result>(ctx.live.steps.s3 ? `/runs/${ctx.id}/steps/s3` : null);
  const names = useMemo(() => findingNames(s3.data), [s3.data]);
  const [band, setBand] = useState<Band | "all">("all");
  const [kind, setKind] = useState<Priority["kind"] | "all">("all");
  const [q, setQ] = useState("");

  return (
    <StepFrame ctx={ctx} step="s4" file={file} intro="Each finding scored from severity, exploitability, reachability, exposure and fix availability. Every factor names its grade and evidence.">
      {(s4) => {
        const counts = Object.fromEntries(BAND_ORDER.map((b) => [b, s4.priorities.filter((x) => x.band === b).length])) as Record<Band, number>;
        const needle = q.trim().toLowerCase();
        const rows = [...s4.priorities]
          .sort(byRisk)
          .filter((x) => (band === "all" || x.band === band) && (kind === "all" || x.kind === kind))
          .filter((x) => !needle || x.finding.toLowerCase().includes(needle) || (names.get(x.finding) ?? "").toLowerCase().includes(needle));
        return (
          <>
            <div className={p.split}>
              <Sheet title="Findings by band" id="bands">
                <BandBar parts={BAND_ORDER.map((b) => [b, counts[b]])} total={s4.priorities.length} />
              </Sheet>
              <Sheet title="Threat data" id="intel" level={3}>
                <ul className={p.tree}>
                  {s4.intel.map((i) => (
                    <li key={i.name} className={p.leaf} style={{ paddingLeft: 0 }}>
                      <StatusMark status={i.status} word={i.name === "kev" ? "CISA KEV" : "EPSS"} />
                      <span className="muted">{i.version ?? i.day ?? i.note ?? ""}</span>
                    </li>
                  ))}
                </ul>
                <p className="muted" style={{ fontSize: "var(--text-sm)", marginTop: "var(--s-2)" }}>
                  {s4.counts.kev ?? 0} on the KEV list, {s4.counts.epss_scored ?? 0} with an EPSS score.
                </p>
              </Sheet>
            </div>
            <Sheet title="Ranked findings" id="ranked" flush>
              <div className={p.filters}>
                <div className={p.search}>
                  <label className="visually-hidden" htmlFor="pr-q">
                    Finding or package
                  </label>
                  <input id="pr-q" className={inputClass} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Finding id or package" />
                </div>
                <div className={p.segmented} role="group" aria-label="Band">
                  {(["all", ...BAND_ORDER] as const).map((b) => (
                    <button key={b} type="button" aria-pressed={band === b} onClick={() => setBand(b)}>
                      {b === "all" ? "All" : severityWord(b)}
                    </button>
                  ))}
                </div>
                <div className={p.segmented} role="group" aria-label="Kind">
                  {(["all", "vuln", "secret", "signal"] as const).map((k) => (
                    <button key={k} type="button" aria-pressed={kind === k} onClick={() => setKind(k)}>
                      {k === "all" ? "All kinds" : k === "vuln" ? "Vulnerability" : k === "secret" ? "Secret" : "Signal"}
                    </button>
                  ))}
                </div>
              </div>
              {rows.length === 0 ? (
                <Empty title="No finding matches" />
              ) : (
                <div className={table.wrap}>
                  <table className={table.table}>
                    <thead>
                      <tr>
                        <th scope="col">Band</th>
                        <th scope="col" className={table.right}>
                          Score
                        </th>
                        <th scope="col">Finding</th>
                        <th scope="col">Weighs most</th>
                        <th scope="col" className={table.right}>
                          Confidence
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.slice(0, 300).map((x) => (
                        <tr key={x.finding}>
                          <td>
                            <SeverityBadge level={x.band} />
                          </td>
                          <td className={`${table.right} num`}>{x.score.toFixed(1)}</td>
                          <td>
                            <Link to={`../findings/${x.finding}`} className="data">
                              {x.finding}
                            </Link>{" "}
                            <span className="data">{names.get(x.finding) ?? ""}</span>
                            {x.kev ? <Tag>KEV</Tag> : null}
                            {!x.confirmed ? <Tag title="The scanner chose the version, not the inventory">unconfirmed</Tag> : null}
                          </td>
                          <td>{topFactors(x)}</td>
                          <td className={`${table.right} num`}>{x.confidence}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {rows.length > 300 ? <p className="muted" style={{ padding: "var(--s-3) var(--s-5)" }}>Showing 300 of {rows.length}. Filter to see the rest.</p> : null}
                </div>
              )}
            </Sheet>
          </>
        );
      }}
    </StepFrame>
  );
}
