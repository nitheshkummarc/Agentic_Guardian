// s3 risks: vulnerabilities, secrets (vendor prefix only), signals, the scanner runs and the database snapshot.

import { useMemo, useState } from "react";
import { useApi } from "../api/client";
import { Link } from "react-router";
import { useRunCtx, useStep } from "../api/run";
import type { S3Result, S4Result, Severity } from "../api/types";
import { StepFrame } from "../components/StepFrame";
import { Empty, inputClass, SeverityBadge, Sheet, StatusMark, Tag, table } from "../components/ui";
import { purlLabel } from "../lib/format";
import { BandBar } from "./Prioritise";
import p from "./pages.module.css";

type Tab = "vulns" | "secrets" | "signals";
const SEV_ORDER: (Severity | null)[] = ["critical", "high", "medium", "low", null];


export function Risks() {
  const ctx = useRunCtx();
  const file = useStep<S3Result>(ctx, "s3");
  const s4 = useApi<S4Result>(ctx.live.steps.s4 ? `/runs/${ctx.id}/steps/s4` : null);
  const bands = useMemo(() => new Map((s4.data?.priorities ?? []).map((x) => [x.finding, x.band])), [s4.data]);
  const [tab, setTab] = useState<Tab>("vulns");
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<Severity | "all">("all");

  const vulns = useMemo(() => {
    const all = [...(file.data?.vulns ?? [])].sort(
      (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || a.purl.localeCompare(b.purl),
    );
    const needle = q.trim().toLowerCase();
    return all.filter(
      (v) =>
        (sev === "all" || v.severity === sev) &&
        (!needle || v.purl.toLowerCase().includes(needle) || v.advisory.toLowerCase().includes(needle) || v.aliases.some((a) => a.toLowerCase().includes(needle))),
    );
  }, [file.data, q, sev]);

  return (
    <StepFrame ctx={ctx} step="s3" file={file} intro="What the scanners found: known vulnerabilities, leaked secrets and risky build or package patterns.">
      {(s3) => {
        const tabs: [Tab, string, number][] = [
          ["vulns", "Vulnerabilities", s3.vulns.length],
          ["secrets", "Secrets", s3.secrets.length],
          ["signals", "Signals", s3.signals.length],
        ];
        return (
          <>
            <div className={p.split}>
              <Sheet>
                <dl className={p.figures}>
                  {tabs.map(([k, label, n]) => (
                    <div key={k}>
                      <dt>{label.toLowerCase()}</dt>
                      <dd>{n}</dd>
                    </div>
                  ))}
                  <div>
                    <dt>advisories</dt>
                    <dd>{new Set(s3.vulns.map((v) => v.advisory)).size}</dd>
                  </div>
                </dl>
                {s3.vulns.length ? (
                  <div className={p.sevSplit}>
                    <h3>Vulnerabilities by advisory severity</h3>
                    <BandBar
                      parts={SEV_ORDER.map((sv) => [sv, s3.vulns.filter((v) => v.severity === sv).length] as [Severity | null, number]).filter(([sv, n]) => sv !== null || n > 0)}
                      total={s3.vulns.length}
                    />
                  </div>
                ) : null}
              </Sheet>
              <Sheet title="Scanners" id="scans" level={3}>
                <ul className={p.tree}>
                  {s3.scans.map((s) => (
                    <li key={`${s.tool}-${s.evidence ?? ""}`} className={p.leaf} style={{ paddingLeft: 0 }}>
                      <StatusMark status={s.status} word={`${s.tool} ${s.version}`} />
                      {s.note ? <span className="muted">{s.note}</span> : null}
                    </li>
                  ))}
                </ul>
                {s3.db ? <p className="muted" style={{ fontSize: "var(--text-xs)", marginTop: "var(--s-2)" }}>Database snapshot {s3.db.snapshot}</p> : null}
              </Sheet>
            </div>

            <div className={p.segmented} role="group" aria-label="Kind of risk">
              {tabs.map(([k, label, n]) => (
                <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>
                  {label} ({n})
                </button>
              ))}
            </div>

            {tab === "vulns" ? (
              <Sheet title="Vulnerabilities" id="vulns" flush>
                <div className={p.filters}>
                  <div className={p.search}>
                    <label className="visually-hidden" htmlFor="v-q">
                      Package or advisory
                    </label>
                    <input id="v-q" className={inputClass} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Package, GHSA or CVE" />
                  </div>
                  <div className={p.segmented} role="group" aria-label="Severity">
                    {(["all", "critical", "high", "medium", "low"] as const).map((s) => (
                      <button key={s} type="button" aria-pressed={sev === s} onClick={() => setSev(s)}>
                        {s === "all" ? "All" : s[0]?.toUpperCase() + s.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>
                {vulns.length === 0 ? (
                  <Empty title={s3.vulns.length ? "No vulnerability matches" : "No vulnerabilities found"} />
                ) : (
                  <div className={table.wrap}>
                    <table className={table.table}>
                      <thead>
                        <tr>
                          <th scope="col">Severity</th>
                          <th scope="col">Package</th>
                          <th scope="col">Advisory</th>
                          <th scope="col">Fixed in</th>
                          <th scope="col">Found by</th>
                        </tr>
                      </thead>
                      <tbody>
                        {vulns.slice(0, 300).map((v) => (
                          <tr key={v.id}>
                            <td>
                              <SeverityBadge level={v.severity} />
                            </td>
                            <td className="data">
                              <Link to={`../findings/${v.id}`}>{purlLabel(v.purl)}</Link>
                            </td>
                            <td className="data">
                              {v.advisory}
                              {v.summary ? <div className="muted" style={{ fontFamily: "var(--font-ui)" }}>{v.summary}</div> : null}
                            </td>
                            <td className="data">{v.fixed_in.join(", ") || <span className="muted">no fix</span>}</td>
                            <td>{v.found_by.join(", ")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {vulns.length > 300 ? <p className="muted" style={{ padding: "var(--s-3) var(--s-5)" }}>Showing 300 of {vulns.length}. Narrow the search to see the rest.</p> : null}
                  </div>
                )}
              </Sheet>
            ) : null}

            {tab === "secrets" ? (
              <Sheet title="Secrets" id="secrets" flush>
                {s3.secrets.length === 0 ? (
                  <Empty title="No secrets found">
                    <p>Gitleaks scanned the files at the snapshot and the git history it could read.</p>
                  </Empty>
                ) : (
                  <div className={table.wrap}>
                    <table className={table.table}>
                      <thead>
                        <tr>
                          <th scope="col">Rule</th>
                          <th scope="col">Where</th>
                          <th scope="col">Shown as</th>
                          <th scope="col">State</th>
                        </tr>
                      </thead>
                      <tbody>
                        {s3.secrets.map((s) => (
                          <tr key={s.id}>
                            <td>
                              <Link to={`../findings/${s.id}`}>{s.description || s.rule}</Link>
                            </td>
                            <td className="data">
                              {s.file}
                              {s.line ? `:${s.line}` : ""}
                            </td>
                            <td className="data">{s.prefix ? `${s.prefix}…` : <span className="muted">value never stored</span>}</td>
                            <td>
                              {s.at_head ? <Tag>in current files</Tag> : <Tag>history only</Tag>}
                              {s.test_or_docs ? <Tag>test or docs</Tag> : null}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Sheet>
            ) : null}

            {tab === "signals" ? (
              <Sheet title="Signals" id="signals" flush>
                {s3.signals.length === 0 ? (
                  <Empty title="No signals" />
                ) : (
                  <div className={table.wrap}>
                    <table className={table.table}>
                      <thead>
                        <tr>
                          <th scope="col">Band</th>
                          <th scope="col">Signal</th>
                          <th scope="col">Where</th>
                          <th scope="col">Kind</th>
                        </tr>
                      </thead>
                      <tbody>
                        {s3.signals.map((g) => (
                          <tr key={g.id}>
                            <td>
                              {bands.has(g.id) ? <SeverityBadge level={bands.get(g.id)} /> : <span className="muted">after s4</span>}
                            </td>
                            <td>
                              <Link to={`../findings/${g.id}`}>{g.title}</Link>
                              <div className="muted">{g.detail}</div>
                            </td>
                            <td className="data">
                              {g.file}:{g.line}
                            </td>
                            <td>
                              <Tag>{g.target}</Tag>
                              {g.pattern === "attack_pattern" ? <Tag>attack pattern</Tag> : <Tag>hygiene</Tag>}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Sheet>
            ) : null}
          </>
        );
      }}
    </StepFrame>
  );
}
