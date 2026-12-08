// Settings: providers and whether each key is present (never its value), agent models, limits, tokens used today.

import { useApi } from "../api/client";
import type { Settings } from "../api/types";
import { ErrorState, Loading, Sheet, StatusMark, table } from "../components/ui";
import p from "./pages.module.css";

export function SettingsPage() {
  const s = useApi<Settings>("/settings");
  return (
    <div className={p.page}>
      <div className={p.head}>
        <div>
          <h1>Settings</h1>
          <p>
            Read from <code>config/guardian.toml</code> and <code>.env</code>. Change them there; key values are never
            shown here.
          </p>
        </div>
      </div>
      {s.error ? (
        <ErrorState error={s.error} retry={s.reload} />
      ) : !s.data ? (
        <Loading lines={6} />
      ) : (
        <>
          <Sheet title="Model providers" id="providers" flush>
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th scope="col">Provider</th>
                    <th scope="col">Key</th>
                    <th scope="col">Used for</th>
                  </tr>
                </thead>
                <tbody>
                  {s.data.providers.map((pr) => (
                    <tr key={pr.provider}>
                      <td>{pr.provider}</td>
                      <td>
                        <StatusMark status={pr.present ? "ok" : "not_run"} word={pr.present ? `${pr.key_var} present` : `${pr.key_var} not set`} />
                      </td>
                      <td>{pr.roles.length ? pr.roles.join(", ") : <span className="muted">not used</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Sheet>
          <div className={p.split}>
            <Sheet title="Agent models" id="models" flush>
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th scope="col">Role</th>
                      <th scope="col">Model</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.data.roles.map((r) => (
                      <tr key={r.role}>
                        <td>{r.role}</td>
                        <td className="data">
                          {r.provider} / {r.model}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Sheet>
            <Sheet title="Environment" id="env">
              <dl className={p.kv}>
                <dt>Docker</dt>
                <dd>
                  <StatusMark status={s.data.docker ? "ok" : "not_run"} word={s.data.docker ? "found" : "not installed: s6 does not run"} />
                </dd>
                <dt>Draft PRs</dt>
                <dd>{s.data.pr_enabled ? "on" : "off ([pr] enabled = false)"}</dd>
                <dt>Git hosts</dt>
                <dd>{s.data.sources_allow.join(", ")}</dd>
                {Object.entries(s.data.limits).map(([k, v]) => (
                  <div key={k} style={{ display: "contents" }}>
                    <dt className="data">{k}</dt>
                    <dd className="num">{v}</dd>
                  </div>
                ))}
              </dl>
            </Sheet>
          </div>
          <Sheet title="Tokens used today" id="tokens" flush>
            {s.data.tokens_today.length === 0 ? (
              <p style={{ padding: "0 var(--s-5) var(--s-4)" }} className="muted">
                No agent calls in today's runs (UTC). Counts cover runs on this machine only, not eval runs or other apps.
              </p>
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th scope="col">Model</th>
                      <th scope="col" className={table.right}>
                        Calls
                      </th>
                      <th scope="col" className={table.right}>
                        Tokens in
                      </th>
                      <th scope="col" className={table.right}>
                        Tokens out
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.data.tokens_today.map((t) => (
                      <tr key={`${t.provider}/${t.model}`}>
                        <td className="data">
                          {t.provider} / {t.model}
                        </td>
                        <td className={`${table.right} num`}>{t.calls}</td>
                        <td className={`${table.right} num`}>{t.tokens_in.toLocaleString("en")}</td>
                        <td className={`${table.right} num`}>{t.tokens_out.toLocaleString("en")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Sheet>
        </>
      )}
    </div>
  );
}
