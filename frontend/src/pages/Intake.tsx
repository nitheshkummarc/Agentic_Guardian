// s1 intake: source, consent, snapshot, manifests routed to plugins, conflicts and plugin errors.

import { useRunCtx, useStep } from "../api/run";
import type { S1Result } from "../api/types";
import { StepFrame } from "../components/StepFrame";
import { Empty, Hash, Sheet, Tag, table } from "../components/ui";
import { when } from "../lib/format";
import p from "./pages.module.css";

export function Intake() {
  const ctx = useRunCtx();
  const file = useStep<S1Result>(ctx, "s1");
  return (
    <StepFrame ctx={ctx} step="s1" file={file} intro="What was analysed, who agreed to it, and which files each ecosystem plugin reads.">
      {(s1) => (
        <>
          <div className={p.split}>
            <Sheet title="Source" id="source">
              <dl className={p.kv}>
                <dt>Kind</dt>
                <dd>{s1.source.kind}</dd>
                <dt>Location</dt>
                <dd className="data">{s1.source.location}</dd>
                <dt>Ref</dt>
                <dd className="data">{s1.source.ref ?? "default branch"}</dd>
                <dt>Commit</dt>
                <dd>
                  <Hash value={s1.snapshot?.commit} n={12} />
                </dd>
                <dt>History</dt>
                <dd>{s1.snapshot?.history ?? "no snapshot"}</dd>
                {s1.source.base_ref ? (
                  <>
                    <dt>Base ref</dt>
                    <dd className="data">{s1.source.base_ref}</dd>
                  </>
                ) : null}
              </dl>
            </Sheet>
            <Sheet title="Consent" id="consent">
              <dl className={p.kv}>
                <dt>Given by</dt>
                <dd>{s1.consent.by}</dd>
                <dt>At</dt>
                <dd>{when(s1.consent.at)}</dd>
                <dt>Recorded</dt>
                <dd>before anything was fetched, in audit.jsonl</dd>
              </dl>
            </Sheet>
          </div>
          <Sheet title={`Manifests routed (${s1.manifests.length} of ${s1.files_seen} files)`} id="manifests" flush>
            {s1.manifests.length === 0 ? (
              <Empty title="No manifest matched a plugin">
                <p>Syft still inventories the repository in s2; findings then come from its generic catalogers.</p>
              </Empty>
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead>
                    <tr>
                      <th scope="col">File</th>
                      <th scope="col">Kind</th>
                      <th scope="col">Plugin</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s1.manifests.map((m) => (
                      <tr key={m.path}>
                        <td className="data">{m.path}</td>
                        <td>{m.kind}</td>
                        <td>
                          <Tag>{m.plugin}</Tag>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Sheet>
          <Sheet title="Plugins" id="plugins">
            <p>
              Loaded: {s1.plugins.length ? s1.plugins.map((n) => <Tag key={n}>{n}</Tag>) : <span className="muted">none</span>}
            </p>
            {s1.conflicts.length ? (
              <p style={{ marginTop: "var(--s-3)" }}>
                {s1.conflicts.length} files claimed by more than one plugin:{" "}
                {s1.conflicts.map((c) => `${c.path} (${c.plugins.join(", ")})`).join("; ")}
              </p>
            ) : null}
            {s1.plugin_errors.length ? (
              <ul style={{ color: "var(--stop)" }}>
                {s1.plugin_errors.map((e) => (
                  <li key={`${e.plugin}-${e.hook}`}>
                    {e.plugin} {e.hook}: {e.error}
                  </li>
                ))}
              </ul>
            ) : null}
            {s1.snapshot?.skipped.length ? <p className="muted">Skipped: {s1.snapshot.skipped.join(", ")}</p> : null}
          </Sheet>
        </>
      )}
    </StepFrame>
  );
}
