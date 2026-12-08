// s8 report: the self-contained report.html and report.json, opened or downloaded.

import { useRunCtx, useStep } from "../api/run";
import type { S8Result } from "../api/types";
import { Icon } from "../components/Icon";
import { StepFrame } from "../components/StepFrame";
import { Empty, Sheet } from "../components/ui";
import p from "./pages.module.css";

export function Report() {
  const ctx = useRunCtx();
  const file = useStep<S8Result>(ctx, "s8");
  return (
    <StepFrame ctx={ctx} step="s8" file={file} intro="One self-contained page with every finding, its evidence, score and AI opinion. It makes no network request, so it can be shared as a file.">
      {(s8) =>
        s8.files.includes("report.html") ? (
          <Sheet
            title="Report"
            id="report"
            flush
            actions={
              <span style={{ display: "flex", gap: "var(--s-3)", flexWrap: "wrap" }}>
                <a href={`/api/runs/${ctx.id}/report.html`} target="_blank" rel="noreferrer" className={p.linkBtn}>
                  Open in a new tab <Icon name="external" size={16} />
                </a>
                <a href={`/api/runs/${ctx.id}/report.json`} download={`${ctx.id}-report.json`} className={p.linkBtn}>
                  report.json <Icon name="download" size={16} />
                </a>
              </span>
            }
          >
            <iframe className={p.report} title="Report" src={`/api/runs/${ctx.id}/report.html`} sandbox="" />
          </Sheet>
        ) : (
          <Sheet>
            <Empty title="No report file">
              <p>{s8.notes[0] ?? "s8 did not write a report."}</p>
            </Empty>
          </Sheet>
        )
      }
    </StepFrame>
  );
}
