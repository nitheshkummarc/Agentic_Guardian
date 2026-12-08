// Evidence ids as disclosure buttons: opening one loads its record and links its raw tool output.

import { useState } from "react";
import { getJSON } from "../api/client";
import type { EvidenceRecord } from "../api/types";
import s from "./Evidence.module.css";

function rawPath(ref: string | undefined): string | null {
  if (!ref) return null;
  const m = /^raw\/(.+)$/.exec(ref);
  return m ? m[1] ?? null : null;
}

function Item({ runId, eid }: { runId: string; eid: string }) {
  const [open, setOpen] = useState(false);
  const [rec, setRec] = useState<EvidenceRecord | null>();
  const [err, setErr] = useState<string>();

  function toggle() {
    const next = !open;
    setOpen(next);
    if (next && rec === undefined) {
      getJSON<EvidenceRecord>(`/runs/${runId}/evidence/${eid}`)
        .then(setRec)
        .catch((e: Error) => {
          setRec(null);
          setErr(e.message);
        });
    }
  }

  const raw = rawPath(rec?.ref);
  return (
    <li className={s.item}>
      <button type="button" className={s.id} aria-expanded={open} onClick={toggle}>
        {eid}
      </button>
      {open ? (
        <div className={s.body}>
          {rec === undefined ? (
            <span className="muted">Loading</span>
          ) : rec === null ? (
            <span style={{ color: "var(--stop)" }}>{err}</span>
          ) : (
            <>
              <div className={s.line}>
                <b>{rec.kind}</b>
                <span className="data">{rec.ref}</span>
                {raw ? (
                  <a href={`/api/runs/${runId}/raw/${raw}`} target="_blank" rel="noreferrer">
                    Raw output
                  </a>
                ) : null}
              </div>
              {Object.keys(rec.data).length ? <pre className={s.data}>{JSON.stringify(rec.data, null, 1)}</pre> : null}
            </>
          )}
        </div>
      ) : null}
    </li>
  );
}

export function EvidenceList({ runId, ids, label = "Evidence" }: { runId: string; ids: string[]; label?: string }) {
  if (!ids.length) return <span className="muted">No evidence recorded</span>;
  return (
    <ul className={s.list} aria-label={label}>
      {ids.map((id) => (
        <Item key={id} runId={runId} eid={id} />
      ))}
    </ul>
  );
}
