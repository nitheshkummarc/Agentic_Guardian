// Change set and Gate A2: combine the A1-approved plans, read the full diff with the lockfile, approve by set_hash.

import { useState } from "react";
import { ApiError, postJSON, useApi } from "../api/client";
import { useRunCtx } from "../api/run";
import type { PlanSet } from "../api/types";
import { Button, ButtonLink, Empty, ErrorState, Hash, Loading, Notes, Sheet, StatusMark } from "../components/ui";
import { when } from "../lib/format";
import { useReviewer } from "../lib/reviewer";
import { ReviewerField } from "./Plans";
import p from "./pages.module.css";

const SET_STATUS: Record<PlanSet["status"], [string, string]> = {
  prepared: ["ok", "Prepared"],
  lockfile_not_prepared: ["warn", "Lockfile not prepared"],
  relock_failed: ["failed", "Relock failed"],
  edit_failed: ["failed", "Edit failed"],
};

/** A unified diff, one line per span, coloured by its first character with the sign kept as text. */
export function Diff({ text }: { text: string }) {
  const lines = text.split("\n");
  return (
    <pre className={p.diff} aria-label="Combined diff">
      {lines.map((l, i) => {
        const cls = l.startsWith("@@") ? p.hunk : l.startsWith("+") && !l.startsWith("+++") ? p.add : l.startsWith("-") && !l.startsWith("---") ? p.del : undefined;
        return (
          <span key={i} className={cls}>
            {l || " "}
          </span>
        );
      })}
    </pre>
  );
}

function SetView({ runId, id, approvedNow, onDecided }: { runId: string; id: string; approvedNow: Map<string, string>; onDecided: () => void }) {
  const got = useApi<PlanSet>(`/runs/${runId}/sets/${id}`);
  const ctx = useRunCtx();
  const [name, setName] = useReviewer();
  const [busy, setBusy] = useState<"approve" | "reject" | null>(null);
  const [err, setErr] = useState<string>();
  if (got.error) return <ErrorState error={got.error} retry={got.reload} />;
  const s = got.data;
  if (!s) return <Loading lines={6} />;
  const decision = ctx.gates?.decisions.find((d) => d.gate === "A2" && d.target === s.id);
  const stale = s.plans.filter((pl) => approvedNow.get(pl.id) !== pl.plan_hash).map((pl) => pl.id);
  const [tone, word] = SET_STATUS[s.status];
  const why =
    s.status !== "prepared"
      ? `This set cannot be approved: ${word.toLowerCase()}. The lockfile is regenerated in the sandbox image, so Docker must be running when the set is built.`
      : stale.length
        ? `Plans ${stale.join(", ")} are no longer approved at A1 with the same hash. Build a new set.`
        : !name.trim()
          ? "Enter your name to decide."
          : null;

  async function decide(d: "approve" | "reject") {
    if (!s) return;
    setBusy(d);
    setErr(undefined);
    try {
      await postJSON(`/runs/${runId}/sets/${s.id}/decision`, { name: name.trim(), set_hash: s.set_hash, decision: d });
      onDecided();
    } catch (e) {
      setErr(e instanceof ApiError ? e.detail : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <Sheet
        title={`Change set ${s.id}`}
        id="set"
        actions={<StatusMark status={decision?.decision === "approve" ? "cleared" : tone} word={decision ? (decision.decision === "approve" ? "Approved at A2" : "Rejected at A2") : word} />}
      >
        <dl className={p.kv}>
          <dt>Plans</dt>
          <dd className="data">{s.plans.map((pl) => pl.id).join(", ")}</dd>
          <dt>Built</dt>
          <dd>{when(s.created)}</dd>
          <dt>Set hash</dt>
          <dd>
            <Hash value={s.set_hash} n={16} />
          </dd>
          <dt>Patch SHA-256</dt>
          <dd>
            <Hash value={s.patch_sha256} n={16} />
          </dd>
          {s.relock.map((r, i) => (
            <div key={i} style={{ display: "contents" }}>
              <dt>Relock {r.files.join(", ")}</dt>
              <dd>
                {r.status.replaceAll("_", " ")}
                {r.flags.length ? <span className="data muted"> {r.flags.join(" ")}</span> : null}
                {r.note ? <div className="muted">{r.note}</div> : null}
              </dd>
            </div>
          ))}
          {decision ? (
            <>
              <dt>Decided</dt>
              <dd>
                {decision.decision === "approve" ? "Approved" : "Rejected"} by {decision.by}, {when(decision.at)}
              </dd>
            </>
          ) : null}
        </dl>
        <Notes notes={s.notes} />
      </Sheet>
      <Sheet title="Combined diff" id="diff" flush actions={<span className="muted" style={{ fontSize: "var(--text-sm)" }}>{(s.diff ?? "").split("\n").length} lines</span>}>
        {s.diff ? <Diff text={s.diff} /> : <Empty title="Empty diff" />}
        {!decision || decision.decision !== "approve" ? (
          <div className={p.approve}>
            <ReviewerField name={name} setName={setName} />
            <Button variant="primary" icon="gate" busy={busy === "approve"} disabled={!!why || busy !== null} onClick={() => void decide("approve")}>
              Approve at Gate A2
            </Button>
            <Button variant="danger" busy={busy === "reject"} disabled={!name.trim() || busy !== null} onClick={() => void decide("reject")}>
              Reject
            </Button>
          </div>
        ) : null}
        {why || err ? (
          <p className={`${p.inlineMsg} ${err ? p.msgErr : p.msgWait}`} role={err ? "alert" : undefined} style={{ margin: "var(--s-3) var(--s-5)" }}>
            {err ?? why}
          </p>
        ) : null}
      </Sheet>
      {decision?.decision === "approve" ? (
        <div className={p.next}>
          <div>
            <h2>Approved. Next: the sandbox</h2>
            <p>s6 installs, builds, tests and rescans this set in Docker, then stores a verdict.</p>
          </div>
          <ButtonLink to="../sandbox" variant="primary" icon="arrow">
            Open the sandbox
          </ButtonLink>
        </div>
      ) : null}
    </>
  );
}

export function ChangeSet() {
  const ctx = useRunCtx();
  const g = ctx.gates;
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const [pick, setPick] = useState<string | null>(null);

  if (!g) {
    return (
      <Sheet>
        <Empty title="No plans yet">
          <p>The change set is built from plans approved at Gate A1, after the run finishes.</p>
        </Empty>
      </Sheet>
    );
  }
  const approvedNow = new Map(
    g.decisions
      .filter((d) => d.gate === "A1" && d.decision === "approve")
      .map((d) => [d.target, d.hash] as const),
  );
  const last = g.sets.at(-1);
  const sameAsLast =
    !!last && last.plans.length === approvedNow.size && last.plans.every((pl) => approvedNow.get(pl.id) === pl.plan_hash);
  const shown = pick ?? last?.id ?? null;

  async function build() {
    setBusy(true);
    setErr(undefined);
    try {
      const s = await postJSON<PlanSet>(`/runs/${ctx.id}/sets`);
      setPick(s.id);
      ctx.reloadGates();
    } catch (e) {
      setErr(e instanceof ApiError ? e.detail : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={p.stack}>
      <div className={p.head}>
        <div>
          <h2>Change set and Gate A2</h2>
          <p>The approved plans are applied together to a copy of the repository. Read the whole diff, lockfile included, then approve it by its set hash.</p>
        </div>
      </div>
      {approvedNow.size === 0 ? (
        <Sheet>
          <Empty title="No plan approved at Gate A1">
            <p>Approve at least one plan first.</p>
            <ButtonLink to="../plans" variant="primary" icon="arrow">
              Review plans
            </ButtonLink>
          </Empty>
        </Sheet>
      ) : (
        <Sheet>
          <div className={p.gateHead}>
            <p>
              {approvedNow.size} plans approved at A1. {last ? (sameAsLast ? `Set ${last.id} holds exactly these plans.` : `Set ${last.id} was built from a different selection.`) : "No set built yet."}
            </p>
            <Button variant={sameAsLast ? "secondary" : "primary"} busy={busy} onClick={() => void build()}>
              {last ? "Build a new set" : "Build the change set"}
            </Button>
          </div>
          {err ? (
            <p className={`${p.inlineMsg} ${p.msgErr}`} role="alert" style={{ marginTop: "var(--s-3)" }}>
              {err}
            </p>
          ) : null}
        </Sheet>
      )}
      {g.sets.length > 1 ? (
        <div className={p.segmented} role="group" aria-label="Change sets">
          {g.sets.map((s) => (
            <button key={s.id} type="button" aria-pressed={shown === s.id} onClick={() => setPick(s.id)}>
              {s.id}
            </button>
          ))}
        </div>
      ) : null}
      {shown ? <SetView key={shown} runId={ctx.id} id={shown} approvedNow={approvedNow} onDecided={ctx.reloadGates} /> : null}
    </div>
  );
}
