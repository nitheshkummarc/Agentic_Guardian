// New run: target, ref and consent, with what will be fetched and sent shown before the run starts.

import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { ApiError, getJSON, postJSON } from "../api/client";
import type { Preflight } from "../api/types";
import { Button, Field, inputClass, Loading, Sheet } from "../components/ui";
import p from "./pages.module.css";

export function NewRun() {
  const [target, setTarget] = useState("");
  const [ref, setRef] = useState("");
  const [name, setName] = useState("");
  const [consent, setConsent] = useState(false);
  const [pre, setPre] = useState<Preflight>();
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const go = useNavigate();

  // Preflight after typing stops: nothing is fetched, the server reads only its config.
  useEffect(() => {
    const t = target.trim();
    if (!t) {
      setPre(undefined);
      return;
    }
    setChecking(true);
    const ctl = new AbortController();
    const timer = setTimeout(() => {
      getJSON<Preflight>(`/preflight?target=${encodeURIComponent(t)}`, ctl.signal)
        .then(setPre)
        .catch(() => undefined)
        .finally(() => setChecking(false));
    }, 350);
    return () => {
      clearTimeout(timer);
      ctl.abort();
    };
  }, [target]);

  const ready = target.trim() !== "" && name.trim() !== "" && consent && pre?.ok === true;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(undefined);
    try {
      const r = await postJSON<{ id: string }>("/runs", {
        target: target.trim(),
        consent_by: name.trim(),
        ref: ref.trim() || null,
      });
      go(`/runs/${r.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : String(err));
      setBusy(false);
    }
  }

  const targetError = pre && !pre.ok ? pre.error : undefined;

  return (
    <div className={p.page}>
      <div className={p.head}>
        <div>
          <h1>New run</h1>
          <p>Analyse a repository. The code is copied into the run folder and read; it is never installed or run on this machine.</p>
        </div>
      </div>
      <div className={p.formGrid}>
        <Sheet>
          <form className={p.form} onSubmit={submit} noValidate>
            <Field
              id="target"
              label="Repository"
              hint="An https GitHub URL, a local folder path, or a .zip file path."
              error={targetError}
            >
              <input
                id="target"
                className={inputClass}
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://github.com/owner/repo"
                autoComplete="off"
                spellCheck={false}
                aria-invalid={targetError ? true : undefined}
                aria-describedby={targetError ? "target-error" : "target-hint"}
                required
              />
            </Field>
            <Field id="ref" label="Commit, tag or branch" hint="Leave empty for the default branch. Git targets only.">
              <input
                id="ref"
                className={inputClass}
                value={ref}
                onChange={(e) => setRef(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                aria-describedby="ref-hint"
              />
            </Field>
            <Field id="name" label="Your name" hint="Recorded with your consent in the run's audit log.">
              <input
                id="name"
                className={inputClass}
                value={name}
                onChange={(e) => setName(e.target.value)}
                autoComplete="name"
                aria-describedby="name-hint"
                required
              />
            </Field>
            <label style={{ display: "flex", gap: "var(--s-3)", alignItems: "flex-start", minHeight: "var(--target)" }}>
              <input
                type="checkbox"
                checked={consent}
                onChange={(e) => setConsent(e.target.checked)}
                style={{ width: 20, height: 20, marginTop: 2 }}
              />
              <span>I am allowed to analyse this repository and agree to the fetches and sends listed here.</span>
            </label>
            {error ? (
              <p className={`${p.inlineMsg} ${p.msgErr}`} role="alert">
                {error}
              </p>
            ) : null}
            <div>
              <Button type="submit" variant="primary" busy={busy} disabled={!ready} icon="arrow">
                Start run
              </Button>
            </div>
          </form>
        </Sheet>

        <Sheet title="Before anything starts" id="egress" level={2}>
          {!target.trim() ? (
            <p className="muted">Enter a repository to see what this run fetches and what it sends, read from your config.</p>
          ) : checking && !pre ? (
            <Loading lines={4} label="Reading config" />
          ) : pre?.ok ? (
            <div className={p.egress}>
              <div>
                <h3>Fetched</h3>
                <ul>
                  {pre.fetch.map((f) => (
                    <li key={f.what}>
                      {f.what}
                      <span>{f.host}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <h3>Sent</h3>
                <ul>
                  {pre.send.map((f) => (
                    <li key={f.what}>
                      {f.what}
                      <span>{f.host}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <p className="muted" style={{ fontSize: "var(--text-sm)" }}>
                Secrets are never sent. Code sent to a model is masked first; a failed scan blocks the call.
              </p>
            </div>
          ) : (
            <p className="muted">This target would be refused, so nothing would be fetched.</p>
          )}
        </Sheet>
      </div>
    </div>
  );
}
