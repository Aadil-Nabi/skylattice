"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { CryptoBOM } from "@/lib/types";

export function AssessmentDashboard() {
  const [bom, setBom] = useState<CryptoBOM | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [openBadge, setOpenBadge] = useState<number | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    api
      .cryptoBOM()
      .then((b) => {
        setBom(b);
        setError(null);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(load, [load]);

  const pqc = bom?.pqcMode ?? false;

  const switchMode = (target: boolean) => {
    if (busy || target === pqc) return;
    setBusy(true);
    api
      .setMode(target)
      .then(() => load())
      .catch((e) => setError(e.message))
      .finally(() => setBusy(false));
  };

  const resetData = () => {
    if (busy) return;
    setBusy(true);
    api
      .reset()
      .then(() => load())
      .catch((e) => setError(e.message))
      .finally(() => setBusy(false));
  };

  const fullyReady = bom ? bom.summary.vulnerable === 0 : false;
  const appVuln = bom ? bom.summary.appVulnerable ?? bom.summary.vulnerable : 1;
  const ready = appVuln === 0; // app-controlled seams migrated (PKI may still be pending)
  const title = fullyReady
    ? "PQC-ready"
    : ready
      ? "Application PQC-ready"
      : "Not PQC-ready";

  return (
    <main>
      <p className="eyebrow">Post-quantum readiness</p>
      <h1>Crypto assessment</h1>
      <p className="lede">
        A live cryptography bill of materials for the running service. Every crypto
        use is rated for quantum risk. Flip a provider or migrate a seam and watch
        this change.
      </p>

      {error && (
        <div className="card" style={{ marginBottom: 20 }}>
          <p className="error">Could not load assessment: {error}</p>
          <p className="muted" style={{ fontSize: 13 }}>
            Is the backend running? The console proxies to it via <code>/api</code>.
          </p>
          <button className="small" onClick={load} style={{ marginTop: 8 }}>
            Retry
          </button>
        </div>
      )}

      {bom && (
        <>
          <div className={`verdict ${ready ? "safe" : "vuln"}`}>
            <span className="icon">{ready ? "✓" : "✕"}</span>
            <div>
              <div className="t">{title}</div>
              <div className="d">{bom.verdict}</div>
            </div>
          </div>

          <div className="controls">
            <span className="controls-label">Migration</span>
            <div className="seg" role="group" aria-label="Crypto mode">
              <button
                className={!pqc ? "active" : ""}
                onClick={() => switchMode(false)}
                disabled={busy}
                aria-pressed={!pqc}
              >
                Classical
              </button>
              <button
                className={pqc ? "active" : ""}
                onClick={() => switchMode(true)}
                disabled={busy}
                aria-pressed={pqc}
              >
                Post-quantum
              </button>
            </div>
            <button className="small" onClick={resetData} disabled={busy}>
              Reset data
            </button>
            {busy && <span className="muted" style={{ fontSize: 12 }}>working…</span>}
          </div>

          <div className="tiles">
            <div className="tile">
              <div className="k">Field provider</div>
              <div className="v" style={{ fontSize: 22, textTransform: "uppercase" }}>
                {bom.fieldProvider}
              </div>
            </div>
            <div className="tile">
              <div className="k">Components</div>
              <div className="v">{bom.summary.total}</div>
            </div>
            <div className="tile">
              <div className="k">Quantum-safe</div>
              <div className="v">{bom.summary.safe}</div>
            </div>
            <div className="tile invert">
              <div className="k">Vulnerable</div>
              <div className="v">{bom.summary.vulnerable}</div>
            </div>
          </div>

          <div className="section-head">
            <p className="eyebrow">Components</p>
            <button className="small" onClick={load} disabled={loading}>
              {loading ? "Refreshing..." : "Refresh"}
            </button>
          </div>

          <div className="components">
            {bom.components.map((c, i) => {
              const safe = c.quantumRisk === "safe";
              return (
                <div key={i} className={`component ${safe ? "safe" : "vuln"}`}>
                  <span className="cnum">{String(i + 1).padStart(2, "0")}</span>
                  <div>
                    <div className="cname">{c.name}</div>
                    <div className="cpurpose">{c.purpose}</div>
                    <div className="calgo">{c.algorithm}</div>
                    {c.migrateTo && (
                      <div className="cmigrate">&rarr; migrate to {c.migrateTo}</div>
                    )}
                  </div>
                  <button
                    type="button"
                    className={`badge ${safe ? "safe" : "vuln"}`}
                    onClick={() => setOpenBadge(openBadge === i ? null : i)}
                    aria-expanded={openBadge === i}
                    title="What does this rating mean?"
                  >
                    {safe ? "safe" : "vulnerable"}
                    <span className="badge-caret" aria-hidden>{openBadge === i ? " ×" : " ?"}</span>
                  </button>
                  {openBadge === i && (
                    <div className="badge-info">
                      <span className="bi-label">
                        {safe ? "Why it's quantum-safe" : "Why it's quantum-vulnerable"}
                      </span>
                      {bom.legend[c.quantumRisk]}
                      {c.codeBefore && c.codeAfter && (
                        <div className="codediff">
                          <div className="codecol before">
                            <h5>Before · classical</h5>
                            <pre>
                              <code>{c.codeBefore}</code>
                            </pre>
                          </div>
                          <div className="codecol after">
                            <h5>After · post-quantum</h5>
                            <pre>
                              <code>{c.codeAfter}</code>
                            </pre>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                  {c.notes && <div className="cnotes">{c.notes}</div>}
                </div>
              );
            })}
          </div>

          <p className="muted" style={{ fontSize: 12, marginTop: 20 }}>
            Generated {new Date(bom.generatedAt).toLocaleString()} &middot; {bom.service}
          </p>
        </>
      )}
    </main>
  );
}
