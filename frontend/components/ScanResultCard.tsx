import type { Scan } from "@/lib/api";

const CHECK_ICON: Record<string, string> = { pass: "✓", warn: "⚠", fail: "✗", off: "–" };
const CHECK_COLOR: Record<string, string> = { pass: "#22c55e", warn: "#f59e0b", fail: "#ef4444", off: "#94a3b8" };

export default function ScanResultCard({ scan }: { scan: Scan }) {
  const b = scan.breakdown;
  return (
    <div className="card">
      <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
        <span className="big" style={{ color: scan.risk_score > 65 ? "#ef4444" : scan.risk_score >= 35 ? "#f59e0b" : "#22c55e" }}>{scan.risk_score}</span>
        <div>
          <span className={`badge ${scan.classification}`}>{scan.classification}</span>{" "}
          <span className="muted">Severity: {scan.severity} · ML probability: {(scan.ml_probability * 100).toFixed(0)}%</span>
          <p className="muted" style={{ margin: "4px 0" }}>{scan.explanation}</p>
        </div>
      </div>
      {b && b.checks && b.checks.length > 0 && (
        <>
          <h4>Score breakdown — why this score?</h4>
          <p className="muted" style={{ margin: "4px 0" }}>
            ML model: <b>{b.ml_score}</b> · Heuristic rules: <b>{b.rule_score}/100</b>
            {b.live_bonus ? <> · Live checks: <b>{b.live_bonus > 0 ? "+" : ""}{b.live_bonus}</b></> : null}
            {" "}· Final: <b>{b.final_score}</b>
          </p>
          <ul style={{ listStyle: "none", paddingLeft: 0 }}>
            {b.checks.map((c, idx) => (
              <li key={idx} style={{ margin: "4px 0" }}>
                <span style={{ color: CHECK_COLOR[c.status] || "#94a3b8", fontWeight: 700 }}>{CHECK_ICON[c.status] || "–"}</span>{" "}
                <b>{c.name}</b> — <span className="muted">{c.detail}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      <h4>Indicators</h4>
      <ul>{scan.indicators.map((i, idx) => <li key={idx}>{i}</li>)}</ul>
      <p className="muted">{new Date(scan.created_at).toLocaleString()} · {scan.type === "email" ? `${scan.sender} — ${scan.subject}` : scan.url}</p>
    </div>
  );
}
