"use client";
import { useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import { api, type BulkResult } from "@/lib/api";

export default function ScanBulk() {
  const [text, setText] = useState("");
  const [result, setResult] = useState<BulkResult | null>(null); const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setLoading(true); setErr(""); setResult(null);
    try { setResult(await api<BulkResult>("/api/scan/bulk", { method: "POST", body: JSON.stringify({ text }) })); }
    catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]; if (!f) return;
    setText(await f.text());
  }
  return (<ProtectedRoute><div className="container" style={{ maxWidth: 860 }}>
    <h2>Bulk URL Scan</h2>
    <p className="muted">Paste up to 100 URLs — one per line, or comma-separated (a CSV column works). Every URL is scanned and saved to your history.</p>
    {err && <div className="error">{err}</div>}
    <div className="card"><form onSubmit={submit}>
      <label>URLs</label>
      <textarea rows={8} value={text} onChange={(e) => setText(e.target.value)} placeholder={"https://google.com\nhttp://paypa1-secure-login.xyz/verify\nhttps://github.com"} />
      <label>…or load from a .txt / .csv file</label>
      <input type="file" accept=".txt,.csv,text/plain,text/csv" onChange={onFile} />
      <button className="btn" disabled={loading} style={{ width: "100%" }}>{loading ? "Scanning…" : "Scan All URLs"}</button>
    </form></div>
    {result && (
      <div className="card">
        <h4>Results — {result.summary.total} scanned</h4>
        <p>
          <span className="badge Phishing">{result.summary.phishing} Phishing</span>{" "}
          <span className="badge Suspicious">{result.summary.suspicious} Suspicious</span>{" "}
          <span className="badge Safe">{result.summary.safe} Safe</span>
        </p>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr><th style={{ textAlign: "left" }}>URL</th><th>Risk</th><th>Result</th><th>Severity</th></tr></thead>
          <tbody>
            {result.items.map((s) => (
              <tr key={s.id}>
                <td style={{ wordBreak: "break-all" }}>{s.url}</td>
                <td style={{ textAlign: "center" }}>{s.risk_score}</td>
                <td style={{ textAlign: "center" }}><span className={`badge ${s.classification}`}>{s.classification}</span></td>
                <td style={{ textAlign: "center" }}>{s.severity}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )}
  </div></ProtectedRoute>);
}
