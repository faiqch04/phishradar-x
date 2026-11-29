"use client";
import { useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import ScanResultCard from "@/components/ScanResultCard";
import { api, type Scan } from "@/lib/api";

export default function ScanUrl() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<Scan | null>(null); const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setLoading(true); setErr(""); setResult(null);
    try { setResult(await api<Scan>("/api/scan/url", { method: "POST", body: JSON.stringify({ url }) })); }
    catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  return (<ProtectedRoute><div className="container" style={{ maxWidth: 760 }}>
    <h2>Scan URL</h2>
    {err && <div className="error">{err}</div>}
    <div className="card"><form onSubmit={submit}>
      <label>URL to analyze</label><input value={url} onChange={(e) => setUrl(e.target.value)} required placeholder="Paste any URL here, e.g. https://example.com" />
      <button className="btn" disabled={loading} style={{ width: "100%" }}>{loading ? "Analyzing with ML model…" : "Analyze URL Now"}</button>
    </form></div>
    {result && <ScanResultCard scan={result} />}
  </div></ProtectedRoute>);
}
