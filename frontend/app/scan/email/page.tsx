"use client";
import { useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import ScanResultCard from "@/components/ScanResultCard";
import { api, apiUpload, type Scan } from "@/lib/api";

export default function ScanEmail() {
  const [sender, setSender] = useState(""); const [subject, setSubject] = useState(""); const [body, setBody] = useState(""); const [headers, setHeaders] = useState("");
  const [result, setResult] = useState<Scan | null>(null); const [err, setErr] = useState(""); const [loading, setLoading] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setLoading(true); setErr(""); setResult(null);
    try { setResult(await api<Scan>("/api/scan/email", { method: "POST", body: JSON.stringify({ sender, subject, body, headers }) })); }
    catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  async function onEml(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]; if (!f) return;
    setLoading(true); setErr(""); setResult(null);
    const form = new FormData(); form.append("file", f);
    try { setResult(await apiUpload<Scan>("/api/scan/email/eml", form)); }
    catch (e: any) { setErr(e.message); } finally { setLoading(false); }
  }
  return (<ProtectedRoute><div className="container" style={{ maxWidth: 760 }}>
    <h2>Scan Email</h2>
    {err && <div className="error">{err}</div>}
    <div className="card"><form onSubmit={submit}>
      <label>Sender</label><input value={sender} onChange={(e) => setSender(e.target.value)} placeholder="paypal-secure@evil.xyz" />
      <label>Subject</label><input value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="URGENT Verify your account NOW!!!" />
      <label>Body</label><textarea rows={7} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Paste the full email body here…" />
      <label>Headers (optional)</label><textarea rows={2} value={headers} onChange={(e) => setHeaders(e.target.value)} placeholder="Authentication-Results: spf=fail…" />
      <button className="btn" disabled={loading} style={{ width: "100%" }}>{loading ? "Analyzing with ML model…" : "Analyze Email Now"}</button>
    </form></div>
    <div className="card">
      <label>…or upload a real email file (.eml)</label>
      <p className="muted" style={{ margin: "4px 0" }}>In Outlook/Gmail you can download a message as .eml — sender, subject, body and authentication headers are read automatically.</p>
      <input type="file" accept=".eml,message/rfc822" onChange={onEml} />
    </div>
    {result && <ScanResultCard scan={result} />}
  </div></ProtectedRoute>);
}
