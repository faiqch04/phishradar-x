"use client";
import { useCallback, useEffect, useState } from "react";
import ProtectedRoute from "@/components/ProtectedRoute";
import { api, type Scan } from "@/lib/api";

export default function History() {
  const [items, setItems] = useState<Scan[]>([]); const [total, setTotal] = useState(0); const [err, setErr] = useState("");
  const [search, setSearch] = useState(""); const [type, setType] = useState(""); const [cls, setCls] = useState(""); const [sev, setSev] = useState(""); const [sort, setSort] = useState("newest");
  const load = useCallback(() => {
    const q = new URLSearchParams({ search, type, classification: cls, severity: sev, sort });
    api<{ total: number; items: Scan[] }>(`/api/scans?${q}`).then((d) => { setItems(d.items); setTotal(d.total); }).catch((e) => setErr(e.message));
  }, [search, type, cls, sev, sort]);
  useEffect(() => { load(); }, [load]);
  async function del(id: number) {
    if (!confirm("Delete this scan?")) return;
    try { await api(`/api/scans/${id}`, { method: "DELETE" }); load(); } catch (e: any) { setErr(e.message); }
  }
  return (<ProtectedRoute><div className="container">
    <h2>Scan History ({total})</h2>
    {err && <div className="error">{err}</div>}
    <div className="card"><div className="filters">
      <input placeholder="Search sender, subject, URL…" value={search} onChange={(e) => setSearch(e.target.value)} />
      <select value={type} onChange={(e) => setType(e.target.value)}><option value="">All types</option><option value="email">Email</option><option value="url">URL</option></select>
      <select value={cls} onChange={(e) => setCls(e.target.value)}><option value="">All classes</option><option>Safe</option><option>Suspicious</option><option>Phishing</option></select>
      <select value={sev} onChange={(e) => setSev(e.target.value)}><option value="">All severity</option><option>Low</option><option>Medium</option><option>High</option><option>Critical</option></select>
      <select value={sort} onChange={(e) => setSort(e.target.value)}><option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="risk_high">Risk: high → low</option><option value="risk_low">Risk: low → high</option></select>
    </div></div>
    <div className="card" style={{ overflowX: "auto" }}><table>
      <thead><tr><th>Date</th><th>Type</th><th>Target</th><th>Risk</th><th>Class</th><th>Severity</th><th></th></tr></thead>
      <tbody>{items.map((s) => (<tr key={s.id}><td>{new Date(s.created_at).toLocaleString()}</td><td>{s.type}</td><td>{s.type === "url" ? s.url : `${s.sender} — ${s.subject}`}</td><td><b>{s.risk_score}</b></td><td><span className={`badge ${s.classification}`}>{s.classification}</span></td><td>{s.severity}</td><td><button className="btn secondary" onClick={() => del(s.id)}>Delete</button></td></tr>))}
      {items.length === 0 && <tr><td colSpan={7} className="muted">No scans match these filters.</td></tr>}</tbody>
    </table></div>
  </div></ProtectedRoute>);
}
